"""OWASP test run matrix (plan v3.3 sections 5.3 and 8, days 13 to 16; config.md P9).

The test runs the whole OWASP list of the freeze (809 alerts) with the matrix of plan 5.3:

    enforced     3 repeats in full context and 3 in the hard condition
    prompt-only  3 repeats in full context and 3 in the hard condition
    no-requirements  1 run in each of the two conditions
    single call      1 run in full context

15 runs per alert, 12,135 runs for 809 alerts. The two conditions are full context and the
hard condition of the freeze (function-only). Everything a cell is made of comes from the
freeze, not from an option: the model, the hard condition and the parallelism are read from
``freeze.values.json``, and the cell arguments are the ones ``b9_smoke_run.build_invocation``
writes for the pilot (no temperature or seed sent, ``max_iterations=5``, no forced decision,
the quote check and the rules prompt on, one retry of a failed run for every method).

Variants are interleaved in time: the cells go condition by condition, repeat by repeat, and
inside one repeat the two variants run back to back, alternating which goes first. The
one-run methods follow the repeats of their condition; the single call goes last.

Before a real run the batch gate (``b11_test_gate``) runs in this process on the plan file
written into the fresh run directory: it verifies the whole freeze against the approved
hash, the clean tree, the frozen runtime and every argument of every cell, and leaves
``freeze_gate.json`` in the directory. A failed gate gives the directory back. After each
cell the runner reads the checkpoints and stops when one is missing, not completed, not
exactly the approved alerts, or has more failed runs (after the harness's retry) than
``--max-failed-share``; ``SHA256SUMS`` are written also after a stop.

Between cells the runner checks that the id file and the two manifests are unchanged, after
each cell that the call log has a line for every run that did not fail and that every returned
model ID is the frozen one, and after the last cell that the hashes of the sources and the
context are those of the plan. The id file is made read-only. The stop rule is per cell
(``--max-failed-share``, default 0.05); a failure that starts in the middle of a cell, an
expired login for example, shows only when the cell ends, so watch the call log while it runs.

There is no automatic continuation: to redo a cell start a new directory, or run that one
cell's ``argv`` (it is in ``test_plan.json``) by hand, without ``--resume``: the harness keeps
``--only-entries`` and then discards the rows it already has, so the whole cell runs again. The
directory is then no longer ``SHA256SUMS``-clean and the run log must say so.

Credentials: Application Default Credentials only; nothing opens, copies or prints them. By
default nothing runs.

    python -m scripts.exp.b12_test_run --results-root <dir> --approved-sha256 <freeze hash>
    ... --execute --dry-run   # harness dry run, no model call, no gate
    ... --execute             # real, paid runs: about 8.6 hours at four sessions
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from scripts.exp import b11_test_gate as gate_tool
from scripts.exp.b5_data import DataError, load_manifest, load_sample
from scripts.exp.b9_smoke_run import (
    PROVIDER,
    REPO_ROOT,
    SUMS_FILE,
    Invocation,
    SmokeError,
    _progress,
    build_invocation,
    check_cell,
    code_state,
    preflight_problems,
    today_stamp,
    verify_sums,
    write_sums,
)
from scripts.exp.b10_pilot_run import (
    input_hashes,
    input_problems,
    runtime_settings,
    variant_order,
)

PLAN_FILE = "test_plan.json"
HARD_CONDITIONS = ("function-only", "misleading-comment")
# What an alert must have in common in the plain and the comment-copy manifest.
IDENTITY_KEYS = ("family", "label", "rule_id", "source_case", "cwe_ids")
# The one-run methods: (method, approach, route, conditions: "both" or "full").
SINGLE_RUN_METHODS: tuple[tuple[str, str, str | None, str], ...] = (
    ("no_requirements", "vulnhunterx-repo", "legacy", "both"),
    ("single_call", "single-shot-cwe", None, "full"),
)
REPEATS = 3
RUNS_PER_ALERT = 15
# Per track: (the conditions, repeats of the two variants, whether the one-run methods run,
# the number of alerts the frozen list must hold, the folder under work/ with its files).
# OWASP and the real-application track follow plan v3.3 section 5.3 in full. The AI track is
# enforced and prompt-only, one run, full context only: 2 runs per alert.
TRACK_PLANS: dict[str, dict[str, Any]] = {
    "owasp": {"hard": True, "repeats": REPEATS, "single_runs": True, "size": 809,
              "dir": "test", "sample": "owasp_sample.jsonl", "ids": "owasp_ids.txt",
              "manifest": "shopapp-java/manifest.jsonl", "manifest_mc": "shopapp-java/manifest_mc.jsonl"},
    "realapp": {"hard": True, "repeats": REPEATS, "single_runs": True, "size": 252,
                "dir": "test_realapp", "sample": "sample.jsonl", "ids": "ids.txt",
                "manifest": "test_realapp/manifest.jsonl", "manifest_mc": "test_realapp/manifest_mc.jsonl"},
    "ai": {"hard": False, "repeats": 1, "single_runs": False, "size": 79,
           "dir": "test_ai", "sample": "sample.jsonl", "ids": "ids.txt",
           "manifest": "b7/ai_manifest.jsonl", "manifest_mc": None},
}  # fmt: skip


def frozen_values(freeze: Path) -> dict[str, str]:
    """The explicit values of the freeze: model, hard condition, parallel sessions."""
    meta = json.loads(freeze.with_name("freeze.values.json").read_text(encoding="utf-8"))
    values = {k: str(v) for k, v in meta["explicit_values"].items()}
    for key in ("model_id", "hard_condition", "parallel_sessions", "provider"):
        if not values.get(key):
            raise SmokeError(f"the freeze has no value {key}")
    if values["hard_condition"] not in HARD_CONDITIONS:
        raise SmokeError(f"hard_condition {values['hard_condition']!r} is not a hard condition")
    if values["provider"] != PROVIDER:
        raise SmokeError(f"the freeze provider {values['provider']!r} is not {PROVIDER!r}")
    return values


def ensure_ids_file(sample: Path, out: Path) -> list[str]:
    """The plain id file the harness reads (``--only-entries``), made from the frozen list.

    The sample list must match its ``.sha256``. An id file that exists must hold exactly the
    same ids: a stale or edited file is never reused."""
    sidecar = sample.with_name(sample.name + ".sha256")
    if not sidecar.is_file():
        raise SmokeError(f"{sidecar.name} not found (b5_sample writes it)")
    recorded = sidecar.read_text(encoding="utf-8").split()
    if not recorded or recorded[0] != hashlib.sha256(sample.read_bytes()).hexdigest():
        raise SmokeError(f"{sample.name} does not match {sidecar.name}")
    ids = sorted(set(load_sample(sample)))
    if not ids:
        raise SmokeError("the sample list has no alert")
    text = "".join(f"{a}\n" for a in ids)
    if out.exists():
        if out.read_text(encoding="utf-8") != text:
            raise SmokeError(f"{out.name} exists and differs from the sample list: remove it")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    return ids


def validate_population(args: argparse.Namespace, ids: Sequence[str]) -> None:
    """Every approved alert is in both manifests, and the comment copy describes the same alert."""
    if args.expect_size is not None and len(ids) != args.expect_size:
        raise SmokeError(f"the sample list has {len(ids)} alerts, expected {args.expect_size}")
    plain = load_manifest(args.manifest)
    copy = load_manifest(args.manifest_mc)
    for name, rows in (("--manifest", plain), ("--manifest-mc", copy)):
        missing = sorted(set(ids) - set(rows))
        if missing:
            raise SmokeError(f"{len(missing)} approved alert(s) not in {name}")
    for alert in ids:
        for key in IDENTITY_KEYS:
            if plain[alert].get(key) != copy[alert].get(key):
                raise SmokeError(f"alert {alert}: '{key}' differs between the two manifests")


MIN_FREE_GB = 5.0


def free_space_problem(path: Path, need_gb: float = MIN_FREE_GB) -> str | None:
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    free = shutil.disk_usage(probe).free / 1e9
    if free < need_gb:
        return f"only {free:.1f} GB free at {probe}: a batch needs at least {need_gb:.0f} GB"
    return None


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def guard_state(args: argparse.Namespace) -> dict[str, str]:
    """What every cell reads and must find unchanged: the id file and the two manifests."""
    return {str(p): _sha(Path(p)) for p in (args.ids_file, args.manifest, args.manifest_mc)}


def guard_problems(base: dict[str, str]) -> list[str]:
    problems = []
    for name, digest in base.items():
        try:
            now = _sha(Path(name))
        except OSError:
            problems.append(f"{Path(name).name} cannot be read")
            continue
        if now != digest:
            problems.append(f"{Path(name).name} changed since the plan was approved")
    return problems


def call_log_problems(inv: Invocation, model_id: str) -> list[str]:
    """After a cell, from its call log: every run that did not fail, and that the model was
    asked about, has a successful logged call that carries its run ID; every returned model ID
    is the frozen one. A cell without call records is not auditable.

    A failed attempt is a line with an ``error`` object. A run that the retry recovered has
    its own run ID and its own successful call. A structural-gate NMD is decided without a
    model call (as ``b5_freeze_checks`` allows) and is exempt."""
    problems: list[str] = []
    for name in inv.checkpoint_names():
        log = inv.run_dir / ("llm_calls_" + name[: -len("_results.json")] + ".jsonl")
        try:
            lines = [
                json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()
            ]
            rows = json.loads((inv.run_dir / name).read_text(encoding="utf-8")).get("results") or []
        except (OSError, ValueError):
            problems.append(f"{log.name}: call log missing or unreadable")
            continue
        successful = [x for x in lines if "error" not in x]
        answered = {x.get("run_id") for x in successful if x.get("model_returned")}
        missing = 0
        for row in rows:
            meta = row.get("result_metadata") or {}
            if row.get("predicted_label") == "ERROR":
                continue
            if (
                meta.get("decision_source") == "structural_gate"
                and row.get("predicted_label") == "NMD"
            ):
                continue
            if meta.get("run_id") not in answered:
                missing += 1
        if missing:
            problems.append(
                f"{log.name}: {missing} runs that did not fail have no successful logged call"
            )
        wrong = {
            str(x.get("model_returned"))
            for x in successful
            if x.get("model_returned") not in (None, model_id)
        }
        if wrong:
            problems.append(
                f"{log.name}: returned model ID {sorted(wrong)} is not the frozen {model_id!r}"
            )
        if any(not x.get("model_returned") for x in successful):
            problems.append(f"{log.name}: a successful call has no returned model ID")
    return problems


def run_cells(
    plan: Sequence[Invocation],
    ids: Sequence[str],
    args: argparse.Namespace,
    values: dict[str, str],
    record: dict[str, Any],
) -> int:
    """Run the cells in order; stop at the first problem; hash every touched directory."""
    harness = [sys.executable, str(REPO_ROOT / "benchmarks" / "scripts" / "run_benchmark.py")]
    touched: list[Path] = []
    base = guard_state(args)
    try:
        for inv in plan:
            if inv.run_dir not in touched:
                touched.append(inv.run_dir)
            problems = guard_problems(base)
            if problems:
                print(
                    "b12_test_run: stopping before the cell:\n  - " + "\n  - ".join(problems),
                    file=sys.stderr,
                )
                return 1
            print(f"=== {inv.run_dir.name}: {inv.method} / {inv.condition}", flush=True)
            started = dt.datetime.now(tz=dt.UTC).isoformat()
            rc = subprocess.run([*harness, *inv.argv], cwd=REPO_ROOT, check=False).returncode
            problems = [f"harness exited {rc}"] if rc else []
            if not args.dry_run:
                problems += check_cell(inv, ids, args.max_failed_share)
                problems += call_log_problems(inv, values["model_id"])
            _progress(
                inv.run_dir,
                {"method": inv.method, "condition": inv.condition,
                 "first_repeat": inv.first_repeat, "started_at": started,
                 "ended_at": dt.datetime.now(tz=dt.UTC).isoformat(), "returncode": rc,
                 "problems": problems},
            )  # fmt: skip
            if problems:
                print("b12_test_run: stopping:\n  - " + "\n  - ".join(problems), file=sys.stderr)
                return 1
        if not args.dry_run and input_hashes(args, ids) != record["inputs"]:
            print(
                "b12_test_run: the sources or the context changed during the batch", file=sys.stderr
            )
            return 1
    finally:
        for run_dir in touched:
            if run_dir.is_dir():
                print(f"{write_sums(run_dir)} written")
    return 0


def run_dir_for(args: argparse.Namespace, stamp: str) -> Path:
    kind = "dryrun_" if args.dry_run else ""
    return Path(args.results_root) / f"{stamp}_{kind}test_{args.track}"


def build_plan(
    args: argparse.Namespace, values: dict[str, str], n_alerts: int, stamp: str
) -> list[Invocation]:
    """The 15 cells: per condition, per repeat, the two variants back to back; then the
    one-run methods of the condition; the single call last."""
    run_dir = run_dir_for(args, stamp)
    level = int(values["parallel_sessions"])
    spec = TRACK_PLANS[args.track]
    conditions = ("full", values["hard_condition"]) if spec["hard"] else ("full",)

    def cell(
        method: str, approach: str, route: str | None, repeats: int, condition: str, first: int
    ) -> Invocation:
        return build_invocation(
            method,
            approach,
            route,
            repeats,
            condition,
            run_dir=run_dir,
            level=level,
            manifest=args.manifest,
            manifest_mc=args.manifest_mc,
            smoke_ids=args.ids_file,
            n_alerts=n_alerts,
            repos_dir=args.repos_dir,
            output_dir=args.output_dir,
            model=values["model_id"],
            dry_run=args.dry_run,
            first_repeat=first,
        )

    plan: list[Invocation] = []
    for ci, condition in enumerate(conditions):
        for repeat in range(1, spec["repeats"] + 1):
            for method, approach, route in variant_order(ci, repeat):
                plan.append(cell(method, approach, route, 1, condition, repeat))
        for method, approach, route, where in SINGLE_RUN_METHODS if spec["single_runs"] else ():
            if where == "both":
                plan.append(cell(method, approach, route, 1, condition, 1))
    for method, approach, route, where in SINGLE_RUN_METHODS if spec["single_runs"] else ():
        if where == "full":
            plan.append(cell(method, approach, route, 1, "full", 1))
    return plan


def plan_record(
    args: argparse.Namespace, plan: Sequence[Invocation], ids: Sequence[str], values: dict[str, str]
) -> dict[str, Any]:
    mode = "dry-run" if args.dry_run else ("execute" if args.execute else "plan")
    return {
        "mode": mode,
        "model": values["model_id"],
        "provider": values["provider"],
        "hard_condition": values["hard_condition"],
        "level": int(values["parallel_sessions"]),
        "freeze": str(args.freeze),
        "approved_sha256": args.approved_sha256,
        "sample_list": str(args.sample_list),
        "sample_list_sha256": hashlib.sha256(args.sample_list.read_bytes()).hexdigest(),
        "ids_file": str(args.ids_file),
        "ids_sha256": hashlib.sha256(args.ids_file.read_bytes()).hexdigest(),
        "alerts": len(ids),
        "max_failed_share": args.max_failed_share,
        "vertex_location": os.environ.get("VERTEXAI_LOCATION", "global"),
        "runtime": runtime_settings(),
        "code": code_state(),
        "inputs": input_hashes(args, ids),
        "invocations": [
            {
                "method": i.method,
                "condition": i.condition,
                "first_repeat": i.first_repeat,
                "run_dir": str(i.run_dir),
                "runs": i.runs,
                "checkpoints": i.checkpoint_names(),
                "argv": list(i.argv),
            }
            for i in plan
        ],  # fmt: skip
        "total_runs": sum(i.runs for i in plan),
    }


def main(argv: Sequence[str] | None = None) -> int:
    exp = REPO_ROOT.parent / "exp-data"
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verify", type=Path, help="only check DIR against its SHA256SUMS")
    ap.add_argument("--results-root", type=Path, help="outside the repository")
    ap.add_argument(
        "--freeze", type=Path, default=REPO_ROOT / "docs" / "paper" / "freeze" / "freeze.sha256"
    )
    ap.add_argument("--exp-data", type=Path, default=exp)
    ap.add_argument(
        "--approved-sha256", help="SHA-256 of the approved freeze.sha256 (from the run log)"
    )
    ap.add_argument(
        "--track",
        choices=sorted(TRACK_PLANS),
        default="owasp",
        help="owasp (809 alerts), realapp (252) or ai (79); the inputs below default to its files",
    )
    ap.add_argument("--sample-list", type=Path, default=None)
    ap.add_argument("--ids-file", type=Path, default=None)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--manifest-mc", type=Path, default=None)
    ap.add_argument("--repos-dir", type=Path, default=REPO_ROOT / "repos")
    ap.add_argument("--output-dir", type=Path, default=REPO_ROOT / "output")
    ap.add_argument("--expect-size", type=int, default=None, help="default: the size of the track")
    ap.add_argument(
        "--max-failed-share",
        type=float,
        default=0.05,
        help="stop when a cell keeps more failed runs than this after the retry",
    )
    ap.add_argument("--execute", action="store_true", help="start the runs (paid unless --dry-run)")
    ap.add_argument(
        "--dry-run", action="store_true", help="harness dry run: no model call, no gate"
    )
    args = ap.parse_args(argv)
    spec = TRACK_PLANS[args.track]
    work = args.exp_data / "work"
    args.sample_list = args.sample_list or work / spec["dir"] / spec["sample"]
    args.ids_file = args.ids_file or work / spec["dir"] / spec["ids"]
    args.manifest = args.manifest or work / spec["manifest"]
    # The AI track has no comment copy (full context only): its one manifest stands for both.
    args.manifest_mc = args.manifest_mc or work / (spec["manifest_mc"] or spec["manifest"])
    if args.expect_size is None:
        args.expect_size = spec["size"]

    if args.verify is not None:
        bad = verify_sums(args.verify)
        print("\n".join(bad) if bad else f"{args.verify}: all files match {SUMS_FILE}")
        return 1 if bad else 0
    if args.results_root is None:
        ap.error("--results-root is required")
    if args.execute and not args.dry_run and not args.approved_sha256:
        ap.error("--approved-sha256 is required for a real run")

    try:
        values = frozen_values(args.freeze)
        ids = ensure_ids_file(args.sample_list, args.ids_file)
        validate_population(args, ids)
        if args.execute:
            space = free_space_problem(Path(args.results_root))
            if space:
                raise SmokeError(space)
            os.chmod(args.ids_file, stat.S_IREAD)  # the harness reads it again for every cell
    except (SmokeError, DataError, OSError, ValueError, KeyError) as exc:
        print(f"b12_test_run: not ready: {exc}", file=sys.stderr)
        return 2
    # The smoke preflight checks paths, credentials and the results location; it reads the
    # list under the name smoke_ids and takes the parallelism as a list.
    shim = argparse.Namespace(
        **vars(args),
        smoke_ids=args.ids_file,
        levels=[int(values["parallel_sessions"])],
        probe_levels=[],
    )
    problems = preflight_problems(shim)
    if problems:
        print("b12_test_run: not ready:\n  - " + "\n  - ".join(problems), file=sys.stderr)
        return 2
    stamp = today_stamp()
    plan = build_plan(args, values, len(ids), stamp)
    run_dir = run_dir_for(args, stamp)
    if args.execute:
        # Reserve the directory first and atomically: of two launches at the same moment,
        # only one creates it.
        try:
            run_dir.mkdir(parents=True)
        except FileExistsError:
            print(f"b12_test_run: run directory already in use: {run_dir}", file=sys.stderr)
            return 2
    plan_path: Path | None = None
    try:
        record = plan_record(args, plan, ids, values)
        missing = input_problems(args, ids) if args.execute else []
        if missing:
            raise SmokeError("; ".join(missing))
        text = json.dumps(record, indent=2) + "\n"
        if args.execute:
            plan_path = run_dir / PLAN_FILE
        else:
            args.results_root.mkdir(parents=True, exist_ok=True)
            now = dt.datetime.now(tz=dt.UTC).strftime("%Y%m%dT%H%M%SZ")
            plan_path = args.results_root / f"{now}_{record['mode']}_{PLAN_FILE}"
        plan_path.write_text(text, encoding="utf-8")
        if args.execute and not args.dry_run:
            rc = gate_tool.main(
                [
                    "--freeze",
                    str(args.freeze),
                    "--approved-sha256",
                    args.approved_sha256,
                    "--exp-data",
                    str(args.exp_data),
                    "--plan",
                    str(plan_path),
                    "--track",
                    args.track,
                    "--ids",
                    str(args.sample_list),
                    "--record",
                    str(run_dir),
                ]  # fmt: skip
            )
            if rc != 0:
                raise SmokeError("the batch gate failed (see above); nothing ran")
    except BaseException as exc:
        if args.execute:  # nothing ran: give the directory back, whatever went wrong
            if plan_path is not None and plan_path.is_file():
                plan_path.unlink()
            for kept in list(
                run_dir.glob("freeze_gate*.json")
            ):  # the record outlives the directory
                target = Path(args.results_root) / f"{run_dir.name}_failed_{kept.name}"
                n = 1
                while target.exists():  # an earlier failed launch of the same day keeps its record
                    n += 1
                    target = target.with_name(f"{run_dir.name}_failed{n}_{kept.name}")
                kept.replace(target)
            with contextlib.suppress(OSError):
                run_dir.rmdir()
        if isinstance(exc, SmokeError):
            print(f"b12_test_run: not ready: {exc}", file=sys.stderr)
            return 2
        raise
    print(f"{len(plan)} invocations, {record['total_runs']} runs, directory {run_dir.name}")
    print(f"plan written: {plan_path}")
    for inv in plan:
        print(f"  {inv.condition:<19} r{inv.first_repeat} {inv.method:<16} {inv.runs} runs")
    if not args.execute:
        print("nothing run (pass --execute to start; add --dry-run for a no-model harness run)")
        return 0
    rc = run_cells(plan, ids, args, values, record)
    if rc == 0 and not args.dry_run:
        print(f"finished: python -m scripts.exp.b12_test_run --verify {run_dir}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
