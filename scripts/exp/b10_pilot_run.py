"""Pilot run matrix (plan v3.3 section 5.3, 8; config.md P7): 150 development alerts.

The pilot compares the two variants that carry the paper's claim C2, enforced and
prompt-only, on development alerts: 2 variants x 3 conditions x 3 repeats = 18 cells
of one repeat each, 150 alerts per cell, 2,700 runs. The three conditions are full
context, function-only and misleading-comment. No-requirements and the single call
are not part of the pilot: no freeze check needs them.

Variants are interleaved in time ("xen kẽ 2 biến thể"): the cells run condition by
condition, repeat by repeat, and within one repeat the two variants run back to back,
alternating which goes first. Each cell is one ``run_benchmark.py`` invocation with
``--repeats 1 --first-repeat K``. Everything else is the smoke configuration
(``b9_smoke_run.build_invocation``): the same model and location, no temperature and no
seed sent, ``max_iterations=5``, no forced decision, citation quote check and the
rules prompt on for both variants, the same retrieval budget, the same parallelism and
the same one retry of a failed run for both.

Rounds. Round 1 is the pilot as registered. Plan: at most ONE tuning round, which may
change only the general guidance both variants receive (``b10_tuning_guard``). Round 2
reruns all 2,700 runs into its own directory and needs the guard's passing report for
the code that runs; the freeze checks use the last round. Rounds never share a
directory: the loaders key a run by method, condition, alert and repeat.

Before it starts, the runner checks the pilot list (size, unique IDs, development
alerts in both manifests, its ``.sha256``, and that ``b10_pilot_sample`` with the seed
draws exactly this list) and, for a real run, that the code is committed (the plan
records the commit and a hash of any uncommitted change). After each cell it reads
the checkpoints and stops when one is missing, not completed, not exactly the pilot
alerts, or has more failed runs (after the harness's retry) than ``--max-failed-share``.

Redoing one cell. The runner stops at the first bad cell and has no way to continue from
it: start the round again in a new directory, or run that one cell's ``argv`` (it is in
``pilot_plan.json``) with ``run_benchmark.py`` into the same directory. Because the
runner passes ``--only-entries``, the harness then replaces the cell's rows (it does not
skip a completed pair, and ``--resume`` does not continue it); ``b9_capacity`` reports
such a repeat as run again, and the call log keeps the lines of the aborted attempt, which
the report leaves out because their run IDs are not in the results. A round that was
patched like this is no longer ``SHA256SUMS``-clean: it cannot be the baseline of round 2.

Credentials: Application Default Credentials only; the script checks that the variable
names an existing file and never opens, copies or prints it. By default nothing runs.

    python -m scripts.exp.b10_pilot_run --pilot-ids pilot_ids.txt --seed 20261128 --results-root <dir>
    python -m scripts.exp.b10_pilot_run ... --execute            # real, paid runs
    python -m scripts.exp.b10_pilot_run ... --execute --dry-run  # no model call
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import hashlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from benchmarks.approaches.repo_context import _context_status
from scripts.exp.b5_data import load_manifest
from scripts.exp.b9_smoke_run import (
    CONDITIONS,
    DATASET,
    MODEL,
    PROGRESS_FILE,
    PROVIDER,
    REPO_ROOT,
    SUMS_FILE,
    Invocation,
    SmokeError,
    build_invocation,
    code_state,
    execute,
    preflight_problems,
    today_stamp,
    verify_sums,
)
from scripts.exp.b10_pilot_sample import PILOT_SIZE, draw_pilot
from scripts.exp.b10_tuning_guard import check as guard_check
from scripts.exp.b10_tuning_guard import guidance_hashes, policies_sha256
from scripts.exp.freeze import _tree_digest as tree_digest
from vuln_hunter_x.core.constants import (
    DEFAULT_VERTEX_NUM_RETRIES,
    VERTEX_RETRY_AFTER_MAX_SECONDS,
    VERTEX_RETRY_BASE_SECONDS,
    VERTEX_RETRY_MAX_SECONDS,
)

PLAN_FILE = "pilot_plan.json"
REPEATS = 3
LEVEL = 4
ROUNDS = (1, 2)  # the pilot, and the one tuning round (plan: at most one)
# What must be the same for an alert in the plain and in the comment-copy manifest;
# only the copy name, the line and the condition differ.
IDENTITY_KEYS = ("family", "label", "track", "rule_id", "source", "source_case", "cwe_ids")
# (label, approach, route): the two variants of claim C2.
VARIANTS: tuple[tuple[str, str, str], ...] = (
    ("enforced", "vulnhunterx-repo", "auto"),
    ("prompt_only", "vulnhunterx-repo", "prompt-only"),
)
EMPTY_DIFF_SHA256 = hashlib.sha256(b"").hexdigest()


def variant_order(condition_index: int, repeat: int) -> tuple[tuple[str, str, str], ...]:
    """The two variants of one repeat, alternating which goes first."""
    shift = (condition_index + repeat) % len(VARIANTS)
    return VARIANTS[shift:] + VARIANTS[:shift]


def run_dir_for(args: argparse.Namespace, stamp: str) -> Path:
    kind = "dryrun_" if args.dry_run else ""
    return Path(args.results_root) / f"{stamp}_{kind}pilot_round{args.round}"


def build_plan(args: argparse.Namespace, n_alerts: int, stamp: str) -> list[Invocation]:
    """18 cells: per condition, per repeat, the two variants back to back."""
    run_dir = run_dir_for(args, stamp)
    plan: list[Invocation] = []
    for ci, condition in enumerate(CONDITIONS):
        for repeat in range(1, REPEATS + 1):
            for method, approach, route in variant_order(ci, repeat):
                plan.append(
                    build_invocation(
                        method,
                        approach,
                        route,
                        1,
                        condition,
                        run_dir=run_dir,
                        level=args.level,
                        manifest=args.manifest,
                        manifest_mc=args.manifest_mc,
                        smoke_ids=args.pilot_ids,
                        n_alerts=n_alerts,
                        repos_dir=args.repos_dir,
                        output_dir=args.output_dir,
                        model=args.model,
                        dry_run=args.dry_run,
                        first_repeat=repeat,
                    )
                )
    return plan


def validate_pilot_list(args: argparse.Namespace) -> list[str]:
    """The pilot list as drawn: size, uniqueness, manifests, hash file and seed."""
    text = args.pilot_ids.read_bytes()
    ids = [x.strip() for x in text.decode("utf-8").splitlines() if x.strip()]
    if len(ids) != len(set(ids)):
        raise SmokeError("the pilot list has duplicate alert IDs")
    if len(ids) != args.expect_size:
        raise SmokeError(f"the pilot list has {len(ids)} alerts, expected {args.expect_size}")
    loaded = {}
    for name in ("manifest", "manifest_mc"):
        rows = load_manifest(getattr(args, name))  # a duplicate alert ID or a bad label is an error
        missing = sorted(set(ids) - set(rows))
        if missing:
            raise SmokeError(f"{len(missing)} pilot alert(s) not in --{name.replace('_', '-')}")
        if {str(rows[a].get("track")) for a in ids} != {"dev"}:
            raise SmokeError(f"--{name.replace('_', '-')}: pilot alerts must be development alerts")
        loaded[name] = rows
    # The comment copy must describe the same alerts: only its copy name, line and
    # condition may differ. A different family or label would fail 1,800 runs in.
    for alert in ids:
        plain, copy = loaded["manifest"][alert], loaded["manifest_mc"][alert]
        for key in IDENTITY_KEYS:
            if plain.get(key) != copy.get(key):
                raise SmokeError(f"alert {alert}: '{key}' differs between the two manifests")
    sidecar = args.pilot_ids.with_name(args.pilot_ids.name + ".sha256")
    if not sidecar.is_file():
        raise SmokeError(f"{sidecar.name} not found (b10_pilot_sample writes it)")
    recorded = sidecar.read_text(encoding="utf-8").split()
    if not recorded or recorded[0] != hashlib.sha256(text).hexdigest():
        raise SmokeError(f"{args.pilot_ids.name} does not match {sidecar.name}")
    redrawn = draw_pilot(load_manifest(args.manifest), size=args.expect_size, seed=args.seed)
    if redrawn["alert_ids"] != sorted(ids) or ids != sorted(ids):
        raise SmokeError(f"b10_pilot_sample with seed {args.seed} does not draw this list")
    return ids


def _read_json(path: Path | None) -> dict[str, Any] | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8")) if path else None
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _is_clean(state: dict[str, Any]) -> bool:
    return state["diff_sha256"] == EMPTY_DIFF_SHA256 and not state["untracked"]


def input_hashes(args: argparse.Namespace, ids: Sequence[str]) -> dict[str, Any]:
    """Hashes of what a round reads, besides the code: the two manifests and, for every
    copy the pilot alerts name, its Java sources and its extracted context.

    Round 2 must find them unchanged: a guidance-only change must be the only difference
    between the rounds, and a changed message, data flow or source text that keeps the
    alert IDs and the strata would not show in any other check."""
    spec = json.loads(
        (REPO_ROOT / "scripts" / "exp" / "freeze_spec.json").read_text(encoding="utf-8")
    )
    text = tuple(spec["text_suffixes"])
    copies: dict[str, dict[str, str | None]] = {}
    for name in ("manifest", "manifest_mc"):
        rows = load_manifest(getattr(args, name))
        for alert in ids:
            copies.setdefault(str(rows[alert]["copy_name"]), {})
    for copy in sorted(copies):
        sources = Path(args.repos_dir) / "java" / copy
        context = Path(args.output_dir) / "java" / copy / "context"
        # Every file, not only ``.java`` and ``.csv``: the retrieval reads whatever file
        # the context CSVs name, whatever its suffix.
        copies[copy] = {
            "sources": tree_digest(sources, text, ()) if sources.is_dir() else None,
            "context": tree_digest(context, text, ()) if context.is_dir() else None,
        }
    return {
        "manifest_sha256": hashlib.sha256(Path(args.manifest).read_bytes()).hexdigest(),
        "manifest_mc_sha256": hashlib.sha256(Path(args.manifest_mc).read_bytes()).hexdigest(),
        "copies": copies,
    }


def input_problems(args: argparse.Namespace, ids: Sequence[str]) -> list[str]:
    """Can every cell run on its inputs? An existing directory is not enough.

    For every pilot alert, in both manifests: its copy exists, the source file the row
    names exists in it, and the copy's extracted context has every required CSV. Without
    this a missing file would show up only when the adapter reaches it, many cells in."""
    problems: list[str] = []
    no_sources: set[str] = set()
    context_checked: set[str] = set()
    absent: dict[str, list[str]] = {}  # copy -> the files its rows name that do not exist
    for name in ("manifest", "manifest_mc"):
        rows = load_manifest(getattr(args, name))
        for alert in ids:
            row = rows[alert]
            copy = str(row["copy_name"])
            source = Path(args.repos_dir) / "java" / copy
            if not source.is_dir():
                no_sources.add(copy)
                continue
            if not (source / str(row["file"])).is_file():
                absent.setdefault(copy, []).append(str(row["file"]))
            if copy not in context_checked:
                context_checked.add(copy)
                _, missing = _context_status(
                    Path(args.output_dir), Path(args.repos_dir), copy, "java"
                )
                if missing:
                    problems.append(f"copy {copy}: context lacks {', '.join(missing)}")
    problems += [f"copy {copy}: sources not found" for copy in sorted(no_sources)]
    for copy, files in sorted(absent.items()):  # one line per copy, not one per alert
        shown = ", ".join(sorted(set(files))[:3])
        problems.append(
            f"copy {copy}: {len(set(files))} file(s) named by the manifest not found ({shown})"
        )
    return [f"input: {m}" for m in problems]


def runtime_settings() -> dict[str, Any]:
    """The non-secret settings that decide how a call behaves, and the versions of what
    makes it: round 2 must find them as round 1 did."""
    from importlib import metadata

    def version(name: str) -> str:
        try:
            return metadata.version(name)
        except metadata.PackageNotFoundError:
            return ""

    return {
        "vertex_location": os.environ.get("VERTEXAI_LOCATION", "global"),
        "vertex_num_retries": os.environ.get(
            "VERTEXAI_NUM_RETRIES", str(DEFAULT_VERTEX_NUM_RETRIES)
        ),
        "vertex_retry_base_s": VERTEX_RETRY_BASE_SECONDS,
        "vertex_retry_max_s": VERTEX_RETRY_MAX_SECONDS,
        "vertex_retry_after_max_s": VERTEX_RETRY_AFTER_MAX_SECONDS,
        "python": ".".join(str(x) for x in sys.version_info[:3]),
        "litellm": version("litellm"),
        "google_auth": version("google-auth"),
        "tree_sitter": version("tree-sitter"),
    }


def expected_cells() -> set[tuple[str, str, int]]:
    """The 18 cells of the registered matrix: variant x condition x repeat."""
    return {(m, c, k) for m, _, _ in VARIANTS for c in CONDITIONS for k in range(1, REPEATS + 1)}


def expected_checkpoint(method: str, condition: str, repeat: int) -> str:
    route = {m: r for m, _, r in VARIANTS}[method]
    return f"{DATASET}_vulnhunterx-repo_{route}_{condition}_r{repeat}_results.json"


def round1_cells_problems(run_dir: Path, plan: dict[str, Any], ids: Sequence[str]) -> list[str]:
    """Did round 1 run to the end? Exactly the 18 registered cells, each one completed on
    exactly the pilot alerts within the failure limit, each with one problem-free progress
    record of its own.

    The checksums are written also after a stop, so they prove only that a directory is
    unchanged, not that it is finished."""
    problems: list[str] = []
    cells = plan.get("invocations") or []
    identities = [(c.get("method"), c.get("condition"), c.get("first_repeat")) for c in cells]
    wanted = expected_cells()
    if len(cells) != len(wanted) or set(identities) != wanted or len(set(identities)) != len(cells):
        problems.append("the round 1 plan is not exactly the 18 registered cells")
    if plan.get("total_runs") != len(wanted) * len(ids):
        problems.append("the round 1 plan does not hold 2,700 runs")
    limit = float(plan.get("max_failed_share", 0.0))
    expected = sorted(ids)
    for cell in cells:
        method, condition, repeat = (
            cell.get("method"),
            cell.get("condition"),
            cell.get("first_repeat"),
        )
        if (method, condition, repeat) not in wanted:
            continue
        names = cell.get("checkpoints")
        name = expected_checkpoint(str(method), str(condition), int(repeat))
        if names != [name]:
            problems.append(
                f"round 1 cell {method}/{condition}/r{repeat}: checkpoints are not [{name}]"
            )
            continue
        data = _read_json(run_dir / name)
        if data is None:
            problems.append(f"round 1 {name}: missing or unreadable")
            continue
        rows = data.get("results") or []
        if data.get("status") != "completed":
            problems.append(f"round 1 {name}: not completed")
        if sorted(str(r.get("entry_id")) for r in rows) != expected:
            problems.append(f"round 1 {name}: not exactly the pilot alerts")
        failed = sum(1 for r in rows if r.get("predicted_label") == "ERROR")
        if rows and failed / len(rows) > limit:
            problems.append(f"round 1 {name}: {failed} failed runs, over the limit")
    progress: list[dict[str, Any]] = []
    try:
        progress = [
            json.loads(x)
            for x in (run_dir / PROGRESS_FILE).read_text(encoding="utf-8").splitlines()
            if x.strip()
        ]
    except (OSError, ValueError):
        problems.append("round 1 has no readable progress log")
    seen = [(p.get("method"), p.get("condition"), p.get("first_repeat")) for p in progress]
    if (
        len(seen) != len(wanted)
        or set(seen) != wanted
        or any(p.get("returncode") != 0 or p.get("problems") for p in progress)
    ):
        problems.append(
            "round 1 did not finish every registered cell without a problem (progress log)"
        )
    return problems


def round2_problems(args: argparse.Namespace, state: dict[str, Any], *, real: bool) -> list[str]:
    """Round 2 is the one tuning round: it must follow a real, clean round 1 of this pilot.

    The guard's report must compare exactly the commit round 1 ran (``pre_commit``) with
    the commit that is checked out now (``post_commit``). Otherwise a change of selectors
    or code made between the rounds could hide behind a guidance-only guard report."""
    problems: list[str] = []
    guard = _read_json(args.tuning_report)
    if args.tuning_report is None or args.round1_plan is None:
        return ["round 2 needs --tuning-report (b10_tuning_guard output) and --round1-plan"]
    if guard is None or guard.get("passed") is not True:
        return ["the tuning report is missing, unreadable or did not pass"]
    # A report is a claim, not a proof: recompute it from the two commits it names, so a
    # hand-edited "passed" cannot admit a change outside the tuning surface.
    try:
        fresh = guard_check(REPO_ROOT, str(guard.get("pre_commit")), str(guard.get("post_commit")))
    except (SmokeError, OSError, ValueError, KeyError) as exc:
        return [f"the tuning report cannot be recomputed from its commits: {exc}"]
    if fresh["passed"] is not True or any(
        fresh[k] != guard.get(k) for k in ("pre_commit", "post_commit", "files_changed", "guidance")
    ):
        return ["the tuning report does not match a fresh comparison of its two commits"]
    plan = _read_json(args.round1_plan)
    if plan is None:
        return ["the round 1 plan is missing or unreadable"]
    run_dir = Path(args.round1_plan).parent
    code = plan.get("code") or {}
    if plan.get("mode") != "execute" or plan.get("round") != 1:
        problems.append("--round1-plan is not the plan of a real round 1 (mode execute, round 1)")
    if (
        not code.get("commit")
        or code.get("diff_sha256") != EMPTY_DIFF_SHA256
        or code.get("untracked")
    ):
        problems.append(
            "round 1 ran uncommitted code: it cannot be the baseline of the tuning round"
        )
    ids = [
        x.strip()
        for x in Path(args.pilot_ids).read_text(encoding="utf-8").splitlines()
        if x.strip()
    ]
    if not (run_dir / SUMS_FILE).is_file() or verify_sums(run_dir, strict=True):
        problems.append("the round 1 directory does not match its SHA256SUMS (or has none)")
    else:  # unchanged is not finished: the checksums are also written after a stop
        problems += round1_cells_problems(run_dir, plan, ids)
    try:
        same_inputs = plan.get("inputs") == input_hashes(args, ids)
    except (KeyError, OSError, ValueError):
        same_inputs = False
    if not same_inputs:
        problems.append(
            "the manifests, the copies or the context differ from round 1 (their hashes are in "
            "the round 1 plan): the rounds must differ in the guidance only"
        )
    if plan.get("runtime") != runtime_settings():
        problems.append(
            "the runtime settings or library versions differ from round 1 (retries, location, "
            "litellm, google-auth, tree-sitter, python): round 2 must run as round 1 did"
        )
    if guard.get("pre_commit") != code.get("commit"):
        problems.append("the tuning report does not start from the commit round 1 ran")
    if guard.get("post_commit") != state["commit"]:
        problems.append("the tuning report approves another commit than the one checked out")
    elif real and not _is_clean(state):
        problems.append("round 2 runs the approved commit only: the tree has changes")
    own = hashlib.sha256(args.pilot_ids.read_bytes()).hexdigest()
    for key, value in (
        ("pilot_ids_sha256", own), ("pilot_seed", args.seed), ("model", args.model),
        ("level", args.level), ("max_failed_share", args.max_failed_share),
    ):  # fmt: skip
        if plan.get(key) != value:
            problems.append(f"round 1 used another {key} than this run")
    return problems


def code_problems(args: argparse.Namespace) -> list[str]:
    """A real run needs committed code; round 2 needs the tuning guard's approval of it."""
    problems: list[str] = []
    real = args.execute and not args.dry_run
    try:
        state = code_state()
    except SmokeError as exc:
        return [f"cannot identify the code ({exc}): no run without a known commit"]
    if real and not _is_clean(state) and not args.allow_dirty:
        problems.append(
            "uncommitted changes under src, benchmarks, scripts, config or pyproject.toml: commit "
            "first so the plan names the code that ran (--allow-dirty records the diff instead)"
        )
    if args.round >= 2:
        problems += round2_problems(args, state, real=real)
    return problems


def plan_record(
    args: argparse.Namespace, plan: Sequence[Invocation], ids: Sequence[str]
) -> dict[str, Any]:
    mode = "dry-run" if args.dry_run else ("execute" if args.execute else "plan")
    record: dict[str, Any] = {
        "created_at": dt.datetime.now(tz=dt.UTC).isoformat(),
        "mode": mode,
        "round": args.round,
        "model": args.model,
        "provider": PROVIDER,
        "temperature": "none (not sent)",
        "vertex_location": os.environ.get("VERTEXAI_LOCATION", "global"),
        "vertex_num_retries": os.environ.get("VERTEXAI_NUM_RETRIES", "default"),
        "credentials": "Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS set: "
        f"{bool(os.environ.get('GOOGLE_APPLICATION_CREDENTIALS'))})",
        "pilot_ids": str(args.pilot_ids),
        "pilot_ids_sha256": hashlib.sha256(args.pilot_ids.read_bytes()).hexdigest(),
        "pilot_seed": args.seed,
        "alerts": len(ids),
        "level": args.level,
        "max_failed_share": args.max_failed_share,
        "code": code_state(),
        "inputs": input_hashes(args, ids),
        "runtime": runtime_settings(),
        "policies_sha256": policies_sha256(),
        "assessment_guidance_sha256": guidance_hashes(),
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
    for key, path in (("tuning_report", args.tuning_report), ("round1_plan", args.round1_plan)):
        if path is not None:
            record[key] = {
                "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
    return record


def main(argv: Sequence[str] | None = None) -> int:
    exp = REPO_ROOT.parent / "exp-data"
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verify", type=Path, help="only check DIR against its SHA256SUMS")
    ap.add_argument("--pilot-ids", type=Path, help="b10_pilot_sample output")
    ap.add_argument("--seed", type=int, help="seed the pilot list was drawn with")
    ap.add_argument("--results-root", type=Path, help="outside the repository")
    ap.add_argument(
        "--round",
        type=int,
        default=1,
        choices=ROUNDS,
        help="1 = the pilot; 2 = after the one tuning round",
    )
    ap.add_argument("--tuning-report", type=Path, help="b10_tuning_guard output (round 2)")
    ap.add_argument(
        "--round1-plan", type=Path, help="pilot_plan.json inside the round 1 directory (round 2)"
    )
    ap.add_argument("--manifest", type=Path, default=exp / "work" / "dev" / "dev_manifest.jsonl")
    ap.add_argument(
        "--manifest-mc", type=Path, default=exp / "work" / "dev" / "dev_manifest_mc.jsonl"
    )
    ap.add_argument("--repos-dir", type=Path, default=REPO_ROOT / "repos")
    ap.add_argument("--output-dir", type=Path, default=REPO_ROOT / "output")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--expect-size", type=int, default=PILOT_SIZE)
    ap.add_argument("--level", type=int, default=LEVEL, help="parallel sessions (smoke: 4)")
    ap.add_argument(
        "--max-failed-share",
        type=float,
        default=0.10,
        help="stop when a cell keeps more failed runs than this after the retry",
    )
    ap.add_argument("--allow-dirty", action="store_true", help="run uncommitted code (recorded)")
    ap.add_argument("--execute", action="store_true", help="start the runs (paid unless --dry-run)")
    ap.add_argument("--dry-run", action="store_true", help="harness dry run: no model call")
    args = ap.parse_args(argv)

    if args.verify is not None:
        bad = verify_sums(args.verify)
        print("\n".join(bad) if bad else f"{args.verify}: all files match SHA256SUMS")
        return 1 if bad else 0
    for flag in ("pilot_ids", "seed", "results_root"):
        if getattr(args, flag) is None:
            ap.error(f"--{flag.replace('_', '-')} is required")
    # The smoke preflight checks paths, credentials and the results location; it reads
    # the list under the name smoke_ids and takes the parallelism as a list.
    shim = argparse.Namespace(
        **vars(args), smoke_ids=args.pilot_ids, levels=[args.level], probe_levels=[]
    )
    problems = preflight_problems(shim) + code_problems(args)
    if problems:
        print("b10_pilot_run: not ready:\n  - " + "\n  - ".join(problems), file=sys.stderr)
        return 2
    try:
        ids = validate_pilot_list(args)
    except (SmokeError, OSError, ValueError, KeyError) as exc:
        print(f"b10_pilot_run: pilot list rejected: {exc}", file=sys.stderr)
        return 2
    stamp = today_stamp()
    plan = build_plan(args, len(ids), stamp)
    run_dir = run_dir_for(args, stamp)
    if args.execute:
        # Reserve the directory first and atomically: of two launches at the same moment,
        # only one creates it (``mkdir`` without ``exist_ok`` fails for the other).
        try:
            run_dir.mkdir(parents=True)
        except FileExistsError:
            print(f"b10_pilot_run: run directory already in use: {run_dir}", file=sys.stderr)
            return 2
    try:
        record = plan_record(args, plan, ids)
        missing = input_problems(args, ids) if args.execute else []
        if missing:
            raise SmokeError("; ".join(missing))
        text = json.dumps(record, indent=2) + "\n"
        args.results_root.mkdir(parents=True, exist_ok=True)
        now = dt.datetime.now(tz=dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        plan_path = args.results_root / f"{now}_{record['mode']}_round{args.round}_{PLAN_FILE}"
        plan_path.write_text(text, encoding="utf-8")
        if args.execute:
            (run_dir / PLAN_FILE).write_text(text, encoding="utf-8")
    except BaseException as exc:
        if args.execute:  # nothing ran: give the directory back, whatever went wrong
            with contextlib.suppress(OSError):
                run_dir.rmdir()
        if isinstance(exc, SmokeError):
            print(f"b10_pilot_run: not ready: {exc}", file=sys.stderr)
            return 2
        raise
    print(f"{len(plan)} invocations, {record['total_runs']} runs, directory {run_dir.name}")
    print(f"plan written: {plan_path}")
    for inv in plan:
        print(f"  {inv.condition:<19} r{inv.first_repeat} {inv.method:<12} {inv.runs} runs")
    if not args.execute:
        print("nothing run (pass --execute to start; add --dry-run for a no-model harness run)")
        return 0
    rc = execute(plan, ids, args)
    if rc == 0 and not args.dry_run:
        print(
            f"next: python -m scripts.exp.b10_pilot_report --results {run_dir} --round {args.round}"
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
