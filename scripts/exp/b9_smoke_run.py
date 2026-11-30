"""Smoke-day run matrix (plan v3.3 section 6): every method and condition on the smoke list.

One harness invocation per (method, condition), all with the fixed experiment
configuration, one run directory per parallelism level:

    method            route        conditions                              repeats
    enforced          auto         full, function-only, misleading-comment 3
    prompt-only       prompt-only  full, function-only, misleading-comment 3
    no-requirements   legacy       full, function-only, misleading-comment 1
    single call       (none)       full                                    1

That is 22 runs per alert, 440 for 20 alerts (plan section 5.3 gives "about 400" for
the smoke; the difference is that both hard-condition candidates run, because the
hard condition is chosen later, on the pilot). The order of the three repository
methods is rotated from condition to condition and from level to level, so no
method always runs first; the order is recorded, and each cell's start and end
times go to ``smoke_progress.jsonl``. The three repeats of a cell run back to back
inside one invocation (each run is its own session). Time effects are therefore
balanced, not removed: read the throughput together with the timestamps.

Fixed configuration (plan v3.3 / config.md; the harness gate also checks it):
max_iterations=5, no forced decision, NMD excluded, seed not sent, temperature
``none`` (not sent: the service default applies), require_context, and for the
enforced and prompt-only variants citation_quote_check and policy_rules_prompt on.
The no-requirements variant gets neither (it has no requirements by definition).
The misleading-comment condition reads the comment-copy manifest (``-mc`` copies).

Before anything runs, the smoke list is checked: the expected size, unique IDs,
every ID in both development manifests, its ``.sha256`` file, and that
``b9_smoke_sample`` with the given seed draws exactly this list.

After each cell the runner reads that cell's checkpoints and stops when one is
missing or not completed, does not hold exactly the smoke alerts, or still has more
failed runs (after the harness's one retry) than ``--max-failed-share``. The harness
itself exits 0 in all of these cases, so its exit code alone is not enough.

Parallelism: ``--levels`` runs the full matrix once per level, each in its own
directory (the capacity report must not mix levels). ``--probe-levels`` (each above
every matrix level) runs only the enforced full-context cell, repeat 1, to see
where the service starts throttling. A probe is a screening measurement on 20
alerts: confirm a chosen level with a full matrix at that level.

Each run directory gets its own copy of the plan, and ``SHA256SUMS`` of all its
files when its work ends, also after a stop. ``--verify DIR`` checks a backup copy.

Credentials: Application Default Credentials only. The caller sets
GOOGLE_APPLICATION_CREDENTIALS; this script checks that it is set and names an
existing file, and never opens, copies or prints it.

By default nothing runs: the plan is printed and written. ``--execute`` starts the
real (paid) runs; ``--dry-run`` passes the harness's own dry run (no model call) into
separate ``*_dryrun_*`` directories, so it never blocks or mixes with the real run.

    python -m scripts.exp.b9_smoke_run --smoke-ids smoke_ids.txt --seed 20261130 \\
        --results-root ../exp-data/results/smoke
    python -m scripts.exp.b9_smoke_run --verify <backup copy of a run directory>
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL = "deepseek-ai/deepseek-v4.1-flash-1017-maas"
PROVIDER = "vertex"
DATASET = "alert-manifest"
CONDITIONS = ("full", "function-only", "misleading-comment")
SUMS_FILE = "SHA256SUMS"
PLAN_FILE = "smoke_plan.json"
PROGRESS_FILE = "smoke_progress.jsonl"
SMOKE_SIZE = 20

# (label, approach, route or None, repeats, conditions)
METHODS: tuple[tuple[str, str, str | None, int, tuple[str, ...]], ...] = (
    ("enforced", "vulnhunterx-repo", "auto", 3, CONDITIONS),
    ("prompt_only", "vulnhunterx-repo", "prompt-only", 3, CONDITIONS),
    ("no_requirements", "vulnhunterx-repo", "legacy", 1, CONDITIONS),
    ("single_call", "single-shot-cwe", None, 1, ("full",)),
)
COMMON_SAMPLING = ("temperature=none", "seed=none")
REPO_OPTIONS = ("max_iterations=5", "force_decision=false", "require_context=true")
REQUIREMENT_OPTIONS = ("citation_quote_check=true", "policy_rules_prompt=true")
SCOPE = {"full": "full", "function-only": "function", "misleading-comment": "full"}
# Code whose hashes go into the plan, so uncommitted changes stay identifiable.
CODE_ROOTS = ("src", "benchmarks", "scripts", "config", "pyproject.toml")


class SmokeError(ValueError):
    """The smoke cannot start or must stop (the message says why)."""


@dataclass(frozen=True)
class Invocation:
    method: str
    approach: str
    route: str | None
    repeats: int
    condition: str
    run_dir: Path
    argv: tuple[str, ...]
    runs: int
    first_repeat: int = 1

    def checkpoint_names(self) -> list[str]:
        """Checkpoint files this cell writes (``run_benchmark._checkpoint_path`` naming)."""
        parts = [self.route] if self.route else []
        return [
            f"{DATASET}_{self.approach}_{'_'.join([*parts, self.condition, f'r{k}'])}_results.json"
            for k in range(self.first_repeat, self.first_repeat + self.repeats)
        ]


def build_invocation(
    method: str,
    approach: str,
    route: str | None,
    repeats: int,
    condition: str,
    *,
    run_dir: Path,
    level: int,
    manifest: Path,
    manifest_mc: Path,
    smoke_ids: Path,
    n_alerts: int,
    repos_dir: Path,
    output_dir: Path,
    model: str,
    dry_run: bool,
    first_repeat: int = 1,
) -> Invocation:
    """The ``run_benchmark.py`` argument list of one (method, condition) cell.

    ``first_repeat`` above 1 runs repeats ``first_repeat`` to ``first_repeat + repeats - 1``
    (used to alternate two variants in time); the argument is left out when it is 1."""
    cell_manifest = manifest_mc if condition == "misleading-comment" else manifest
    argv: list[str] = [
        "--dataset", DATASET,
        "--dataset-option", f"manifest={cell_manifest}",
        "--dataset-option", f"repos_dir={repos_dir}",
        "--approach", approach,
        "--model", model,
        "--provider", PROVIDER,
        "--run-dir", str(run_dir),
        "--only-entries", str(smoke_ids),
        "--repeats", str(repeats),
        "--condition", condition,
        "-j", str(level),
        "--llm-concurrency", str(level),
        "--nmd-handling", "exclude",
        "--anchor", "none",
        "--quiet",
    ]  # fmt: skip
    if first_repeat != 1:
        argv += ["--first-repeat", str(first_repeat)]
    options = list(COMMON_SAMPLING)
    if approach == "vulnhunterx-repo":
        assert route is not None
        options += [f"route={route}", f"context_scope={SCOPE[condition]}", *REPO_OPTIONS]
        options += [f"repos_dir={repos_dir}", f"output_dir={output_dir}"]
        if route != "legacy":
            options += list(REQUIREMENT_OPTIONS)
        argv.append("--no-force-decision")
    for option in options:
        argv += ["--approach-option", option]
    if dry_run:
        argv.append("--dry-run")
    return Invocation(
        method,
        approach,
        route,
        repeats,
        condition,
        run_dir,
        tuple(argv),
        repeats * n_alerts,
        first_repeat,
    )


def method_order(condition_index: int, level_index: int) -> list[tuple[Any, ...]]:
    """Repository methods rotated by condition and level; the single call goes last."""
    repo = [m for m in METHODS if m[1] == "vulnhunterx-repo"]
    shift = (condition_index + level_index) % len(repo)
    return [*repo[shift:], *repo[:shift], *[m for m in METHODS if m[1] != "vulnhunterx-repo"]]


def build_plan(args: argparse.Namespace, n_alerts: int, stamp: str) -> list[Invocation]:
    """Full matrix per ``--levels`` and the throttle probe per ``--probe-levels``."""
    common = dict(
        manifest=args.manifest, manifest_mc=args.manifest_mc, smoke_ids=args.smoke_ids,
        n_alerts=n_alerts, repos_dir=args.repos_dir, output_dir=args.output_dir,
        model=args.model, dry_run=args.dry_run,
    )  # fmt: skip
    plan: list[Invocation] = []
    # A dry run gets its own directories, so it never blocks or mixes with the real run.
    kind = "dryrun_" if args.dry_run else ""
    for li, level in enumerate(args.levels):
        run_dir = args.results_root / f"{stamp}_{kind}matrix_j{level}"
        for ci, condition in enumerate(CONDITIONS):
            for method, approach, route, repeats, conditions in method_order(ci, li):
                if condition in conditions:
                    plan.append(
                        build_invocation(
                            method,
                            approach,
                            route,
                            repeats,
                            condition,
                            run_dir=run_dir,
                            level=level,
                            **common,
                        )  # fmt: skip
                    )
    for level in args.probe_levels:
        method, approach, route, _, _ = METHODS[0]
        plan.append(
            build_invocation(
                method,
                approach,
                route,
                1,
                "full",
                run_dir=args.results_root / f"{stamp}_{kind}probe_j{level}",
                level=level,
                **common,
            )  # fmt: skip
        )
    return plan


def _manifest_ids(path: Path) -> dict[str, dict[str, Any]]:
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rows[str(row["alert_id"])] = row
    return rows


def validate_smoke_list(args: argparse.Namespace) -> list[str]:
    """The smoke list as drawn: size, uniqueness, manifests, hash file and seed. Returns the IDs."""
    from scripts.exp.b5_data import load_manifest
    from scripts.exp.b9_smoke_sample import draw_smoke

    text = args.smoke_ids.read_bytes()
    ids = [x.strip() for x in text.decode("utf-8").splitlines() if x.strip()]
    if len(ids) != len(set(ids)):
        raise SmokeError("the smoke list has duplicate alert IDs")
    if len(ids) != args.expect_size:
        raise SmokeError(f"the smoke list has {len(ids)} alerts, expected {args.expect_size}")
    for name in ("manifest", "manifest_mc"):
        rows = _manifest_ids(getattr(args, name))
        missing = sorted(set(ids) - set(rows))
        if missing:
            raise SmokeError(f"{len(missing)} smoke alert(s) not in --{name.replace('_', '-')}")
        if {str(rows[a].get("track")) for a in ids} != {"dev"}:
            raise SmokeError(f"--{name.replace('_', '-')}: smoke alerts must be development alerts")
    sidecar = args.smoke_ids.with_name(args.smoke_ids.name + ".sha256")
    if not sidecar.is_file():
        raise SmokeError(f"{sidecar.name} not found (b9_smoke_sample writes it)")
    recorded = sidecar.read_text(encoding="utf-8").split()
    if not recorded or recorded[0] != hashlib.sha256(text).hexdigest():
        raise SmokeError(f"{args.smoke_ids.name} does not match {sidecar.name}")
    redrawn = draw_smoke(load_manifest(args.manifest), size=args.expect_size, seed=args.seed)
    if redrawn["alert_ids"] != sorted(ids) or ids != sorted(ids):
        raise SmokeError(f"b9_smoke_sample with seed {args.seed} does not draw this list")
    return ids


def preflight_problems(args: argparse.Namespace) -> list[str]:
    """Everything that must hold before a real run; nothing here reads a credential."""
    problems: list[str] = []
    root = args.results_root.resolve()
    if root == REPO_ROOT or REPO_ROOT in root.parents:
        problems.append(
            f"--results-root {root} is inside the repository; raw results stay outside git"
        )
    for name in ("manifest", "manifest_mc", "smoke_ids"):
        if not getattr(args, name).is_file():
            problems.append(f"--{name.replace('_', '-')} not found: {getattr(args, name)}")
    for name in ("repos_dir", "output_dir"):
        if not getattr(args, name).is_dir():
            problems.append(f"--{name.replace('_', '-')} not found: {getattr(args, name)}")
    levels, probes = list(args.levels), list(args.probe_levels)
    if len(set(levels)) != len(levels) or len(set(probes)) != len(probes):
        problems.append("a parallelism level is listed twice (its directory would be overwritten)")
    if any(level < 1 for level in [*levels, *probes]):
        problems.append("parallelism levels must be at least 1")
    if probes and levels and min(probes) <= max(levels):
        problems.append("every --probe-levels value must be above every --levels value")
    if not 0.0 <= args.max_failed_share <= 1.0:
        problems.append("--max-failed-share must be between 0 and 1")
    if args.execute and not args.dry_run:
        cred = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
        if not cred:
            problems.append("GOOGLE_APPLICATION_CREDENTIALS is not set")
        elif not os.path.isfile(cred):  # existence only; the file is never opened here
            problems.append("GOOGLE_APPLICATION_CREDENTIALS does not name an existing file")
        if not os.environ.get("VERTEXAI_PROJECT"):
            problems.append("VERTEXAI_PROJECT is not set")
        if os.environ.get("VERTEXAI_CREDENTIALS"):
            problems.append(
                "VERTEXAI_CREDENTIALS is set: it would override the approved ADC file; unset it"
            )
        if os.environ.get("VERTEXAI_LOCATION", "global") != "global":
            problems.append(
                "VERTEXAI_LOCATION must be global (the only location with quota, day 9 check)"
            )
    return problems


def check_cell(inv: Invocation, ids: Sequence[str], max_failed_share: float) -> list[str]:
    """Why the runner must stop after this cell (empty: the cell is complete)."""
    problems: list[str] = []
    expected = set(ids)
    for name in inv.checkpoint_names():
        path = inv.run_dir / name
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            problems.append(f"{name}: missing or unreadable")
            continue
        if data.get("status") != "completed":
            problems.append(f"{name}: status {data.get('status')!r}, not completed")
        rows = data.get("results") or []
        got = [str(r.get("entry_id")) for r in rows]
        if sorted(got) != sorted(expected):
            problems.append(
                f"{name}: {len(set(got) & expected)} of {len(expected)} smoke alerts "
                f"({len(set(got) - expected)} unexpected, {len(got) - len(set(got))} duplicated)"
            )
        failed = sum(1 for r in rows if r.get("predicted_label") == "ERROR")
        if rows and failed / len(rows) > max_failed_share:
            problems.append(
                f"{name}: {failed} of {len(rows)} runs still failed after the retry "
                f"(more than --max-failed-share {max_failed_share})"
            )
    return problems


def write_sums(directory: Path) -> Path:
    """``SHA256SUMS`` of every file under ``directory`` (sorted, POSIX paths)."""
    lines = []
    for path in sorted(p for p in directory.rglob("*") if p.is_file() and p.name != SUMS_FILE):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(directory).as_posix()}")
    out = directory / SUMS_FILE
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def verify_sums(directory: Path, *, strict: bool = False) -> list[str]:
    """Files of ``directory`` that are missing, differ, or point outside it.

    With ``strict`` a file that the sums do not list is a problem too: the directory
    is then exactly what was hashed (a backup may hold more, a finished round may not)."""
    sums = directory / SUMS_FILE
    if sums.is_symlink():
        return [f"{sums} is a link"]
    if not sums.is_file():
        return [f"{sums} not found"]
    root = directory.resolve()
    bad = []
    listed: set[str] = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, sep, rel = line.partition("  ")
        if not sep:
            bad.append(f"malformed line: {line[:80]}")
            continue
        listed.add(Path(rel).as_posix())
        rel_path = Path(rel)
        path = directory / rel_path
        # Every component, not only the file: a linked directory could point anywhere.
        components = [
            directory.joinpath(*rel_path.parts[: i + 1]) for i in range(len(rel_path.parts))
        ]
        if rel_path.is_absolute() or ".." in rel_path.parts:
            bad.append(f"outside the directory: {rel}")
        elif any(c.is_symlink() for c in components) or not path.resolve().is_relative_to(root):
            bad.append(f"link or outside the directory: {rel}")
        elif not path.is_file():
            bad.append(f"missing: {rel}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            bad.append(f"differs: {rel}")
    if strict:
        for path in sorted(p for p in directory.rglob("*") if p.is_file() and p.name != SUMS_FILE):
            rel = path.relative_to(directory).as_posix()
            if rel not in listed:
                bad.append(f"not listed: {rel}")
    return bad


def _git(*cmd: str) -> bytes:
    """Output of a git command; a failure is an error, never an empty answer.

    An empty answer would read as "no commit and no change", that is, as a clean tree."""
    try:
        proc = subprocess.run(
            ["git", *cmd], cwd=REPO_ROOT, capture_output=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SmokeError(f"git {cmd[0]} could not run: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        raise SmokeError(f"git {cmd[0]} failed (exit code {proc.returncode})")
    return proc.stdout


def code_state() -> dict[str, Any]:
    """Commit plus hashes that identify uncommitted code: the diff and untracked files.

    Raises :class:`SmokeError` when git cannot say what the code is."""
    commit = _git("rev-parse", "HEAD").decode().strip()
    if not commit:
        raise SmokeError("git gave no commit for HEAD")
    untracked = [
        p
        for p in _git("ls-files", "--others", "--exclude-standard", "--", *CODE_ROOTS)
        .decode("utf-8", "replace")
        .splitlines()
        if p.strip()
    ]
    return {
        "commit": commit,
        "diff_sha256": hashlib.sha256(
            _git("diff", "HEAD", "--binary", "--", *CODE_ROOTS)
        ).hexdigest(),
        "untracked": {
            p: hashlib.sha256((REPO_ROOT / p).read_bytes()).hexdigest()
            for p in sorted(untracked)
            if (REPO_ROOT / p).is_file()
        },
    }


def plan_record(
    args: argparse.Namespace, plan: Sequence[Invocation], ids: Sequence[str]
) -> dict[str, Any]:
    mode = "dry-run" if args.dry_run else ("execute" if args.execute else "plan")
    return {
        "created_at": dt.datetime.now(tz=dt.UTC).isoformat(),
        "mode": mode,
        "model": args.model,
        "provider": PROVIDER,
        "temperature": "none (not sent)",
        "vertex_location": os.environ.get("VERTEXAI_LOCATION", "global"),
        "vertex_num_retries": os.environ.get("VERTEXAI_NUM_RETRIES", "default"),
        "credentials": "Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS set: "
        f"{bool(os.environ.get('GOOGLE_APPLICATION_CREDENTIALS'))})",
        "smoke_ids": str(args.smoke_ids),
        "smoke_ids_sha256": hashlib.sha256(args.smoke_ids.read_bytes()).hexdigest(),
        "smoke_seed": args.seed,
        "alerts": len(ids),
        "levels": list(args.levels),
        "probe_levels": list(args.probe_levels),
        "max_failed_share": args.max_failed_share,
        "code": code_state(),
        "invocations": [
            {
                "method": i.method,
                "condition": i.condition,
                "run_dir": str(i.run_dir),
                "runs": i.runs,
                "checkpoints": i.checkpoint_names(),
                "argv": list(i.argv),
            }
            for i in plan
        ],  # fmt: skip
        "total_runs": sum(i.runs for i in plan),
    }


def today_stamp() -> str:
    """UTC date for run-directory names (the plan file and the logs use UTC too)."""
    return dt.datetime.now(tz=dt.UTC).date().isoformat()


def _progress(run_dir: Path, record: dict[str, Any]) -> None:
    with (run_dir / PROGRESS_FILE).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def execute(plan: Sequence[Invocation], ids: Sequence[str], args: argparse.Namespace) -> int:
    """Run the cells in order; stop at the first incomplete cell; hash every touched directory."""
    harness = [sys.executable, str(REPO_ROOT / "benchmarks" / "scripts" / "run_benchmark.py")]
    touched: list[Path] = []
    try:
        for inv in plan:
            if inv.run_dir not in touched:
                touched.append(inv.run_dir)
            print(f"=== {inv.run_dir.name}: {inv.method} / {inv.condition}", flush=True)
            started = dt.datetime.now(tz=dt.UTC).isoformat()
            rc = subprocess.run([*harness, *inv.argv], cwd=REPO_ROOT, check=False).returncode
            problems = [f"harness exited {rc}"] if rc else []
            if not args.dry_run:
                problems += check_cell(inv, ids, args.max_failed_share)
            _progress(
                inv.run_dir,
                {"method": inv.method, "condition": inv.condition,
                 "first_repeat": inv.first_repeat, "started_at": started,
                 "ended_at": dt.datetime.now(tz=dt.UTC).isoformat(), "returncode": rc,
                 "problems": problems},
            )  # fmt: skip
            if problems:
                print("b9_smoke_run: stopping:\n  - " + "\n  - ".join(problems), file=sys.stderr)
                return 1
    finally:
        for run_dir in touched:
            if run_dir.is_dir():
                print(f"{write_sums(run_dir)} written")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    exp = REPO_ROOT.parent / "exp-data"
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--verify", type=Path, help="only check DIR against its SHA256SUMS")
    ap.add_argument("--smoke-ids", type=Path, help="b9_smoke_sample output")
    ap.add_argument("--seed", type=int, help="seed the smoke list was drawn with")
    ap.add_argument("--results-root", type=Path, help="outside the repository")
    ap.add_argument("--manifest", type=Path, default=exp / "work" / "dev" / "dev_manifest.jsonl")
    ap.add_argument(
        "--manifest-mc", type=Path, default=exp / "work" / "dev" / "dev_manifest_mc.jsonl"
    )
    ap.add_argument("--repos-dir", type=Path, default=REPO_ROOT / "repos")
    ap.add_argument("--output-dir", type=Path, default=REPO_ROOT / "output")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--expect-size", type=int, default=SMOKE_SIZE)
    ap.add_argument("--levels", type=int, nargs="+", default=[4], help="full-matrix parallelism")
    ap.add_argument("--probe-levels", type=int, nargs="*", default=[], help="throttle probes")
    ap.add_argument(
        "--max-failed-share",
        type=float,
        default=0.10,
        help="stop when a cell keeps more failed runs than this after the retry",
    )
    ap.add_argument("--execute", action="store_true", help="start the runs (paid unless --dry-run)")
    ap.add_argument("--dry-run", action="store_true", help="harness dry run: no model call")
    args = ap.parse_args(argv)

    if args.verify is not None:
        bad = verify_sums(args.verify)
        print("\n".join(bad) if bad else f"{args.verify}: all files match {SUMS_FILE}")
        return 1 if bad else 0
    for flag in ("smoke_ids", "seed", "results_root"):
        if getattr(args, flag) is None:
            ap.error(f"--{flag.replace('_', '-')} is required")

    problems = preflight_problems(args)
    if problems:
        print("b9_smoke_run: not ready:\n  - " + "\n  - ".join(problems), file=sys.stderr)
        return 2
    try:
        ids = validate_smoke_list(args)
    except (SmokeError, OSError, ValueError, KeyError) as exc:
        print(f"b9_smoke_run: smoke list rejected: {exc}", file=sys.stderr)
        return 2
    stamp = today_stamp()
    plan = build_plan(args, len(ids), stamp)
    run_dirs = sorted({i.run_dir for i in plan})
    if args.execute:
        taken = [d for d in run_dirs if d.exists() and any(d.iterdir())]
        if taken:
            print(f"b9_smoke_run: run directories already in use: {taken}", file=sys.stderr)
            return 2
    try:
        record = plan_record(args, plan, ids)
    except SmokeError as exc:
        print(f"b9_smoke_run: cannot identify the code: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(record, indent=2) + "\n"
    args.results_root.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(tz=dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    plan_path = args.results_root / f"{now}_{record['mode']}_{PLAN_FILE}"
    plan_path.write_text(text, encoding="utf-8")
    print(f"{len(plan)} invocations, {record['total_runs']} runs, {len(run_dirs)} run directories")
    print(f"plan written: {plan_path}")
    for inv in plan:
        print(f"  [{inv.run_dir.name}] {inv.method} / {inv.condition}: {inv.runs} runs")
    if not args.execute:
        print("nothing run (pass --execute to start; add --dry-run for a no-model harness run)")
        return 0
    for run_dir in run_dirs:  # each measurement keeps its own copy of the plan
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / PLAN_FILE).write_text(text, encoding="utf-8")
    rc = execute(plan, ids, args)
    if rc == 0 and not args.dry_run:
        print(
            "next: python -m scripts.exp.b9_capacity --run-dir <one matrix directory> "
            f"--smoke-ids {args.smoke_ids} --price-in 0.30 --price-out 1.20 --out <dir>/capacity.json"
        )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
