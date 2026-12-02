"""Gate before every batch of test runs (plan v3.3 section 8, days 13 to 16).

The harness does not look at the freeze. This gate does, and it leaves a record in the run
directory, so that a batch can be traced to a verified freeze.

    python -m scripts.exp.b11_test_gate --freeze docs/paper/freeze/freeze.sha256 \
        --approved-sha256 <hash of the approved freeze, from the run log> --exp-data DIR \
        --plan PLAN.json --ids SAMPLE_LIST [--track owasp] [--record RUN_DIR]

``--approved-sha256`` is required: a different freeze that is consistent with itself (built from
the same code with another population or configuration) is refused. ``--plan`` is required for a
batch; ``--freeze-only`` verifies the freeze alone and marks the record ``freeze_only``, which is
not a batch gate. The harness does not require the record: the orchestrator of a batch must
call the gate first, in the same process, and then run exactly the ``argv`` of the plan it gave
to the gate (the record keeps the plan hash).

It fails (exit 1) when any of these holds:
- ``freeze verify`` reports a difference (a frozen file, tree, manifest, value or version changed);
- the frozen code paths have uncommitted changes or untracked files;
- the runtime settings of a call (retries, location, retry timing, Python, litellm, google-auth,
  tree-sitter) differ from the ones frozen as ``vertex_runtime``: the freeze does not see
  environment overrides such as ``VERTEXAI_NUM_RETRIES``;
- ``VERTEXAI_CREDENTIALS`` is set (it would replace the approved credentials);
- with ``--plan`` (a runner plan file with the ``argv`` of every cell) and ``--ids`` (the approved
  alert list), any cell that departs from the frozen configuration:
  * the harness arguments: model, provider, temperature, seed, iteration budget, parallel
    sessions, NMD handling, forced decision, no dry run, only the flags the batch builders write
    (no abbreviation, ``--flag=value``, ``--limit``, ``--no-retry-failed`` or ``--resume``) and
    only the option keys they write (no ``call_log``, ``snippet_window``...);
  * the inputs: the manifest must be the frozen manifest of the track and of the cell's condition
    (``--track``, default owasp: ``ext/owasp_manifest`` or ``ext/owasp_manifest_mc``), ``--ids``
    the frozen population of the track (``ext/sample_list``), non-empty, every alert of it in the
    manifest and exactly the ``--only-entries`` set read as the harness reads it (one literal id
    per line), repository and output directories the repository's own;
  * the output: ``--run-dir`` outside the repository, fresh (empty apart from regular files named
    like the gate's own records and the plan file, which may not carry a harness artifact name),
    and holding none of the inputs, because the harness writes there;
  * the method, approach, route, condition and context scope must belong together.
  The record lists the repeats of every cell, to be read against the run matrix of plan v3.3
  section 5.3.

The environment checked is the one the runner sees: ``.env`` is loaded with the runner's own
call (``load_dotenv``, no override, interpolation included) over a copy of the process
environment.

Nothing here reads a credential or a result. The record has the freeze hash, the commit and
the problems found.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

from dotenv import load_dotenv

from scripts.exp import freeze as freeze_tool
from scripts.exp.b5_data import load_sample
from scripts.exp.b9_smoke_run import DATASET, METHODS, SCOPE, SmokeError, code_state
from scripts.exp.b10_pilot_run import EMPTY_DIFF_SHA256, runtime_settings
from scripts.exp.freeze import REPO_ROOT

RECORD_FILE = "freeze_gate.json"


def gate(
    freeze: Path,
    *,
    exp_data: Path | None,
    env: Mapping[str, str] | None = None,
    dotenv: Path | None = None,
    plan: Path | None = None,
    ids_file: Path | None = None,
    track: str = "owasp",
    approved_sha256: str | None = None,
) -> dict[str, Any]:
    effective = effective_env(
        os.environ if env is None else env, REPO_ROOT / ".env" if dotenv is None else dotenv
    )
    problems: list[str] = []
    actual = hashlib.sha256(freeze.read_bytes()).hexdigest() if freeze.is_file() else None
    if plan is not None and approved_sha256 is None:
        problems.append("a batch needs the approved freeze hash (approved_sha256)")
    if approved_sha256 is not None and actual != approved_sha256.strip().lower():
        problems.append(
            "the freeze is not the approved one (its SHA-256 differs from the approved value)"
        )
    try:
        problems += [f"freeze: {d}" for d in freeze_tool.verify(freeze, exp_data=exp_data)]
        meta = json.loads(freeze.with_name("freeze.values.json").read_text(encoding="utf-8"))
        frozen_runtime = json.loads(meta["explicit_values"]["vertex_runtime"])
    except (freeze_tool.FreezeError, OSError, ValueError, KeyError) as exc:
        return _record(freeze, [f"the freeze cannot be verified: {exc}"], {})
    state: dict[str, Any] = {}
    try:
        state = code_state()
    except SmokeError as exc:
        problems.append(f"git cannot identify the code: {exc}")
    else:
        if state["diff_sha256"] != EMPTY_DIFF_SHA256 or state["untracked"]:
            problems.append("the code paths have uncommitted changes or untracked files")
    with mock.patch.dict(os.environ, effective, clear=True):
        current = runtime_settings()
    if current != frozen_runtime:
        problems.append(
            "the runtime settings or library versions differ from the frozen vertex_runtime "
            "(retries, location, retry timing, python, litellm, google-auth, tree-sitter)"
        )
    if effective.get("VERTEXAI_CREDENTIALS"):
        problems.append("VERTEXAI_CREDENTIALS is set; unset it")
    cells = None
    summary: list[str] = []
    if plan is not None:
        try:
            entries = freeze_tool.parse(freeze.read_text(encoding="utf-8"))
            if ids_file is None:
                problems.append("--plan needs --ids: the approved list of alerts")
            approved = None
            if ids_file is not None:
                approved = set(load_sample(ids_file))
                suffixes = tuple(
                    json.loads(freeze_tool.SPEC_PATH.read_text(encoding="utf-8"))["text_suffixes"]
                )
                digest = freeze_tool._digest(ids_file.read_bytes(), ids_file.suffix, suffixes)
                if digest != entries.get(TRACKS[track]["ids"]):
                    problems.append(
                        f"--ids is not the frozen population of the track ({TRACKS[track]['ids']})"
                    )
                if not approved:
                    problems.append("--ids lists no alert")
            problems += check_plan(plan, meta["explicit_values"], entries, approved, track)
            summary = plan_summary(plan)
            cells = len(json.loads(plan.read_text(encoding="utf-8"))["invocations"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"the plan file cannot be checked: {exc}")
    return _record(
        freeze,
        problems,
        state,
        plan=plan,
        cells=cells,
        summary=summary,
        pinned=approved_sha256 is not None,
    )


def effective_env(env: Mapping[str, str], dotenv: Path) -> dict[str, str]:
    """The environment the runner sees: its own ``load_dotenv`` (no override, interpolation
    included) applied to a copy of the process environment."""
    with mock.patch.dict(os.environ, dict(env), clear=True):
        if dotenv.is_file():
            load_dotenv(dotenv, override=False)
        return dict(os.environ)


# The harness arguments a cell may have: exactly the flags ``build_invocation`` writes. Any
# other token (an abbreviation, ``--flag=value``, ``--limit``, ``--no-retry-failed``,
# ``--resume``) is refused, so the gate and the harness cannot read one argument two ways.
SINGLE_FLAGS = (
    "--dataset", "--approach", "--model", "--provider", "--run-dir", "--only-entries",
    "--repeats", "--condition", "-j", "--llm-concurrency", "--nmd-handling", "--anchor",
    "--first-repeat",
)  # fmt: skip
REPEATED_FLAGS = ("--dataset-option", "--approach-option")
BARE_FLAGS = ("--quiet", "--no-force-decision", "--dry-run")


# The option keys the batch builder writes. Any other key (``call_log``, ``snippet_window``,
# a second ``repos_dir``...) changes what a cell reads or writes and is refused.
APPROACH_OPTION_KEYS = frozenset(
    {
        "temperature", "seed", "route", "context_scope", "max_iterations", "force_decision",
        "require_context", "repos_dir", "output_dir", "citation_quote_check", "policy_rules_prompt",
    }
)  # fmt: skip
DATASET_OPTION_KEYS = frozenset({"manifest", "repos_dir"})


def _parse_argv(argv: Sequence[str]) -> tuple[dict[str, list[str]], list[str]]:
    flags: dict[str, list[str]] = {}
    problems: list[str] = []
    i = 0
    while i < len(argv):
        token = argv[i]
        if token in BARE_FLAGS:
            flags.setdefault(token, []).append("")
            i += 1
        elif token in SINGLE_FLAGS or token in REPEATED_FLAGS:
            if i + 1 >= len(argv):
                problems.append(f"{token} has no value")
                break
            flags.setdefault(token, []).append(argv[i + 1])
            i += 2
        else:
            problems.append(f"unexpected argument {token!r}")
            i += 1
    problems += [f"{f} is given more than once" for f in SINGLE_FLAGS if len(flags.get(f, [])) > 1]
    return flags, problems


def _key_values(items: Sequence[str], what: str) -> tuple[dict[str, str], list[str]]:
    out: dict[str, str] = {}
    problems: list[str] = []
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or key != key.strip() or value != value.strip() or not key:
            problems.append(f"{what} {item!r} is not an exact key=value")
        elif key in out:
            problems.append(f"{what} {key} is given more than once")
        else:
            out[key] = value
    return out, problems


# The frozen entries each track is pinned to: its two manifests (full and misleading-comment)
# and its approved population. Another track is added with its own addendum freeze.
TRACKS: dict[str, dict[str, str]] = {
    "owasp": {
        "manifest": "ext/owasp_manifest",
        "manifest_mc": "ext/owasp_manifest_mc",
        "ids": "ext/sample_list",
    },
    "realapp": {
        "manifest": "ext/realapp_manifest",
        "manifest_mc": "ext/realapp_manifest_mc",
        "ids": "ext/realapp_sample_list",
    },
    # The AI track runs in full context only (plan v3.3 section 5.3): it has no comment copy.
    "ai": {
        "manifest": "ext/ai_manifest",
        "ids": "ext/ai_sample_list",
    },
}
# The conditions a track may run. The OWASP and real-application tracks run both; the AI track
# runs full context only, so a hard-condition cell on it is a plan error.
TRACK_CONDITIONS: dict[str, tuple[str, ...]] = {
    "owasp": ("full", "function-only", "misleading-comment"),
    "realapp": ("full", "function-only", "misleading-comment"),
    "ai": ("full",),
}
# The only files a fresh run directory may hold before a batch: the gate's own records.
GATE_RECORD = re.compile(r"^freeze_gate(_\d+)?\.json$")


def _harness_ids(path: Path) -> set[str]:
    """``--only-entries`` as run_benchmark.py reads it: one literal id per line, blank lines and
    ``#`` comments skipped. A JSON object per line is therefore a literal (and useless) id."""
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def _manifest_ids(path: Path) -> set[str]:
    return {
        str(json.loads(line)["alert_id"])
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }


def _inside(path: str | None, directory: Path) -> bool:
    return path is not None and directory in Path(path).resolve().parents


def _same_path(value: str | None, target: Path) -> bool:
    return value is not None and Path(value).resolve() == target.resolve()


def check_argv(
    argv: Sequence[str],
    frozen: Mapping[str, str],
    entries: Mapping[str, str] | None = None,
    *,
    ids: Collection[str] | None = None,
    condition: str | None = None,
    plan_name: str | None = None,
    track: str = "owasp",
) -> list[str]:
    """Differences between the harness arguments of one cell and the frozen values.

    ``entries`` are the frozen hashes: the manifest of the cell must be one of the frozen
    manifests, and the repository and context directories must be the repository's own,
    which the freeze hashes. ``ids`` is the approved population: ``--only-entries`` must be
    present and list exactly these alerts. ``condition`` pairs the manifest with the condition
    (the misleading-comment copy for that condition only)."""
    flags, problems = _parse_argv(argv)

    def one(flag: str) -> str | None:
        found = flags.get(flag, [])
        return found[0] if len(found) == 1 else None

    expected = {
        "--dataset": DATASET,
        "--model": frozen["model_id"],
        "--provider": frozen["provider"],
        "-j": frozen["parallel_sessions"],
        "--llm-concurrency": frozen["parallel_sessions"],
        "--nmd-handling": frozen["nmd_handling"],
        "--anchor": "none",
    }
    for flag, want in expected.items():
        if one(flag) != want:
            problems.append(f"{flag} is {one(flag)!r}, the freeze has {want!r}")
    options, more = _key_values(flags.get("--approach-option", []), "approach option")
    dataset, more2 = _key_values(flags.get("--dataset-option", []), "dataset option")
    problems += more + more2
    problems += [
        f"approach option {k} is not one the batch builder writes"
        for k in sorted(set(options) - APPROACH_OPTION_KEYS)
    ]
    problems += [
        f"dataset option {k} is not one the batch builder writes"
        for k in sorted(set(dataset) - DATASET_OPTION_KEYS)
    ]
    wanted = {"temperature": frozen["temperature"], "seed": "none"}
    if one("--approach") == "vulnhunterx-repo":
        wanted |= {
            "max_iterations": frozen["max_iterations"],
            "force_decision": "false",
            "require_context": "true",
        }
        if options.get("route") != "legacy":
            wanted |= {"citation_quote_check": "true", "policy_rules_prompt": "true"}
        if "--no-force-decision" not in flags:
            problems.append("--no-force-decision is missing")
        if not _same_path(options.get("repos_dir"), REPO_ROOT / "repos"):
            problems.append("approach option repos_dir is not the repository's repos directory")
        if not _same_path(options.get("output_dir"), REPO_ROOT / "output"):
            problems.append("approach option output_dir is not the repository's output directory")
    for key, want in wanted.items():
        if options.get(key) != want:
            problems.append(
                f"approach option {key} is {options.get(key)!r}, the freeze has {want!r}"
            )
    if not _same_path(dataset.get("repos_dir"), REPO_ROOT / "repos"):
        problems.append("dataset option repos_dir is not the repository's repos directory")
    if "--dry-run" in flags:
        problems.append("--dry-run in a real batch")
    if entries is not None:
        manifest = dataset.get("manifest")
        try:
            suffixes = tuple(
                json.loads(freeze_tool.SPEC_PATH.read_text(encoding="utf-8"))["text_suffixes"]
            )
            digest = freeze_tool._digest(
                Path(str(manifest)).read_bytes(), Path(str(manifest)).suffix, suffixes
            )
        except (OSError, ValueError, KeyError, TypeError):
            digest = None
        misleading = None if condition is None else condition == "misleading-comment"
        if ids is not None and digest is not None:
            try:
                missing = set(ids) - _manifest_ids(Path(str(manifest)))
            except (OSError, ValueError, KeyError, TypeError):
                missing = set(ids)
            if missing:
                problems.append(
                    f"{len(missing)} approved alerts are not in the manifest of the cell"
                )
        track_entries = TRACKS[track]
        if misleading is None:
            wanted_names = [
                track_entries["manifest"],
                *([track_entries["manifest_mc"]] if "manifest_mc" in track_entries else []),
            ]
        elif misleading and "manifest_mc" not in track_entries:
            wanted_names = []
        else:
            wanted_names = [track_entries["manifest_mc" if misleading else "manifest"]]
        if digest is None or digest not in {entries.get(n) for n in wanted_names}:
            problems.append(
                f"the manifest of the cell is not the frozen {' or '.join(wanted_names)}"
            )
    only = one("--only-entries")
    if ids is not None:
        if only is None:
            problems.append(
                "--only-entries is missing: the cell would run every alert of the manifest"
            )
        else:
            try:
                listed = _harness_ids(Path(only))
            except (OSError, ValueError) as exc:
                problems.append(f"--only-entries cannot be read: {exc}")
            else:
                if listed != set(ids):
                    problems.append(
                        f"--only-entries lists {len(listed)} alerts, not the {len(set(ids))} approved ones"
                    )
    run_dir = one("--run-dir")
    if run_dir is None:
        problems.append("--run-dir is missing")
    else:
        target = Path(run_dir).resolve()
        if target == REPO_ROOT.resolve() or REPO_ROOT.resolve() in target.parents:
            problems.append("--run-dir is inside the repository, which holds the frozen files")
        elif target.exists():

            def permitted(entry: Path) -> bool:
                # a regular file only (a link could point at an old result): the gate's own
                # record by its exact generated name, or the plan file, which must not carry
                # the name of a harness artifact
                if entry.is_symlink() or not entry.is_file():
                    return False
                if GATE_RECORD.match(entry.name):
                    return True
                return (
                    plan_name is not None
                    and entry.name == plan_name
                    and not plan_name.endswith(("_results.json", ".jsonl"))
                    and entry.name not in ("summary.json", "run_config.json")
                )

            leftovers = (
                [p.name for p in target.iterdir() if not permitted(p)]
                if target.is_dir()
                else ["(not a directory)"]
            )
            if leftovers:
                problems.append(
                    "--run-dir is not empty: a batch starts in a fresh directory "
                    f"({len(leftovers)} existing entries)"
                )
        for label, path in (("--only-entries", only), ("the manifest", dataset.get("manifest"))):
            if _inside(path, target):
                problems.append(f"{label} lies inside --run-dir, which the harness writes to")
    return problems


def check_cell(
    cell: Mapping[str, Any],
    frozen: Mapping[str, str],
    entries: Mapping[str, str] | None,
    ids: Collection[str] | None = None,
    plan_name: str | None = None,
    track: str = "owasp",
) -> list[str]:
    """Arguments of one plan cell, and the cell's method, route and condition against each other."""
    argv = list(cell["argv"])
    problems = check_argv(
        argv,
        frozen,
        entries,
        ids=ids,
        condition=cell.get("condition"),
        plan_name=plan_name,
        track=track,
    )
    flags, _ = _parse_argv(argv)
    spec = {m: (approach, route) for m, approach, route, _, _ in METHODS}.get(
        str(cell.get("method"))
    )
    if spec is None:
        return [*problems, f"unknown method {cell.get('method')!r}"]
    approach, route = spec
    options, _ = _key_values(flags.get("--approach-option", []), "approach option")
    if flags.get("--approach") != [approach]:
        problems.append(
            f"method {cell['method']} runs approach {approach}, the cell has {flags.get('--approach')}"
        )
    if route is not None and options.get("route") != route:
        problems.append(
            f"method {cell['method']} has route {route}, the cell has {options.get('route')!r}"
        )
    condition = cell.get("condition")
    if condition not in TRACK_CONDITIONS[track]:
        problems.append(f"condition {condition!r} is not one the {track} track runs")
    if flags.get("--condition") != [condition]:
        problems.append(
            f"the plan names condition {condition!r}, the arguments have {flags.get('--condition')}"
        )
    if approach == "vulnhunterx-repo" and options.get("context_scope") != SCOPE.get(str(condition)):
        problems.append(
            f"context_scope {options.get('context_scope')!r} does not belong to condition {condition!r}"
        )
    return problems


def check_plan(
    plan: Path,
    frozen: Mapping[str, str],
    entries: Mapping[str, str] | None = None,
    ids: Collection[str] | None = None,
    track: str = "owasp",
) -> list[str]:
    cells = json.loads(plan.read_text(encoding="utf-8"))["invocations"]
    if not cells:
        return ["the plan has no cell"]
    problems: list[str] = []
    for number, cell in enumerate(cells, 1):
        label = f"cell {number} ({cell.get('method')}/{cell.get('condition')})"
        problems += [
            f"{label}: {p}" for p in check_cell(cell, frozen, entries, ids, plan.name, track)
        ]
    return problems


def plan_summary(plan: Path) -> list[str]:
    """One line per cell (method, condition, repeats, first repeat), kept in the record to be
    read against the run matrix of plan v3.3 section 5.3."""
    out = []
    for cell in json.loads(plan.read_text(encoding="utf-8"))["invocations"]:
        flags, _ = _parse_argv(cell["argv"])
        repeats = (flags.get("--repeats") or ["?"])[0]
        first = (flags.get("--first-repeat") or ["1"])[0]
        out.append(
            f"{cell.get('method')}/{cell.get('condition')} repeats={repeats} first_repeat={first}"
        )
    return out


def _record(
    freeze: Path,
    problems: list[str],
    state: Mapping[str, Any],
    *,
    plan: Path | None = None,
    cells: int | None = None,
    summary: Sequence[str] = (),
    pinned: bool = False,
) -> dict[str, Any]:
    return {
        "passed": not problems,
        "scope": "batch" if plan is not None else "freeze_only",
        "freeze_pinned": pinned,
        "problems": problems,
        "freeze_sha256": hashlib.sha256(freeze.read_bytes()).hexdigest()
        if freeze.is_file()
        else None,
        "commit": state.get("commit"),
        "plan_sha256": hashlib.sha256(plan.read_bytes()).hexdigest()
        if plan and plan.is_file()
        else None,
        "plan_cells": cells,
        "plan_cells_summary": list(summary),
        "checked_at": dt.datetime.now(tz=dt.UTC).isoformat(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--freeze", type=Path, required=True)
    ap.add_argument("--exp-data", type=Path)
    ap.add_argument(
        "--track",
        choices=sorted(TRACKS),
        default="owasp",
        help="the frozen manifests and population the batch is pinned to",
    )
    ap.add_argument(
        "--approved-sha256",
        required=True,
        help="SHA-256 of the approved freeze.sha256 (from the run log): the file must match it",
    )
    ap.add_argument("--plan", type=Path, help="runner plan file whose cell arguments are checked")
    ap.add_argument(
        "--freeze-only",
        action="store_true",
        help="verify the freeze alone; the record is then marked freeze_only and is not a batch gate",
    )
    ap.add_argument(
        "--ids", type=Path, help="approved alert list (the frozen sample list for OWASP)"
    )
    ap.add_argument("--record", type=Path, help="run directory that receives freeze_gate.json")
    args = ap.parse_args(argv)
    if args.plan is None and not args.freeze_only:
        ap.error("--plan is required for a batch (or --freeze-only to verify the freeze alone)")
    result = gate(
        args.freeze,
        exp_data=args.exp_data,
        plan=args.plan,
        ids_file=args.ids,
        track=args.track,
        approved_sha256=args.approved_sha256,
    )
    if args.record is not None:
        args.record.mkdir(parents=True, exist_ok=True)
        target = args.record / RECORD_FILE
        n = 1
        while target.exists():  # a record is never replaced: one per check
            n += 1
            target = args.record / f"freeze_gate_{n}.json"
        target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for problem in result["problems"]:
        print(f"GATE FAIL  {problem}", file=sys.stderr)
    kind = "batch gate" if result["scope"] == "batch" else "freeze-only check (no batch checked)"
    print(f"{kind} passed" if result["passed"] else f"{kind} FAILED")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
