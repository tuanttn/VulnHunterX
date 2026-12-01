"""Gate before every batch of test runs (plan v3.3 section 8, days 13 to 16).

The harness does not look at the freeze. This gate does, and it leaves a record in the run
directory, so that a batch can be traced to a verified freeze.

    python -m scripts.exp.b11_test_gate --freeze docs/paper/freeze/freeze.sha256 \\
        --exp-data DIR [--plan PLAN.json] [--record RUN_DIR]

It fails (exit 1) when any of these holds:
- ``freeze verify`` reports a difference (a frozen file, tree, manifest, value or version changed);
- the frozen code paths have uncommitted changes or untracked files;
- the runtime settings of a call (retries, location, retry timing, Python, litellm, google-auth,
  tree-sitter) differ from the ones frozen as ``vertex_runtime``: the freeze does not see
  environment overrides such as ``VERTEXAI_NUM_RETRIES``;
- ``VERTEXAI_CREDENTIALS`` is set (it would replace the approved credentials);
- with ``--plan`` (a runner plan file with the ``argv`` of every cell), any cell whose harness
  arguments differ from the frozen values: model, provider, temperature, seed, iteration
  budget, parallel sessions, NMD handling, forced decision, a dry run in a real batch, a
  manifest that is not a frozen one, a repository or output directory that is not the
  repository's own, any argument the batch builders do not write (no abbreviation, no
  ``--flag=value``, no ``--limit``, ``--no-retry-failed`` or ``--resume``), and a method whose
  approach, route, condition or context scope do not belong together. The record lists the
  repeats of every cell, to be read against the run matrix of plan v3.3 section 5.3.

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
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

from dotenv import load_dotenv

from scripts.exp import freeze as freeze_tool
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
) -> dict[str, Any]:
    effective = effective_env(
        os.environ if env is None else env, REPO_ROOT / ".env" if dotenv is None else dotenv
    )
    problems: list[str] = []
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
            problems += check_plan(plan, meta["explicit_values"], entries)
            summary = plan_summary(plan)
            cells = len(json.loads(plan.read_text(encoding="utf-8"))["invocations"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"the plan file cannot be checked: {exc}")
    return _record(freeze, problems, state, plan=plan, cells=cells, summary=summary)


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


def _manifest_hashes(entries: Mapping[str, str]) -> set[str]:
    return {
        digest for name, digest in entries.items() if name.startswith("ext/") and "manifest" in name
    }


def _same_path(value: str | None, target: Path) -> bool:
    return value is not None and Path(value).resolve() == target.resolve()


def check_argv(
    argv: Sequence[str],
    frozen: Mapping[str, str],
    entries: Mapping[str, str] | None = None,
) -> list[str]:
    """Differences between the harness arguments of one cell and the frozen values.

    ``entries`` are the frozen hashes: the manifest of the cell must be one of the frozen
    manifests, and the repository and context directories must be the repository's own,
    which the freeze hashes."""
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
        if digest is None or digest not in _manifest_hashes(entries):
            problems.append("the manifest of the cell is not one of the frozen manifests")
    return problems


def check_cell(
    cell: Mapping[str, Any], frozen: Mapping[str, str], entries: Mapping[str, str] | None
) -> list[str]:
    """Arguments of one plan cell, and the cell's method, route and condition against each other."""
    argv = list(cell["argv"])
    problems = check_argv(argv, frozen, entries)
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
    plan: Path, frozen: Mapping[str, str], entries: Mapping[str, str] | None = None
) -> list[str]:
    cells = json.loads(plan.read_text(encoding="utf-8"))["invocations"]
    if not cells:
        return ["the plan has no cell"]
    problems: list[str] = []
    for number, cell in enumerate(cells, 1):
        label = f"cell {number} ({cell.get('method')}/{cell.get('condition')})"
        problems += [f"{label}: {p}" for p in check_cell(cell, frozen, entries)]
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
) -> dict[str, Any]:
    return {
        "passed": not problems,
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
    ap.add_argument("--plan", type=Path, help="runner plan file whose cell arguments are checked")
    ap.add_argument("--record", type=Path, help="run directory that receives freeze_gate.json")
    args = ap.parse_args(argv)
    result = gate(args.freeze, exp_data=args.exp_data, plan=args.plan)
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
    print("gate passed" if result["passed"] else "gate FAILED")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
