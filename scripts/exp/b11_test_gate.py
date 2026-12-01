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
  budget, parallel sessions, NMD handling, forced decision, or a dry run in a real batch.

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
from scripts.exp.b9_smoke_run import SmokeError, code_state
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
    if plan is not None:
        try:
            problems += check_plan(plan, meta["explicit_values"])
            cells = len(json.loads(plan.read_text(encoding="utf-8"))["invocations"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append(f"the plan file cannot be checked: {exc}")
    return _record(freeze, problems, state, plan=plan, cells=cells)


def effective_env(env: Mapping[str, str], dotenv: Path) -> dict[str, str]:
    """The environment the runner sees: its own ``load_dotenv`` (no override, interpolation
    included) applied to a copy of the process environment."""
    with mock.patch.dict(os.environ, dict(env), clear=True):
        if dotenv.is_file():
            load_dotenv(dotenv, override=False)
        return dict(os.environ)


def check_argv(argv: Sequence[str], frozen: Mapping[str, str]) -> list[str]:
    """Differences between the harness arguments of one cell and the frozen values."""

    def values(flag: str) -> list[str]:
        return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]

    def one(flag: str) -> str | None:
        found = values(flag)
        return found[0] if len(found) == 1 else None

    problems: list[str] = []
    expected = {
        "--model": frozen["model_id"],
        "--provider": frozen["provider"],
        "-j": frozen["parallel_sessions"],
        "--llm-concurrency": frozen["parallel_sessions"],
        "--nmd-handling": frozen["nmd_handling"],
    }
    for flag, want in expected.items():
        if one(flag) != want:
            problems.append(f"{flag} is {one(flag)!r}, the freeze has {want!r}")
    options: dict[str, str] = {}
    for item in values("--approach-option"):
        key, _, value = item.partition("=")
        options[key] = value
    wanted = {"temperature": frozen["temperature"], "seed": "none"}
    if one("--approach") == "vulnhunterx-repo":
        wanted |= {
            "max_iterations": frozen["max_iterations"],
            "force_decision": "false",
            "require_context": "true",
        }
        if options.get("route") != "legacy":
            wanted |= {"citation_quote_check": "true", "policy_rules_prompt": "true"}
        if "--no-force-decision" not in argv:
            problems.append("--no-force-decision is missing")
    for key, want in wanted.items():
        if options.get(key) != want:
            problems.append(
                f"approach option {key} is {options.get(key)!r}, the freeze has {want!r}"
            )
    if "--dry-run" in argv:
        problems.append("--dry-run in a real batch")
    return problems


def check_plan(plan: Path, frozen: Mapping[str, str]) -> list[str]:
    cells = json.loads(plan.read_text(encoding="utf-8"))["invocations"]
    if not cells:
        return ["the plan has no cell"]
    problems: list[str] = []
    for number, cell in enumerate(cells, 1):
        label = f"cell {number} ({cell.get('method')}/{cell.get('condition')})"
        problems += [f"{label}: {p}" for p in check_argv(cell["argv"], frozen)]
    return problems


def _record(
    freeze: Path,
    problems: list[str],
    state: Mapping[str, Any],
    *,
    plan: Path | None = None,
    cells: int | None = None,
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
