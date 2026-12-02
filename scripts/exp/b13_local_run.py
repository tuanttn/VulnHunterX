"""Run the cells of a b12 plan with a locally served model.

The orchestrator (``b12_test_run``) is pinned to the frozen Vertex model. This runner takes
the plan file it writes in plan-only mode and changes four things in every cell: the model,
the provider, the run directory and the parallelism. Every other harness argument (manifest,
alert list, condition, repeats, approach options) stays as the plan has it.

These runs are outside the freeze: no batch gate checks them, and their results are reported
as a separate, post-freeze analysis, never pooled with the frozen model.

Only a local or self-hosted endpoint is accepted: scanned source code is sent to it.

    python -m scripts.exp.b13_local_run --plan <test_plan.json> --provider openai \
        --model <served name> --run-dir <fresh dir outside the repository> [--execute]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlparse

from scripts.exp.b5_data import load_sample
from scripts.exp.b9_smoke_run import REPO_ROOT, Invocation, SmokeError, check_cell, write_sums

PROVIDERS = ("openai", "ollama")
PUBLIC_HOSTS = ("api.openai.com", "ollama.com")
PLAN_FILE = "local_plan.json"


def endpoint_for(provider: str, model: str, env: Mapping[str, str]) -> str:
    """The base URL the calls go to; refused when it is not set or is a public service."""
    if provider == "openai":
        url = env.get("OPENAI_BASE_URL") or env.get("OPENAI_API_BASE") or ""
        if not url:
            raise SmokeError(
                "set OPENAI_BASE_URL to the local server: without it calls go to OpenAI"
            )
    else:
        url = env.get("OLLAMA_API_BASE") or "http://localhost:11434"
        if model.endswith("-cloud") or model.endswith(":cloud"):
            raise SmokeError(f"{model!r} is an Ollama Cloud model, not a local one")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        raise SmokeError("the endpoint URL has no host (write it with http://)")
    if any(host == p or host.endswith("." + p) for p in PUBLIC_HOSTS):
        raise SmokeError(f"{host} is a public service, not a local server")
    if parsed.username or parsed.password:
        raise SmokeError("the endpoint URL must not carry credentials")
    return url


def _replace(argv: list[str], flag: str, value: str) -> None:
    if argv.count(flag) != 1:
        raise SmokeError(f"a cell of the plan has {argv.count(flag)} {flag} arguments, expected 1")
    argv[argv.index(flag) + 1] = value


def local_cells(
    plan: Mapping[str, object], *, model: str, provider: str, run_dir: Path, level: int, dry: bool
) -> list[Invocation]:
    cells = []
    for cell in plan["invocations"]:  # type: ignore[attr-defined]
        argv = [str(a) for a in cell["argv"]]
        for flag, value in (
            ("--model", model),
            ("--provider", provider),
            ("--run-dir", str(run_dir)),
            ("-j", str(level)),
            ("--llm-concurrency", str(level)),
        ):
            _replace(argv, flag, value)
        argv = [a for a in argv if a != "--dry-run"] + (["--dry-run"] if dry else [])
        route = None
        for option in argv:
            if option.startswith("route="):
                route = option.split("=", 1)[1]
        approach = argv[argv.index("--approach") + 1]
        repeats = int(argv[argv.index("--repeats") + 1])
        cells.append(
            Invocation(
                cell["method"],
                approach,
                route,
                repeats,
                cell["condition"],
                run_dir,
                tuple(argv),
                cell["runs"],
                cell["first_repeat"],
            )
        )
    return cells


def returned_models(run_dir: Path) -> list[str]:
    found: set[str] = set()
    for log in run_dir.glob("llm_calls_*.jsonl"):
        for line in log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                name = json.loads(line).get("model_returned")
                if name:
                    found.add(str(name))
    return sorted(found)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plan", type=Path, required=True, help="plan file written by b12_test_run")
    ap.add_argument("--provider", choices=PROVIDERS, required=True)
    ap.add_argument("--model", required=True, help="the name the local server serves")
    ap.add_argument("--run-dir", type=Path, required=True, help="fresh, outside the repository")
    ap.add_argument("--level", type=int, default=1, help="parallel sessions")
    ap.add_argument("--max-failed-share", type=float, default=0.05)
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="harness dry run: no model call")
    args = ap.parse_args(argv)

    try:
        url = endpoint_for(args.provider, args.model, os.environ)
        run_dir = args.run_dir.resolve()
        if run_dir == REPO_ROOT or REPO_ROOT in run_dir.parents:
            raise SmokeError("--run-dir is inside the repository; raw results stay outside git")
        if args.level < 1:
            raise SmokeError("--level must be at least 1")
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        cells = local_cells(
            plan, model=args.model, provider=args.provider, run_dir=run_dir,
            level=args.level, dry=args.dry_run,
        )  # fmt: skip
        ids = load_sample(Path(plan["ids_file"]))
        if args.execute:
            if run_dir.exists():
                raise SmokeError(f"run directory already in use: {run_dir}")
            run_dir.mkdir(parents=True)
    except (SmokeError, OSError, ValueError, KeyError) as exc:
        print(f"b13_local_run: not ready: {exc}", file=sys.stderr)
        return 2

    print(
        f"{len(cells)} cells, {sum(c.runs for c in cells)} runs, endpoint {urlparse(url).hostname}"
    )
    for c in cells:
        print(f"  {c.condition:<19} r{c.first_repeat} {c.method:<16} {c.runs} runs")
    if not args.execute:
        print("nothing run (pass --execute; add --dry-run for a run without model calls)")
        return 0
    record = {
        "source_plan": str(args.plan),
        "provider": args.provider,
        "model": args.model,
        "level": args.level,
        "outside_the_freeze": True,
        "invocations": [{"method": c.method, "condition": c.condition, "argv": list(c.argv)} for c in cells],
    }  # fmt: skip
    (run_dir / PLAN_FILE).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    harness = [sys.executable, str(REPO_ROOT / "benchmarks" / "scripts" / "run_benchmark.py")]
    code = 0
    try:
        for c in cells:
            print(f"=== {c.method} / {c.condition} r{c.first_repeat}", flush=True)
            rc = subprocess.run([*harness, *c.argv], cwd=REPO_ROOT, check=False).returncode
            problems = [f"harness exited {rc}"] if rc else []
            if not args.dry_run:
                problems += check_cell(c, ids, args.max_failed_share)
            if problems:
                print("b13_local_run: stopping:\n  - " + "\n  - ".join(problems), file=sys.stderr)
                code = 1
                break
    finally:
        print(f"returned model names: {returned_models(run_dir)}")
        print(f"{write_sums(run_dir)} written")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
