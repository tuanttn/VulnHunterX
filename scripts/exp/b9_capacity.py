"""Smoke-day capacity report (plan v3.3 section 6).

Reads one or more harness run directories (``run_benchmark.py --run-dir``) of the
smoke runs and reports what the freeze needs:

- throughput: runs per hour at the parallelism that was used, the seconds a run of
  each method takes, and the effective parallelism (run-seconds / wall-seconds);
- throttling: HTTP 429 / rate-limit errors in the call logs, when the first came,
  the busiest minute, and the latency tail (with provider `vertex` every attempt,
  a failed one included, is its own call-log line);
- whether repeats vary: alerts whose verdict differs between repeats of one method
  and condition (plan: if none does, the paper says the tests rest on one run);
- instrument hints: calls without a returned model ID, model IDs, client versions,
  sampling parameters sent, repository runs without a context path;
- projection: hours for the OWASP test at this parallelism, and the OWASP sample
  that fits the budget (all alerts, a stratified sample with at least 300 genuine,
  or stop and let Tuannt decide).

The projection uses the measured seconds per run of each method x condition and the
measured parallelism, once per candidate hard condition. It does not extrapolate to
another number of sessions: measure that parallelism in its own run directory.

Only completed pairs are read (``--allow-partial`` to look at a run in progress), only
call-log lines and first attempts that belong to a run in the results are counted, and
the smoke matrix is checked (``--smoke-ids``): an incomplete matrix makes every
projection provisional. Nothing here reads prompt or response text.

    python -m scripts.exp.b9_capacity --run-dir <dir> [<dir> ...] --smoke-ids smoke_ids.txt --out capacity.json
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from scripts.exp.b5_data import (
    METHODS,
    PRED_FAILED,
    DataError,
    Run,
    load_runs,
    method_of,
)

# Runs per OWASP alert in the test (plan v3.3 section 5.3), as (full, hard condition):
# enforced and prompt-only 3 repeats in each, no-requirements 1 in each, single call 1
# at full context only.
TEST_PLAN = {
    "enforced": (3, 3),
    "prompt_only": (3, 3),
    "no_requirements": (1, 1),
    "single_call": (1, 0),
}
# The smoke runs every method in every condition (plan section 6) with these repeats.
SMOKE_REPEATS = {"enforced": 3, "prompt_only": 3, "no_requirements": 1, "single_call": 1}
SMOKE_CONDITIONS = ("full", "function-only", "misleading-comment")
OWASP_ALERTS = 809
OWASP_GENUINE = 488
MIN_GENUINE = 300
TEST_BUDGET_HOURS = 96.0  # "all alerts if the test fits in four days of runs"
OTHER_TRACK_RUNS = 1500  # real-application and AI tracks, plan section 5.3 estimate
REPO_METHODS = ("enforced", "prompt_only", "no_requirements")


def _percentile(values: Sequence[float], q: float) -> float | None:
    """Nearest-rank percentile (q in 0..100); None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(ordered)))
    return round(ordered[rank - 1], 3)


def _parse_ts(value: object) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def pair_wall_seconds(run_dir: Path) -> float:
    """Wall time of a run directory: the sum of its (dataset, approach) pairs.

    Each ``*_results.json`` stores the wall time of its pair, and one harness process
    runs its pairs one after the other. ``summary.json`` is not used: it is rewritten
    by every invocation that shares the directory and keeps only the last one's time.
    """
    total = 0.0
    files = sorted(run_dir.glob("*_results.json"))
    if not files:
        raise DataError(f"{run_dir}: no *_results.json")
    for file in files:
        data = _read_json(file) or {}
        wall = (data.get("metrics") or {}).get("wall_seconds")
        if not isinstance(wall, int | float):
            raise DataError(f"{file.name}: no metrics.wall_seconds (pair did not finish)")
        total += float(wall)
    return total


def read_calls(run_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """``(calls, preflight_calls)`` of one run directory's ``llm_calls_*.jsonl`` files."""
    calls: list[dict[str, Any]] = []
    preflight: list[dict[str, Any]] = []
    for path in sorted(run_dir.glob("llm_calls_*.jsonl")):
        target = preflight if path.name == "llm_calls_preflight.jsonl" else calls
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                target.append(json.loads(line))
            except ValueError as exc:
                raise DataError(f"{path.name}:{number}: not JSON ({exc})") from exc
    return calls, preflight


def read_first_attempts(run_dir: Path) -> list[dict[str, Any]]:
    """Failed first attempts the harness retried (``failed_first_attempts.jsonl``)."""
    path = run_dir / "failed_first_attempts.jsonl"
    if not path.is_file():
        return []
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError as exc:
                raise DataError(f"{path.name}:{number}: not JSON ({exc})") from exc
    return rows


def _is_rate_limit(call: Mapping[str, Any]) -> bool:
    error = call.get("error") or {}
    return error.get("status_code") == 429 or "RateLimit" in str(error.get("type", ""))


def _start(call: Mapping[str, Any]) -> datetime | None:
    """When a call began: its record time (written at the end) minus its latency."""
    end = _parse_ts(call.get("ts"))
    latency = call.get("latency_s")
    if end is None:
        return None
    return end - timedelta(seconds=float(latency)) if isinstance(latency, int | float) else end


def call_stats(calls: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    latencies = [
        float(c["latency_s"]) for c in calls if isinstance(c.get("latency_s"), int | float)
    ]
    errors = [c for c in calls if c.get("error")]
    limited = [c for c in calls if _is_rate_limit(c)]
    starts = [s for s in map(_start, calls) if s is not None]
    limit_starts = [s for s in map(_start, limited) if s is not None]
    first = min(starts) if starts else None
    per_minute: Counter[int] = Counter()
    first_limit = None
    if first is not None:
        per_minute = Counter(int((s - first).total_seconds() // 60) for s in starts)
        if limit_starts:
            first_limit = round((min(limit_starts) - first).total_seconds(), 1)
    usage = [c.get("usage") or {} for c in calls]
    params = [c.get("params_sent") or {} for c in calls]
    return {
        "calls": len(calls),
        "errors": len(errors),
        "errors_by_status": dict(
            sorted(Counter(str((c.get("error") or {}).get("status_code")) for c in errors).items())
        ),
        "errors_by_type": dict(
            sorted(Counter(str((c.get("error") or {}).get("type")) for c in errors).items())
        ),
        # ``length`` = cut at max_tokens: a truncated answer can end a run unresolved.
        "finish_reasons": dict(
            sorted(
                Counter(str(c.get("finish_reason")) for c in calls if not c.get("error")).items()
            )
        ),
        "rate_limited": len(limited),
        "first_rate_limit_after_s": first_limit,
        "busiest_minute_calls": max(per_minute.values()) if per_minute else 0,
        "latency_s": {
            "p50": _percentile(latencies, 50),
            "p90": _percentile(latencies, 90),
            "p99": _percentile(latencies, 99),
            "max": round(max(latencies), 3) if latencies else None,
        },
        "input_tokens": sum(int(u.get("input_tokens") or 0) for u in usage),
        "output_tokens": sum(int(u.get("output_tokens") or 0) for u in usage),
        "cached_input_tokens": sum(int(u.get("cached_input_tokens") or 0) for u in usage),
        "calls_without_returned_model": sum(
            1 for c in calls if not c.get("error") and not c.get("model_returned")
        ),
        "models_returned": sorted(
            {str(c["model_returned"]) for c in calls if c.get("model_returned")}
        ),
        "models_requested": sorted({str(c.get("model_requested")) for c in calls}),
        "client_versions": sorted({str(c.get("client_version")) for c in calls}),
        "temperature_sent": sorted(
            {repr(p.get("temperature")) for p in params if p.get("temperature_sent")}
        ),
        "calls_with_seed": sum(1 for p in params if p.get("seed_sent")),
        "num_retries_configured": sorted({repr(p.get("num_retries_configured")) for p in params}),
    }


def repeat_variation(runs: Iterable[Run]) -> dict[str, Any]:
    """Alerts whose verdict differs between repeats of one method and condition.

    Failed runs are left out. "No variation" is a conclusion only when every group
    has its full set of repeats (SMOKE_REPEATS) without a failure; otherwise it is
    reported as not yet decided."""
    groups: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    sizes: Counter[tuple[str, str, str]] = Counter()
    for run in runs:
        if SMOKE_REPEATS.get(run.method, 1) < 2:
            continue
        key = (run.alert_id, run.method, run.condition)
        groups[key]  # a group whose every repeat failed still counts, as short
        if run.predicted == PRED_FAILED:
            continue
        groups[key].add(run.predicted)
        sizes[key] += 1
    repeated = [k for k in groups if sizes[k] >= 2]
    short = [k for k in groups if sizes[k] < SMOKE_REPEATS[k[1]]]
    varying = sorted(k for k in repeated if len(groups[k]) > 1)
    if varying:
        statement = "repeats vary"
    elif not repeated:
        statement = "no repeated runs to compare"
    elif short:
        statement = (
            f"no variation seen, but {len(short)} group(s) lack a full set of successful "
            "repeats: not a conclusion yet"
        )
    else:
        statement = (
            "no alert changed verdict between repeats: the paper says the tests rest on one run"
        )
    return {
        "groups_with_repeats": len(repeated),
        "groups_short_of_repeats": len(short),
        "groups_varying": len(varying),
        "varying": [
            {"alert_id": a, "method": m, "condition": c, "predictions": sorted(groups[(a, m, c)])}
            for a, m, c in varying
        ],
        "statement": statement,
    }


def matrix_check(
    runs: Iterable[Run], expected_ids: set[str] | None, conditions: Sequence[str]
) -> dict[str, Any]:
    """Is the smoke matrix complete: every method, condition and repeat on every alert?

    Expected cells follow plan section 6 ("every method and condition") with the test's
    repeats: enforced and prompt-only 3, no-requirements 1, single call 1 at full only.
    Without a smoke list the expected alerts are all alerts seen in any cell."""
    cells: dict[tuple[str, str, int], set[str]] = defaultdict(set)
    seen: set[str] = set()
    for run in runs:
        cells[(run.method, run.condition, run.repeat)].add(run.alert_id)
        seen.add(run.alert_id)
    expected = expected_ids if expected_ids is not None else seen
    missing_cells: list[str] = []
    short_cells: list[dict[str, Any]] = []
    for method, repeats in SMOKE_REPEATS.items():
        for condition in conditions:
            if method == "single_call" and condition != "full":
                continue
            for repeat in range(1, repeats + 1):
                got = cells.get((method, condition, repeat))
                name = f"{method}/{condition}/r{repeat}"
                if not got:
                    missing_cells.append(name)
                elif expected - got:
                    short_cells.append({"cell": name, "missing_alerts": len(expected - got)})
    extra = sorted(seen - expected)
    return {
        "complete": not missing_cells and not short_cells and not extra,
        "expected_alerts": len(expected),
        "conditions": list(conditions),
        "missing_cells": missing_cells,
        "short_cells": short_cells,
        "alerts_outside_smoke_list": extra,
    }


def owasp_alert_run_seconds(
    cell_seconds: Mapping[tuple[str, str], float], hard: str
) -> tuple[float | None, list[str]]:
    """Run-seconds one OWASP alert costs in the test with ``hard`` as the hard condition."""
    total = 0.0
    missing = []
    for method, (n_full, n_hard) in TEST_PLAN.items():
        for condition, n in (("full", n_full), (hard, n_hard)):
            if not n:
                continue
            if (method, condition) not in cell_seconds:
                missing.append(f"{method}/{condition}")
            else:
                total += n * cell_seconds[(method, condition)]
    return (None if missing else total), missing


def projection(
    cell_seconds: Mapping[tuple[str, str], float],
    parallelism: float,
    *,
    hard: str,
    budget_hours: float,
    owasp_alerts: int,
    owasp_genuine: int,
    min_genuine: int,
    other_runs: int,
) -> dict[str, Any]:
    """Test duration and OWASP sample decision with ``hard`` as the hard condition."""
    run_s, missing = owasp_alert_run_seconds(cell_seconds, hard)
    if run_s is None:
        return {"error": f"no smoke runs of {', '.join(missing)}: no projection"}
    if parallelism <= 0:
        return {"error": "no wall time: no projection"}
    per_alert_s = run_s / parallelism
    used = [s for (m, c), s in cell_seconds.items() if c in ("full", hard)]
    mean_run_s = sum(used) / len(used)
    # Kept in seconds: going through hours lets floor() lose an alert to rounding.
    other_s = other_runs * mean_run_s / parallelism
    available_s = budget_hours * 3600 - other_s
    max_alerts = max(0, math.floor(available_s / per_alert_s)) if per_alert_s else owasp_alerts
    result: dict[str, Any] = {
        "hard_condition": hard,
        "wall_seconds_per_owasp_alert": round(per_alert_s, 1),
        "owasp_all_alerts_hours": round(owasp_alerts * per_alert_s / 3600, 1),
        "other_tracks_hours": round(other_s / 3600, 1),
        "budget_hours": budget_hours,
        "assumes": "the measured parallelism and seconds per method x condition; "
        "other tracks at the mean run",
    }
    if max_alerts >= owasp_alerts:
        result.update(decision="all alerts", owasp_alerts=owasp_alerts, owasp_genuine=owasp_genuine)
        return result
    genuine = math.floor(max_alerts * owasp_genuine / owasp_alerts)
    if genuine >= min_genuine:
        result.update(
            decision="stratified sample",
            owasp_alerts=max_alerts,
            owasp_genuine=genuine,
            next_step=f"python -m scripts.exp.b5_sample --genuine {genuine} ... (size fixed at the freeze)",
        )
    else:
        result.update(
            decision=f"stop: fewer than {min_genuine} genuine alerts fit; Tuannt decides",
            owasp_alerts=max_alerts,
            owasp_genuine=genuine,
        )
    return result


def read_invocations(run_dir: Path) -> list[dict[str, Any]]:
    """Per-invocation settings the harness appends (``invocations.jsonl``)."""
    path = run_dir / "invocations.jsonl"
    if not path.is_file():
        return []
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def rerun_pairs(invocations: Sequence[Mapping[str, Any]]) -> list[str]:
    """Pair repeats (approach, route, condition, repeat) started again without --resume.

    An invocation covers repeats ``first_repeat`` to ``first_repeat + repeats - 1``, so
    invocations that run one repeat each (variants interleaved in time) are not re-runs
    of one another."""
    seen: set[str] = set()
    again: list[str] = []
    for inv in invocations:
        options = inv.get("approach_options") or {}
        route = options.get("route", "") if isinstance(options, Mapping) else ""
        first = int(inv.get("first_repeat") or 1)
        count = int(inv.get("repeats") or 1)
        for approach in inv.get("approaches") or []:
            for repeat in range(first, first + count):
                key = f"{approach}/{route or '-'}/{inv.get('condition')}/r{repeat}"
                # A plain ``--resume`` continues the pair and keeps its wall time. With
                # ``--only-entries`` the harness drops the listed rows and runs them again
                # (and does not carry the wall time), so that is a re-run too.
                continues = bool(inv.get("resume")) and not inv.get("only_entries")
                if key in seen and not continues:
                    again.append(key)
                seen.add(key)
    return sorted(set(again))


def _tokens(calls: Iterable[Mapping[str, Any]], key: str) -> int:
    return sum(int((c.get("usage") or {}).get(key) or 0) for c in calls)


def analyse(run_dirs: Sequence[Path], args: argparse.Namespace) -> dict[str, Any]:
    per_dir: list[dict[str, Any]] = []
    all_runs: list[Run] = []
    raw_calls: list[dict[str, Any]] = []
    raw_first: list[dict[str, Any]] = []
    wall_total = 0.0
    parallel_levels: set[tuple[Any, Any]] = set()
    warnings: list[str] = []
    reruns: list[str] = []
    for run_dir in run_dirs:
        if not run_dir.is_dir():
            raise DataError(f"{run_dir}: not a directory")
        config = _read_json(run_dir / "run_config.json") or {}
        invocations = read_invocations(run_dir)
        levels = {(i.get("jobs"), i.get("llm_concurrency")) for i in invocations} or {
            (config.get("jobs"), config.get("llm_concurrency"))
        }
        if len(levels) > 1:
            warnings.append(
                f"{run_dir.name}: invocations with different parallelism {sorted(levels, key=str)} "
                "share one directory; its throughput mixes them"
            )
        rerun = rerun_pairs(invocations)
        if rerun:
            reruns += rerun
            warnings.append(
                f"{run_dir.name}: pair(s) {rerun} were run again in the same directory without "
                "--resume; their wall time covers the last run only (use a fresh directory)"
            )
        parallel_levels |= levels
        runs = load_runs([run_dir], allow_partial=args.allow_partial)
        calls, preflight = read_calls(run_dir)
        wall = pair_wall_seconds(run_dir)
        wall_total += wall
        per_dir.append(
            {
                "run_dir": str(run_dir),
                "model": config.get("model"),
                "provider": config.get("provider"),
                "invocations": len(invocations),
                "parallelism": [
                    {"jobs": j, "llm_concurrency": c} for j, c in sorted(levels, key=str)
                ],
                "wall_seconds": round(wall, 1),
                "runs": len(runs),
                "runs_per_hour": round(len(runs) / wall * 3600, 1) if wall else None,
                "preflight_calls": len(preflight),
                "preflight_errors": sum(1 for c in preflight if c.get("error")),
            }
        )
        all_runs += runs
        raw_calls += calls
        raw_first += read_first_attempts(run_dir)
    if not all_runs:
        raise DataError("no runs in the given directories")

    # Keep only history that belongs to the results on disk: an overwritten pair leaves
    # its old call-log lines and first attempts behind (the logs are append-only).
    retried = {r.retry_of_run_id for r in all_runs if r.retry_of_run_id}
    first_attempts = [f for f in raw_first if str(f.get("run_id")) in retried]
    for row in first_attempts:
        row["_method"] = method_of(str(row.get("approach", "")), row)
    live_ids = {r.run_id for r in all_runs if r.run_id} | retried
    calls = [c for c in raw_calls if c.get("run_id") in live_ids]
    for call in calls:
        call["_method"] = (
            method_of(str(call.get("approach", "")), {}) if call.get("approach") else ""
        )
    stale_calls = len(raw_calls) - len(calls)
    stale_first = len(raw_first) - len(first_attempts)
    if stale_calls or stale_first:
        warnings.append(
            f"left out {stale_calls} call-log line(s) and {stale_first} first attempt(s) that "
            "belong to no run in the results (an overwritten pair?); use a fresh directory"
        )

    # Seconds per method x condition, a retried run's failed first attempt included.
    cell_runs: dict[tuple[str, str], list[Run]] = defaultdict(list)
    for run in all_runs:
        cell_runs[(run.method, run.condition)].append(run)
    first_by_cell: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in first_attempts:
        first_by_cell[(row["_method"], str(row.get("condition", "full")))].append(row)
    cell_time = {
        k: sum(r.seconds for r in rs)
        + sum(float(f.get("elapsed_s") or 0.0) for f in first_by_cell[k])
        for k, rs in cell_runs.items()
    }
    cell_seconds = {k: cell_time[k] / len(rs) for k, rs in cell_runs.items() if k[0] in METHODS}
    run_seconds = sum(cell_time.values())
    parallelism = run_seconds / wall_total if wall_total else 0.0

    by_method: dict[str, list[Run]] = defaultdict(list)
    for run in all_runs:
        by_method[run.method].append(run)
    methods: dict[str, dict[str, Any]] = {}
    for m, rs in sorted(by_method.items()):
        calls_m = [c for c in calls if c.get("_method") == m]
        n_first = sum(len(v) for (mm, _), v in first_by_cell.items() if mm == m)
        time_m = sum(t for (mm, _), t in cell_time.items() if mm == m)
        methods[m] = {
            "runs": len(rs),
            "seconds_per_run": round(time_m / len(rs), 2),
            "seconds_by_condition": {
                c: round(cell_seconds[(mm, c)], 2) for (mm, c) in sorted(cell_seconds) if mm == m
            },
            # Failures before the retry, and after it (the row that is kept).
            "first_attempt_failures": n_first,
            "first_attempt_failure_rate": round(n_first / len(rs), 4),
            "failed_after_retry": sum(1 for r in rs if r.predicted == PRED_FAILED),
            "seconds_p90": _percentile([r.seconds for r in rs], 90),
            "predictions": dict(sorted(Counter(r.predicted for r in rs).items())),
            "end_reasons": dict(sorted(Counter(r.end_reason or "-" for r in rs).items())),
            "conditions": dict(sorted(Counter(r.condition for r in rs).items())),
            "calls": len(calls_m),
            "calls_per_run": round(len(calls_m) / len(rs), 2),
            "calls_cut_at_max_tokens": sum(
                1 for c in calls_m if c.get("finish_reason") == "length"
            ),
            "input_tokens_per_run": round(_tokens(calls_m, "input_tokens") / len(rs)),
            "output_tokens_per_run": round(_tokens(calls_m, "output_tokens") / len(rs)),
        }

    expected_ids = None
    if args.smoke_ids is not None:
        expected_ids = {
            line.strip()
            for line in args.smoke_ids.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
    matrix = matrix_check(all_runs, expected_ids, args.conditions)
    calls_summary = call_stats(calls)
    report: dict[str, Any] = {
        "run_dirs": per_dir,
        "parallelism_levels": [
            {"jobs": j, "llm_concurrency": c} for j, c in sorted(parallel_levels, key=str)
        ],
        "matrix": matrix,
        "totals": {
            "runs": len(all_runs),
            "failed_runs": sum(1 for r in all_runs if r.predicted == PRED_FAILED),
            "wall_seconds": round(wall_total, 1),
            "run_seconds": round(run_seconds, 1),
            "effective_parallelism": round(parallelism, 2),
            "runs_per_hour": round(len(all_runs) / wall_total * 3600, 1) if wall_total else None,
        },
        "methods": methods,
        "calls": calls_summary,
        "repeats": repeat_variation(all_runs),
        "repository_runs_without_context_path": sum(
            1 for r in all_runs if r.method in REPO_METHODS and not r.has_context_path
        ),
    }
    if args.allow_partial:
        warnings.append("--allow-partial: in-progress pairs were read; the report is provisional")
    if not matrix["complete"]:
        warnings.append(
            "the smoke matrix is incomplete (see matrix): every projection is provisional "
            "and must not be used for the freeze"
        )
    if len(parallel_levels) > 1:
        warnings.append(
            "run directories use different parallelism; the projection mixes them "
            "(measure one parallelism per set of directories)"
        )
    if calls_summary["calls_without_returned_model"]:
        warnings.append("some successful calls have no returned model ID")
    if len(calls_summary["models_returned"]) > 1:
        warnings.append("the service returned more than one model ID")
    if calls_summary["calls_with_seed"]:
        warnings.append("a seed was sent on some calls; v3.3 does not rely on a seed")
    rates = {m: v["first_attempt_failure_rate"] for m, v in methods.items() if v["runs"]}
    if rates and max(rates.values()) - min(rates.values()) > 0.02:
        warnings.append(
            "first-attempt failure rates differ by more than 2 points between methods "
            f"({rates}); the retry evens out recoverable failures, report both counts"
        )
    if any(v["failed_after_retry"] for v in methods.values()):
        warnings.append("some runs still failed after their retry (reported, never dropped)")
    if calls_summary["finish_reasons"].get("length"):
        warnings.append(
            "some answers were cut at max_tokens (finish_reason=length); compare the methods "
            "before the pilot, a truncation rate that differs by method biases the comparison"
        )
    if calls_summary["rate_limited"]:
        warnings.append("rate-limit errors reached the call log (each attempt is one line)")
    if report["repository_runs_without_context_path"]:
        warnings.append("repository-mode runs without a logged context path (instrument check)")
    report["warnings"] = warnings

    # A projection is fit for the freeze only when none of these holds.
    provisional_reasons = [
        reason
        for reason, applies in (
            ("smoke matrix incomplete", not matrix["complete"]),
            (
                "no --smoke-ids: the alert population was inferred from the data",
                expected_ids is None,
            ),
            ("in-progress pairs read (--allow-partial)", bool(args.allow_partial)),
            ("more than one parallelism level", len(parallel_levels) > 1),
            ("a pair was re-run in the same directory", bool(reruns)),
        )
        if applies
    ]
    projections: dict[str, Any] = {}
    for hard in [c for c in args.conditions if c != "full"]:
        proj = projection(
            cell_seconds,
            parallelism,
            hard=hard,
            budget_hours=args.budget_hours,
            owasp_alerts=args.owasp_alerts,
            owasp_genuine=args.owasp_genuine,
            min_genuine=args.min_genuine,
            other_runs=args.other_runs,
        )
        proj["provisional"] = bool(provisional_reasons)
        proj["provisional_reasons"] = provisional_reasons
        if args.price_in is not None and args.price_out is not None and "error" not in proj:
            proj["cost_usd"] = _cost(calls, cell_runs, hard, proj["owasp_alerts"], args)
        projections[hard] = proj
    report["projection"] = projections
    return report


def _cost(
    calls: Sequence[Mapping[str, Any]],
    cell_runs: Mapping[tuple[str, str], Sequence[Run]],
    hard: str,
    alerts: int,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Token cost of the OWASP test from the smoke's tokens per run of each cell."""
    per_run: dict[str, float] = {}
    for (m, c), rs in cell_runs.items():
        cell_calls = [x for x in calls if x.get("_method") == m and x.get("condition", "full") == c]
        tokens_in = _tokens(cell_calls, "input_tokens") / len(rs)
        tokens_out = _tokens(cell_calls, "output_tokens") / len(rs)
        per_run[f"{m}/{c}"] = (tokens_in * args.price_in + tokens_out * args.price_out) / 1e6
    per_alert = sum(
        n * per_run.get(f"{m}/{c}", 0.0)
        for m, (n_full, n_hard) in TEST_PLAN.items()
        for c, n in (("full", n_full), (hard, n_hard))
        if n
    )
    return {
        "per_run": {k: round(v, 5) for k, v in sorted(per_run.items())},
        "owasp_test": round(alerts * per_alert, 2),
        "prices_per_million_tokens": {"input": args.price_in, "output": args.price_out},
        "note": "token prices given on the command line; cached-token discounts ignored",
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--run-dir", type=Path, nargs="+", required=True, help="harness run directories"
    )
    ap.add_argument("--out", type=Path, required=True, help="JSON report to write")
    ap.add_argument("--budget-hours", type=float, default=TEST_BUDGET_HOURS)
    ap.add_argument("--owasp-alerts", type=int, default=OWASP_ALERTS)
    ap.add_argument("--owasp-genuine", type=int, default=OWASP_GENUINE)
    ap.add_argument("--min-genuine", type=int, default=MIN_GENUINE)
    ap.add_argument("--other-runs", type=int, default=OTHER_TRACK_RUNS)
    ap.add_argument("--price-in", type=float, help="USD per million input tokens")
    ap.add_argument("--price-out", type=float, help="USD per million output tokens")
    ap.add_argument(
        "--smoke-ids",
        type=Path,
        help="the smoke list (b9_smoke_sample output) for the matrix check",
    )
    ap.add_argument(
        "--conditions",
        nargs="+",
        default=list(SMOKE_CONDITIONS),
        help="conditions the smoke ran (full first, then the hard-condition candidates)",
    )
    ap.add_argument(
        "--allow-partial",
        action="store_true",
        help="read in-progress pairs too (the report is then provisional)",
    )
    args = ap.parse_args(argv)
    if "full" not in args.conditions:
        ap.error("--conditions must include full")
    try:
        report = analyse(args.run_dir, args)
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b9_capacity: {exc}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    brief = {
        "matrix_complete": report["matrix"]["complete"],
        "totals": report["totals"],
        "rate_limited": report["calls"]["rate_limited"],
        "latency_s": report["calls"]["latency_s"],
        "repeats": report["repeats"]["statement"],
        "projection": report["projection"],
        "warnings": report["warnings"],
    }
    print(json.dumps(brief, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
