"""Pilot report (plan v3.3 section 5.2, 8; config.md P7): the freeze checks, the hard
condition, and what the tuning round or the code book needs.

Input: the result directory of one pilot round (``b10_pilot_run``), the development
manifest, and the OWASP manifest (read only for the 30% rule: how often the data flow
of a genuine alert leaves the flagged method; no OWASP result is involved).

Output (``--out-dir``): ``pilot_round<N>_report.json``, ``pilot_round<N>_report.md`` and
``pilot_round<N>_failure_candidates.csv``.

* The five freeze checks and the choice of the hard condition are those of
  ``b5_freeze_checks`` with the thresholds of ``analysis_config.json``; nothing is
  recomputed here.
* The decision section applies the rules registered before the pilot:
  an instrument failure stops the test runs; a coverage failure is fixed in the
  selectors or B2 (not a tuning round); a decided-share or no-harm failure allows the
  one tuning round in round 1, and in round 2 it ends with Tuannt (decided share) or
  with no claim of C2 (no harm); the room check never blocks.
* Diagnostics (verdicts by family, variant and condition; why enforced runs ended
  unresolved; first-attempt failures) are for reading, not decision rules.
* The failure-candidate index lists, in the hard condition, the genuine alerts that
  only the prompt-only variant dismisses, only the enforced variant dismisses, or
  both (at least one of the three repeats), with the first dismissing run of each
  variant: the pilot logs Tuannt writes the code book from (plan section 5.4).

    python -m scripts.exp.b10_pilot_report --results <round dir> --round 1 --out-dir <dir>
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_analysis import load_config
from scripts.exp.b5_data import DataError, Run, load_manifest, load_runs, method_of
from scripts.exp.b5_freeze_checks import run_checks
from scripts.exp.b9_capacity import call_stats, read_calls, read_first_attempts, repeat_variation
from scripts.exp.b9_smoke_run import verify_sums

PLAN_FILE = "pilot_plan.json"
SUMS_FILE = "SHA256SUMS"
PREDICTIONS = ("TP", "FP", "NMD", "ERROR")
LABEL_NAME = {"TP": "genuine", "FP": "false_alarm"}


def _tally(runs: Sequence[Run]) -> dict[str, Any]:
    out: dict[str, Any] = {"runs": len(runs)}
    for label in ("genuine", "false_alarm"):
        counts = Counter(r.predicted for r in runs if LABEL_NAME[r.label] == label)
        out[label] = {p: counts.get(p, 0) for p in PREDICTIONS}
    decided = sum(1 for r in runs if r.predicted in ("TP", "FP"))
    out["decided_share"] = decided / len(runs) if runs else None
    return out


def diagnostics(runs: Sequence[Run], family_of: Mapping[str, str]) -> dict[str, Any]:
    """Verdicts by family x variant x condition, and why enforced runs stayed unresolved."""
    cells: dict[tuple[str, str, str], list[Run]] = defaultdict(list)
    for r in runs:
        for family in (family_of.get(r.alert_id, "unknown"), "ALL"):
            cells[(family, r.method, r.condition)].append(r)
    tables: dict[str, Any] = {}
    for (family, method, cond), rs in sorted(cells.items()):
        tables.setdefault(family, {}).setdefault(method, {})[cond] = _tally(rs)
    unresolved: dict[str, Counter] = defaultdict(Counter)
    sources: dict[str, Counter] = defaultdict(Counter)
    for r in runs:
        if r.method != "enforced":
            continue
        family = family_of.get(r.alert_id, "unknown")
        sources[family][r.decision_source or "none"] += 1
        if r.predicted == "NMD":
            unresolved[family][r.end_reason or "none"] += 1
    return {
        "verdicts": tables,
        "enforced_unresolved_by_reason": {
            f: dict(c.most_common()) for f, c in sorted(unresolved.items())
        },
        "enforced_decision_sources": {f: dict(c.most_common()) for f, c in sorted(sources.items())},
    }


def failure_candidates(
    runs: Sequence[Run], hard: str, family_of: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Genuine alerts dismissed in the hard condition, grouped by which variant dismissed them."""
    first: dict[tuple[str, str], Run] = {}
    for r in sorted(runs, key=lambda x: (x.alert_id, x.repeat)):
        if (
            r.condition == hard
            and r.label == "TP"
            and r.dismissed
            and r.method in ("enforced", "prompt_only")
        ):
            first.setdefault((r.alert_id, r.method), r)
    alerts = sorted({a for a, _ in first})
    rows = []
    for alert in alerts:
        e, p = first.get((alert, "enforced")), first.get((alert, "prompt_only"))
        group = "both" if e and p else ("only_enforced" if e else "only_prompt_only")
        for method, run in (("enforced", e), ("prompt_only", p)):
            if run is None:
                continue
            rows.append({
                "group": group, "alert_id": alert, "family": family_of.get(alert, "unknown"),
                "method": method, "condition": hard, "repeat": run.repeat, "run_id": run.run_id,
                "result_file": run.source_file, "decision_source": run.decision_source,
                "end_reason": run.end_reason,
            })  # fmt: skip
    return rows


def decide(checks: Sequence[Mapping[str, Any]], hard: str | None, round_no: int) -> dict[str, Any]:
    """The rules registered before the pilot, applied to the five checks."""
    failed = {c["check"]: c for c in checks if not c["passed"]}
    steps: list[str] = []
    if hard is None:
        steps.append("no hard condition could be chosen: look at the candidates and the 30% rule")
    if "instrument" in failed:
        steps.append("instrument failed: do not start the test runs until it passes")
    if "coverage" in failed:
        steps.append("coverage failed: fix the selectors or B2 and run the affected pilot alerts "
                     "again (this is not the tuning round)")  # fmt: skip
    tuning = [n for n in ("decided_share", "no_harm") if n in failed]
    # The instrument and coverage failures come first: the data cannot be trusted
    # (instrument) or the selectors must be fixed and the alerts run again (coverage),
    # which changes what the decided-share and no-harm checks see. No tuning round is
    # spent on data that is about to change.
    if {"instrument", "coverage"} & failed.keys() or hard is None:
        status = "fix_required"
        if tuning:
            steps.append(f"{' and '.join(tuning)} failed too: judge it again after the fix, "
                         "before any tuning round")  # fmt: skip
    elif tuning and round_no == 1:
        steps.append(f"{' and '.join(tuning)} failed: the one tuning round is allowed "
                     "(assessment_guidance only, both variants, then run all alerts again)")  # fmt: skip
        status = "tuning_allowed"
    elif tuning:
        advice = {"decided_share": "Tuannt decides: a trade-off paper or dropping C2",
                  "no_harm": "C2 is not claimed"}  # fmt: skip
        steps += [f"{n} failed after the tuning round: {advice[n]}" for n in tuning]
        status = "stop_tuannt_decides"
    else:
        status = "ready_for_freeze"
    if "room" in failed:
        steps.append("room failed: the test still runs; a null result is read through the "
                     "equivalence rule (below 5% the floor note applies)")  # fmt: skip
    if not steps:
        steps.append("all five checks pass: no tuning round is needed; freeze on day 12")
    return {"status": status, "failed_checks": sorted(failed), "steps": steps}


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def markdown(report: Mapping[str, Any]) -> str:
    lines = [f"# Pilot round {report['round']}", ""]
    lines += [f"Alerts: {report['alerts']} development ({report['genuine']} genuine, "
              f"{report['false_alarms']} false alarms). Runs: {report['runs']}.", ""]  # fmt: skip
    lines += ["| check | result | numbers |", "| --- | --- | --- |"]
    for c in report["checks"]:
        if c["check"] == "decided_share":
            p = c["pooled"]
            because = ", ".join(f"{f} has {n} development false alarms" for f, n in c.get("pooled_because", {}).items())  # fmt: skip
            basis = f"judged pooled over the three families ({because}; fewer than 20)" if because else "each family judged on its own"  # fmt: skip
            nums = (f"{basis}: decided {_pct(p['decided_share'])} (min 70%), false-alarm removal "
                    f"enforced {_pct(p['far_enforced'])} vs prompt-only {_pct(p['far_prompt_only'])}")  # fmt: skip
        elif c["check"] == "no_harm":
            nums = f"wrong dismissal enforced {_pct(c['wd_enforced'])}, prompt-only {_pct(c['wd_prompt_only'])}, excess {_pct(c['excess'])} (limit 3%)"  # fmt: skip
        elif c["check"] == "room":
            nums = f"prompt-only wrong dismissal in {c['hard_condition']}: {_pct(c['wd_prompt_only'])} (min 8%)"
        elif c["check"] == "coverage":
            nums = "; ".join(f"{f} {_pct(v['share'])}" for f, v in c["families"].items())
        else:
            nums = f"{c.get('runs_checked')} runs, {c.get('calls_checked')} calls, {c.get('problem_count')} problems"
        lines.append(f"| {c['check']} | {'PASS' if c['passed'] else 'FAIL'} | {nums} |")
    h = report["hard_condition"]
    lines += ["", f"Hard condition: **{h.get('selected')}** (30% rule: data flow leaves the method in "
              f"{_pct(h.get('leaving_share', {}).get('share'))} of genuine OWASP alerts)."]  # fmt: skip
    for cond, v in h.get("candidates", {}).items():
        lines.append(f"- {cond}: prompt-only wrongly dismisses {_pct(v.get('wd_prompt_only'))}"
                     + ("" if v.get("candidate") else f" (not a candidate: {v.get('why')})"))  # fmt: skip
    d = report["decision"]
    lines += ["", f"## Decision: {d['status']}", *[f"- {s}" for s in d["steps"]], ""]
    lines += ["## Diagnostics (all families pooled)", "| variant | condition | runs | decided | genuine TP/FP/NMD/ERROR | false alarm TP/FP/NMD/ERROR |",
              "| --- | --- | --- | --- | --- | --- |"]  # fmt: skip
    for method, conds in report["diagnostics"]["verdicts"].get("ALL", {}).items():
        for cond, t in conds.items():
            g, f = t["genuine"], t["false_alarm"]
            lines.append(f"| {method} | {cond} | {t['runs']} | {_pct(t['decided_share'])} | "
                         f"{g['TP']}/{g['FP']}/{g['NMD']}/{g['ERROR']} | {f['TP']}/{f['FP']}/{f['NMD']}/{f['ERROR']} |")  # fmt: skip
    lines += ["", f"Repeats: {report['repeats']['statement']}.",
              f"First-attempt failures by variant: {report['first_attempt_failures']}.", ""]  # fmt: skip
    return "\n".join(lines)


PILOT_METHODS = ("enforced", "prompt_only")
PILOT_CONDITIONS = ("full", "function-only", "misleading-comment")
PILOT_REPEATS = (1, 2, 3)


def matrix_problems(runs: Sequence[Run], pilot_ids: Sequence[str]) -> list[str]:
    """What is missing from, or extra in, the exact pilot matrix.

    The matrix is every pilot alert x the two variants x the three conditions x the three
    repeats. The freeze checks derive their alerts from the runs they find, so a report on
    a matrix that lost an alert, a cell or a repeat would pass them on the rest; the
    expected matrix is therefore taken from the pilot list, not from the results."""
    expected = set(pilot_ids)
    wanted = {(m, c, k) for m in PILOT_METHODS for c in PILOT_CONDITIONS for k in PILOT_REPEATS}
    cells: dict[tuple[str, str, int], set[str]] = {}
    extra_methods: set[str] = set()
    outside: set[str] = set()
    for r in runs:
        if r.method not in PILOT_METHODS:
            extra_methods.add(r.method)
            continue
        cells.setdefault((r.method, r.condition, r.repeat), set()).add(r.alert_id)
        if r.alert_id not in expected:
            outside.add(r.alert_id)
    problems = []
    for method, condition, repeat in sorted(wanted):
        got = cells.get((method, condition, repeat), set())
        name = f"{method}/{condition}/r{repeat}"
        if not got:
            problems.append(f"{name}: no runs")
        elif expected - got:
            problems.append(
                f"{name}: {len(expected - got)} of {len(expected)} pilot alerts missing"
            )
    # Exactly the registered matrix: a fourth repeat or another condition would be
    # data nobody registered, and the checks below would average it in.
    for method, condition, repeat in sorted(set(cells) - wanted):
        problems.append(f"{method}/{condition}/r{repeat}: not part of the pilot matrix")
    if outside:
        problems.append(f"{len(outside)} alert(s) outside the pilot list")
    if extra_methods:
        problems.append(f"unexpected method(s) in a pilot directory: {sorted(extra_methods)}")
    return problems


def build_report(
    results: Path,
    manifest: Mapping[str, Mapping[str, Any]],
    test_manifest: Mapping[str, Mapping[str, Any]],
    *,
    round_no: int,
    pilot_ids: Sequence[str],
    cfg: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = cfg or load_config()
    runs = load_runs([results])
    problems = matrix_problems(runs, pilot_ids)
    if problems:
        shown = "; ".join(problems[:8]) + (
            f"; ... {len(problems) - 8} more" if len(problems) > 8 else ""
        )
        raise DataError(f"the pilot matrix is not complete: {shown}")
    calls, preflight = read_calls(results)
    checks = run_checks(runs, manifest, hard_condition=None, test_manifest=test_manifest,
                        call_records=[*calls, *preflight], cfg=cfg)  # fmt: skip
    in_pilot = [r for r in runs if r.alert_id in manifest]
    family_of = {a: str(row.get("family", "unknown")) for a, row in manifest.items()}
    hard = checks["hard_condition"].get("selected")
    first_attempts = Counter(
        method_of(str(f.get("approach", "")), f) for f in read_first_attempts(results)
    )
    plan_file = results / PLAN_FILE
    return {
        "round": round_no,
        "results_dir": str(results),
        "alerts": checks["development_alerts"],
        "genuine": checks["genuine"],
        "false_alarms": checks["false_alarms"],
        "runs": len(in_pilot),
        "hard_condition": checks["hard_condition"],
        "checks": checks["checks"],
        "blocking_pass": checks["blocking_pass"],
        "decision": decide(checks["checks"], hard, round_no),
        "diagnostics": diagnostics(in_pilot, family_of),
        "repeats": repeat_variation(in_pilot),
        "first_attempt_failures": dict(sorted(first_attempts.items())),
        "calls": call_stats(calls),
        "provenance": {
            "plan": json.loads(plan_file.read_text(encoding="utf-8"))
            if plan_file.is_file()
            else None,
            "sha256sums": (results / SUMS_FILE).is_file(),
        },
        "_failure_candidates": failure_candidates(in_pilot, hard, family_of) if hard else [],
        "note": "screens on development data, not results; the room check never blocks",
    }


def inside_a_round_directory(path: Path) -> bool:
    """Is ``path`` a round directory or inside one (any round, not only the one reported)?"""
    here = path.resolve()
    return any((p / PLAN_FILE).is_file() for p in [here, *here.parents])


def write_outputs(report: dict[str, Any], out_dir: Path) -> list[Path]:
    if inside_a_round_directory(out_dir):
        raise DataError("--out-dir is a round directory or inside one: reports stay outside them")
    out_dir.mkdir(parents=True, exist_ok=True)
    n = report["round"]
    paths = [out_dir / f"pilot_round{n}_report.json", out_dir / f"pilot_round{n}_report.md",
             out_dir / f"pilot_round{n}_failure_candidates.csv"]  # fmt: skip
    candidates = report.pop("_failure_candidates")
    columns = ["group", "alert_id", "family", "method", "condition", "repeat", "run_id",
               "result_file", "decision_source", "end_reason"]  # fmt: skip
    created: list[Path] = []
    try:
        # A report is a record: it is never replaced. Exclusive creation ("x") makes the
        # check and the creation one step, so two reporters cannot both write the same one.
        for path in paths:
            with path.open("x", encoding="utf-8", newline="") as fh:
                created.append(path)
                if path.suffix == ".json":
                    fh.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
                elif path.suffix == ".md":
                    fh.write(markdown(report))
                else:
                    writer = csv.DictWriter(fh, fieldnames=columns)
                    writer.writeheader()
                    writer.writerows(candidates)
    except FileExistsError as exc:
        for path in created:  # leave nothing half written behind
            path.unlink(missing_ok=True)
        raise DataError(
            f"report file already exists, not overwritten: {Path(exc.filename).name}"
        ) from exc
    except BaseException:  # disk full, permissions, interrupt: take back only our own files
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return paths


def round_plan(results: Path) -> dict[str, Any]:
    """The plan a round started with: it must exist and be that of a real round 1 or 2."""
    plan_file = results / PLAN_FILE
    if not plan_file.is_file():
        raise DataError(f"no {PLAN_FILE} in {results}: not the directory of a pilot round")
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    if not isinstance(plan, dict) or plan.get("mode") != "execute":
        raise DataError(f"{PLAN_FILE}: not a real run (mode {plan.get('mode')!r}, need 'execute')")
    if plan.get("round") not in (1, 2):
        raise DataError(f"{PLAN_FILE}: round {plan.get('round')!r} is not 1 or 2")
    if not plan.get("pilot_ids") or not plan.get("pilot_ids_sha256"):
        raise DataError(f"{PLAN_FILE}: no registered pilot list (path and hash)")
    return plan


def verify_round(
    results: Path,
    plan: Mapping[str, Any],
    manifest_path: Path,
    manifest: Mapping[str, Mapping[str, Any]],
    pilot_ids: Sequence[str],
) -> None:
    """The round directory is what the runner sealed, and the manifest is the registered one.

    Without this a result file taken from another round, or a manifest edited after the
    round, would give a complete-looking matrix that is not the one that ran."""
    bad = verify_sums(results, strict=True)
    if bad:
        shown = "; ".join(bad[:5]) + (f"; ... {len(bad) - 5} more" if len(bad) > 5 else "")
        raise DataError(f"the round directory does not match its SHA256SUMS: {shown}")
    registered = (plan.get("inputs") or {}).get("manifest_sha256")
    if not registered:
        raise DataError(f"{PLAN_FILE}: no registered manifest hash")
    if hashlib.sha256(manifest_path.read_bytes()).hexdigest() != registered:
        raise DataError(
            f"{manifest_path.name} is not the manifest this round registered (hash differs)"
        )
    absent = [a for a in pilot_ids if a not in manifest]
    if absent:
        raise DataError(
            f"{len(absent)} pilot alert(s) are not in the manifest: the checks would skip them"
        )


def pilot_list(results: Path, given: Path | None) -> list[str]:
    """The pilot alert IDs, registered in the round's plan with their SHA-256.

    The plan is required: a list without provenance is not the list the round ran. A
    file given on the command line must be the registered one (same hash)."""
    plan = round_plan(results)
    path = given or Path(plan["pilot_ids"])
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != plan["pilot_ids_sha256"]:
        raise DataError(
            f"{path.name} is not the list this round registered (its hash differs from the plan)"
        )
    ids = [x.strip() for x in data.decode("utf-8").splitlines() if x.strip()]
    if not ids or len(ids) != len(set(ids)):
        raise DataError(f"{path.name}: empty or with duplicate alert IDs")
    return ids


def main(argv: Sequence[str] | None = None) -> int:
    exp = Path(__file__).resolve().parents[3] / "exp-data"
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", type=Path, required=True, help="result directory of one round")
    ap.add_argument("--round", type=int, help="checked against the round the plan records")
    ap.add_argument("--manifest", type=Path, default=exp / "work" / "dev" / "dev_manifest.jsonl")
    ap.add_argument("--test-manifest", type=Path, default=exp / "work" / "shopapp-java" / "manifest.jsonl",
                    help="OWASP manifest, read only for the 30% rule")  # fmt: skip
    ap.add_argument("--out-dir", type=Path, default=exp / "work" / "pilot")
    ap.add_argument("--pilot-ids", type=Path,
                    help="the pilot list; default: the one recorded in the round's plan file")  # fmt: skip
    ap.add_argument("--config", type=Path)
    args = ap.parse_args(argv)
    try:
        if inside_a_round_directory(args.out_dir):
            raise DataError(
                "--out-dir is a round directory or inside one: reports stay outside them"
            )
        plan = round_plan(args.results)
        round_no = plan["round"]
        if args.round is not None and args.round != round_no:
            raise DataError(f"--round {args.round}, but this directory is round {round_no}")
        ids = pilot_list(args.results, args.pilot_ids)
        manifest = load_manifest(args.manifest)
        verify_round(args.results, plan, args.manifest, manifest, ids)
        report = build_report(
            args.results, manifest, load_manifest(args.test_manifest),
            round_no=round_no, pilot_ids=ids,
            cfg=load_config(args.config) if args.config else None,
        )  # fmt: skip
        paths = write_outputs(report, args.out_dir)
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b10_pilot_report: {exc}", file=sys.stderr)
        return 1
    for c in report["checks"]:
        print(f"{'PASS' if c['passed'] else 'FAIL'}  {c['check']}")
    print(f"hard condition: {report['hard_condition'].get('selected')}")
    print(f"decision: {report['decision']['status']}")
    for step in report["decision"]["steps"]:
        print(f"  - {step}")
    print("written: " + ", ".join(str(p) for p in paths))
    return 0 if report["decision"]["status"] == "ready_for_freeze" else 3


if __name__ == "__main__":
    raise SystemExit(main())
