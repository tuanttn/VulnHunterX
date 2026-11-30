"""The five freeze checks and the choice of the hard condition (plan v3.3 section 5.3, 6).

The checks run on the pilot (development alerts, after the tuning round if there is
one). They are screens on development data, not tests. Thresholds are in
``analysis_config.json``:

  Instrument     every run records its run ID, the returned model ID and a real
                 context path; every logged call records the parameters sent, the
                 returned model ID, the client version and the tokens
  Coverage       per family, >= 90% of the enforced runs have decision_source = policy
  Decided share  full context: the enforced variant keeps or dismisses >= 70% of the
                 alerts and removes >= half as many false alarms as the prompt-only
                 variant (means of the repeats). A family with fewer than 20
                 development false alarms is judged on the three families pooled, and
                 its count is reported next to the result
  No harm        full context: enforced wrong-dismissal rate minus prompt-only rate
                 is below 3 points
  Room           hard condition: the prompt-only variant wrongly dismisses >= 8% of
                 the genuine alerts (below 5%: the floor note applies)

Each check gives its numbers, its threshold, and what to do when it fails.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_analysis import HARD_CONDITIONS, _repeats_of, index_runs, load_config
from scripts.exp.b5_data import (
    PRED_FAILED,
    PRED_KEEP,
    DataError,
    Run,
    check_labels,
    load_manifest,
    load_runs,
)

_EPS = 1e-12  # rates are means of fractions; a rule written as ">= 8%" must hold at exactly 8%


def _ge(x: float, y: float) -> bool:
    return x >= y - _EPS


def _lt(x: float, y: float) -> bool:
    return x < y - _EPS


REPOSITORY_METHODS = ("enforced", "prompt_only", "no_requirements")
# ``decision_source`` of a run the engine ended before any model call (engine.py).
STRUCTURAL_GATE = "structural_gate"
ON_FAIL = {
    "instrument": "do not start the test runs until it passes",
    "coverage": "fix the selectors or B2, and run the affected pilot alerts again",
    "decided_share": "use the tuning round; if it fails again Tuannt decides between a trade-off paper and dropping C2",
    "no_harm": "use the tuning round; if it fails again C2 is not claimed",
    "room": "the test still runs; a null result is framed through the equivalence rule; below 5% the floor note applies",
}


def _mean_rate(ix: Mapping, method: str, cond: str, alerts: Sequence[str], repeats: int, pred: str | None = None) -> float | None:
    """Mean over repeats of the share of ``alerts`` dismissed (or with verdict ``pred``)."""
    if not alerts or (method, cond) not in ix:
        return None
    cell = ix[(method, cond)]
    shares = []
    for r in range(1, repeats + 1):
        hits = 0
        for a in alerts:
            run = cell[a][r]
            hits += (run.predicted == pred) if pred else run.dismissed
        shares.append(hits / len(alerts))
    return sum(shares) / len(shares)


def _decided_rate(ix: Mapping, method: str, cond: str, alerts: Sequence[str], repeats: int) -> float | None:
    if not alerts or (method, cond) not in ix:
        return None
    cell = ix[(method, cond)]
    shares = [
        sum(cell[a][r].predicted in (PRED_KEEP, "FP") for a in alerts) / len(alerts)
        for r in range(1, repeats + 1)
    ]
    return sum(shares) / len(shares)


# ── the checks ───────────────────────────────────────────────────────────────


def instrument(runs: Iterable[Run], call_records: Sequence[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """Run IDs, returned model IDs and context paths of the runs; client version,
    parameters sent, tokens and run ID of every logged call.

    A call record is what ``LLMClient._log_call`` writes: the run labels at the top level
    (``run_id`` among them), ``model_returned``, ``client_version``, ``params_sent`` and
    ``usage``. A failed call has no returned model ID and no usage and is checked for the
    client version and the parameters only; a preflight probe (``phase``) belongs to no run.
    Without call logs the check is NOT CHECKED and does not pass."""
    problems: list[str] = []
    repo_runs = [r for r in runs if r.method in REPOSITORY_METHODS]
    counted = failed_runs = 0
    gated: list[Run] = []
    for r in repo_runs:
        if not r.run_id:
            problems.append(f"{r.method}/{r.condition}/r{r.repeat}/{r.alert_id}: no run id")
        if r.predicted == PRED_FAILED:
            failed_runs += 1  # a failed run may have made no model call; it is counted, not hidden
            continue
        counted += 1
        if r.decision_source == STRUCTURAL_GATE and r.predicted == "NMD":
            # The engine abstains before any model call when it cannot place the reported
            # construct in the source (an honest Needs-More-Data, never a dismissal). Such
            # a run has no call and no returned model ID by design: it is listed in the
            # result, not hidden and not failed, and its context path is still required.
            gated.append(r)
            if not r.has_context_path:
                problems.append(f"{r.method}/{r.condition}/r{r.repeat}/{r.alert_id}: no real context path")
            continue
        if not r.models_returned:
            problems.append(f"{r.method}/{r.condition}/r{r.repeat}/{r.alert_id}: no returned model id")
        if not r.has_context_path:
            problems.append(f"{r.method}/{r.condition}/r{r.repeat}/{r.alert_id}: no real context path")
    logged = failed_calls = probes = 0
    # A retried run's failed first attempt made calls too; they are audited with it.
    run_ids = {r.run_id for r in repo_runs if r.run_id} | {
        r.retry_of_run_id for r in repo_runs if r.retry_of_run_id
    }
    for i, rec in enumerate(call_records or []):
        if rec.get("phase") and not rec.get("run_id"):
            probes += 1
            continue
        if rec.get("run_id") not in run_ids and run_ids and rec.get("run_id"):
            continue  # a call of another run (single call, another batch): not part of this pilot
        logged += 1
        if not rec.get("run_id"):
            problems.append(f"call {i}: no run id")
        if not rec.get("client_version"):
            problems.append(f"call {i}: no client version")
        if not isinstance(rec.get("params_sent"), Mapping):
            problems.append(f"call {i}: no parameters sent")
        if rec.get("error"):
            failed_calls += 1
            continue
        usage = rec.get("usage") or {}
        if not rec.get("model_returned"):
            problems.append(f"call {i}: no returned model id")
        if not any(k in usage for k in ("total_tokens", "input_tokens", "output_tokens")):
            problems.append(f"call {i}: no tokens")
    checked = call_records is not None and logged > 0
    if checked:
        # Every run that did not fail made at least one model call; a log that lacks the
        # calls of some runs (truncated, or one file missing) must not pass for the rest.
        called = {
            rec.get("run_id")
            for rec in call_records or []
            if rec.get("run_id") and not rec.get("error") and not rec.get("phase")
        }
        for r in repo_runs:
            if r in gated:
                continue
            if r.run_id and r.predicted != PRED_FAILED and r.run_id not in called:
                problems.append(f"{r.method}/{r.condition}/r{r.repeat}/{r.alert_id}: no logged model call")
    return {"check": "instrument", "passed": checked and not problems,
            "status": "checked" if checked else "NOT CHECKED: no call log records of the pilot runs",
            "runs_checked": counted, "failed_runs_skipped": failed_runs, "calls_checked": logged,
            "structural_gate_runs": dict(sorted(Counter(r.method for r in gated).items())),
            "failed_calls": failed_calls, "preflight_probes_skipped": probes,
            "problems": problems[:50], "problem_count": len(problems), "on_fail": ON_FAIL["instrument"]}


def coverage(runs: Iterable[Run], family_of: Mapping[str, str], cfg: Mapping[str, Any]) -> dict[str, Any]:
    per: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in runs:
        if r.method != "enforced":
            continue
        fam = family_of.get(r.alert_id, "unknown")
        per[fam][1] += 1
        per[fam][0] += r.decision_source == "policy"
    need = cfg["freeze_checks"]["coverage_min"]
    rows = {f: {"policy_runs": k, "runs": n, "share": k / n if n else None, "passes": bool(n) and _ge(k / n, need)} for f, (k, n) in sorted(per.items())}
    return {"check": "coverage", "passed": bool(rows) and all(v["passes"] for v in rows.values()),
            "threshold": need, "families": rows, "on_fail": ON_FAIL["coverage"]}


def decided_share(ix: Mapping, genuine: Sequence[str], false_alarms: Sequence[str], family_of: Mapping[str, str], cfg: Mapping[str, Any], repeats: int) -> dict[str, Any]:
    fc = cfg["freeze_checks"]
    families = sorted({family_of.get(a, "unknown") for a in [*genuine, *false_alarms]})
    fa_count = {f: sum(1 for a in false_alarms if family_of.get(a, "unknown") == f) for f in families}

    def judge(alerts: Sequence[str], fas: Sequence[str]) -> dict[str, Any]:
        decided = _decided_rate(ix, "enforced", "full", alerts, repeats)
        far_e = _mean_rate(ix, "enforced", "full", fas, repeats)
        far_p = _mean_rate(ix, "prompt_only", "full", fas, repeats)
        ok_far = far_e is not None and far_p is not None and _ge(far_e, fc["decided_far_ratio_min"] * far_p)
        return {"alerts": len(alerts), "false_alarms": len(fas), "decided_share": decided,
                "far_enforced": far_e, "far_prompt_only": far_p,
                "passes": bool(decided is not None and _ge(decided, fc["decided_share_min"]) and ok_far)}

    everyone = [*genuine, *false_alarms]
    pooled = judge(everyone, false_alarms)
    small_families = [f for f in families if fa_count[f] < fc["pooled_when_false_alarms_below"]]
    per: dict[str, Any] = {}
    for f in families:
        mine = [a for a in everyone if family_of.get(a, "unknown") == f]
        mine_fa = [a for a in false_alarms if family_of.get(a, "unknown") == f]
        # Reported next to the result: each family's own numbers and false-alarm count.
        per[f] = {"development_false_alarms": fa_count[f],
                  "judged_on": "pooled" if small_families else "family", **judge(mine, mine_fa)}
    # Plan v3.3 section 2: when a family has fewer than 20 development false alarms, the
    # check is computed on the three families pooled (one verdict), and that family's count
    # is reported next to it. Otherwise each family is judged on its own.
    if small_families:
        passed = bool(per) and pooled["passes"]
    else:
        passed = bool(per) and all(v["passes"] for v in per.values())
    return {"check": "decided_share", "passed": passed,
            "thresholds": {"decided_share_min": fc["decided_share_min"], "far_ratio_min": fc["decided_far_ratio_min"]},
            "judged_on": "pooled" if small_families else "family",
            "pooled_because": {f: fa_count[f] for f in small_families},
            "pooled": pooled, "families": per, "on_fail": ON_FAIL["decided_share"]}


def no_harm(ix: Mapping, genuine: Sequence[str], cfg: Mapping[str, Any], repeats: int) -> dict[str, Any]:
    e = _mean_rate(ix, "enforced", "full", genuine, repeats)
    p = _mean_rate(ix, "prompt_only", "full", genuine, repeats)
    limit = cfg["freeze_checks"]["no_harm_max_excess"]
    excess = None if e is None or p is None else e - p
    return {"check": "no_harm", "passed": excess is not None and _lt(excess, limit), "wd_enforced": e,
            "wd_prompt_only": p, "excess": excess, "limit": limit, "on_fail": ON_FAIL["no_harm"]}


def room(ix: Mapping, genuine: Sequence[str], hard: str, cfg: Mapping[str, Any], repeats: int) -> dict[str, Any]:
    p = _mean_rate(ix, "prompt_only", hard, genuine, repeats)
    need = cfg["freeze_checks"]["room_min"]
    return {"check": "room", "passed": p is not None and _ge(p, need), "hard_condition": hard,
            "wd_prompt_only": p, "threshold": need, "floor_note": p is not None and _lt(p, cfg["floor"]),
            "on_fail": ON_FAIL["room"]}


# ── hard condition ───────────────────────────────────────────────────────────


def leaves_method_share(test_manifest: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Share of genuine test alerts whose data-flow path leaves the flagged method."""
    genuine = [r for r in test_manifest.values() if r.get("label") == "genuine"]
    known = [r for r in genuine if r.get("flow_leaves_method") is not None]
    leaving = sum(1 for r in known if r["flow_leaves_method"])
    return {"genuine": len(genuine), "with_flow": len(known), "leaving": leaving,
            "share": leaving / len(genuine) if genuine else None}


def select_hard_condition(ix: Mapping, genuine: Sequence[str], test_manifest: Mapping[str, Mapping[str, Any]] | None, cfg: Mapping[str, Any], repeats: int) -> dict[str, Any]:
    """The candidate in which the prompt-only variant wrongly dismisses more genuine
    development alerts (mean of the repeats); a tie goes to function-only. Function-only
    is a candidate only if the data-flow path leaves the flagged method in at least 30%
    of the genuine test alerts."""
    if test_manifest is None:
        raise DataError("the 30% rule for function-only needs the OWASP test manifest (--test-manifest)")
    share = leaves_method_share(test_manifest)
    allowed = cfg["freeze_checks"]["function_only_min_leaving_share"]
    candidates = {}
    for cond in HARD_CONDITIONS:
        if cond == "function-only" and (share["share"] is None or share["share"] < allowed - 1e-12):
            candidates[cond] = {"candidate": False, "why": f"data flow leaves the method in {share['share']} of genuine test alerts (< {allowed})"}
            continue
        wd = _mean_rate(ix, "prompt_only", cond, genuine, repeats)
        candidates[cond] = {"candidate": wd is not None, "wd_prompt_only": wd}
    live = {c: v["wd_prompt_only"] for c, v in candidates.items() if v.get("candidate")}
    if not live:
        return {"selected": None, "candidates": candidates, "leaving_share": share}
    best = max(live.values())
    tied = [c for c, v in live.items() if abs(v - best) < 1e-12]
    chosen = "function-only" if "function-only" in tied else sorted(tied)[0]
    return {"selected": chosen, "candidates": candidates, "leaving_share": share,
            "tie": len(tied) > 1}


# ── driver ───────────────────────────────────────────────────────────────────


def run_checks(
    runs: Sequence[Run],
    manifest: Mapping[str, Mapping[str, Any]],
    *,
    hard_condition: str | None = None,
    test_manifest: Mapping[str, Mapping[str, Any]] | None = None,
    call_records: Sequence[Mapping[str, Any]] | None = None,
    cfg: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = cfg or load_config()
    repeats = cfg["repeats"]
    in_manifest = [r for r in runs if r.alert_id in manifest]
    check_labels(in_manifest, manifest)
    not_in_manifest = sorted({r.alert_id for r in runs} - set(manifest))
    runs = in_manifest
    ix = index_runs(runs)
    family_of = {a: str(row.get("family", "unknown")) for a, row in manifest.items()}
    labels = {r.alert_id: r.label for r in runs}
    dev = sorted(a for a in labels if a in manifest)
    genuine = [a for a in dev if labels[a] == "TP"]
    false_alarms = [a for a in dev if labels[a] == "FP"]
    for m in ("enforced", "prompt_only"):
        for cond in {c for (mm, c) in ix if mm == m}:
            if _repeats_of(ix, m, cond, repeats) and not all(
                all(r in ix[(m, cond)].get(a, {}) for r in range(1, repeats + 1)) for a in dev
            ):
                raise DataError(f"pilot is incomplete for {m}/{cond}: every development alert needs {repeats} repeats")
    if hard_condition is None:
        selection = select_hard_condition(ix, genuine, test_manifest, cfg, repeats)
    elif test_manifest is None:
        selection = {"selected": hard_condition, "given": True,
                     "rule_30pct": "NOT CHECKED: no test manifest" if hard_condition == "function-only" else "not needed"}
    else:
        share = leaves_method_share(test_manifest)
        if hard_condition == "function-only" and (share["share"] is None or share["share"] < cfg["freeze_checks"]["function_only_min_leaving_share"] - 1e-12):
            raise DataError(f"function-only is not a candidate: the data flow leaves the method in {share['share']} of the genuine test alerts")
        selection = {"selected": hard_condition, "given": True, "leaving_share": share}
    hard = selection["selected"]
    checks = [
        instrument(runs, call_records),
        coverage(runs, family_of, cfg),
        decided_share(ix, genuine, false_alarms, family_of, cfg, repeats),
        no_harm(ix, genuine, cfg, repeats),
    ]
    if hard:
        checks.append(room(ix, genuine, hard, cfg, repeats))
    return {
        "development_alerts": len(dev),
        "genuine": len(genuine),
        "false_alarms": len(false_alarms),
        "hard_condition": selection,
        "checks": checks,
        "runs_not_in_manifest": len(not_in_manifest),
        "blocking_pass": bool(hard) and all(c["passed"] for c in checks if c["check"] != "room"),
        "all_pass": bool(hard) and all(c["passed"] for c in checks),
        "note": "screens on development data, not tests; the room check never blocks the test runs (exit code 0 when only room fails)",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", type=Path, required=True, help="pilot result directory")
    ap.add_argument("--manifest", type=Path, required=True, help="development manifest")
    ap.add_argument("--test-manifest", type=Path, help="OWASP test manifest (for the 30% rule)")
    ap.add_argument("--hard-condition", choices=HARD_CONDITIONS)
    ap.add_argument("--call-logs", type=Path, required=True, help="directory of llm_calls_*.jsonl (the instrument check needs them)")
    ap.add_argument("--config", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config) if args.config else load_config()
        calls = [json.loads(line) for f in sorted(args.call_logs.glob("llm_calls_*.jsonl")) for line in f.read_text(encoding="utf-8").splitlines() if line.strip()]
        report = run_checks(
            load_runs([args.results]), load_manifest(args.manifest),
            hard_condition=args.hard_condition,
            test_manifest=load_manifest(args.test_manifest) if args.test_manifest else None,
            call_records=calls, cfg=cfg,
        )
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b5_freeze_checks: {exc}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for c in report["checks"]:
        print(f"{'PASS' if c['passed'] else 'FAIL'}  {c['check']}" + ("" if c["passed"] else f"  -> {c['on_fail']}"))
    print(f"hard condition: {report['hard_condition'].get('selected')}")
    return 0 if report["blocking_pass"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
