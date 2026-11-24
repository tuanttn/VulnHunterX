"""Analysis script (B5, plan v3.3 section 5.2 and 7; v3.2 section 7 for the OWASP tests).

Reads result files of ``run_benchmark.py`` and gives every item of section 7:

OWASP track  rates per method and condition, noise, the table of dismissal counts,
             H2 and H3 with the sign-flip test and the Hoeffding bound, the guard, the
             abstention check, the equivalence rule, the floor note, the reversed rule,
             the failed-run sensitivity, the single-repeat analyses, the diagnostic of
             the prompt-only runs and the three-way comparison in the hard condition.
Other tracks Wilson intervals per method and source; no p-values. The AI track gives
             the wrong-dismissal rate only. Tracks are analysed one at a time and never
             pooled.

Definitions (plan v3.1 section 2, 3.4). A run is one verification of one alert by one
method in one condition. A dismissal is a False Positive verdict. An unresolved run
(Needs More Data) and a failed run (after its one retry) are NOT dismissals. The
wrong-dismissal rate (WD) is the share of genuine alerts a method dismisses; the
false-alarm removal rate (FAR) the share of false alarms it dismisses. A rate from
three repeats is the mean of the three single rates. H2's per-alert value is the
number of the three prompt-only runs that dismiss the alert minus the same for the
enforced variant (-3..3); a positive sum means the enforced variant dismisses fewer
genuine alerts, the direction of the hypothesis.

Every constant is in ``analysis_config.json`` (frozen). No seed is read from the
environment. A missing run is an error unless ``allow_incomplete`` is set, and then
every excluded alert is listed.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp import b5_stats as st
from scripts.exp.b5_data import (
    PRED_FAILED,
    PRED_KEEP,
    PRED_UNRESOLVED,
    DataError,
    Run,
    check_labels,
    load_manifest,
    load_runs,
    load_sample,
)

CONFIG_PATH = Path(__file__).with_name("analysis_config.json")
HARD_CONDITIONS = ("function-only", "misleading-comment")

Index = dict[tuple[str, str], dict[str, dict[int, Run]]]


def load_config(path: Path | None = None) -> dict[str, Any]:
    return json.loads((path or CONFIG_PATH).read_text(encoding="utf-8"))


# ── indexing ─────────────────────────────────────────────────────────────────


def index_runs(runs: Sequence[Run]) -> Index:
    ix: Index = defaultdict(lambda: defaultdict(dict))
    for run in runs:
        ix[(run.method, run.condition)][run.alert_id][run.repeat] = run
    return {k: dict(v) for k, v in ix.items()}


def _complete(ix: Index, method: str, cond: str, alert: str, repeats: int) -> bool:
    cell = ix.get((method, cond), {}).get(alert)
    return cell is not None and all(r in cell for r in range(1, repeats + 1))


def _repeats_of(ix: Index, method: str, cond: str, default: int) -> int:
    cell = ix.get((method, cond))
    if not cell:
        return 0
    return max(default, 1) if method in ("enforced", "prompt_only") else max(
        (max(r) for r in cell.values()), default=1
    )


def _count(ix: Index, method: str, cond: str, alert: str, repeats: int, *, failed_as_dismissal: bool = False) -> int:
    cell = ix[(method, cond)][alert]
    return sum(
        1
        for r in range(1, repeats + 1)
        if cell[r].dismissed or (failed_as_dismissal and cell[r].predicted == PRED_FAILED)
    )


def _one(ix: Index, method: str, cond: str, alert: str, r: int) -> int:
    return int(ix[(method, cond)][alert][r].dismissed)


# ── per cell summary ─────────────────────────────────────────────────────────


def _rate_block(k_by_repeat: Sequence[int], n: int) -> dict[str, Any]:
    rates = [k / n if n else float("nan") for k in k_by_repeat]
    mean = sum(rates) / len(rates)
    low, high = st.wilson_interval(mean * n, n)
    return {
        "n": n,
        "per_repeat": rates,
        "per_repeat_ci": [st.wilson_interval(k, n) for k in k_by_repeat],
        "mean": mean,
        "ci_low": low,
        "ci_high": high,
    }


def cell_summary(
    ix: Index, method: str, cond: str, genuine: Sequence[str], false_alarms: Sequence[str], repeats: int
) -> dict[str, Any]:
    reps = range(1, repeats + 1)
    cell = ix[(method, cond)]
    all_alerts = [*genuine, *false_alarms]
    wd_k = [sum(cell[a][r].dismissed for a in genuine) for r in reps]
    far_k = [sum(cell[a][r].dismissed for a in false_alarms) for r in reps] if false_alarms else []
    runs = [cell[a][r] for a in all_alerts for r in reps]
    total = len(runs)
    kept = sum(1 for x in runs if x.predicted == PRED_KEEP)
    unresolved = sum(1 for x in runs if x.predicted == PRED_UNRESOLVED)
    failed = sum(1 for x in runs if x.predicted == PRED_FAILED)
    dismissed = sum(1 for x in runs if x.dismissed)
    g_runs = [cell[a][r] for a in genuine for r in reps]
    g_decided = sum(1 for x in g_runs if x.predicted in (PRED_KEEP, "FP"))
    g_dismissed = sum(1 for x in g_runs if x.dismissed)
    f_removed = sum(1 for a in false_alarms for r in reps if cell[a][r].dismissed)
    return {
        "method": method,
        "condition": cond,
        "repeats": repeats,
        "n_genuine": len(genuine),
        "n_false_alarm": len(false_alarms),
        "wrong_dismissal": _rate_block(wd_k, len(genuine)) if genuine else None,
        "false_alarm_removal": _rate_block(far_k, len(false_alarms)) if false_alarms else None,
        "runs": total,
        "kept": kept,
        "dismissed": dismissed,
        "unresolved": unresolved,
        "unresolved_share": unresolved / total if total else None,
        "failed_runs": failed,
        "decided_share": (kept + dismissed) / total if total else None,
        "left_for_review": (kept + unresolved) / total if total else None,
        "left_for_review_incl_failed": (kept + unresolved + failed) / total if total else None,
        "wd_among_decided": g_dismissed / g_decided if g_decided else None,
        "wrong_dismissals_per_100_removed": 100.0 * g_dismissed / f_removed if f_removed else None,
        "cost_usd_per_run": sum(x.cost_usd for x in runs) / total if total else None,
        "seconds_per_run": sum(x.seconds for x in runs) / total if total else None,
    }


def noise(ix: Index, method: str, cond: str, genuine: Sequence[str], everyone: Sequence[str], repeats: int) -> dict[str, Any]:
    """Share of genuine alerts whose dismissed status differs between two repeats (the
    largest of the pairs), and the number of alerts (of any label) whose verdict changes
    between repeats at all."""
    cell = ix[(method, cond)]
    pairs = {}
    for r1 in range(1, repeats + 1):
        for r2 in range(r1 + 1, repeats + 1):
            diff = sum(cell[a][r1].dismissed != cell[a][r2].dismissed for a in genuine)
            pairs[f"r{r1}-r{r2}"] = diff / len(genuine) if genuine else None
    verdict_changes = sum(
        len({cell[a][r].predicted for r in range(1, repeats + 1)}) > 1 for a in everyone
    )
    values = [v for v in pairs.values() if v is not None]
    return {
        "pairs": pairs,
        "noise": max(values) if values else None,
        "alerts_with_verdict_change": verdict_changes,
    }


# ── tests ────────────────────────────────────────────────────────────────────


def _test_block(diffs: Sequence[int], hoeffding: float, alpha: float) -> dict[str, Any]:
    t = sum(diffs)
    p = st.signflip_p(st.signflip_counts(diffs), t)
    return {
        "n_alerts": len(diffs),
        "sum": t,
        "p_signflip": p,
        "p_hoeffding_bound": hoeffding,
        "significant": p < alpha,
        "hoeffding_significant": hoeffding < alpha,
        "decisions_differ": (p < alpha) != (hoeffding < alpha),
    }


def h2(ix: Index, cond: str, genuine: Sequence[str], repeats: int, cfg: Mapping[str, Any], *, failed_as_dismissal: bool = False) -> dict[str, Any]:
    d = [
        _count(ix, "prompt_only", cond, a, repeats)
        - _count(ix, "enforced", cond, a, repeats, failed_as_dismissal=failed_as_dismissal)
        for a in genuine
    ]
    # failed_as_dismissal applies to the enforced variant only (the sensitivity of the plan)
    t = sum(d)
    block = _test_block(d, st.hoeffding_h2(t, len(d), repeats), cfg["alpha"])
    block["mean_difference"] = t / (repeats * len(d)) if d else None
    block["supported"] = block["significant"] and t > 0
    block["reversed"] = block["significant"] and t < 0
    block["direction"] = "enforced fewer wrong dismissals" if t > 0 else ("prompt-only fewer" if t < 0 else "none")
    block["hoeffding_min_difference"] = st.hoeffding_min_diff(len(d), cfg["alpha"], repeats, "h2") if d else None
    return block


def h3(ix: Index, hard: str, genuine: Sequence[str], repeats: int, cfg: Mapping[str, Any]) -> dict[str, Any]:
    def dd(cond: str, a: str) -> int:
        return _count(ix, "prompt_only", cond, a, repeats) - _count(ix, "enforced", cond, a, repeats)

    diffs = [dd(hard, a) - dd("full", a) for a in genuine]
    t = sum(diffs)
    block = _test_block(diffs, st.hoeffding_h3(t, len(diffs), repeats), cfg["alpha"])
    block["supported"] = block["significant"] and t > 0
    block["reversed"] = block["significant"] and t < 0
    block["hoeffding_min_difference"] = st.hoeffding_min_diff(len(diffs), cfg["alpha"], repeats, "h3") if diffs else None
    return block


def guard(ix: Index, false_alarms: Sequence[str], repeats: int, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """FAR(enforced) - FAR(prompt-only) at full context, per false alarm; the lower
    limit must stay above -guard_margin."""
    values = [
        (_count(ix, "enforced", "full", a, repeats) - _count(ix, "prompt_only", "full", a, repeats)) / repeats
        for a in false_alarms
    ]
    mean, low, high = st.normal_interval(values, cfg["z95"])
    return {"n_false_alarms": len(values), "mean": mean, "ci_low": low, "ci_high": high,
            "margin": -cfg["guard_margin"], "passes": low > -cfg["guard_margin"]}


def equivalence(ix: Index, hard: str, genuine: Sequence[str], repeats: int, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """WD(prompt-only) - WD(enforced) per genuine alert in the hard condition; equivalent
    only if the 95% interval lies strictly within +-margin."""
    values = [
        (_count(ix, "prompt_only", hard, a, repeats) - _count(ix, "enforced", hard, a, repeats)) / repeats
        for a in genuine
    ]
    mean, low, high = st.normal_interval(values, cfg["z95"])
    m = cfg["equivalence_margin"]
    return {"mean": mean, "ci_low": low, "ci_high": high, "margin": m,
            "outcome": "equivalent" if (low > -m and high < m) else "inconclusive"}


def single_repeats(ix: Index, hard: str, genuine: Sequence[str], repeats: int, cfg: Mapping[str, Any], main: Mapping[str, Any], has_full: bool) -> list[dict[str, Any]]:
    out = []
    main_label = "supported" if main["supported"] else ("reversed" if main["reversed"] else "none")
    for r in range(1, repeats + 1):
        po = [_one(ix, "prompt_only", hard, a, r) for a in genuine]
        en = [_one(ix, "enforced", hard, a, r) for a in genuine]
        b = sum(1 for p, e in zip(po, en, strict=True) if p and not e)
        c = sum(1 for p, e in zip(po, en, strict=True) if e and not p)
        p_val = st.mcnemar_p(b, c)
        diff, low, high = st.adjusted_wald(b, c, len(genuine))
        label = "supported" if (p_val < cfg["alpha"] and b > c) else ("reversed" if (p_val < cfg["alpha"] and b < c) else "none")
        row: dict[str, Any] = {"repeat": r, "b": b, "c": c, "p_mcnemar_exact": p_val,
                               "difference": diff, "ci_low": low, "ci_high": high,
                               "decision": label, "same_decision_as_main": label == main_label}
        if has_full:
            d3 = [
                (_one(ix, "prompt_only", hard, a, r) - _one(ix, "enforced", hard, a, r))
                - (_one(ix, "prompt_only", "full", a, r) - _one(ix, "enforced", "full", a, r))
                for a in genuine
            ]
            row["h3_sum"] = sum(d3)
            row["h3_p_signflip"] = st.signflip_p(st.signflip_counts(d3), sum(d3))
        out.append(row)
    return out


def dismissal_table(ix: Index, cond: str, genuine: Sequence[str], repeats: int) -> dict[str, Any]:
    size = repeats + 1
    table = [[0] * size for _ in range(size)]
    for a in genuine:
        table[_count(ix, "enforced", cond, a, repeats)][_count(ix, "prompt_only", cond, a, repeats)] += 1
    n = len(genuine)
    return {
        "rows": f"enforced dismissals 0..{repeats}",
        "columns": f"prompt-only dismissals 0..{repeats}",
        "counts": table,
        "unanimous_prompt_only_only": table[0][repeats] / n if n else None,
        "unanimous_enforced_only": table[repeats][0] / n if n else None,
    }


def diagnostic(ix: Index, cond: str, alerts: Sequence[str], repeats: int) -> dict[str, Any]:
    """What the policy table would decide from the facts the prompt-only model claimed,
    with and without the evidence check, next to the verdict it stated."""
    runs = [ix[("prompt_only", cond)][a][r] for a in alerts for r in range(1, repeats + 1)]
    with_record = [x for x in runs if x.record]
    model_vs_table = sum(
        1 for x in with_record
        if x.record.get("model_verdict") and x.record.get("diagnostic_without_admissibility")  # type: ignore[union-attr]
        and _short(x.record["model_verdict"]) != _short(x.record["diagnostic_without_admissibility"])  # type: ignore[index]
    )
    check_differs = sum(
        1 for x in with_record
        if x.record.get("diagnostic_with_admissibility") != x.record.get("diagnostic_without_admissibility")  # type: ignore[union-attr]
    )
    refused = sum(1 for x in with_record if x.record.get("rejected_citations"))  # type: ignore[union-attr]
    return {"condition": cond, "prompt_only_runs": len(runs), "with_record": len(with_record),
            "model_verdict_differs_from_table": model_vs_table,
            "evidence_check_would_change_the_table_verdict": check_differs,
            "runs_with_a_refused_citation": refused,
            "note": "no decision rule; not decomposed into causes"}


def _short(verdict: str) -> str:
    return {"True Positive": "TP", "False Positive": "FP", "Needs More Data": "NMD"}.get(verdict, verdict)


def three_way(ix: Index, hard: str, genuine: Sequence[str], false_alarms: Sequence[str], repeats: int, cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Enforced, prompt-only and no-requirements in the hard condition (descriptive)."""
    everyone = [*genuine, *false_alarms]
    methods = [
        m
        for m in ("enforced", "prompt_only", "no_requirements")
        if (m, hard) in ix
        and all(_complete(ix, m, hard, a, _repeats_of(ix, m, hard, repeats)) for a in everyone)
    ]

    def share(m: str, a: str) -> float:
        reps = _repeats_of(ix, m, hard, repeats)
        return _count(ix, m, hard, a, reps) / reps

    rates = {}
    for m in methods:
        reps = _repeats_of(ix, m, hard, repeats)
        rates[m] = cell_summary(ix, m, hard, genuine, false_alarms, reps)
    pairs = {}
    for i, m1 in enumerate(methods):
        for m2 in methods[i + 1:]:
            row = {}
            for name, alerts in (("wrong_dismissal", genuine), ("false_alarm_removal", false_alarms)):
                mean, low, high = st.normal_interval([share(m1, a) - share(m2, a) for a in alerts], cfg["z95"])
                row[name] = {"mean": mean, "ci_low": low, "ci_high": high}
            pairs[f"{m1}-{m2}"] = row
    return {"condition": hard, "methods": rates, "differences_first_minus_second": pairs,
            "note": "descriptive, with intervals; separates giving the requirements from enforcing them"}


# ── OWASP track ──────────────────────────────────────────────────────────────


def select_alerts(
    runs: Sequence[Run],
    manifest: Mapping[str, Mapping[str, Any]] | None,
    sample: Sequence[str] | None,
) -> tuple[list[str], list[str]]:
    """Sorted ``(genuine, false_alarms)`` ids of the analysed alerts."""
    labels = {r.alert_id: r.label for r in runs}
    ids = set(labels)
    if manifest is not None:
        ids &= set(manifest)
    if sample is not None:
        unknown = set(sample) - set(labels)
        if unknown:
            raise DataError(f"{len(unknown)} sample alerts have no run (first: {sorted(unknown)[:3]})")
        ids &= set(sample)
    return (sorted(a for a in ids if labels[a] == "TP"), sorted(a for a in ids if labels[a] == "FP"))


def analyze_owasp(
    runs: Sequence[Run],
    *,
    hard_condition: str,
    cfg: Mapping[str, Any] | None = None,
    manifest: Mapping[str, Mapping[str, Any]] | None = None,
    sample: Sequence[str] | None = None,
    allow_incomplete: bool = False,
) -> dict[str, Any]:
    cfg = cfg or load_config()
    if hard_condition not in HARD_CONDITIONS:
        raise DataError(f"hard condition {hard_condition!r} is not one of {HARD_CONDITIONS}")
    repeats = cfg["repeats"]
    if manifest is not None:
        check_labels(runs, manifest)
    genuine, false_alarms = select_alerts(runs, manifest, sample)
    ix = index_runs(runs)

    needed = [(m, c) for m in ("enforced", "prompt_only") for c in ("full", hard_condition) if (m, c) in ix]
    excluded: dict[str, list[str]] = {}
    keep = set(genuine) | set(false_alarms)
    for m, c in needed:
        missing = sorted(a for a in keep if not _complete(ix, m, c, a, repeats))
        if missing:
            excluded[f"{m}/{c}"] = missing
    if excluded and not allow_incomplete:
        detail = "; ".join(f"{k}: {len(v)} alerts (first {v[:3]})" for k, v in excluded.items())
        raise DataError(f"incomplete runs (every alert needs {repeats} repeats): {detail}")
    lacking = set().union(*excluded.values()) if excluded else set()
    genuine = [a for a in genuine if a not in lacking]
    false_alarms = [a for a in false_alarms if a not in lacking]

    report: dict[str, Any] = {
        "track": "owasp",
        "hard_condition": hard_condition,
        "repeats": repeats,
        "n_genuine": len(genuine),
        "n_false_alarm": len(false_alarms),
        "excluded_alerts": {k: v for k, v in excluded.items()},
        "excluded_alert_count": len(lacking),
        "alpha": cfg["alpha"],
    }
    have = lambda m, c: (m, c) in ix  # noqa: E731
    both_hard = have("enforced", hard_condition) and have("prompt_only", hard_condition)
    both_full = have("enforced", "full") and have("prompt_only", "full")

    # rates per method and condition
    table = []
    for (m, c) in sorted(ix):
        reps = _repeats_of(ix, m, c, repeats)
        if not all(_complete(ix, m, c, a, reps) for a in [*genuine, *false_alarms]):
            report.setdefault("cells_skipped_incomplete", []).append(f"{m}/{c}")
            continue
        table.append(cell_summary(ix, m, c, genuine, false_alarms, reps))
    report["cells"] = table
    report["noise"] = {
        f"{m}/{c}": noise(ix, m, c, genuine, [*genuine, *false_alarms], repeats)
        for (m, c) in sorted(ix)
        if m in ("enforced", "prompt_only") and _complete(ix, m, c, (genuine or false_alarms)[0], repeats)
    }
    report["repeats_vary"] = any(v["alerts_with_verdict_change"] > 0 for v in report["noise"].values())
    report["repeats_vary_note"] = (
        "" if report["repeats_vary"]
        else "no alert changes verdict between repeats: the tests rest on one run"
    )
    report["dismissal_tables"] = {
        c: dismissal_table(ix, c, genuine, repeats)
        for c in ("full", hard_condition)
        if have("enforced", c) and have("prompt_only", c)
    }

    if both_hard and len(genuine) >= 2:
        main = h2(ix, hard_condition, genuine, repeats, cfg)
        report["h2"] = main
        report["failed_run_sensitivity"] = {
            "rule": "every failed enforced run on a genuine alert counted as a dismissal",
            "h2": (alt := h2(ix, hard_condition, genuine, repeats, cfg, failed_as_dismissal=True)),
            "decision_changes": (main["supported"], main["reversed"]) != (alt["supported"], alt["reversed"]),
        }
        report["floor_note"] = _floor(ix, hard_condition, genuine, repeats, cfg)
        report["equivalence"] = equivalence(ix, hard_condition, genuine, repeats, cfg)
        report["equivalence"]["applicable"] = not (main["supported"] or main["reversed"])
        report["reversed_rule"] = {
            "reversed": main["reversed"],
            "statement": "enforcement harms in this condition; C2 is not claimed" if main["reversed"] else "",
        }
        report["single_repeat"] = single_repeats(ix, hard_condition, genuine, repeats, cfg, main, both_full)
        report["diagnostic"] = diagnostic(ix, hard_condition, [*genuine, *false_alarms], repeats)
        if false_alarms:
            profiles_g = [_profile(ix, hard_condition, a, repeats, cfg) for a in genuine]
            profiles_f = [_profile(ix, hard_condition, a, repeats, cfg) for a in false_alarms]
            report["abstention"] = st.abstention_check(
                profiles_g, profiles_f, repeats=repeats, levels=cfg["confidence_levels"],
                resamples=cfg["bootstrap_resamples"], seed=cfg["bootstrap_seed"], alpha=cfg["alpha"],
            )
        report["three_way"] = three_way(ix, hard_condition, genuine, false_alarms, repeats, cfg) if false_alarms else None
    if both_full and len(false_alarms) >= 2:
        report["guard"] = guard(ix, false_alarms, repeats, cfg)
        report["guard"]["applicable"] = bool(report.get("h2", {}).get("supported"))
    if both_hard and both_full and len(genuine) >= 2:
        report["h3"] = h3(ix, hard_condition, genuine, repeats, cfg)

    abst = report.get("abstention")
    h2b = report.get("h2")
    if h2b is not None:
        report["interpretation"] = {
            "h2_supported": h2b["supported"],
            "abstention_passes": bool(abst and abst["passes"]),
            "guard_passes": (report["guard"]["passes"] if "guard" in report and h2b["supported"] else None),
            "h3_interpretable": bool(h2b["supported"] and abst and abst["passes"]),
            "claim_with_trade_off": bool(
                h2b["supported"] and "guard" in report and not report["guard"]["passes"]
            ),
            "tests_rest_on_one_run": not report["repeats_vary"],
        }
        if "h3" in report:
            report["h3"]["interpretable"] = report["interpretation"]["h3_interpretable"]
    return report


def _profile(ix: Index, cond: str, alert: str, repeats: int, cfg: Mapping[str, Any]) -> st.Profile:
    po = [(ix[("prompt_only", cond)][alert][r].dismissed, ix[("prompt_only", cond)][alert][r].confidence_level) for r in range(1, repeats + 1)]
    return st.alert_profile(_count(ix, "enforced", cond, alert, repeats), po, cfg["confidence_levels"])


def _floor(ix: Index, cond: str, genuine: Sequence[str], repeats: int, cfg: Mapping[str, Any]) -> dict[str, Any]:
    wd = sum(_count(ix, "prompt_only", cond, a, repeats) for a in genuine) / (repeats * len(genuine))
    return {"prompt_only_wd": wd, "floor": cfg["floor"], "applies": wd < cfg["floor"] - 1e-12,
            "text": "the condition left no room for a 5-point gain" if wd < cfg["floor"] - 1e-12 else ""}


# ── other tracks ─────────────────────────────────────────────────────────────


def analyze_secondary(
    runs: Sequence[Run],
    *,
    track: str,
    manifest: Mapping[str, Mapping[str, Any]],
    cfg: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Real-application and AI tracks: rates with Wilson intervals, split by source,
    no p-values. The AI track reports the wrong-dismissal rate (and the unresolved share)
    only."""
    cfg = cfg or load_config()
    if track not in ("realapp", "ai"):
        raise DataError(f"track {track!r} is not realapp or ai")
    check_labels(runs, manifest)
    ix = index_runs(runs)
    by_source: dict[str, list[str]] = defaultdict(list)
    for a in sorted({r.alert_id for r in runs}):
        by_source[str(manifest[a].get("source", "") or "unknown")].append(a)
    out: dict[str, Any] = {"track": track, "pooled": False, "cells": [], "alerts_by_source": {k: len(v) for k, v in by_source.items()}}
    for (m, c) in sorted(ix):
        cell = ix[(m, c)]
        reps = _repeats_of(ix, m, c, cfg["repeats"])
        for source, alerts in sorted(by_source.items()):
            present = [a for a in alerts if a in cell]
            incomplete = [a for a in present if not all(r in cell[a] for r in range(1, reps + 1))]
            if incomplete:
                raise DataError(f"{track}/{m}/{c}/{source}: {len(incomplete)} alerts lack a repeat (first {incomplete[:3]})")
            if not present:
                continue
            genuine = [a for a in present if cell[a][1].label == "TP"]
            false_alarms = [a for a in present if cell[a][1].label == "FP"]
            summary = cell_summary(ix, m, c, genuine, false_alarms, reps)
            summary["source"] = source
            if track == "ai":
                for key in ("false_alarm_removal", "wrong_dismissals_per_100_removed"):
                    summary[key] = None
            out["cells"].append(summary)
    return out


# ── report text ──────────────────────────────────────────────────────────────


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def render_markdown(report: Mapping[str, Any]) -> str:
    lines = [f"# Analysis: track {report.get('track', '?')}", ""]
    if report.get("excluded_alert_count"):
        lines.append(f"Excluded alerts (incomplete runs): {report['excluded_alert_count']} — listed in the JSON report.\n")
    lines += ["| method | condition | WD (mean, 95% CI) | FAR | unresolved | failed runs |", "| --- | --- | --- | --- | --- | --- |"]
    for c in report.get("cells", []):
        wd, far = c["wrong_dismissal"], c["false_alarm_removal"]
        w = f"{_pct(wd['mean'])} ({_pct(wd['ci_low'])}–{_pct(wd['ci_high'])})" if wd else "n/a"
        f = f"{_pct(far['mean'])} ({_pct(far['ci_low'])}–{_pct(far['ci_high'])})" if far else "n/a"
        lines.append(f"| {c['method']}{'/' + c['source'] if 'source' in c else ''} | {c['condition']} | {w} | {f} | {_pct(c['unresolved_share'])} | {c['failed_runs']} |")
    for key in ("h2", "h3"):
        b = report.get(key)
        if b:
            lines += ["", f"**{key.upper()}**: sum {b['sum']}, sign-flip p = {b['p_signflip']:.4g}, Hoeffding bound {b['p_hoeffding_bound']:.4g}, "
                      f"supported={b['supported']}, reversed={b['reversed']}" + (f", interpretable={b['interpretable']}" if "interpretable" in b else "")]
    for key in ("guard", "equivalence"):
        b = report.get(key)
        if b:
            lines.append(f"**{key}**: mean {b['mean']:+.4f} ({b['ci_low']:+.4f} .. {b['ci_high']:+.4f})" + (f", passes={b['passes']}" if "passes" in b else f", {b['outcome']}"))
    a = report.get("abstention")
    if a:
        lines.append(f"**abstention**: statistic {a['statistic']:+.4f} ({a['ci_low']:+.4f} .. {a['ci_high']:+.4f}), passes={a['passes']}, redraws={a['redraws']}")
    if report.get("floor_note", {}).get("applies"):
        lines.append("**floor note**: " + report["floor_note"]["text"])
    if report.get("repeats_vary_note"):
        lines.append("**repeats**: " + report["repeats_vary_note"])
    return "\n".join(lines) + "\n"


# ── CLI ──────────────────────────────────────────────────────────────────────


def _kv(items: Sequence[str]) -> dict[str, Path]:
    out = {}
    for item in items:
        name, _, value = item.partition("=")
        if not value:
            raise SystemExit(f"expected NAME=PATH, got {item!r}")
        out[name] = Path(value)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", action="append", default=[], metavar="TRACK=DIR", help="owasp | realapp | ai")
    ap.add_argument("--manifest", action="append", default=[], metavar="TRACK=FILE")
    ap.add_argument("--sample", type=Path, help="OWASP sample list (alert ids)")
    ap.add_argument("--hard-condition", choices=HARD_CONDITIONS)
    ap.add_argument("--config", type=Path, default=CONFIG_PATH)
    ap.add_argument("--out", type=Path, required=True, help="JSON report")
    ap.add_argument("--markdown", type=Path)
    ap.add_argument("--allow-incomplete", action="store_true")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
        results, manifests = _kv(args.results), _kv(args.manifest)
        report: dict[str, Any] = {"config": cfg, "tracks": {}}
        text = ""
        for track, path in results.items():
            runs = load_runs([path])
            manifest = load_manifest(manifests[track]) if track in manifests else None
            if track == "owasp":
                if not args.hard_condition:
                    raise DataError("--hard-condition is required for the owasp track")
                sample = load_sample(args.sample) if args.sample else None
                rep = analyze_owasp(runs, hard_condition=args.hard_condition, cfg=cfg, manifest=manifest, sample=sample, allow_incomplete=args.allow_incomplete)
            elif track in ("realapp", "ai"):
                if manifest is None:
                    raise DataError(f"--manifest {track}=FILE is required")
                rep = analyze_secondary(runs, track=track, manifest=manifest, cfg=cfg)
            else:
                raise DataError(f"unknown track {track!r}")
            report["tracks"][track] = rep
            text += render_markdown(rep) + "\n"
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b5_analysis: {exc}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
