# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B5: the analysis script on small hand-worked inputs and on mock result files."""

from __future__ import annotations

import json
import math

import pytest

from scripts.exp import b5_analysis as an
from scripts.exp import b5_mock_results as mock
from scripts.exp import b5_stats as st
from scripts.exp.b5_data import DataError, Run, load_manifest, load_runs, method_of

HARD = "function-only"
CFG = an.load_config()
P = {"D": "FP", "K": "TP", "U": "NMD", "F": "ERROR"}  # D dismissed, K kept, U unresolved, F failed


def _runs(spec, *, cond, method, label_of):
    out = []
    for alert, preds in spec.items():
        for r, p in enumerate(preds, 1):
            conf = 1
            if isinstance(p, tuple):
                p, conf = p
            out.append(Run(alert, label_of[alert], method, cond, r, P.get(p, p), confidence_level=conf, run_id=f"{method}{cond}{alert}{r}"))
    return out


def build(genuine, false_alarms=None, *, full=None):
    """genuine / false_alarms: {alert: {"enforced": "DKK", "prompt_only": "DDD"}} in the hard
    condition; ``full`` the same for the full condition."""
    label_of = {a: "TP" for a in genuine} | {a: "FP" for a in (false_alarms or {})}
    runs = []
    for cond, groups in ((HARD, [genuine, false_alarms or {}]), ("full", [(full or {}).get("genuine", {}), (full or {}).get("false", {})])):
        for group in groups:
            for method in ("enforced", "prompt_only"):
                spec = {a: list(v[method]) for a, v in group.items() if method in v}
                runs += _runs(spec, cond=cond, method=method, label_of=label_of)
    return runs


G = {  # per-alert dismissal counts hard: enforced [0,0,0,1], prompt-only [3,2,0,0]
    "g1": {"enforced": "KKK", "prompt_only": "DDD"},
    "g2": {"enforced": "KKK", "prompt_only": "DDK"},
    "g3": {"enforced": "KKK", "prompt_only": "KKK"},
    "g4": {"enforced": "DKK", "prompt_only": "KKK"},
}


# ── H2, H3 ───────────────────────────────────────────────────────────────────


def test_h2_by_hand():
    """d = prompt-only minus enforced dismissals = [3, 2, 0, -1]; T = 4; patterns of
    +-3 +-2 +-1 give |S| >= 4 in 4 of 8: p = 0.5. Hoeffding bound 2 exp(-16 / 12)."""
    ix = an.index_runs(build(G))
    out = an.h2(ix, HARD, sorted(G), 3, CFG)
    assert out["sum"] == 4 and out["n_alerts"] == 4
    assert out["p_signflip"] == pytest.approx(0.5)
    assert out["p_hoeffding_bound"] == pytest.approx(min(1, 2 * math.exp(-16 / 12)))
    assert out["mean_difference"] == pytest.approx(4 / 12)
    assert out["significant"] is False and out["supported"] is False and out["reversed"] is False


def test_h2_supported_and_reversed_follow_the_direction():
    big = {f"g{i}": {"enforced": "KKK", "prompt_only": "DDD"} for i in range(12)}  # d = +3 each
    ix = an.index_runs(build(big))
    out = an.h2(ix, HARD, sorted(big), 3, CFG)
    assert out["sum"] == 36 and out["significant"] and out["supported"] and not out["reversed"]
    flipped = {f"g{i}": {"enforced": "DDD", "prompt_only": "KKK"} for i in range(12)}
    out = an.h2(an.index_runs(build(flipped)), HARD, sorted(flipped), 3, CFG)
    assert out["sum"] == -36 and out["reversed"] and not out["supported"]
    assert out["direction"] == "prompt-only fewer"


def test_unresolved_and_failed_runs_are_not_dismissals():
    spec = {"g1": {"enforced": "UFK", "prompt_only": "UUF"}, "g2": {"enforced": "DKK", "prompt_only": "KKK"}}
    ix = an.index_runs(build(spec))
    assert an._count(ix, "enforced", HARD, "g1", 3) == 0
    assert an._count(ix, "prompt_only", HARD, "g1", 3) == 0
    assert an._count(ix, "enforced", HARD, "g1", 3, failed_as_dismissal=True) == 1  # the failed run only


def test_failed_run_sensitivity_can_change_the_decision():
    genuine = {f"g{i}": {"enforced": "KKF", "prompt_only": "DKK"} for i in range(8)}
    rep = an.analyze_owasp(build(genuine, {"f0": {"enforced": "DDD", "prompt_only": "DDD"}, "f1": {"enforced": "DDK", "prompt_only": "DDD"}}),
                           hard_condition=HARD, cfg=CFG, partial=True)
    # primary: prompt-only dismisses 1 of 3 per alert, enforced 0: T = 8 -> p = 2 / 2^8 -> supported
    assert rep["h2"]["sum"] == 8 and rep["h2"]["supported"] is True
    sens = rep["failed_run_sensitivity"]
    # failed enforced runs count as dismissals: the difference vanishes
    assert sens["h2"]["sum"] == 0 and sens["h2"]["supported"] is False
    assert sens["decision_changes"] is True


def test_h3_by_hand():
    """Full context: enforced 0, prompt-only [1,0,0,0]; D = d_hard - d_full = [2, 2, 0, -1]: T = 3, p = 0.5."""
    fa = {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "KKD", "prompt_only": "KKK"}}
    full_g = {a: {"enforced": "KKK", "prompt_only": "DKK" if a == "g1" else "KKK"} for a in G}
    rep = an.analyze_owasp(build(G, fa, full={"genuine": full_g, "false": fa}), hard_condition=HARD, cfg=CFG)
    assert rep["h3"]["performed"] is False and "fixed sequence" in rep["h3"]["reason"]
    raw = rep["h3"]["not_confirmatory"]
    assert raw["sum"] == 3 and raw["p_signflip"] == pytest.approx(0.5)
    assert raw["p_hoeffding_bound"] == pytest.approx(min(1, 2 * math.exp(-9 / (6 * 4))))
    assert "supported" not in rep["h3"]  # nothing to quote


# ── guard, equivalence, floor ────────────────────────────────────────────────


def test_guard_by_hand_and_applicability():
    # four false alarms at full context: enforced counts [3,3,0,0], prompt-only [3,0,0,0] -> values 0, 1, 0, 0
    fa = {
        "f0": {"enforced": "DDD", "prompt_only": "DDD"},
        "f1": {"enforced": "DDD", "prompt_only": "KKK"},
        "f2": {"enforced": "KKK", "prompt_only": "KKK"},
        "f3": {"enforced": "KKK", "prompt_only": "KKK"},
    }
    runs = build(G, fa, full={"genuine": G, "false": fa})
    rep = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG)
    assert rep["guard"]["not_confirmatory"] is None  # fewer than 10 alerts: not evaluable
    g = an.guard(an.index_runs(runs), sorted(fa), 3, CFG)
    assert g["n_false_alarms"] == 4 and g["mean"] == pytest.approx(0.25)
    assert g["ci_low"] == pytest.approx(0.25 - 1.959964 * 0.25, abs=1e-5)
    # enforced removes more false alarms on average, but four alerts leave a wide interval:
    # its lower limit (-0.24) is not above -0.10, so the guard does not pass
    assert g["passes"] is False
    assert rep["guard"]["performed"] is False  # computed only if H2 is supported


def test_equivalence_by_hand_is_used_only_when_h2_is_neither_supported_nor_reversed():
    eq = an.equivalence(an.index_runs(build(G)), HARD, sorted(G), 3, CFG)
    values = [3 / 3, 2 / 3, 0, -1 / 3]
    mean, low, high = st.normal_interval(values)
    assert (eq["mean"], eq["ci_low"], eq["ci_high"]) == pytest.approx((mean, low, high))
    assert eq["outcome"] == "inconclusive"
    same = {f"g{i}": {"enforced": "KDK", "prompt_only": "KDK"} for i in range(40)}
    rep = an.analyze_owasp(build(same, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}}), hard_condition=HARD, cfg=CFG, partial=True)
    assert rep["equivalence"]["performed"] is True
    assert rep["equivalence"]["outcome"] == "equivalent"  # identical rates: interval {0}, inside +-3 points


def test_floor_note_applies_below_five_percent():
    low = {f"g{i}": {"enforced": "KKK", "prompt_only": "KKK"} for i in range(30)} | {"g30": {"enforced": "KKK", "prompt_only": "DKK"}}
    rep = an.analyze_owasp(build(low, {"f0": {"enforced": "KKK", "prompt_only": "KKK"}, "f1": {"enforced": "KKK", "prompt_only": "KKK"}}), hard_condition=HARD, cfg=CFG, partial=True)
    assert rep["floor_note"]["prompt_only_wd"] == pytest.approx(1 / 93)
    assert rep["floor_note"]["applies"] is True
    assert "no room" in rep["floor_note"]["text"]


# ── single repeats, dismissal table, noise ───────────────────────────────────


def test_single_repeat_analysis_is_the_exact_mcnemar_test():
    genuine = {f"g{i}": {"enforced": "KKK", "prompt_only": "DKK" if i < 30 else "KKK"} for i in range(35)}
    rep = an.analyze_owasp(build(genuine, {"f0": {"enforced": "KKK", "prompt_only": "KKK"}, "f1": {"enforced": "KKK", "prompt_only": "KKK"}}), hard_condition=HARD, cfg=CFG, partial=True)
    first = rep["single_repeat"][0]
    assert (first["b"], first["c"]) == (30, 0)
    assert first["p_mcnemar_exact"] == pytest.approx(st.mcnemar_p(30, 0))
    assert first["p_mcnemar_exact"] == pytest.approx(st.signflip_p({1: 30}, 30))
    assert rep["single_repeat"][1]["b"] == 0 and rep["single_repeat"][1]["decision"] == "none"
    assert first["decision"] == "supported" and first["same_decision_as_main"] == rep["h2"]["supported"]


def test_dismissal_table_and_unanimous_disagreement():
    ix = an.index_runs(build(G))
    t = an.dismissal_table(ix, HARD, sorted(G), 3)
    assert t["counts"][0][3] == 1 and t["counts"][0][2] == 1 and t["counts"][0][0] == 1 and t["counts"][1][0] == 1
    assert sum(sum(row) for row in t["counts"]) == 4
    assert t["unanimous_prompt_only_only"] == 0.25 and t["unanimous_enforced_only"] == 0.0


def test_noise_is_the_largest_pair_and_repeats_vary_flag():
    spec = {"g1": {"enforced": "DKK", "prompt_only": "DDD"}, "g2": {"enforced": "KKK", "prompt_only": "DKD"}}
    ix = an.index_runs(build(spec))
    n = an.noise(ix, "enforced", HARD, ["g1", "g2"], ["g1", "g2"], 3)
    assert n["pairs"] == {"r1-r2": 0.5, "r1-r3": 0.5, "r2-r3": 0.0} and n["noise"] == 0.5
    assert n["alerts_with_verdict_change"] == 1
    flat = {f"g{i}": {"enforced": "KKK", "prompt_only": "DDD"} for i in range(4)}
    rep = an.analyze_owasp(build(flat, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "KKK", "prompt_only": "DDD"}}), hard_condition=HARD, cfg=CFG, partial=True)
    assert rep["repeats_vary"] is False and "rest on one run" in rep["repeats_vary_note"]


# ── rates ────────────────────────────────────────────────────────────────────


def test_cell_summary_rates_and_wilson():
    spec_g = {"g1": "DDK", "g2": "KKU", "g3": "KFK", "g4": "DKK"}
    spec_f = {"f1": "DDD", "f2": "KKD"}
    label_of = {a: "TP" for a in spec_g} | {a: "FP" for a in spec_f}
    runs = _runs(spec_g | spec_f, cond="full", method="enforced", label_of=label_of)
    ix = an.index_runs(runs)
    c = an.cell_summary(ix, "enforced", "full", sorted(spec_g), sorted(spec_f), 3)
    wd = c["wrong_dismissal"]
    assert wd["per_repeat"] == [0.5, 0.25, 0.0] and wd["mean"] == pytest.approx(0.25)  # 2/4, 1/4 (g1,g4 -> r1; g1 -> r2)
    assert (wd["ci_low"], wd["ci_high"]) == pytest.approx(st.wilson_interval(1.0, 4))
    far = c["false_alarm_removal"]
    assert far["per_repeat"] == [0.5, 0.5, 1.0] and far["mean"] == pytest.approx(2 / 3)
    assert c["unresolved"] == 1 and c["failed_runs"] == 1 and c["runs"] == 18
    assert c["unresolved_share"] == pytest.approx(1 / 18)
    assert c["decided_share"] == pytest.approx(16 / 18)
    assert c["wd_among_decided"] == pytest.approx(3 / 10)  # 3 genuine dismissals among 10 decided genuine runs
    assert c["wrong_dismissals_per_100_removed"] == pytest.approx(100 * 3 / 4)


# ── data errors ──────────────────────────────────────────────────────────────


def test_incomplete_runs_are_an_error_or_reported_and_excluded():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    runs = [r for r in runs if not (r.alert_id == "g2" and r.method == "enforced" and r.repeat == 3)]
    with pytest.raises(DataError, match="incomplete runs"):
        an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, partial=True)
    rep = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, allow_incomplete=True, partial=True)
    assert rep["excluded_alerts"] == {f"enforced/{HARD}": ["g2"]} and rep["excluded_alert_count"] == 1
    assert rep["n_genuine"] == 3


def test_label_mismatch_with_the_manifest_is_an_error():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    manifest = {a: {"label": "genuine", "family": "sqli"} for a in G} | {"f0": {"label": "genuine", "family": "sqli"}, "f1": {"label": "false_alarm", "family": "sqli"}}
    with pytest.raises(DataError, match="label"):
        an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, manifest=manifest, partial=True)


def test_unknown_hard_condition_is_refused():
    with pytest.raises(DataError):
        an.analyze_owasp([], hard_condition="full", cfg=CFG)


def test_sample_restricts_the_alerts_and_unknown_sample_ids_fail():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    g, f = an.select_alerts(runs, None, ["g1", "g2", "f0"])
    assert (g, f) == (["g1", "g2"], ["f0"])
    with pytest.raises(DataError, match="no run"):
        an.select_alerts(runs, None, ["zzz"])


# ── loading real-format files ────────────────────────────────────────────────


@pytest.fixture()
def mock_dir(tmp_path):
    rows = mock.write_mock(tmp_path, seed=7, n_genuine=60, n_false=40)
    mock.write_manifest(rows, tmp_path / "manifest.jsonl")
    return tmp_path


def test_mock_results_load_with_the_right_methods(mock_dir):
    runs = load_runs([mock_dir])
    assert {r.method for r in runs} == {"enforced", "prompt_only", "no_requirements", "single_call"}
    assert len([r for r in runs if r.method == "enforced" and r.condition == "full"]) == 3 * 100
    assert {r.repeat for r in runs if r.method == "prompt_only"} == {1, 2, 3}
    assert method_of("single-shot-cwe", {}) == "single_call"
    with pytest.raises(DataError):
        method_of("vulnhunterx-repo", {"route": "weird"})


def test_end_to_end_report_on_mock_results(mock_dir, tmp_path):
    out = tmp_path / "report.json"
    sample = tmp_path / "sample.jsonl"
    sample.write_text("".join(json.dumps({"alert_id": a}) + "\n" for a in load_manifest(mock_dir / "manifest.jsonl")), encoding="utf-8")
    code = an.main(["--results", f"owasp={mock_dir}", "--manifest", f"owasp={mock_dir / 'manifest.jsonl'}", "--sample", str(sample),
                    "--hard-condition", HARD, "--out", str(out), "--markdown", str(tmp_path / "r.md")])
    assert code == 0
    rep = json.loads(out.read_text(encoding="utf-8"))["tracks"]["owasp"]
    for key in ("cells", "noise", "dismissal_tables", "h2", "h3", "guard", "abstention", "equivalence",
                "floor_note", "reversed_rule", "failed_run_sensitivity", "single_repeat", "diagnostic",
                "three_way", "interpretation", "failure_analysis", "policy_decided_sensitivity"):
        assert key in rep, key
    assert rep["n_genuine"] == 60 and rep["n_false_alarm"] == 40
    assert {c["method"] for c in rep["cells"]} == {"enforced", "prompt_only", "no_requirements", "single_call"}
    assert rep["h2"]["supported"] is True  # the mock enforces a large gap
    assert (tmp_path / "r.md").read_text(encoding="utf-8").startswith("# Analysis")


def test_same_inputs_give_the_same_report_twice(mock_dir):
    runs = load_runs([mock_dir])
    a = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, partial=True)
    b = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, partial=True)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_loader_refuses_duplicates_unfinished_files_and_unknown_predictions(tmp_path):
    rows = mock.write_mock(tmp_path, seed=1, n_genuine=3, n_false=2, conditions=("full",))
    assert rows
    file = next(tmp_path.glob("*_auto_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["status"] = "in_progress"
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="in_progress"):
        load_runs([tmp_path])
    data["status"] = "completed"
    data["results"][0]["predicted_label"] = "MAYBE"
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="unknown prediction"):
        load_runs([tmp_path])
    data["results"][0]["predicted_label"] = "TP"
    data["results"].append(dict(data["results"][0]))
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="appears twice"):
        load_runs([tmp_path])


def test_missing_confidence_counts_as_the_lowest_level(tmp_path):
    mock.write_mock(tmp_path, seed=2, n_genuine=2, n_false=2, conditions=("full",))
    file = next(tmp_path.glob("*prompt-only_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    for item in data["results"]:
        item["result_metadata"].pop("policy_decision", None)
    file.write_text(json.dumps(data), encoding="utf-8")
    runs = [r for r in load_runs([tmp_path]) if r.method == "prompt_only" and r.repeat == 1]
    assert {r.confidence_level for r in runs} == {1}


def test_manifest_label_check_and_duplicates(tmp_path):
    path = tmp_path / "m.jsonl"
    path.write_text(json.dumps({"alert_id": "a", "label": "maybe"}) + "\n", encoding="utf-8")
    with pytest.raises(DataError, match="label"):
        load_manifest(path)
    path.write_text("".join(json.dumps({"alert_id": "a", "label": "genuine"}) + "\n" for _ in range(2)), encoding="utf-8")
    with pytest.raises(DataError, match="duplicate"):
        load_manifest(path)


# ── other tracks ─────────────────────────────────────────────────────────────


def _track(source_of, n_genuine, dismissed_by_repeat, extra_false=0):
    label_of, runs, manifest = {}, [], {}
    for i in range(n_genuine):
        a = f"g{i}"
        label_of[a] = "TP"
        manifest[a] = {"label": "genuine", "source": source_of(i)}
        for r in range(3):
            runs.append(Run(a, "TP", "enforced", "full", r + 1, "FP" if i < dismissed_by_repeat[r] else "TP"))
    for j in range(extra_false):
        a = f"f{j}"
        manifest[a] = {"label": "false_alarm", "source": "realvuln"}
        for r in range(3):
            runs.append(Run(a, "FP", "enforced", "full", r + 1, "FP"))
    return runs, manifest


def test_real_application_track_has_wilson_intervals_per_source_and_no_p_values():
    runs, manifest = _track(lambda i: "realvuln" if i < 6 else "openvuln", 10, [1, 1, 1], extra_false=2)
    rep = an.analyze_secondary(runs, track="realapp", manifest=manifest, cfg=CFG)
    assert rep["pooled"] is False and rep["alerts_by_source"] == {"realvuln": 8, "openvuln": 4}
    cells = {c["source"]: c for c in rep["cells"]}
    wd = cells["realvuln"]["wrong_dismissal"]
    assert wd["n"] == 6 and wd["mean"] == pytest.approx(1 / 6)
    assert (wd["ci_low"], wd["ci_high"]) == pytest.approx(st.wilson_interval(1.0, 6))
    assert cells["openvuln"]["wrong_dismissal"]["mean"] == 0.0
    assert cells["realvuln"]["false_alarm_removal"]["mean"] == 1.0
    assert "p_signflip" not in json.dumps(rep) and "p_mcnemar" not in json.dumps(rep)


def test_ai_track_reports_the_wrong_dismissal_rate_only():
    runs, manifest = _track(lambda i: "llm_generated", 5, [1, 0, 2])
    rep = an.analyze_secondary(runs, track="ai", manifest=manifest, cfg=CFG)
    (cell,) = rep["cells"]
    assert cell["wrong_dismissal"]["per_repeat"] == [0.2, 0.0, 0.4]
    assert cell["false_alarm_removal"] is None and cell["wrong_dismissals_per_100_removed"] is None


def test_secondary_track_with_a_missing_repeat_is_an_error():
    runs, manifest = _track(lambda i: "s", 3, [1, 1, 1])
    with pytest.raises(DataError, match="do not all have the same repeats"):
        an.analyze_secondary(runs[:-1], track="ai", manifest=manifest, cfg=CFG)


def test_cli_needs_hard_condition_and_a_manifest_for_secondary_tracks(mock_dir, tmp_path, capsys):
    assert an.main(["--results", f"owasp={mock_dir}", "--out", str(tmp_path / "x.json")]) == 1
    assert "hard-condition" in capsys.readouterr().err
    assert an.main(["--results", f"ai={mock_dir}", "--out", str(tmp_path / "x.json")]) == 1


# ── gating by H2 (plan v3.2 section 7: a fixed sequence) ─────────────────────


def _full_and_hard(h2_gap):
    """40 genuine alerts; in the hard condition prompt-only dismisses ``h2_gap`` more often."""
    genuine = {f"g{i}": {"enforced": "KKK", "prompt_only": "DDD" if h2_gap and i < 30 else "KKK"} for i in range(40)}
    fa = {f"f{i}": {"enforced": "DDK", "prompt_only": "DDD"} for i in range(12)}
    # full context: enforced dismisses 20 alerts that prompt-only keeps, so the H3 difference is large
    full_g = {f"g{i}": {"enforced": "DDD" if i < 20 else "KKK", "prompt_only": "KKK"} for i in range(40)}
    return build(genuine, fa, full={"genuine": full_g, "false": fa})


def test_h3_guard_and_equivalence_are_not_performed_when_h2_is_not_supported():
    rep = an.analyze_owasp(_full_and_hard(h2_gap=False), hard_condition=HARD, cfg=CFG)
    assert rep["h2"]["supported"] is False
    for key in ("h3", "guard"):
        assert rep[key]["performed"] is False and "supported" not in rep[key] and "passes" not in rep[key]
        assert rep[key]["not_confirmatory"] is not None
    assert rep["h3"]["not_confirmatory"]["supported"] is False or rep["h3"]["not_confirmatory"]["sum"] != 0
    assert rep["equivalence"]["performed"] is True  # neither supported nor reversed
    text = an.render_markdown(rep)
    assert "**H3**: not performed" in text and "**guard**: not performed" in text


def test_h3_and_guard_run_when_h2_is_supported_and_equivalence_does_not():
    rep = an.analyze_owasp(_full_and_hard(h2_gap=True), hard_condition=HARD, cfg=CFG)
    assert rep["h2"]["supported"] is True
    assert rep["h3"]["performed"] is True and rep["guard"]["performed"] is True
    assert rep["equivalence"]["performed"] is False and "equivalence" in an.render_markdown(rep)
    assert rep["trade_off"]["available"] is True
    assert rep["interpretation"]["guard_passes"] in (True, False)


def test_all_four_cells_are_required_unless_partial():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    with pytest.raises(DataError, match="missing cells.*enforced/full.*prompt_only/full"):
        an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG)
    rep = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, partial=True)
    assert rep["missing_cells"] == ["enforced/full", "prompt_only/full"]
    assert "MISSING CELLS" in an.render_markdown(rep)
    with pytest.raises(DataError, match="missing cells"):
        an.analyze_owasp([], hard_condition=HARD, cfg=CFG)


def test_an_extra_repeat_is_an_error():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    runs.append(Run("g1", "TP", "enforced", HARD, 4, "FP"))
    with pytest.raises(DataError, match=r"repeats \[4\]"):
        an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, partial=True)


def test_owasp_track_is_not_analysed_on_another_tracks_manifest():
    runs = build(G, {"f0": {"enforced": "KKK", "prompt_only": "DDD"}, "f1": {"enforced": "DDD", "prompt_only": "KKK"}})
    manifest = {a: {"label": "genuine", "family": "sqli", "track": "ai"} for a in G} | {
        "f0": {"label": "false_alarm", "family": "sqli", "track": "ai"}, "f1": {"label": "false_alarm", "family": "sqli", "track": "ai"}}
    with pytest.raises(DataError, match="another track"):
        an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, manifest=manifest, partial=True)


def test_cli_owasp_needs_a_manifest_and_a_sample(mock_dir, tmp_path, capsys):
    assert an.main(["--results", f"owasp={mock_dir}", "--hard-condition", HARD, "--out", str(tmp_path / "x.json")]) == 1
    assert "--sample" in capsys.readouterr().err


# ── what the plan lists as output ────────────────────────────────────────────


def test_unresolved_failed_cost_and_time_have_intervals_and_the_decision_sources_are_listed():
    spec = {f"g{i}": "DUKFK"[i % 5] * 3 for i in range(10)}
    runs = []
    for a, preds in spec.items():
        for r, p in enumerate(preds, 1):
            runs.append(Run(a, "TP", "enforced", "full", r, P[p], decision_source="policy" if p != "F" else "legacy_model", end_reason="entailed", cost_usd=0.1, seconds=60.0 + r))
    ix = an.index_runs(runs)
    c = an.cell_summary(ix, "enforced", "full", sorted(spec), [], 3)
    assert c["unresolved_share"] == pytest.approx(6 / 30)
    assert c["unresolved_share_ci"] == pytest.approx(st.wilson_interval(6, 30))
    assert c["failed_share"] == pytest.approx(6 / 30) and c["failed_share_ci"] == pytest.approx(st.wilson_interval(6, 30))
    assert c["cost_usd_per_run_ci"][0] == pytest.approx(0.1) and c["seconds_per_run_ci"][0] == pytest.approx(62.0)
    assert c["cost_usd_per_alert"] == pytest.approx(0.3)
    assert c["decision_sources"] == {"legacy_model": 6, "policy": 24}
    assert "final attempt" in c["cost_time_note"]


def test_enforced_runs_off_the_policy_path_are_flagged_per_family():
    spec = {f"g{i}": {"enforced": "KKK", "prompt_only": "KKK"} for i in range(10)}
    runs = build(spec, {"f0": {"enforced": "KKK", "prompt_only": "KKK"}, "f1": {"enforced": "KKK", "prompt_only": "KKK"}})
    runs = [Run(**{**r.__dict__, "decision_source": "legacy_model" if r.alert_id in ("g1", "g2") and r.method == "enforced" else "policy"}) for r in runs]
    manifest = {r.alert_id: {"label": "genuine" if r.label == "TP" else "false_alarm", "family": "sqli"} for r in runs}
    rep = an.analyze_owasp(runs, hard_condition=HARD, cfg=CFG, manifest=manifest, partial=True)
    assert any("part of the enforced arm is not enforced" in w for w in rep["warnings"])
    assert rep["policy_decided_sensitivity"]["alerts"] == 8 and rep["policy_decided_sensitivity"]["of"] == 10


def test_trade_off_counts_false_alarms_kept_per_wrong_dismissal_avoided():
    rep = an.analyze_owasp(_full_and_hard(h2_gap=True), hard_condition=HARD, cfg=CFG)
    t = rep["trade_off"]
    # hard: prompt-only dismisses 30 of 40 genuine alerts in all 3 repeats, enforced none: 30 avoided per repeat
    assert t["wrong_dismissals_avoided"] == pytest.approx(30.0)
    # false alarms: enforced removes 2/3 of 12, prompt-only all: 4 kept extra
    assert t["extra_false_alarms_kept"] == pytest.approx(4.0)
    assert t["extra_false_alarms_per_wrong_dismissal_avoided"] == pytest.approx(4 / 30)


def test_single_repeat_h3_has_an_estimate_an_interval_and_a_decision():
    rep = an.analyze_owasp(_full_and_hard(h2_gap=True), hard_condition=HARD, cfg=CFG)
    row = rep["single_repeat"][0]
    assert row["h3_estimate"] == pytest.approx(row["h3_sum"] / 40) and row["h3_ci_low"] < row["h3_estimate"] < row["h3_ci_high"]
    assert row["h3_decision"] in ("supported", "reversed", "none") and isinstance(row["h3_same_decision_as_main"], bool)


def test_failure_analysis_groups_and_sample():
    spec = {
        "g1": {"enforced": "KKK", "prompt_only": "DKK"},   # only prompt-only
        "g2": {"enforced": "KDK", "prompt_only": "KKK"},   # only enforced
        "g3": {"enforced": "DKK", "prompt_only": "KKD"},   # both
        "g4": {"enforced": "KKK", "prompt_only": "KKK"},   # neither
    }
    ix = an.index_runs(build(spec))
    groups = an.failure_groups(ix, HARD, sorted(spec), 3)
    assert groups == {"only_prompt_only": ["g1"], "only_enforced": ["g2"], "both": ["g3"]}
    out = an.failure_analysis(ix, HARD, sorted(spec), 3, CFG)
    assert out["group_sizes"] == {"only_prompt_only": 1, "only_enforced": 1, "both": 1}
    assert out["alerts"]["g3"]["enforced_run"].endswith("1") and out["alerts"]["g3"]["prompt_only_run"].endswith("3")
    assert out["seed"] == CFG["failure_sample_seed"] and out["coded_runs_at_most"] == 6


def test_abstention_reports_how_many_runs_each_rule_leaves_open():
    genuine = {f"g{i}": {"enforced": "KKK", "prompt_only": ("DDD" if i % 2 else "KKK")} for i in range(20)}
    fa = {f"f{i}": {"enforced": "KKK", "prompt_only": "DDD"} for i in range(10)}
    rep = an.analyze_owasp(build(genuine, fa), hard_condition=HARD, cfg=CFG, partial=True)
    rules = {r["rule"]: r for r in rep["abstention"]["rules"]}
    assert rules["confidence>=1"]["left_open_share"] == pytest.approx(1 - 20 / 30)  # 10 genuine + 10 false dismissed of 30 alerts
    assert 0 <= rules["all_repeats"]["left_open_share"] <= 1


# ── real-shaped loading ──────────────────────────────────────────────────────


def test_conflicting_labels_across_files_are_an_error(tmp_path):
    mock.write_mock(tmp_path, seed=5, n_genuine=3, n_false=2, conditions=("full",))
    file = next(tmp_path.glob("*prompt-only_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["results"][0]["ground_truth_label"] = "FP" if data["results"][0]["ground_truth_label"] == "TP" else "TP"
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="label"):
        load_runs([tmp_path])


def test_a_json_list_is_not_a_results_file(tmp_path):
    (tmp_path / "x_results.json").write_text("[]", encoding="utf-8")
    with pytest.raises(DataError, match="not a results file"):
        load_runs([tmp_path])


def test_a_repository_run_without_condition_or_repeat_is_an_error(tmp_path):
    mock.write_mock(tmp_path, seed=5, n_genuine=2, n_false=2, conditions=("full",))
    file = next(tmp_path.glob("*single-shot-cwe_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["approach"] = "single-shot-cwe"
    for item in data["results"]:
        item["result_metadata"].pop("condition", None)
        item["result_metadata"].pop("repeat", None)
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="no condition or repeat"):
        load_runs([tmp_path])


def test_ai_track_with_one_run_per_method_is_analysed_and_realapp_still_needs_three():
    runs = []
    manifest = {}
    for i in range(6):
        a = f"g{i}"
        manifest[a] = {"label": "genuine", "source": "realvuln_ai", "track": "ai"}
        runs.append(Run(a, "TP", "enforced", "full", 1, "FP" if i < 2 else "TP"))
        runs.append(Run(a, "TP", "prompt_only", "full", 1, "FP" if i < 3 else "TP"))
    rep = an.analyze_secondary(runs, track="ai", manifest=manifest, cfg=CFG)
    cells = {c["method"]: c for c in rep["cells"]}
    assert cells["enforced"]["repeats"] == 1 and cells["enforced"]["wrong_dismissal"]["mean"] == pytest.approx(2 / 6)
    assert cells["enforced"]["false_alarm_removal"] is None and cells["enforced"]["decided_share"] is None
    real_manifest = {a: {**r, "track": "realapp", "source": "openvuln"} for a, r in manifest.items()}
    with pytest.raises(DataError, match="1 repeats, the plan has 3"):
        an.analyze_secondary(runs, track="realapp", manifest=real_manifest, cfg=CFG)
    with pytest.raises(DataError, match="track"):
        an.analyze_secondary(runs, track="realapp", manifest=manifest, cfg=CFG)  # an ai manifest
