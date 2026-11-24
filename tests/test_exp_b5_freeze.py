# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B5 freeze tool, the five freeze checks, hard-condition selection and the OWASP sample."""

from __future__ import annotations

import json

import pytest

from scripts.exp import b5_analysis as an
from scripts.exp import b5_freeze_checks as fc
from scripts.exp import b5_mock_results as mock
from scripts.exp import b5_sample as smp
from scripts.exp import freeze as fz
from scripts.exp.b5_data import DataError, Run, load_runs

CFG = an.load_config()

# ── freeze tool ──────────────────────────────────────────────────────────────


@pytest.fixture()
def tree(tmp_path):
    """A small repository + external directory + spec, to freeze."""
    root = tmp_path / "repo"
    (root / "config" / "policies").mkdir(parents=True)
    (root / "config" / "prompts").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "config" / "policies" / "a.yaml").write_text("family: a\n", encoding="utf-8")
    (root / "config" / "policies" / "b.yaml").write_text("family: b\n", encoding="utf-8")
    (root / "config" / "prompts" / "q.yaml").write_text("q: 1\n", encoding="utf-8")
    (root / "src" / "code.py").write_text("x = 1\n", encoding="utf-8")
    ext = tmp_path / "exp"
    ext.mkdir()
    (ext / "manifest.jsonl").write_text('{"alert_id": "a"}\n', encoding="utf-8")
    (ext / "sample.jsonl").write_text('{"alert_id": "a"}\n', encoding="utf-8")
    (ext / "codebook.md").write_text("six codes\n", encoding="utf-8")
    spec = {
        "groups": {"policies": ["config/policies/*.yaml"], "questions": ["config/prompts/*.yaml"],
                   "code": ["src/*.py"]},
        "externals": {"manifest": "manifest.jsonl"},
        "required_externals": ["sample_list", "code_book"],
        "required_values": ["model_id", "temperature"],
        "text_suffixes": [".py", ".yaml", ".jsonl", ".md", ".json"],
    }
    return root, ext, spec


def _entries(tree, **kw):
    root, ext, spec = tree
    values = kw.pop("values", {"model_id": "m-1", "temperature": "none", "client_version": "1.109.1"})
    externals = kw.pop("externals", {"sample_list": "sample.jsonl", "code_book": "codebook.md"})
    return fz.build_entries(root=root, exp_data=ext, values=values, externals=externals, spec=spec, **kw)


def test_two_builds_give_the_same_entries_and_bytes(tree):
    a, _ = _entries(tree)
    b, _ = _entries(tree)
    assert a == b and fz.render(a) == fz.render(b)
    assert fz.render(a).startswith("# freeze.sha256 format 1\n")
    assert list(a) == sorted(a)


def test_entries_cover_files_externals_and_values(tree):
    entries, meta = _entries(tree)
    names = set(entries)
    assert {"repo/config/policies/a.yaml", "repo/config/policies/b.yaml", "repo/config/prompts/q.yaml", "repo/src/code.py"} <= names
    assert {"ext/manifest", "ext/sample_list", "ext/code_book"} <= names
    assert {"value/model_id", "value/temperature", "value/client_version", "value/bootstrap_seed",
            "value/sample_seed", "value/failure_sample_seed", "value/bootstrap_resamples"} <= names
    assert meta["missing"] == []


def test_each_kind_of_change_changes_the_file(tree):
    root, ext, _ = tree
    base, _ = _entries(tree)
    (root / "config" / "policies" / "a.yaml").write_text("family: A\n", encoding="utf-8")
    assert fz.diff(base, _entries(tree)[0]) == ["CHANGED  repo/config/policies/a.yaml"]
    (root / "config" / "policies" / "a.yaml").write_text("family: a\n", encoding="utf-8")
    (ext / "sample.jsonl").write_text('{"alert_id": "b"}\n', encoding="utf-8")
    assert fz.diff(base, _entries(tree)[0]) == ["CHANGED  ext/sample_list"]
    (ext / "sample.jsonl").write_text('{"alert_id": "a"}\n', encoding="utf-8")
    other = _entries(tree, values={"model_id": "m-2", "temperature": "none", "client_version": "1.109.1"})[0]
    assert fz.diff(base, other) == ["CHANGED  value/model_id"]
    changed_version = _entries(tree, values={"model_id": "m-1", "temperature": "none", "client_version": "1.110.0"})[0]
    assert fz.diff(base, changed_version) == ["CHANGED  value/client_version"]


def test_a_new_file_matching_a_pattern_is_an_addition_and_a_removed_one_is_missing(tree):
    root, _, _ = tree
    base, _ = _entries(tree)
    (root / "config" / "policies" / "c.yaml").write_text("family: c\n", encoding="utf-8")
    assert fz.diff(base, _entries(tree)[0]) == ["ADDED    repo/config/policies/c.yaml"]
    (root / "config" / "policies" / "c.yaml").unlink()
    (root / "config" / "policies" / "b.yaml").unlink()
    assert fz.diff(base, _entries(tree)[0]) == ["MISSING  repo/config/policies/b.yaml"]


def test_line_endings_do_not_change_a_text_hash(tree):
    root, _, _ = tree
    base, _ = _entries(tree)
    (root / "src" / "code.py").write_bytes(b"x = 1\r\n")
    assert _entries(tree)[0] == base
    (root / "src" / "code.py").write_bytes(b"x = 2\r\n")
    assert fz.diff(base, _entries(tree)[0]) == ["CHANGED  repo/src/code.py"]


def test_required_items_must_be_present(tree):
    with pytest.raises(fz.FreezeError, match="required external"):
        _entries(tree, externals={"sample_list": "sample.jsonl"})
    with pytest.raises(fz.FreezeError, match="missing required values: temperature"):
        _entries(tree, values={"model_id": "m", "client_version": "1"})
    root, ext, spec = tree
    (ext / "sample.jsonl").unlink()
    with pytest.raises(fz.FreezeError, match="external file not found"):
        _entries(tree)
    entries, meta = _entries(tree, allow_missing=True)  # mocks and dry runs only
    assert "sample_list" in meta["missing"] and "ext/sample_list" not in entries


def test_a_pattern_that_matches_nothing_is_an_error(tree):
    root, ext, spec = tree
    spec["groups"]["code"] = ["src/*.rs"]
    with pytest.raises(fz.FreezeError, match="matches no file"):
        _entries(tree)


def test_a_wrong_sidecar_is_an_error(tree):
    _, ext, _ = tree
    (ext / "manifest.jsonl.sha256").write_text("0" * 64 + "  manifest.jsonl\n", encoding="utf-8")
    with pytest.raises(fz.FreezeError, match="sidecar"):
        _entries(tree)


def test_a_value_may_not_contradict_the_analysis_constants(tree):
    with pytest.raises(fz.FreezeError, match="contradicts"):
        _entries(tree, values={"model_id": "m", "temperature": "none", "client_version": "1", "bootstrap_seed": "1"})
    same = _entries(tree, values={"model_id": "m", "temperature": "none", "client_version": "1", "bootstrap_seed": str(CFG["bootstrap_seed"])})
    assert same[0]["value/bootstrap_seed"]


def test_build_and_verify_roundtrip_with_the_real_spec(tmp_path):
    out = tmp_path / "freeze.sha256"
    info = fz.build(out, exp_data=None, values={"model_id": "mock", "provider": "mock", "temperature": "none", "hard_condition": "function-only", "client_version": "test"},
                    externals={}, allow_missing=True)
    assert info["entries"] > 50 and "sample_list" in info["missing"]
    assert fz.verify(out, exp_data=None) == []
    again = tmp_path / "again" / "freeze.sha256"
    fz.build(again, exp_data=None, values={"model_id": "mock", "provider": "mock", "temperature": "none", "hard_condition": "function-only", "client_version": "test"},
             externals={}, allow_missing=True)
    assert out.read_bytes() == again.read_bytes()  # the file reproduces on a second run
    text = out.read_text(encoding="utf-8")
    assert "repo/scripts/exp/analysis_config.json" in text and "repo/config/policies/sql_injection_java.yaml" in text
    assert "repo/src/vuln_hunter_x/verification/policy/closure.py" in text
    assert "repo/scripts/exp/freeze.py" in text and "value/bootstrap_seed" in text


def test_verify_reports_a_changed_frozen_value_through_the_companion_file(tmp_path):
    out = tmp_path / "freeze.sha256"
    fz.build(out, exp_data=None, values={"model_id": "mock", "provider": "mock", "temperature": "none", "hard_condition": "function-only", "client_version": "test"},
             externals={}, allow_missing=True)
    values = json.loads((tmp_path / "freeze.values.json").read_text(encoding="utf-8"))
    values["explicit_values"]["model_id"] = "other"
    (tmp_path / "freeze.values.json").write_text(json.dumps(values), encoding="utf-8")
    assert fz.verify(out, exp_data=None) == ["CHANGED  value/model_id"]


def test_malformed_freeze_file_is_refused():
    with pytest.raises(fz.FreezeError):
        fz.parse("not a hash line\n")


def test_cli_build_verify_and_exit_codes(tmp_path, capsys):
    out = tmp_path / "f.sha256"
    argv = ["build", "--out", str(out), "--allow-missing", "--value", "model_id=m", "--value", "provider=p",
            "--value", "temperature=none", "--value", "hard_condition=function-only", "--value", "client_version=t"]
    assert fz.main(argv) == 0
    assert fz.main(["verify", "--freeze", str(out)]) == 0
    assert fz.main(["build", "--out", str(out), "--value", "oops"]) == 2
    assert fz.main(["build", "--out", str(tmp_path / "g.sha256"), "--value", "model_id=m"]) == 2  # required items missing


# ── hard condition ───────────────────────────────────────────────────────────


def _dev_runs(po_wd_by_cond, *, enf_wd=0.0, n=20):
    runs = []
    for i in range(n):
        a = f"g{i}"
        for cond, k in po_wd_by_cond.items():
            for r in range(1, 4):
                runs.append(Run(a, "TP", "prompt_only", cond, r, "FP" if i < k else "TP"))
                runs.append(Run(a, "TP", "enforced", cond, r, "FP" if i < enf_wd * n else "TP"))
    return runs


def test_hard_condition_is_the_one_where_prompt_only_dismisses_more():
    ix = an.index_runs(_dev_runs({"function-only": 2, "misleading-comment": 6}))
    sel = fc.select_hard_condition(ix, [f"g{i}" for i in range(20)], None, CFG, 3)
    assert sel["selected"] == "misleading-comment" and sel["tie"] is False


def test_a_tie_goes_to_function_only():
    ix = an.index_runs(_dev_runs({"function-only": 4, "misleading-comment": 4}))
    sel = fc.select_hard_condition(ix, [f"g{i}" for i in range(20)], None, CFG, 3)
    assert sel["selected"] == "function-only" and sel["tie"] is True


def test_function_only_needs_thirty_percent_of_genuine_test_flows_to_leave_the_method():
    ix = an.index_runs(_dev_runs({"function-only": 9, "misleading-comment": 3}))
    genuine = [f"g{i}" for i in range(20)]
    few = {f"t{i}": {"label": "genuine", "flow_leaves_method": i < 2} for i in range(10)}  # 20%
    sel = fc.select_hard_condition(ix, genuine, few, CFG, 3)
    assert sel["selected"] == "misleading-comment" and sel["candidates"]["function-only"]["candidate"] is False
    many = {f"t{i}": {"label": "genuine", "flow_leaves_method": i < 3} for i in range(10)}  # 30%
    assert fc.select_hard_condition(ix, genuine, many, CFG, 3)["selected"] == "function-only"
    assert fc.leaves_method_share(many)["share"] == pytest.approx(0.3)


# ── the five checks ──────────────────────────────────────────────────────────


@pytest.fixture()
def pilot(tmp_path):
    rows = mock.write_mock(tmp_path, seed=3, n_genuine=90, n_false=60)
    mock.write_manifest(rows, tmp_path / "manifest.jsonl")
    return tmp_path, {r["alert_id"]: r for r in rows}


def test_all_five_checks_are_reported_with_their_failure_action(pilot):
    path, manifest = pilot
    report = fc.run_checks(load_runs([path]), manifest, hard_condition="function-only", cfg=CFG)
    assert [c["check"] for c in report["checks"]] == ["instrument", "coverage", "decided_share", "no_harm", "room"]
    assert all(c["on_fail"] and isinstance(c["passed"], bool) for c in report["checks"])
    assert report["hard_condition"]["selected"] == "function-only"
    assert report["development_alerts"] == 150 and report["genuine"] == 90 and report["false_alarms"] == 60
    assert report["all_pass"] == all(c["passed"] for c in report["checks"])
    by = {c["check"]: c for c in report["checks"]}
    assert by["instrument"]["passed"] is True  # the mock logs run id, model id and context path


def test_room_check_and_floor_note(pilot):
    path, manifest = pilot
    runs = load_runs([path])
    ix = an.index_runs(runs)
    genuine = sorted({r.alert_id for r in runs if r.label == "TP"})
    out = fc.room(ix, genuine, "function-only", CFG, 3)
    assert out["passed"] == (out["wd_prompt_only"] >= 0.08)
    low = fc.room(an.index_runs(_dev_runs({"function-only": 0})), [f"g{i}" for i in range(20)], "function-only", CFG, 3)
    assert low["passed"] is False and low["floor_note"] is True and "test still runs" in low["on_fail"]


def test_no_harm_is_strictly_below_three_points():
    genuine = [f"g{i}" for i in range(100)]
    ix = an.index_runs(_dev_runs({"full": 10}, enf_wd=0.12, n=100))  # enforced 12%, prompt-only 10%
    assert fc.no_harm(ix, genuine, CFG, 3)["passed"] is True
    ix = an.index_runs(_dev_runs({"full": 10}, enf_wd=0.13, n=100))  # excess exactly 3 points: not below
    out = fc.no_harm(ix, genuine, CFG, 3)
    assert out["excess"] == pytest.approx(0.03) and out["passed"] is False


def _full_runs(enf_dismiss_fa, po_dismiss_fa, n_fa, *, decided=True, n_genuine=20, family="sqli"):
    runs, manifest = [], {}
    for i in range(n_genuine):
        manifest[f"g{i}"] = {"family": family, "label": "genuine"}
        for r in range(1, 4):
            runs.append(Run(f"g{i}", "TP", "enforced", "full", r, "TP" if decided else "NMD"))
            runs.append(Run(f"g{i}", "TP", "prompt_only", "full", r, "TP"))
    for i in range(n_fa):
        manifest[f"f{i}"] = {"family": family, "label": "false_alarm"}
        for r in range(1, 4):
            runs.append(Run(f"f{i}", "FP", "enforced", "full", r, "FP" if i < enf_dismiss_fa else "TP"))
            runs.append(Run(f"f{i}", "FP", "prompt_only", "full", r, "FP" if i < po_dismiss_fa else "TP"))
    return runs, manifest


def test_decided_share_needs_seventy_percent_and_half_the_prompt_only_removal():
    runs, manifest = _full_runs(10, 20, 40)  # enforced removes 25%, prompt-only 50%: exactly half
    ix = an.index_runs(runs)
    fam = {a: r["family"] for a, r in manifest.items()}
    g = sorted(a for a in manifest if a.startswith("g"))
    f = sorted(a for a in manifest if a.startswith("f"))
    ok = fc.decided_share(ix, g, f, fam, CFG, 3)
    assert ok["passed"] is True
    runs, manifest = _full_runs(9, 20, 40)  # 22.5% < half of 50%
    ix = an.index_runs(runs)
    assert fc.decided_share(ix, g, f, fam, CFG, 3)["passed"] is False
    runs, manifest = _full_runs(20, 20, 40, decided=False)  # nothing decided
    out = fc.decided_share(an.index_runs(runs), g, f, fam, CFG, 3)
    assert out["passed"] is False and out["pooled"]["decided_share"] == pytest.approx(40 / 60)


def test_a_family_with_few_false_alarms_is_judged_on_the_pooled_families():
    runs, manifest = _full_runs(10, 20, 40, family="sqli")
    few_runs, few_manifest = _full_runs(0, 1, 5, family="cmdi")
    few_runs = [Run("c" + r.alert_id, r.label, r.method, r.condition, r.repeat, r.predicted) for r in few_runs]
    few_manifest = {"c" + a: v for a, v in few_manifest.items()}
    ix = an.index_runs([*runs, *few_runs])
    fam = {a: r["family"] for a, r in (manifest | few_manifest).items()}
    g = sorted(a for a, r in (manifest | few_manifest).items() if r["label"] == "genuine")
    f = sorted(a for a, r in (manifest | few_manifest).items() if r["label"] == "false_alarm")
    out = fc.decided_share(ix, g, f, fam, CFG, 3)
    assert out["families"]["cmdi"]["judged_on"] == "pooled" and out["families"]["cmdi"]["development_false_alarms"] == 5
    assert out["families"]["sqli"]["judged_on"] == "family"


def test_coverage_is_per_family_and_needs_ninety_percent():
    runs = [Run(f"a{i}", "TP", "enforced", "full", 1, "TP", decision_source="policy" if i < 9 else "legacy_model") for i in range(10)]
    fam = {f"a{i}": "sqli" for i in range(10)}
    assert fc.coverage(runs, fam, CFG)["passed"] is True  # exactly 90%
    runs[8] = Run("a8", "TP", "enforced", "full", 1, "TP", decision_source="legacy_model")
    assert fc.coverage(runs, fam, CFG)["passed"] is False
    assert fc.coverage([], fam, CFG)["passed"] is False


def test_instrument_needs_run_id_model_id_and_a_real_context_path():
    good = Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=("m",), has_context_path=True)
    assert fc.instrument([good])["passed"] is True
    for bad in (
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="", models_returned=("m",), has_context_path=True),
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=(), has_context_path=True),
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=("m",), has_context_path=False),
    ):
        assert fc.instrument([bad])["passed"] is False
    failed = Run("a", "TP", "enforced", "full", 1, "ERROR", run_id="r")
    assert fc.instrument([failed])["passed"] is True  # a failed run may have made no call; it keeps its run id
    single = Run("a", "TP", "single_call", "full", 1, "TP")
    assert fc.instrument([single])["passed"] is True  # not a repository-mode method


def test_instrument_checks_the_call_log_records():
    run = Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=("m",), has_context_path=True)
    call = {"model_returned": "m", "client_version": "1.109.1", "params_sent": {"seed_sent": False},
            "usage": {"input_tokens": 3, "output_tokens": 1}, "call_context": {"run_id": "r"}}
    assert fc.instrument([run], [call])["passed"] is True
    for key in ("model_returned", "client_version", "params_sent", "usage", "call_context"):
        broken = {k: v for k, v in call.items() if k != key}
        assert fc.instrument([run], [broken])["passed"] is False, key


def test_incomplete_pilot_is_refused(pilot):
    path, manifest = pilot
    runs = [r for r in load_runs([path]) if not (r.method == "enforced" and r.repeat == 3 and r.alert_id == "a0000")]
    with pytest.raises(DataError, match="incomplete"):
        fc.run_checks(runs, manifest, hard_condition="function-only", cfg=CFG)


def test_cli_exit_codes(pilot, tmp_path):
    path, _ = pilot
    out = tmp_path / "checks.json"
    code = fc.main(["--results", str(path), "--manifest", str(path / "manifest.jsonl"), "--hard-condition", "function-only", "--out", str(out)])
    assert code in (0, 3) and json.loads(out.read_text(encoding="utf-8"))["checks"]
    assert fc.main(["--results", str(tmp_path / "nope"), "--manifest", str(path / "manifest.jsonl"), "--out", str(out)]) == 1


# ── sample ───────────────────────────────────────────────────────────────────


def _manifest(n_per=100):
    rows = {}
    for fam in ("sqli", "cmdi", "pathtraver"):
        for lab in ("genuine", "false_alarm"):
            for i in range(n_per):
                rows[f"{fam}-{lab}-{i}"] = {"family": fam, "label": lab}
    return rows


def test_allocation_is_proportional_and_sums_to_the_target():
    out = smp.allocate({"a": 50, "b": 30, "c": 20}, 10)
    assert out == {"a": 5, "b": 3, "c": 2}
    out = smp.allocate({"a": 1, "b": 1, "c": 1}, 2)
    assert sum(out.values()) == 2 and out == {"a": 1, "b": 1, "c": 0}  # ties by name
    with pytest.raises(DataError):
        smp.allocate({"a": 3}, 4)


def test_sample_is_stratified_fixed_by_the_seed_and_has_enough_genuine_alerts():
    manifest = _manifest()
    s1 = smp.draw_sample(manifest, genuine=150, seed=9, min_genuine=100)
    s2 = smp.draw_sample(manifest, genuine=150, seed=9, min_genuine=100)
    s3 = smp.draw_sample(manifest, genuine=150, seed=10, min_genuine=100)
    assert s1["alert_ids"] == s2["alert_ids"] != s3["alert_ids"]
    genuine = [a for a in s1["alert_ids"] if manifest[a]["label"] == "genuine"]
    false = [a for a in s1["alert_ids"] if manifest[a]["label"] == "false_alarm"]
    assert len(genuine) == 150 and len(false) == 150  # the same share of both labels
    assert s1["per_stratum"] == {f"{f}:{lab}": 50 for f in ("cmdi", "pathtraver", "sqli") for lab in ("false_alarm", "genuine")}
    assert len(set(s1["alert_ids"])) == len(s1["alert_ids"])


def test_sample_below_the_minimum_or_above_the_population_is_refused():
    with pytest.raises(DataError, match="at least"):
        smp.draw_sample(_manifest(), genuine=50, seed=1, min_genuine=300)
    with pytest.raises(DataError, match="exist"):
        smp.draw_sample(_manifest(), genuine=400, seed=1, min_genuine=100)


def test_sample_file_has_ids_only_and_a_sidecar(tmp_path):
    result = smp.draw_sample(_manifest(), genuine=150, seed=9, min_genuine=100)
    out = tmp_path / "sample.jsonl"
    digest = smp.write_sample(result, out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert all(set(json.loads(line)) == {"alert_id"} for line in lines)
    assert (tmp_path / "sample.jsonl.sha256").read_text(encoding="utf-8").split()[0] == digest
    from scripts.exp.b5_data import load_sample

    assert load_sample(out) == result["alert_ids"]


def test_sample_cli(tmp_path):
    manifest = tmp_path / "m.jsonl"
    manifest.write_text("".join(json.dumps({"alert_id": a, **r}) + "\n" for a, r in _manifest().items()), encoding="utf-8")
    assert smp.main(["--manifest", str(manifest), "--genuine", "300", "--out", str(tmp_path / "s.jsonl")]) == 0
    assert smp.main(["--manifest", str(manifest), "--genuine", "10", "--out", str(tmp_path / "t.jsonl")]) == 1
    assert (tmp_path / "s.jsonl").is_file() and not (tmp_path / "t.jsonl").exists()
