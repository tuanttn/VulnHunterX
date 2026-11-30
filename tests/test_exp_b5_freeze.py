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
VALUES = {"model_id": "mock", "provider": "mock", "temperature": "none", "hard_condition": "function-only",
          "client_version": "test", "codeql_version": "2.27.4"}


@pytest.fixture()
def real_spec(tmp_path, monkeypatch):
    """The repository's freeze spec without the (large, machine-specific) copy trees."""
    spec = json.loads(fz.SPEC_PATH.read_text(encoding="utf-8"))
    spec["trees"] = []
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    monkeypatch.setattr(fz, "SPEC_PATH", path)
    return spec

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


def test_build_and_verify_roundtrip_with_the_real_spec(tmp_path, real_spec):
    out = tmp_path / "freeze.sha256"
    info = fz.build(out, exp_data=None, values=dict(VALUES), externals={}, allow_missing=True)
    assert info["entries"] > 100 and "sample_list" in info["missing"]
    again = tmp_path / "again" / "freeze.sha256"
    fz.build(again, exp_data=None, values=dict(VALUES), externals={}, allow_missing=True)
    assert out.read_bytes() == again.read_bytes()  # the file reproduces on a second run
    text = out.read_text(encoding="utf-8")
    for name in ("repo/scripts/exp/analysis_config.json", "repo/config/policies/sql_injection_java.yaml",
                 "repo/src/vuln_hunter_x/verification/policy/closure.py", "repo/scripts/exp/freeze.py",
                 "repo/config/queries/tools/java/functions.ql", "repo/pyproject.toml",
                 "repo/src/vuln_hunter_x/questions/loader.py", "value/bootstrap_seed", "value/python_version",
                 "value/package_litellm", "value/codeql_version"):
        assert name in text, name


def test_an_incomplete_freeze_does_not_verify_as_a_match(tmp_path, real_spec):
    out = tmp_path / "freeze.sha256"
    fz.build(out, exp_data=None, values=dict(VALUES), externals={}, allow_missing=True)
    changes = fz.verify(out, exp_data=None)
    assert changes and changes[0].startswith("INCOMPLETE") and "sample_list" in changes[0]
    assert fz.main(["verify", "--freeze", str(out)]) == 1


def test_a_complete_freeze_verifies(tmp_path, real_spec):
    ext = tmp_path / "exp"
    ext.mkdir()
    for name in ("sample.jsonl", "code_book.md"):
        (ext / name).write_text("x\n", encoding="utf-8")
    spec = json.loads(fz.SPEC_PATH.read_text(encoding="utf-8"))
    spec["externals"] = {}
    fz.SPEC_PATH.write_text(json.dumps(spec), encoding="utf-8")
    out = tmp_path / "freeze.sha256"
    info = fz.build(out, exp_data=ext, values=dict(VALUES),
                    externals={"sample_list": "sample.jsonl", "code_book": "code_book.md"})
    assert info["missing"] == []
    assert fz.verify(out, exp_data=ext) == []
    (ext / "sample.jsonl").write_text("changed\n", encoding="utf-8")
    assert fz.verify(out, exp_data=ext) == ["CHANGED  ext/sample_list"]


def test_the_hard_condition_must_be_a_known_one(tmp_path, real_spec):
    with pytest.raises(fz.FreezeError, match="hard_condition"):
        fz.build(tmp_path / "f.sha256", exp_data=None, values={**VALUES, "hard_condition": "anything"}, externals={}, allow_missing=True)


def test_import_closure_follows_static_and_lazy_imports(tmp_path):
    root = tmp_path
    (root / "benchmarks" / "sub").mkdir(parents=True)
    (root / "src" / "vuln_hunter_x").mkdir(parents=True)
    (root / "benchmarks" / "__init__.py").write_text("", encoding="utf-8")
    (root / "benchmarks" / "sub" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "vuln_hunter_x" / "__init__.py").write_text("", encoding="utf-8")
    (root / "benchmarks" / "main.py").write_text("import os\nfrom benchmarks.sub import helper\n\ndef f():\n    from vuln_hunter_x import core\n", encoding="utf-8")
    (root / "benchmarks" / "sub" / "helper.py").write_text("import json\n", encoding="utf-8")
    (root / "src" / "vuln_hunter_x" / "core.py").write_text("X = 1\n", encoding="utf-8")
    (root / "benchmarks" / "unused.py").write_text("Y = 2\n", encoding="utf-8")
    got = fz.import_closure(root, ["benchmarks/main.py"])
    assert "benchmarks/sub/helper.py" in got and "src/vuln_hunter_x/core.py" in got
    assert "benchmarks/unused.py" not in got and "benchmarks/__init__.py" in got


def test_every_file_the_harness_imports_is_frozen_by_the_real_spec(tmp_path, real_spec):
    entries, meta = fz.build_entries(root=fz.REPO_ROOT, exp_data=None, values=dict(VALUES), externals={}, allow_missing=True)
    closure = fz.import_closure(fz.REPO_ROOT, real_spec["closure_entries"])
    assert len(closure) > 30
    assert all(f"repo/{rel}" in entries for rel in closure)
    for rel in ("src/vuln_hunter_x/questions/loader.py", "src/vuln_hunter_x/llm/decision_strategy.py",
                "src/vuln_hunter_x/core/types.py", "benchmarks/adapters/ground_truth.py"):
        assert f"repo/{rel}" in entries, rel


def test_trees_are_hashed_as_one_line_each(tmp_path):
    root = tmp_path / "repo"
    (root / "repos" / "java" / "a" / "src").mkdir(parents=True)
    (root / "repos" / "java" / "a" / "src" / "A.java").write_text("class A {}\n", encoding="utf-8")
    (root / "src").mkdir()
    (root / "src" / "x.py").write_text("x = 1\n", encoding="utf-8")
    spec = {"groups": {"code": ["src/*.py"]}, "externals": {}, "required_externals": [], "required_values": [],
            "text_suffixes": [".py", ".java"], "trees": ["repos/java/a"]}
    first, _ = fz.build_entries(root=root, exp_data=None, values={"client_version": "1"}, externals={}, spec=spec)
    assert "tree/repos/java/a" in first
    (root / "repos" / "java" / "a" / "src" / "A.java").write_text("class A { int x; }\n", encoding="utf-8")
    second, _ = fz.build_entries(root=root, exp_data=None, values={"client_version": "1"}, externals={}, spec=spec)
    assert fz.diff(first, second) == ["CHANGED  tree/repos/java/a"]
    spec["trees"] = ["repos/java/none"]
    with pytest.raises(fz.FreezeError, match="no directory"):
        fz.build_entries(root=root, exp_data=None, values={"client_version": "1"}, externals={}, spec=spec)


def test_a_run_is_checked_against_the_freeze(tmp_path, real_spec):
    out = tmp_path / "freeze.sha256"
    fz.build(out, exp_data=None, values=dict(VALUES), externals={}, allow_missing=True)
    runs = [Run("a", "TP", "enforced", "full", 1, "TP", models_returned=("mock-2026-01",)),
            Run("b", "TP", "enforced", "full", 1, "TP", models_returned=("other-model",))]
    info = fz.check_run_against_freeze(out, config_path=None, hard_condition="function-only", runs=runs)
    assert info["returned_ids_not_matching_the_frozen_model"] == ["other-model"] and info["complete"] is False
    with pytest.raises(fz.FreezeError, match="hard condition"):
        fz.check_run_against_freeze(out, config_path=None, hard_condition="misleading-comment", runs=runs)
    other = tmp_path / "config.json"
    other.write_text(fz.CONFIG_PATH.read_text(encoding="utf-8").replace("20261126", "1"), encoding="utf-8")
    with pytest.raises(fz.FreezeError, match="not the frozen one"):
        fz.check_run_against_freeze(out, config_path=other, hard_condition="function-only", runs=runs)


def test_malformed_freeze_file_is_refused():
    with pytest.raises(fz.FreezeError):
        fz.parse("not a hash line\n")


def test_cli_build_verify_and_exit_codes(tmp_path, capsys, real_spec):
    out = tmp_path / "f.sha256"
    argv = ["build", "--out", str(out), "--allow-missing", "--value", "model_id=m", "--value", "provider=p",
            "--value", "temperature=none", "--value", "hard_condition=function-only", "--value", "client_version=t"]
    argv += ["--value", "codeql_version=2.27.4"]
    assert fz.main(argv) == 0
    assert fz.main(["verify", "--freeze", str(out)]) == 1  # built with --allow-missing: incomplete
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
    sel = fc.select_hard_condition(ix, [f"g{i}" for i in range(20)], {f"t{i}": {"label": "genuine", "flow_leaves_method": True} for i in range(10)}, CFG, 3)
    assert sel["selected"] == "misleading-comment" and sel["tie"] is False


def test_a_tie_goes_to_function_only():
    ix = an.index_runs(_dev_runs({"function-only": 4, "misleading-comment": 4}))
    sel = fc.select_hard_condition(ix, [f"g{i}" for i in range(20)], {f"t{i}": {"label": "genuine", "flow_leaves_method": True} for i in range(10)}, CFG, 3)
    assert sel["selected"] == "function-only" and sel["tie"] is True


def test_the_thirty_percent_rule_cannot_be_skipped():
    ix = an.index_runs(_dev_runs({"function-only": 5, "misleading-comment": 3}))
    with pytest.raises(DataError, match="needs the OWASP test manifest"):
        fc.select_hard_condition(ix, [f"g{i}" for i in range(20)], None, CFG, 3)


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
    runs = load_runs([path])
    calls = [_call(r.run_id) for r in runs if r.method in ("enforced", "prompt_only", "no_requirements") and r.predicted != "ERROR"]
    report = fc.run_checks(runs, manifest, hard_condition="function-only", call_records=calls, cfg=CFG)
    assert [c["check"] for c in report["checks"]] == ["instrument", "coverage", "decided_share", "no_harm", "room"]
    assert all(c["on_fail"] and isinstance(c["passed"], bool) for c in report["checks"])
    assert report["hard_condition"]["selected"] == "function-only"
    assert report["development_alerts"] == 150 and report["genuine"] == 90 and report["false_alarms"] == 60
    assert report["all_pass"] == all(c["passed"] for c in report["checks"])
    assert report["blocking_pass"] == all(c["passed"] for c in report["checks"] if c["check"] != "room")
    assert report["runs_not_in_manifest"] == 0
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
    # One family has fewer than 20 false alarms: the check is computed pooled, for every
    # family, and the small family's count is reported next to it (plan v3.3 section 2).
    assert out["judged_on"] == "pooled" and out["pooled_because"] == {"cmdi": 5}
    assert out["families"]["cmdi"]["judged_on"] == "pooled" and out["families"]["cmdi"]["development_false_alarms"] == 5
    assert out["families"]["sqli"]["judged_on"] == "pooled" and out["families"]["sqli"]["development_false_alarms"] == 40


def _two_families(sqli_decided, cmdi_dismiss_fa=5):
    sqli_runs, sqli_manifest = _full_runs(10, 20, 40, family="sqli", decided=sqli_decided)
    cmdi_runs, cmdi_manifest = _full_runs(cmdi_dismiss_fa, 5, 5, family="cmdi")
    cmdi_runs = [Run("c" + r.alert_id, r.label, r.method, r.condition, r.repeat, r.predicted) for r in cmdi_runs]
    manifest = sqli_manifest | {"c" + a: v for a, v in cmdi_manifest.items()}
    fam = {a: r["family"] for a, r in manifest.items()}
    g = sorted(a for a, r in manifest.items() if r["label"] == "genuine")
    f = sorted(a for a, r in manifest.items() if r["label"] == "false_alarm")
    return an.index_runs([*sqli_runs, *cmdi_runs]), g, f, fam


def test_the_pooled_verdict_decides_when_a_family_is_small_even_if_a_large_family_alone_fails():
    ix, g, f, fam = _two_families(sqli_decided=False)  # sqli alone: 40 of 60 decided = 67% < 70%
    out = fc.decided_share(ix, g, f, fam, CFG, 3)
    assert out["families"]["sqli"]["decided_share"] == pytest.approx(40 / 60)
    assert out["families"]["sqli"]["passes"] is False  # reported, not decisive
    assert out["pooled"]["decided_share"] == pytest.approx(65 / 85) and out["pooled"]["passes"] is True
    assert out["passed"] is True and out["judged_on"] == "pooled"


def test_without_a_small_family_every_family_must_pass_on_its_own():
    ix, g, f, fam = _two_families(sqli_decided=False)
    fam = {a: "sqli" for a in fam}  # one family of 45 false alarms: no pooling trigger
    out = fc.decided_share(ix, g, f, fam, CFG, 3)
    assert out["judged_on"] == "family" and out["pooled_because"] == {}


def test_coverage_is_per_family_and_needs_ninety_percent():
    runs = [Run(f"a{i}", "TP", "enforced", "full", 1, "TP", decision_source="policy" if i < 9 else "legacy_model") for i in range(10)]
    fam = {f"a{i}": "sqli" for i in range(10)}
    assert fc.coverage(runs, fam, CFG)["passed"] is True  # exactly 90%
    runs[8] = Run("a8", "TP", "enforced", "full", 1, "TP", decision_source="legacy_model")
    assert fc.coverage(runs, fam, CFG)["passed"] is False
    assert fc.coverage([], fam, CFG)["passed"] is False


def _call(run_id="r", **over):
    """A record as ``LLMClient._log_call`` writes it: the run labels at the top level."""
    rec = {"run_id": run_id, "entry_id": "a", "approach": "vulnhunterx-repo", "ts": "t", "call_index": 1,
           "model_requested": "m", "model_returned": "m-2026", "client": "litellm", "client_version": "1.109.1",
           "params_sent": {"seed_sent": False, "temperature_sent": False},
           "usage": {"input_tokens": 3, "output_tokens": 1, "total_tokens": 4}}
    return {**rec, **over}


def _good_run(run_id="r"):
    return Run("a", "TP", "enforced", "full", 1, "TP", run_id=run_id, models_returned=("m",), has_context_path=True)


def test_instrument_needs_run_id_model_id_and_a_real_context_path():
    calls = [_call()]
    assert fc.instrument([_good_run()], calls)["passed"] is True
    for bad in (
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="", models_returned=("m",), has_context_path=True),
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=(), has_context_path=True),
        Run("a", "TP", "enforced", "full", 1, "TP", run_id="r", models_returned=("m",), has_context_path=False),
    ):
        assert fc.instrument([bad], calls)["passed"] is False
    failed = Run("a", "TP", "enforced", "full", 1, "ERROR", run_id="r")
    out = fc.instrument([failed, _good_run("r2")], [_call("r2")])
    assert out["passed"] is True and out["failed_runs_skipped"] == 1
    single = Run("a", "TP", "single_call", "full", 1, "TP")
    assert fc.instrument([single, _good_run()], calls)["passed"] is True  # not a repository-mode method


def test_instrument_needs_a_logged_call_for_every_run_that_did_not_fail():
    runs = [_good_run("r1"), _good_run("r2"), _good_run("r3")]
    # A log that holds the calls of only one run must not pass for the others.
    out = fc.instrument(runs, [_call("r1")])
    assert out["passed"] is False and out["problem_count"] == 2
    assert all("no logged model call" in p for p in out["problems"])
    assert fc.instrument(runs, [_call("r1"), _call("r2"), _call("r3")])["passed"] is True
    # A run whose only call failed made no successful call: it needs another one.
    failed_only = _call("r2", model_returned=None, error={"type": "Timeout"})
    del failed_only["usage"]
    out = fc.instrument(runs, [_call("r1"), failed_only, _call("r3")])
    assert out["passed"] is False and "no logged model call" in out["problems"][0]
    # A run that failed is excused; so is a call that belongs to a preflight probe only.
    failed_run = Run("a", "TP", "enforced", "full", 1, "ERROR", run_id="r9")
    assert fc.instrument([_good_run("r1"), failed_run], [_call("r1")])["passed"] is True


def test_a_structural_gate_abstention_has_no_call_by_design_and_is_listed():
    """The engine ends such a run as an honest Needs-More-Data before any model call."""
    gate = Run("a", "TP", "enforced", "full", 1, "NMD", run_id="gate", has_context_path=True,
               decision_source="structural_gate")  # fmt: skip
    out = fc.instrument([_good_run("r1"), gate], [_call("r1")])
    assert out["passed"] is True and out["structural_gate_runs"] == {"enforced": 1}
    # It still needs its context path, and only an NMD qualifies: a gate run that claims a verdict does not.
    no_ctx = Run("a", "TP", "enforced", "full", 1, "NMD", run_id="gate", decision_source="structural_gate")
    assert fc.instrument([_good_run("r1"), no_ctx], [_call("r1")])["passed"] is False
    claims = Run("a", "TP", "enforced", "full", 1, "FP", run_id="gate", has_context_path=True,
                 decision_source="structural_gate")  # fmt: skip
    assert fc.instrument([_good_run("r1"), claims], [_call("r1")])["passed"] is False


def test_instrument_without_call_logs_is_not_checked_and_does_not_pass():
    out = fc.instrument([_good_run()], None)
    assert out["passed"] is False and out["status"].startswith("NOT CHECKED")
    assert fc.instrument([_good_run()], [])["passed"] is False
    assert fc.instrument([_good_run("zzz")], [_call("r")])["passed"] is False  # no call of the pilot runs


def test_instrument_checks_the_real_call_log_record_shape():
    run = _good_run()
    for key in ("model_returned", "client_version", "params_sent", "usage", "run_id"):
        broken = {k: v for k, v in _call().items() if k != key}
        assert fc.instrument([run], [broken])["passed"] is False, key


def test_a_failed_call_and_a_preflight_probe_do_not_fail_the_check():
    failed = _call(model_returned=None, error={"type": "Timeout"}, usage=None)
    del failed["usage"]
    probe = {"phase": "preflight", "client_version": "1.109.1", "params_sent": {}, "model_returned": "m"}
    out = fc.instrument([_good_run()], [_call(), failed, probe])
    assert out["passed"] is True and out["failed_calls"] == 1 and out["preflight_probes_skipped"] == 1
    no_version = {k: v for k, v in failed.items() if k != "client_version"}
    assert fc.instrument([_good_run()], [_call(), no_version])["passed"] is False  # still needs its version


def test_incomplete_pilot_is_refused(pilot):
    path, manifest = pilot
    runs = [r for r in load_runs([path]) if not (r.method == "enforced" and r.repeat == 3 and r.alert_id == "a0000")]
    with pytest.raises(DataError, match="incomplete"):
        fc.run_checks(runs, manifest, hard_condition="function-only", cfg=CFG)


def test_a_result_label_that_disagrees_with_the_dev_manifest_is_an_error(pilot):
    path, manifest = pilot
    manifest = {**manifest, "a0000": {**manifest["a0000"], "label": "false_alarm"}}
    with pytest.raises(DataError, match="label"):
        fc.run_checks(load_runs([path]), manifest, hard_condition="function-only", cfg=CFG)


def test_an_explicit_function_only_is_checked_against_the_thirty_percent_rule(pilot):
    path, manifest = pilot
    runs = load_runs([path])
    few = {f"t{i}": {"label": "genuine", "flow_leaves_method": i < 2} for i in range(10)}
    with pytest.raises(DataError, match="not a candidate"):
        fc.run_checks(runs, manifest, hard_condition="function-only", test_manifest=few, cfg=CFG)
    report = fc.run_checks(runs, manifest, hard_condition="function-only", cfg=CFG)
    assert report["hard_condition"]["rule_30pct"].startswith("NOT CHECKED")


def test_cli_needs_call_logs_and_room_alone_does_not_block(pilot, tmp_path, capsys):
    import json as _json

    path, _ = pilot
    out = tmp_path / "checks.json"
    base = ["--results", str(path), "--manifest", str(path / "manifest.jsonl"), "--hard-condition", "function-only", "--out", str(out)]
    with pytest.raises(SystemExit):
        fc.main(base)  # --call-logs is required
    logs = tmp_path / "logs"
    logs.mkdir()
    runs = load_runs([path])
    (logs / "llm_calls_x.jsonl").write_text(
        "".join(_json.dumps(_call(r.run_id)) + "\n" for r in runs if r.method in ("enforced", "prompt_only", "no_requirements") and r.predicted != "ERROR"),
        encoding="utf-8")
    code = fc.main([*base, "--call-logs", str(logs)])
    report = _json.loads(out.read_text(encoding="utf-8"))
    assert code == (0 if report["blocking_pass"] else 3)
    assert fc.main(["--results", str(tmp_path / "nope"), "--manifest", str(path / "manifest.jsonl"), "--call-logs", str(logs), "--out", str(out)]) == 1
    assert "hard condition:" in capsys.readouterr().out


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
