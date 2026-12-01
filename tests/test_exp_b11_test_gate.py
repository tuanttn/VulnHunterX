"""Gate before test batches (scripts/exp/b11_test_gate.py): the freeze, the tree and the runtime."""

from __future__ import annotations

import json
import os
from unittest import mock

import pytest
from dotenv import load_dotenv

from scripts.exp import b11_test_gate as gt
from scripts.exp.b9_smoke_run import METHODS, SmokeError, build_invocation

RUNTIME = {"vertex_location": "global", "vertex_num_retries": "4", "litellm": "1.109.1"}


@pytest.fixture()
def world(tmp_path, monkeypatch):
    freeze = tmp_path / "freeze.sha256"
    freeze.write_text("# freeze.sha256 format 1\n", encoding="utf-8")
    (tmp_path / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {"vertex_runtime": json.dumps(RUNTIME)}}), encoding="utf-8"
    )
    clean = {"commit": "c0ffee", "diff_sha256": gt.EMPTY_DIFF_SHA256, "untracked": {}}
    monkeypatch.setattr(gt.freeze_tool, "verify", lambda *a, **k: [])
    monkeypatch.setattr(gt, "code_state", lambda: dict(clean))
    monkeypatch.setattr(gt, "runtime_settings", lambda: dict(RUNTIME))
    return {"freeze": freeze, "dir": tmp_path, "clean": clean}


def test_a_matching_freeze_a_clean_tree_and_the_frozen_runtime_pass(world):
    result = gt.gate(world["freeze"], exp_data=None, env={})
    assert result["passed"] is True and result["problems"] == []
    assert result["commit"] == "c0ffee" and len(result["freeze_sha256"]) == 64


def test_a_difference_in_the_freeze_fails_the_gate(world, monkeypatch):
    monkeypatch.setattr(
        gt.freeze_tool, "verify", lambda *a, **k: ["CHANGED  repo/config/policies/x.yaml"]
    )
    result = gt.gate(world["freeze"], exp_data=None, env={})
    assert (
        result["passed"] is False
        and "CHANGED  repo/config/policies/x.yaml" in result["problems"][0]
    )


def test_uncommitted_code_or_an_unidentified_tree_fails(world, monkeypatch):
    monkeypatch.setattr(gt, "code_state", lambda: {**world["clean"], "diff_sha256": "ab" * 32})
    assert any(
        "uncommitted" in p for p in gt.gate(world["freeze"], exp_data=None, env={})["problems"]
    )
    monkeypatch.setattr(gt, "code_state", lambda: {**world["clean"], "untracked": {"a.py": "1"}})
    assert any(
        "untracked" in p for p in gt.gate(world["freeze"], exp_data=None, env={})["problems"]
    )

    def fail():
        raise SmokeError("git rev-parse failed")

    monkeypatch.setattr(gt, "code_state", fail)
    assert any(
        "git cannot identify" in p
        for p in gt.gate(world["freeze"], exp_data=None, env={})["problems"]
    )


def test_a_runtime_override_the_freeze_cannot_see_fails(world, monkeypatch):
    monkeypatch.setattr(gt, "runtime_settings", lambda: {**RUNTIME, "vertex_num_retries": "9"})
    assert any(
        "runtime settings" in p for p in gt.gate(world["freeze"], exp_data=None, env={})["problems"]
    )


def test_a_credentials_override_fails_and_its_value_is_never_recorded(world):
    result = gt.gate(world["freeze"], exp_data=None, env={"VERTEXAI_CREDENTIALS": "secret-value"})
    assert any("VERTEXAI_CREDENTIALS" in p for p in result["problems"])
    assert "secret-value" not in json.dumps(result)


def test_a_freeze_without_the_frozen_runtime_cannot_be_verified(world):
    (world["dir"] / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {}}), encoding="utf-8"
    )
    result = gt.gate(world["freeze"], exp_data=None, env={})
    assert result["passed"] is False and "cannot be verified" in result["problems"][0]


def _sha(path):
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_record_is_written_once_per_check_and_never_replaced(world, capsys):
    run = world["dir"] / "run"
    args = [
        "--freeze", str(world["freeze"]), "--approved-sha256", _sha(world["freeze"]),
        "--freeze-only", "--record", str(run),
    ]  # fmt: skip
    assert gt.main(args) == 0 and gt.main(args) == 0
    assert sorted(p.name for p in run.iterdir()) == ["freeze_gate.json", "freeze_gate_2.json"]
    assert "freeze-only check (no batch checked) passed" in capsys.readouterr().out
    record = json.loads((run / "freeze_gate.json").read_text(encoding="utf-8"))
    assert record["scope"] == "freeze_only" and record["freeze_pinned"] is True


def test_a_batch_needs_a_plan_and_the_approved_freeze_hash(world, capsys):
    base = ["--freeze", str(world["freeze"])]
    with pytest.raises(SystemExit):  # no --plan and no --freeze-only
        gt.main([*base, "--approved-sha256", _sha(world["freeze"])])
    assert "--plan is required" in capsys.readouterr().err
    with pytest.raises(SystemExit):  # no approved hash
        gt.main([*base, "--freeze-only"])


def test_a_different_self_consistent_freeze_is_refused(world):
    result = gt.gate(world["freeze"], exp_data=None, env={}, approved_sha256="0" * 64)
    assert result["passed"] is False and "not the approved one" in result["problems"][0]
    assert gt.gate(world["freeze"], exp_data=None, env={}, approved_sha256=_sha(world["freeze"]))[
        "passed"
    ]
    assert gt.gate(world["freeze"], exp_data=None, env={})["freeze_pinned"] is False


def test_the_gate_sees_the_dotenv_keys_the_runner_would_load(world, monkeypatch, tmp_path):
    monkeypatch.setattr(
        gt,
        "runtime_settings",
        lambda: {**RUNTIME, "vertex_num_retries": os.environ.get("VERTEXAI_NUM_RETRIES", "4")},
    )
    dotenv = tmp_path / ".env"
    dotenv.write_text("VERTEXAI_NUM_RETRIES=9\n", encoding="utf-8")
    result = gt.gate(world["freeze"], exp_data=None, env={}, dotenv=dotenv)
    assert any("runtime settings" in p for p in result["problems"])
    # the process wins over .env, as in run_benchmark.py (load_dotenv does not override)
    ok = gt.gate(world["freeze"], exp_data=None, env={"VERTEXAI_NUM_RETRIES": "4"}, dotenv=dotenv)
    assert ok["passed"] is True
    dotenv.write_text("VERTEXAI_CREDENTIALS=secret-value\n", encoding="utf-8")
    result = gt.gate(world["freeze"], exp_data=None, env={}, dotenv=dotenv)
    assert any("VERTEXAI_CREDENTIALS" in p for p in result["problems"])
    assert "secret-value" not in json.dumps(result)


def test_dotenv_interpolation_is_resolved_as_the_runner_resolves_it(tmp_path):
    dotenv = tmp_path / ".env"
    dotenv.write_text("RETRY_ALIAS=4\nVERTEXAI_NUM_RETRIES=${RETRY_ALIAS}\n", encoding="utf-8")
    seen = gt.effective_env({"RETRY_ALIAS": "9"}, dotenv)
    # what load_dotenv(override=False) gives the runner: the process value 9 is used inside ${...}
    with mock.patch.dict(os.environ, {"RETRY_ALIAS": "9"}, clear=True):
        load_dotenv(dotenv, override=False)
        assert seen["VERTEXAI_NUM_RETRIES"] == os.environ["VERTEXAI_NUM_RETRIES"]
    assert seen["RETRY_ALIAS"] == "9"


FROZEN = {
    "model_id": "m-1",
    "provider": "vertex",
    "temperature": "none",
    "parallel_sessions": "4",
    "max_iterations": "5",
    "nmd_handling": "exclude",
}


@pytest.fixture()
def cells(tmp_path):
    """Valid cells built by the real builder, and the frozen entries and ids that fit them."""
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text('{"alert_id": "a"}\n{"alert_id": "b"}\n', encoding="utf-8")
    manifest_mc = tmp_path / "manifest_mc.jsonl"
    manifest_mc.write_text(
        '{"alert_id": "a", "mc": true}\n{"alert_id": "b", "mc": true}\n', encoding="utf-8"
    )
    ids_file = tmp_path / "ids.txt"
    ids_file.write_text("a\nb\n", encoding="utf-8")
    suffixes = tuple(
        json.loads(gt.freeze_tool.SPEC_PATH.read_text(encoding="utf-8"))["text_suffixes"]
    )
    entries = {
        "ext/owasp_manifest": gt.freeze_tool._digest(manifest.read_bytes(), ".jsonl", suffixes),
        "ext/owasp_manifest_mc": gt.freeze_tool._digest(
            manifest_mc.read_bytes(), ".jsonl", suffixes
        ),
    }
    run_root = tmp_path.parent / (tmp_path.name + "_runs")  # outside the repository
    run_root.mkdir()

    def make(method="enforced", condition="full", **over):
        approach, route = {m: (a, r) for m, a, r, _, _ in METHODS}[method]
        inv = build_invocation(
            method, approach, route, 3, condition,
            run_dir=over.get("run_dir", run_root / "r"), level=4, manifest=manifest, manifest_mc=manifest_mc,
            smoke_ids=ids_file, n_alerts=1, repos_dir=gt.REPO_ROOT / "repos",
            output_dir=gt.REPO_ROOT / "output", model=over.get("model", "m-1"),
            dry_run=over.get("dry_run", False),
        )  # fmt: skip
        return {"method": method, "condition": condition, "argv": list(inv.argv)}

    make.ids = {"a", "b"}
    make.dir = tmp_path
    make.ids_file = ids_file
    return make, entries


def test_the_arguments_the_builders_give_match_the_frozen_values(cells):
    make, entries = cells
    for method in ("enforced", "prompt_only", "no_requirements", "single_call"):
        for condition in ("full", "function-only", "misleading-comment"):
            if method == "single_call" and condition != "full":
                continue
            assert gt.check_cell(make(method, condition), FROZEN, entries, make.ids) == []


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda a: a.__setitem__(a.index("--model") + 1, "other"), "--model"),
        (lambda a: a.__setitem__(a.index("-j") + 1, "8"), "-j"),
        (lambda a: a.__setitem__(a.index("--llm-concurrency") + 1, "8"), "--llm-concurrency"),
        (lambda a: a.__setitem__(a.index("temperature=none"), "temperature=0.2"), "temperature"),
        (lambda a: a.__setitem__(a.index("max_iterations=5"), "max_iterations=8"), "max_iterations"),
        (lambda a: a.remove("--no-force-decision"), "--no-force-decision"),
        (lambda a: a.append("--dry-run"), "--dry-run"),
        (lambda a: a.__setitem__(a.index("citation_quote_check=true"), "citation_quote_check=false"), "citation_quote_check"),
        # arguments the harness would read in another way than a token scan
        (lambda a: a.append("--model=other"), "--model=other"),
        (lambda a: a.extend(["--jobs", "8"]), "--jobs"),
        (lambda a: a.append("--dry"), "--dry"),
        (lambda a: a.extend(["--approach-option", " temperature=0.2"]), "approach option"),
        (lambda a: a.extend(["--approach-option", "temperature=0.2"]), "more than once"),
        (lambda a: a.extend(["--model", "m-1"]), "--model is given more than once"),
        # inputs and retry policy
        (lambda a: a.extend(["--limit", "1"]), "--limit"),
        (lambda a: a.append("--no-retry-failed"), "--no-retry-failed"),
        (lambda a: a.append("--resume"), "--resume"),
        (lambda a: a.__setitem__(a.index("--anchor") + 1, "line"), "--anchor"),
    ],
)  # fmt: skip
def test_a_cell_that_departs_from_the_frozen_values_is_named(cells, mutate, message):
    make, entries = cells
    cell = make()
    mutate(cell["argv"])
    assert any(message in p for p in gt.check_cell(cell, FROZEN, entries, make.ids))


def test_a_manifest_or_directory_that_is_not_the_frozen_one_is_named(cells, tmp_path):
    make, entries = cells
    cell = make()
    i = cell["argv"].index(f"manifest={tmp_path / 'manifest.jsonl'}")
    other = tmp_path / "other.jsonl"
    other.write_text('{"alert_id": "b"}\n', encoding="utf-8")
    cell["argv"][i] = f"manifest={other}"
    assert any(
        "is not the frozen ext/owasp_manifest" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )
    cell = make()
    cell["argv"] = [
        a if not a.startswith("repos_dir=") else f"repos_dir={tmp_path}" for a in cell["argv"]
    ]
    assert any("repos_dir" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids))


def test_the_manifest_must_be_the_one_of_the_cells_condition(cells, tmp_path):
    make, entries = cells
    cell = make("enforced", "misleading-comment")  # the builder gives it the mc manifest
    assert gt.check_cell(cell, FROZEN, entries, make.ids) == []
    cell["argv"][cell["argv"].index(f"manifest={tmp_path / 'manifest_mc.jsonl'}")] = (
        f"manifest={tmp_path / 'manifest.jsonl'}"
    )
    assert any(
        "is not the frozen ext/owasp_manifest" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )
    cell = make("enforced", "full")
    cell["argv"][cell["argv"].index(f"manifest={tmp_path / 'manifest.jsonl'}")] = (
        f"manifest={tmp_path / 'manifest_mc.jsonl'}"
    )
    assert any(
        "is not the frozen ext/owasp_manifest" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )


def test_the_population_is_the_approved_list_and_nothing_else(cells, tmp_path):
    make, entries = cells
    cell = make()
    short = tmp_path / "short.txt"
    short.write_text("a\n", encoding="utf-8")
    cell["argv"][cell["argv"].index("--only-entries") + 1] = str(short)
    assert any(
        "lists 1 alerts, not the 2 approved" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )
    cell = make()
    i = cell["argv"].index("--only-entries")
    del cell["argv"][i : i + 2]
    assert any(
        "--only-entries is missing" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )


@pytest.mark.parametrize(
    "option", ["call_log=frozen.java", "snippet_window=1", "strict_hash=false"]
)
def test_an_option_key_the_builder_does_not_write_is_refused(cells, option):
    make, entries = cells
    cell = make()
    cell["argv"] += ["--approach-option", option]
    assert any(
        "is not one the batch builder writes" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )
    cell = make()
    cell["argv"] += ["--dataset-option", option]
    assert any("dataset option" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids))


def test_the_run_directory_is_fresh_and_outside_the_repository(cells, tmp_path):
    make, entries = cells
    inside = make(run_dir=gt.REPO_ROOT / "docs" / "x")
    assert any(
        "inside the repository" in p for p in gt.check_cell(inside, FROZEN, entries, make.ids)
    )
    used = tmp_path.parent / (tmp_path.name + "_runs") / "used"
    used.mkdir()
    (used / "run_config.json").write_text("{}", encoding="utf-8")  # old logs, no checkpoint
    cell = make(run_dir=used)
    assert any(
        "--run-dir is not empty" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )
    cell = make()
    i = cell["argv"].index("--run-dir")
    del cell["argv"][i : i + 2]
    assert any("--run-dir is missing" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids))


def test_a_missing_model_is_not_filled_from_the_environment(cells):
    make, entries = cells
    cell = make()
    i = cell["argv"].index("--model")
    del cell["argv"][i : i + 2]
    assert any("--model is None" in p for p in gt.check_cell(cell, FROZEN, entries))


def test_the_route_scope_and_condition_must_belong_to_the_method(cells):
    make, entries = cells
    cell = make("enforced")
    cell["argv"][cell["argv"].index("route=auto")] = "route=prompt-only"
    assert any("has route auto" in p for p in gt.check_cell(cell, FROZEN, entries))
    cell = make("enforced", "function-only")
    cell["condition"] = "full"  # the plan says full, the arguments say function-only
    assert any("names condition" in p for p in gt.check_cell(cell, FROZEN, entries))
    cell = make("enforced", "function-only")
    cell["argv"][cell["argv"].index("context_scope=function")] = "context_scope=full"
    assert any("context_scope" in p for p in gt.check_cell(cell, FROZEN, entries))
    cell = make("enforced")
    cell["method"] = "mystery"
    assert any("unknown method" in p for p in gt.check_cell(cell, FROZEN, entries))
    cell = make("enforced")
    cell["argv"][cell["argv"].index("vulnhunterx-repo")] = "single-shot-cwe"
    assert any("runs approach" in p for p in gt.check_cell(cell, FROZEN, entries))


def test_the_gate_checks_every_cell_of_a_plan_and_records_it(world, tmp_path, cells):
    make, entries = cells
    freeze = world["freeze"]
    entries = {
        **entries,
        "ext/sample_list": gt.freeze_tool._digest(make.ids_file.read_bytes(), ".txt", (".txt",)),
    }
    freeze.write_text(gt.freeze_tool.render(entries), encoding="utf-8")
    (world["dir"] / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {"vertex_runtime": json.dumps(RUNTIME), **FROZEN}}),
        encoding="utf-8",
    )
    plan = tmp_path / "plan.json"
    plan.write_text(
        json.dumps({"invocations": [make("enforced"), make("prompt_only")]}), encoding="utf-8"
    )
    result = gt.gate(
        freeze,
        exp_data=None,
        env={},
        plan=plan,
        approved_sha256=_sha(freeze),
        ids_file=make.ids_file,
    )
    assert (
        result["passed"] is True and result["plan_cells"] == 2 and len(result["plan_sha256"]) == 64
    )
    assert result["plan_cells_summary"] == [
        "enforced/full repeats=3 first_repeat=1",
        "prompt_only/full repeats=3 first_repeat=1",
    ]
    plan.write_text(
        json.dumps({"invocations": [make("enforced"), make("prompt_only", model="other")]}),
        encoding="utf-8",
    )
    result = gt.gate(
        freeze,
        exp_data=None,
        env={},
        plan=plan,
        approved_sha256=_sha(freeze),
        ids_file=make.ids_file,
    )
    assert result["passed"] is False and result["problems"][0].startswith(
        "cell 2 (prompt_only/full)"
    )
    plan.write_text("{}", encoding="utf-8")
    assert any(
        "cannot be checked" in p
        for p in gt.gate(freeze, exp_data=None, env={}, plan=plan, approved_sha256=_sha(freeze))[
            "problems"
        ]
    )


def test_the_id_file_is_read_as_the_harness_reads_it(cells, tmp_path):
    make, entries = cells
    cell = make()
    jsonl = tmp_path / "jsonl_ids.txt"
    jsonl.write_text('{"alert_id": "a"}\n{"alert_id": "b"}\n', encoding="utf-8")
    cell["argv"][cell["argv"].index("--only-entries") + 1] = str(jsonl)
    # the harness would take each JSON object for a literal id and select nothing
    assert any("approved" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids))
    commented = tmp_path / "commented_ids.txt"
    commented.write_text("# approved\na\n\nb\n", encoding="utf-8")
    cell = make()
    cell["argv"][cell["argv"].index("--only-entries") + 1] = str(commented)
    assert gt.check_cell(cell, FROZEN, entries, make.ids) == []


def test_every_approved_alert_must_be_in_the_manifest_of_the_cell(cells):
    make, entries = cells
    problems = gt.check_cell(make(), FROZEN, entries, {"a", "b", "zz"})
    assert any("approved alerts are not in the manifest" in p for p in problems)


def test_the_approved_list_must_be_a_frozen_sample_list_and_not_empty(world, tmp_path, cells):
    make, entries = cells
    freeze = world["freeze"]
    digest = gt.freeze_tool._digest(make.ids_file.read_bytes(), ".txt", (".txt",))
    freeze.write_text(
        gt.freeze_tool.render({**entries, "ext/sample_list": digest}), encoding="utf-8"
    )
    (world["dir"] / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {"vertex_runtime": json.dumps(RUNTIME), **FROZEN}}),
        encoding="utf-8",
    )
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"invocations": [make("enforced")]}), encoding="utf-8")
    assert gt.gate(
        freeze,
        exp_data=None,
        env={},
        plan=plan,
        approved_sha256=_sha(freeze),
        ids_file=make.ids_file,
    )["passed"]
    subset = tmp_path / "subset.txt"
    subset.write_text("a\n", encoding="utf-8")
    result = gt.gate(
        freeze, exp_data=None, env={}, plan=plan, approved_sha256=_sha(freeze), ids_file=subset
    )
    assert any("not the frozen population of the track" in p for p in result["problems"])
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")
    result = gt.gate(
        freeze, exp_data=None, env={}, plan=plan, approved_sha256=_sha(freeze), ids_file=empty
    )
    assert any("lists no alert" in p for p in result["problems"])


def test_an_input_inside_the_run_directory_is_refused_and_the_plan_file_is_allowed_there(
    cells, tmp_path
):
    make, entries = cells
    run = tmp_path.parent / (tmp_path.name + "_runs") / "fresh"
    run.mkdir()
    (run / "plan.json").write_text("{}", encoding="utf-8")
    cell = make(run_dir=run)
    assert gt.check_cell(cell, FROZEN, entries, make.ids, "plan.json") == []
    assert any(
        "--run-dir is not empty" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids, "other.json")
    )
    inside = run / "summary.json"
    inside.write_text("a\nb\n", encoding="utf-8")
    cell["argv"][cell["argv"].index("--only-entries") + 1] = str(inside)
    problems = gt.check_cell(cell, FROZEN, entries, make.ids, "plan.json")
    assert any("lies inside --run-dir" in p for p in problems)


def test_a_frozen_manifest_of_another_dataset_is_not_accepted(cells, tmp_path):
    make, entries = cells
    other = tmp_path / "dev_manifest.jsonl"
    other.write_text('{"alert_id": "a", "x": 1}\n{"alert_id": "b", "x": 1}\n', encoding="utf-8")
    suffixes = tuple(
        json.loads(gt.freeze_tool.SPEC_PATH.read_text(encoding="utf-8"))["text_suffixes"]
    )
    entries = {
        **entries,
        "ext/dev_manifest": gt.freeze_tool._digest(other.read_bytes(), ".jsonl", suffixes),
    }
    cell = make()
    i = cell["argv"].index(f"manifest={tmp_path / 'manifest.jsonl'}")
    cell["argv"][i] = f"manifest={other}"  # frozen, same ids, wrong dataset
    assert any(
        "is not the frozen ext/owasp_manifest" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids)
    )


def test_another_frozen_list_is_not_the_population_of_the_batch(world, tmp_path, cells):
    make, entries = cells
    freeze = world["freeze"]
    pilot = tmp_path / "pilot_ids.txt"
    pilot.write_text("a\n", encoding="utf-8")
    d = gt.freeze_tool._digest
    entries = {
        **entries,
        "ext/sample_list": d(make.ids_file.read_bytes(), ".txt", (".txt",)),
        "ext/pilot_ids": d(pilot.read_bytes(), ".txt", (".txt",)),
    }
    freeze.write_text(gt.freeze_tool.render(entries), encoding="utf-8")
    (world["dir"] / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {"vertex_runtime": json.dumps(RUNTIME), **FROZEN}}),
        encoding="utf-8",
    )
    cell = make()
    cell["argv"][cell["argv"].index("--only-entries") + 1] = str(pilot)
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"invocations": [cell]}), encoding="utf-8")
    result = gt.gate(
        freeze, exp_data=None, env={}, plan=plan, approved_sha256=_sha(freeze), ids_file=pilot
    )
    assert any("not the frozen population of the track" in p for p in result["problems"])


def test_only_exact_gate_records_and_a_safe_plan_file_may_sit_in_the_run_directory(cells, tmp_path):
    make, entries = cells
    run = tmp_path.parent / (tmp_path.name + "_runs") / "records"
    run.mkdir()
    (run / "freeze_gate.json").write_text("{}", encoding="utf-8")
    (run / "freeze_gate_2.json").write_text("{}", encoding="utf-8")
    cell = make(run_dir=run)
    assert gt.check_cell(cell, FROZEN, entries, make.ids, "plan.json") == []
    (run / "freeze_gate_old_results.json").write_text(
        "{}", encoding="utf-8"
    )  # looks like a record, is not one
    assert any(
        "--run-dir is not empty" in p
        for p in gt.check_cell(cell, FROZEN, entries, make.ids, "plan.json")
    )
    (run / "freeze_gate_old_results.json").unlink()
    name = "alert-manifest_single-shot-cwe_full_r1_results.json"  # a plan named like a checkpoint
    (run / name).write_text("{}", encoding="utf-8")
    assert any(
        "--run-dir is not empty" in p for p in gt.check_cell(cell, FROZEN, entries, make.ids, name)
    )


def test_a_link_in_the_run_directory_is_not_a_gate_record(cells, tmp_path):
    make, entries = cells
    old = tmp_path / "old_checkpoint.json"
    old.write_text("{}", encoding="utf-8")
    run = tmp_path.parent / (tmp_path.name + "_runs") / "linked"
    run.mkdir()
    try:
        os.symlink(
            old, run / "freeze_gate.json"
        )  # named like a record, but a link to an old result
    except (OSError, NotImplementedError):
        pytest.skip("this system does not allow creating a symbolic link")
    cell = make(run_dir=run)
    problems = gt.check_cell(cell, FROZEN, entries, make.ids, "plan.json")
    assert any("--run-dir is not empty" in p for p in problems)


def test_a_batch_without_the_approved_hash_is_refused_by_the_library_too(world, tmp_path, cells):
    make, entries = cells
    freeze = world["freeze"]
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"invocations": [make("enforced")]}), encoding="utf-8")
    result = gt.gate(freeze, exp_data=None, env={}, plan=plan, ids_file=make.ids_file)
    assert result["passed"] is False
    assert any("needs the approved freeze hash" in p for p in result["problems"])
