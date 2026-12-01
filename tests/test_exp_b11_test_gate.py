"""Gate before test batches (scripts/exp/b11_test_gate.py): the freeze, the tree and the runtime."""

from __future__ import annotations

import json
import os
from unittest import mock

import pytest
from dotenv import load_dotenv

from scripts.exp import b11_test_gate as gt
from scripts.exp.b9_smoke_run import SmokeError, build_invocation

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


def test_the_record_is_written_once_per_check_and_never_replaced(world, capsys):
    run = world["dir"] / "run"
    args = ["--freeze", str(world["freeze"]), "--record", str(run)]
    assert gt.main(args) == 0 and gt.main(args) == 0
    assert sorted(p.name for p in run.iterdir()) == ["freeze_gate.json", "freeze_gate_2.json"]
    assert "gate passed" in capsys.readouterr().out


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


def _cell(approach="vulnhunterx-repo", route="auto", model="m-1", level=4, dry_run=False):
    from pathlib import Path

    inv = build_invocation(
        "enforced", approach, route, 3, "full",
        run_dir=Path("r"), level=level, manifest=Path("m"), manifest_mc=Path("mc"),
        smoke_ids=Path("ids"), n_alerts=1, repos_dir=Path("repos"), output_dir=Path("out"),
        model=model, dry_run=dry_run,
    )  # fmt: skip
    return list(inv.argv)


def test_the_arguments_the_builders_give_match_the_frozen_values():
    for approach, route in (
        ("vulnhunterx-repo", "auto"),
        ("vulnhunterx-repo", "prompt-only"),
        ("vulnhunterx-repo", "legacy"),
        ("single-shot-cwe", None),
    ):
        assert gt.check_argv(_cell(approach, route), FROZEN) == []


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
    ],
)  # fmt: skip
def test_a_cell_that_departs_from_the_frozen_values_is_named(mutate, message):
    argv = _cell()
    mutate(argv)
    assert any(message in p for p in gt.check_argv(argv, FROZEN))


def test_a_missing_model_is_not_filled_from_the_environment():
    argv = _cell()
    i = argv.index("--model")
    del argv[i : i + 2]
    assert any("--model is None" in p for p in gt.check_argv(argv, FROZEN))


def test_the_gate_checks_every_cell_of_a_plan_and_records_it(world, tmp_path):
    (world["dir"] / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {"vertex_runtime": json.dumps(RUNTIME), **FROZEN}}),
        encoding="utf-8",
    )
    good = {"invocations": [{"method": "a", "condition": "full", "argv": _cell()}]}
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(good), encoding="utf-8")
    result = gt.gate(world["freeze"], exp_data=None, env={}, plan=plan)
    assert (
        result["passed"] is True and result["plan_cells"] == 1 and len(result["plan_sha256"]) == 64
    )
    bad = {
        "invocations": [
            {"method": "a", "condition": "full", "argv": _cell()},
            {"method": "b", "condition": "full", "argv": _cell(model="other")},
        ]
    }
    plan.write_text(json.dumps(bad), encoding="utf-8")
    result = gt.gate(world["freeze"], exp_data=None, env={}, plan=plan)
    assert result["passed"] is False and result["problems"][0].startswith("cell 2 (b/full)")
    plan.write_text("{}", encoding="utf-8")
    assert any(
        "cannot be checked" in p
        for p in gt.gate(world["freeze"], exp_data=None, env={}, plan=plan)["problems"]
    )
