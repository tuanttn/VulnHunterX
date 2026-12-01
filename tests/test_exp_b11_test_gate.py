"""Gate before test batches (scripts/exp/b11_test_gate.py): the freeze, the tree and the runtime."""

from __future__ import annotations

import json
import os

import pytest

from scripts.exp import b11_test_gate as gt
from scripts.exp.b9_smoke_run import SmokeError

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
