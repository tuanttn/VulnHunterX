"""Local-model runner (scripts/exp/b13_local_run.py): synthetic plan, no model call."""

from __future__ import annotations

import pytest

from scripts.exp import b13_local_run as lr
from scripts.exp.b9_smoke_run import SmokeError, build_invocation


def _plan(tmp_path):
    cell = build_invocation(
        "enforced", "vulnhunterx-repo", "auto", 1, "full",
        run_dir=tmp_path / "old", level=4, manifest=tmp_path / "m.jsonl",
        manifest_mc=tmp_path / "mc.jsonl", smoke_ids=tmp_path / "ids.txt", n_alerts=3,
        repos_dir=tmp_path / "repos", output_dir=tmp_path / "output", model="frozen",
        dry_run=False, first_repeat=2,
    )  # fmt: skip
    return cell, {
        "invocations": [
            {"method": cell.method, "condition": cell.condition, "first_repeat": 2,
             "runs": cell.runs, "argv": list(cell.argv)}
        ]
    }  # fmt: skip


def test_only_model_provider_directory_and_parallelism_change(tmp_path):
    cell, plan = _plan(tmp_path)
    (new,) = lr.local_cells(
        plan, model="qwen", provider="openai", run_dir=tmp_path / "new", level=2, dry=False
    )
    changed = {
        cell.argv[i - 1] for i, (a, b) in enumerate(zip(cell.argv, new.argv, strict=True)) if a != b
    }
    assert changed == {"--model", "--provider", "--run-dir", "-j", "--llm-concurrency"}
    assert len(cell.argv) == len(new.argv)
    assert new.checkpoint_names() == cell.checkpoint_names()


@pytest.mark.parametrize(
    ("provider", "model", "env"),
    [
        ("openai", "qwen", {}),
        ("openai", "qwen", {"OPENAI_BASE_URL": "https://api.openai.com/v1"}),
        ("openai", "qwen", {"OPENAI_BASE_URL": "http://user:pw@localhost:8000/v1"}),
        ("ollama", "qwen3-coder:480b-cloud", {}),
        ("ollama", "qwen3", {"OLLAMA_API_BASE": "https://ollama.com"}),
    ],
)
def test_a_missing_or_public_endpoint_is_refused(provider, model, env):
    with pytest.raises(SmokeError):
        lr.endpoint_for(provider, model, env)


def test_a_local_endpoint_is_accepted():
    env = {"OPENAI_BASE_URL": "http://localhost:8000/v1"}
    assert lr.endpoint_for("openai", "qwen", env) == env["OPENAI_BASE_URL"]
    assert lr.endpoint_for("ollama", "qwen3", {}) == "http://localhost:11434"
