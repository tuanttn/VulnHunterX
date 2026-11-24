# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B5 reads the files ``run_benchmark.py`` really writes.

The harness stores the effective name in the ``approach`` field
(``vulnhunterx-repo_auto_full_r1``) and its crash rows carry only the run labels. A
loader that compared the bare approach name silently produced no H2/H3 at all, and
the first mock files hid it. These tests run the real harness with a stub approach."""

from __future__ import annotations

import sys

import pytest

from benchmarks.adapters.ground_truth import GroundTruthEntry
from benchmarks.approaches.base import BenchmarkApproach, BenchmarkResult
from benchmarks.scripts import run_benchmark as rb
from scripts.exp import b5_analysis as an
from scripts.exp.b5_data import DataError, load_runs, parse_approach_name

CFG = an.load_config()
OPTIONS = [
    "--model", "pinned-model", "--provider", "anthropic",
    "--approach-option", "max_iterations=5", "--approach-option", "force_decision=false",
    "--no-force-decision", "--approach-option", "temperature=none", "--approach-option", "seed=none",
    "--approach-option", "citation_quote_check=true", "--approach-option", "policy_rules_prompt=true",
]


def _entries(n):
    return [
        GroundTruthEntry(id=f"e{i}", source_dataset="synthetic", cwe_id="CWE-89", rule_id="java/sql-injection",
                         file_path="A.java", function_name="", start_line=i + 1, lang="java",
                         label="TP" if i < n - 2 else "FP", code_snippet="", metadata={}, sink_line=i + 1)
        for i in range(n)
    ]


class _Stub(BenchmarkApproach):
    name = "vulnhunterx-repo"
    line_anchored = True
    verdict_of = staticmethod(lambda entry, route: "TP")

    def __init__(self, options):
        self.options = options

    def evaluate(self, entry):
        route = self.options.get("route", "auto")
        crash = entry.id == "e0" and route == "auto"
        return BenchmarkResult(
            entry=entry,
            predicted_label="ERROR" if crash else self.verdict_of(entry, route),
            confidence="Low", reasoning="stub", elapsed_seconds=0.0,
            result_metadata={} if crash else {"route": route, "decision_source": "policy", "models_returned": ["m"],
                                              "context_path": "ctx", "run_id": f"{entry.id}-{route}"},
        )


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("real") / "run"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(rb, "_load_dataset", lambda *a, **k: _entries(8))
        mp.setattr(rb, "_build_approach", lambda name, model, provider, dry, options=None: _Stub(options or {}))
        mp.setattr(rb, "_setup_logging", lambda _d: None)
        for route, cond in (("auto", "function-only"), ("prompt-only", "function-only"), ("auto", "full"), ("prompt-only", "full")):
            argv = ["run_benchmark.py", "--dataset", "exp-stub", "--approach", "vulnhunterx-repo", "--ignore-quality-check",
                    "--skip-preflight", "--quiet", "--anchor", "none", "--run-dir", str(out),
                    "--repeats", "3", "--condition", cond, "--approach-option", f"route={route}",
                    "--approach-option", f"context_scope={'function' if cond == 'function-only' else 'full'}", *OPTIONS]
            mp.setattr(sys, "argv", argv)
            assert rb.main() == 0
    return out


def test_real_checkpoint_names_are_parsed():
    assert parse_approach_name("vulnhunterx-repo_prompt-only_function-only_r2") == {
        "base": "vulnhunterx-repo", "route": "prompt-only", "condition": "function-only", "repeat": "2"}
    assert parse_approach_name("single-shot-cwe_full_r1")["base"] == "single-shot-cwe"
    assert parse_approach_name("raw-sast")["base"] == "raw-sast"


def test_the_loader_recognises_every_method_the_harness_wrote(run_dir):
    files = sorted(p.name for p in run_dir.glob("*_results.json"))
    assert any("vulnhunterx-repo_auto_function-only_r1" in f for f in files)
    runs = load_runs([run_dir])
    assert {r.method for r in runs} == {"enforced", "prompt_only"}
    assert {(r.condition, r.repeat) for r in runs} == {(c, k) for c in ("full", "function-only") for k in (1, 2, 3)}


def test_a_crash_row_without_route_gets_its_route_from_the_file_name(run_dir):
    crash = [r for r in load_runs([run_dir]) if r.predicted == "ERROR"]
    assert len(crash) == 6 and {r.method for r in crash} == {"enforced"} and {r.alert_id for r in crash} == {"e0"}


def test_the_analysis_runs_on_the_real_files_and_gives_h2(run_dir):
    runs = load_runs([run_dir])
    rep = an.analyze_owasp(runs, hard_condition="function-only", cfg=CFG)
    assert "h2" in rep and "guard" in rep and "abstention" in rep and "h3" in rep
    assert rep["n_genuine"] == 6 and rep["n_false_alarm"] == 2
    cells = {(c["method"], c["condition"]): c for c in rep["cells"]}
    assert cells[("enforced", "full")]["failed_runs"] == 3  # the crash row of e0 in each repeat


def test_route_in_the_result_must_agree_with_the_file_name(run_dir, tmp_path):
    import json
    import shutil

    copy = tmp_path / "copy"
    shutil.copytree(run_dir, copy)
    run_dir = copy
    file = next(run_dir.glob("*_auto_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["results"][1]["result_metadata"]["route"] = "prompt-only"
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="route is 'prompt-only' in the result but 'auto'"):
        load_runs([run_dir])
