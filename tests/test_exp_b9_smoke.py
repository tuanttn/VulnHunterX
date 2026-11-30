# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""Day 9 (smoke): the smoke alert list and the capacity report.

Synthetic run directories with hand-computed numbers, plus one run of the real
harness with a stub approach so the report reads the files ``run_benchmark.py``
really writes. No model is called.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pytest

from benchmarks.adapters.ground_truth import GroundTruthEntry
from benchmarks.approaches.base import BenchmarkApproach, BenchmarkResult
from benchmarks.scripts import run_benchmark as rb
from scripts.exp import b9_capacity as cap
from scripts.exp import b9_smoke_sample as smoke
from scripts.exp.b5_data import DataError

# ── smoke list ───────────────────────────────────────────────────────────────


def _manifest(tmp_path: Path, counts: dict[tuple[str, str], int], track: str = "dev") -> Path:
    rows = []
    for (family, label), n in counts.items():
        for i in range(n):
            rows.append(
                {
                    "alert_id": f"{family}-{label}-{i:03d}",
                    "family": family,
                    "label": label,
                    "track": track,
                    "source": "juliet",
                    "rule_id": "r",
                    "file": "A.java",
                    "line": 1,
                    "copy_name": "c",
                }
            )
    path = tmp_path / "manifest.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


DEV_COUNTS = {
    ("cmdi", "genuine"): 50,
    ("cmdi", "false_alarm"): 50,
    ("pathtraver", "genuine"): 88,
    ("pathtraver", "false_alarm"): 12,
    ("sqli", "genuine"): 50,
    ("sqli", "false_alarm"): 50,
}


def test_even_split_deals_round_robin_and_skips_full_strata():
    assert smoke.even_split({"a": 5, "b": 5, "c": 5}, 7) == {"a": 3, "b": 2, "c": 2}
    assert smoke.even_split({"a": 1, "b": 9}, 6) == {"a": 1, "b": 5}
    with pytest.raises(DataError, match="exceeds"):
        smoke.even_split({"a": 1}, 2)


def test_smoke_list_covers_every_stratum_and_is_reproducible(tmp_path):
    manifest = smoke.load_manifest(_manifest(tmp_path, DEV_COUNTS))
    first = smoke.draw_smoke(manifest, size=20, seed=7)
    again = smoke.draw_smoke(manifest, size=20, seed=7)
    other = smoke.draw_smoke(manifest, size=20, seed=8)
    assert first["alert_ids"] == again["alert_ids"] and first["alert_ids"] != other["alert_ids"]
    assert len(first["alert_ids"]) == len(set(first["alert_ids"])) == 20
    # 6 strata: 20 = 4 + 4 + 3 + 3 + 3 + 3, dealt in name order.
    assert first["per_stratum"] == {
        "cmdi:false_alarm": 4,
        "cmdi:genuine": 4,
        "pathtraver:false_alarm": 3,
        "pathtraver:genuine": 3,
        "sqli:false_alarm": 3,
        "sqli:genuine": 3,
    }
    for key, n in first["per_stratum"].items():
        family, label = key.split(":")
        assert sum(1 for a in first["alert_ids"] if a.startswith(f"{family}-{label}-")) == n


def test_smoke_refuses_a_test_track_manifest(tmp_path):
    manifest = smoke.load_manifest(_manifest(tmp_path, {("sqli", "genuine"): 30}, track="realapp"))
    with pytest.raises(DataError, match="development alerts only"):
        smoke.draw_smoke(manifest, size=20, seed=1)


def test_smoke_main_writes_only_entries_file_with_hash(tmp_path, capsys):
    out = tmp_path / "out" / "smoke_ids.txt"
    rc = smoke.main(
        ["--manifest", str(_manifest(tmp_path, DEV_COUNTS)), "--seed", "3", "--out", str(out)]
    )
    assert rc == 0
    ids = out.read_text(encoding="utf-8").splitlines()
    assert len(ids) == 20 and all(ids)
    digest = (out.parent / "smoke_ids.txt.sha256").read_text(encoding="utf-8").split()[0]
    assert json.loads(capsys.readouterr().out)["sha256"] == digest


# ── capacity report on synthetic run directories ─────────────────────────────


def _results(
    run_dir: Path, approach: str, rows: list[dict], wall: float, status: str = "completed"
) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "approach": approach,
        "dataset": "dev",
        "status": status,
        "metrics": {"wall_seconds": wall},
        "results": [
            {
                "entry_id": r["id"],
                "ground_truth_label": r.get("label", "TP"),
                "predicted_label": r.get("pred", "TP"),
                "elapsed_seconds": r["s"],
                "cost_usd": 0.0,
                "result_metadata": {
                    "run_id": f"{approach}-{r['id']}",
                    "context_path": "ctx",
                    "models_returned": ["m-returned"],
                    **({"retry_of_run_id": r["retry_of"], "attempt": 2} if "retry_of" in r else {}),
                },
            }
            for r in rows
        ],
    }
    (run_dir / f"dev_{approach}_results.json").write_text(json.dumps(payload), encoding="utf-8")


def _calls(run_dir: Path, approach: str, records: list[dict], condition: str = "full") -> None:
    with (run_dir / f"llm_calls_dev_{approach}.jsonl").open("a", encoding="utf-8") as fh:
        for r in records:
            fh.write(
                json.dumps(
                    {
                        "approach": approach,
                        "condition": condition,
                        "client_version": "1.0",
                        "model_requested": "vertex_ai/x",
                        "params_sent": {
                            "temperature_sent": False,
                            "seed_sent": False,
                            "num_retries_configured": None,
                        },
                    }
                    | r
                )
                + "\n"
            )


def _args(**kw) -> argparse.Namespace:
    base = {
        "budget_hours": 96.0,
        "owasp_alerts": 809,
        "owasp_genuine": 488,
        "min_genuine": 300,
        "other_runs": 1500,
        "price_in": None,
        "price_out": None,
        "smoke_ids": None,
        "conditions": ["full", "function-only"],
        "allow_partial": False,
    }
    return argparse.Namespace(**(base | kw))


E = "vulnhunterx-repo_auto"
P = "vulnhunterx-repo_prompt-only"
L = "vulnhunterx-repo_legacy"


@pytest.fixture()
def synthetic(tmp_path):
    """Two alerts, conditions full and function-only, parallelism 2 (each pair's wall
    time is half its run-seconds). enforced has 2 of its 3 repeats at full (a1 flips
    TP -> FP) and 1 in function-only."""
    d = tmp_path / "run"
    d.mkdir()
    (d / "run_config.json").write_text(
        json.dumps({"model": "x", "provider": "vertex", "jobs": 2, "llm_concurrency": 2}),
        encoding="utf-8",
    )

    def pair(name, s, **kw):
        rows = [{"id": "a1", "s": s, **kw.get("a1", {})}, {"id": "a2", "s": s, **kw.get("a2", {})}]
        _results(d, name, rows, wall=s)

    pair(f"{E}_full_r1", 10)
    pair(f"{E}_full_r2", 10, a1={"pred": "FP"})
    pair(f"{E}_function-only_r1", 12)
    pair(f"{P}_full_r1", 20)
    pair(f"{P}_function-only_r1", 22)
    pair(f"{L}_full_r1", 30, a2={"pred": "ERROR"})
    pair(f"{L}_function-only_r1", 32)
    pair("single-shot-cwe_full_r1", 2)
    t0 = "2026-11-27T10:00:{:02d}+00:00"
    _calls(
        d,
        f"{E}_full_r1",
        [
            {
                "run_id": f"{E}_full_r1-a1",
                "ts": t0.format(5),
                "latency_s": 5.0,
                "model_returned": "m-returned",
                "usage": {"input_tokens": 1000, "output_tokens": 100},
            },
            {
                "run_id": f"{E}_full_r1-a2",
                "ts": t0.format(20),
                "latency_s": 2.0,
                "error": {"type": "RateLimitError", "status_code": 429},
            },
        ],
    )
    _calls(
        d,
        "single-shot-cwe_full_r1",
        [
            {
                "run_id": "single-shot-cwe_full_r1-a1",
                "ts": t0.format(30),
                "latency_s": 1.0,
                "model_returned": "m-returned",
                "finish_reason": "length",
                "usage": {"input_tokens": 500, "output_tokens": 50},
            },
        ],
    )
    (d / "llm_calls_preflight.jsonl").write_text(
        json.dumps({"ts": t0.format(0), "latency_s": 0.5}) + "\n", encoding="utf-8"
    )
    return d


def test_capacity_totals_methods_and_parallelism(synthetic):
    rep = cap.analyse([synthetic], _args())
    # run-seconds 2 x (10+10+12+20+22+30+32+2) = 276; wall 138 -> parallelism 2.
    assert rep["totals"]["runs"] == 16 and rep["totals"]["failed_runs"] == 1
    assert rep["totals"]["wall_seconds"] == 138.0 and rep["totals"]["effective_parallelism"] == 2.0
    assert rep["totals"]["runs_per_hour"] == 417.4  # 16 runs / 138 s
    assert rep["methods"]["enforced"]["seconds_by_condition"] == {
        "full": 10.0,
        "function-only": 12.0,
    }
    assert rep["methods"]["single_call"]["calls_per_run"] == 0.5
    assert rep["methods"]["enforced"]["input_tokens_per_run"] == 167  # 1000 tokens / 6 runs
    assert rep["run_dirs"][0]["parallelism"] == [{"jobs": 2, "llm_concurrency": 2}]
    assert rep["run_dirs"][0]["preflight_calls"] == 1


def test_capacity_counts_rate_limits_and_latency(synthetic):
    calls = cap.analyse([synthetic], _args())["calls"]
    assert (
        calls["calls"] == 3
        and calls["rate_limited"] == 1
        and calls["errors_by_status"] == {"429": 1}
    )
    # Calls start at :00, :18, :29 -> first 429 after 18 s, all in one minute.
    assert calls["first_rate_limit_after_s"] == 18.0 and calls["busiest_minute_calls"] == 3
    assert calls["latency_s"]["p50"] == 2.0 and calls["latency_s"]["max"] == 5.0
    assert calls["models_returned"] == ["m-returned"] and calls["calls_without_returned_model"] == 0
    assert calls["finish_reasons"] == {"None": 1, "length": 1}


def test_capacity_flags_answers_cut_at_max_tokens_per_method(synthetic):
    rep = cap.analyse([synthetic], _args())
    assert rep["methods"]["single_call"]["calls_cut_at_max_tokens"] == 1
    assert rep["methods"]["enforced"]["calls_cut_at_max_tokens"] == 0
    assert any("finish_reason=length" in w for w in rep["warnings"])


def test_capacity_reports_varying_repeats(synthetic):
    rep = cap.analyse([synthetic], _args())["repeats"]
    assert rep["groups_varying"] == 1 and rep["statement"] == "repeats vary"
    assert rep["varying"] == [
        {"alert_id": "a1", "method": "enforced", "condition": "full", "predictions": ["FP", "TP"]}
    ]


def test_no_variation_is_not_a_conclusion_without_every_repeat(tmp_path):
    d = tmp_path / "run"
    for k in (1, 2):  # 2 of the 3 enforced repeats, same verdicts
        _results(d, f"{E}_full_r{k}", [{"id": "a1", "s": 1}], wall=1)
    rep = cap.analyse([d], _args(conditions=["full"]))["repeats"]
    assert rep["groups_short_of_repeats"] == 1 and "not a conclusion yet" in rep["statement"]
    _results(d, f"{E}_full_r3", [{"id": "a1", "s": 1}], wall=1)
    rep = cap.analyse([d], _args(conditions=["full"]))["repeats"]
    assert rep["statement"].startswith("no alert changed verdict")


def test_capacity_projection_per_hard_condition_is_provisional_on_an_incomplete_matrix(synthetic):
    rep = cap.analyse([synthetic], _args())
    proj = rep["projection"]["function-only"]
    # per alert: enforced 3*10 + 3*12, prompt 3*20 + 3*22, legacy 30 + 32, single 2 = 256 run-s;
    # / parallelism 2 = 128 s; 809 alerts = 28.8 h.
    assert proj["wall_seconds_per_owasp_alert"] == 128.0
    assert proj["owasp_all_alerts_hours"] == 28.8 and proj["decision"] == "all alerts"
    # enforced has 2 of 3 full repeats and 1 of 3 function-only repeats; prompt-only 1 of 3.
    assert proj["provisional"] is True and rep["matrix"]["complete"] is False
    assert "enforced/full/r3" in rep["matrix"]["missing_cells"]
    assert any("matrix is incomplete" in w for w in rep["warnings"])


def test_matrix_against_the_smoke_list(tmp_path):
    d = tmp_path / "run"
    for name, reps in ((E, 3), (P, 3), (L, 1)):
        for cond in ("full", "function-only"):
            for k in range(1, reps + 1):
                _results(
                    d, f"{name}_{cond}_r{k}", [{"id": "a1", "s": 1}, {"id": "a2", "s": 1}], wall=1
                )
    _results(d, "single-shot-cwe_full_r1", [{"id": "a1", "s": 1}, {"id": "a2", "s": 1}], wall=1)
    ids = tmp_path / "ids.txt"
    ids.write_text("a1\na2\n", encoding="utf-8")
    rep = cap.analyse([d], _args(smoke_ids=ids))
    assert (
        rep["matrix"]["complete"] is True
        and rep["projection"]["function-only"]["provisional"] is False
    )
    ids.write_text("a1\na2\na3\n", encoding="utf-8")  # a3 never ran
    rep = cap.analyse([d], _args(smoke_ids=ids))
    assert rep["matrix"]["complete"] is False
    assert {"cell": "single_call/full/r1", "missing_alerts": 1} in rep["matrix"]["short_cells"]


def test_capacity_cost_from_given_prices(synthetic):
    proj = cap.analyse([synthetic], _args(price_in=1.0, price_out=10.0))["projection"][
        "function-only"
    ]
    # enforced at full: 1000 in, 100 out over 4 runs -> (250*1 + 25*10)/1e6 = 0.0005 per run
    assert proj["cost_usd"]["per_run"]["enforced/full"] == 0.0005


@pytest.mark.parametrize(
    ("budget", "decision", "alerts", "genuine"),
    [
        (96.0, "all alerts", 809, 488),
        # (30 h * 3600 - 1500 * 10 s) / 150 s = 620 alerts; 620 * 488 / 809 = 373.99 -> 373
        (30.0, "stratified sample", 620, 373),
        # (20 h * 3600 - 15000 s) / 150 s = 380 alerts; 229 genuine < 300
        (20.0, "stop: fewer than 300 genuine alerts fit; Tuannt decides", 380, 229),
    ],
)
def test_projection_decisions(budget, decision, alerts, genuine):
    cells = {(m, c): 10.0 for m in cap.TEST_PLAN for c in ("full", "function-only")}
    proj = cap.projection(
        cells,
        1.0,
        hard="function-only",
        budget_hours=budget,
        owasp_alerts=809,
        owasp_genuine=488,
        min_genuine=300,
        other_runs=1500,
    )
    assert (proj["decision"], proj["owasp_alerts"], proj["owasp_genuine"]) == (
        decision,
        alerts,
        genuine,
    )


def test_projection_needs_every_method_in_both_conditions():
    cells = {("enforced", "full"): 1.0, ("enforced", "function-only"): 1.0}
    proj = cap.projection(
        cells,
        1.0,
        hard="function-only",
        budget_hours=96,
        owasp_alerts=809,
        owasp_genuine=488,
        min_genuine=300,
        other_runs=0,
    )
    assert "prompt_only/full" in proj["error"] and "single_call/full" in proj["error"]
    assert "single_call/function-only" not in proj["error"]  # the single call runs at full only


def test_unfinished_pair_is_refused_unless_partial_is_allowed(synthetic):
    file = next(synthetic.glob("*_legacy_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["status"] = "in_progress"
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="not 'completed'"):
        cap.analyse([synthetic], _args())
    rep = cap.analyse([synthetic], _args(allow_partial=True))
    assert rep["projection"]["function-only"]["provisional"] is True


def test_pair_without_wall_time_is_an_error(synthetic):
    file = next(synthetic.glob("*_legacy_full_r1_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["metrics"] = {}
    file.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DataError, match="no metrics.wall_seconds"):
        cap.analyse([synthetic], _args())


def test_stale_history_of_an_overwritten_pair_is_left_out(synthetic):
    _calls(
        synthetic,
        f"{E}_full_r1",
        [
            {
                "run_id": "old-run",
                "ts": "2026-11-27T09:00:00+00:00",
                "latency_s": 1.0,
                "model_returned": "m-returned",
                "usage": {"input_tokens": 99999, "output_tokens": 9999},
            },
        ],
    )
    (synthetic / "failed_first_attempts.jsonl").write_text(
        json.dumps(
            {
                "approach": f"{L}_full_r1",
                "entry_id": "a2",
                "run_id": "old-first",
                "elapsed_s": 500,
                "condition": "full",
                "route": "legacy",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rep = cap.analyse([synthetic], _args())
    assert (
        rep["calls"]["calls"] == 3
        and rep["methods"]["no_requirements"]["first_attempt_failures"] == 0
    )
    assert any("left out 1 call-log line(s) and 1 first attempt(s)" in w for w in rep["warnings"])


def test_mixed_parallelism_in_one_directory_is_flagged(synthetic):
    (synthetic / "invocations.jsonl").write_text(
        json.dumps({"jobs": 1, "llm_concurrency": 1})
        + "\n"
        + json.dumps({"jobs": 8, "llm_concurrency": 8})
        + "\n",
        encoding="utf-8",
    )
    rep = cap.analyse([synthetic], _args())
    assert any("invocations with different parallelism" in w for w in rep["warnings"])


def test_main_writes_the_report(synthetic, tmp_path, capsys):
    out = tmp_path / "capacity.json"
    assert (
        cap.main(
            [
                "--run-dir",
                str(synthetic),
                "--out",
                str(out),
                "--conditions",
                "full",
                "function-only",
            ]
        )
        == 0
    )
    assert json.loads(out.read_text(encoding="utf-8"))["totals"]["runs"] == 16
    assert "rate-limit errors reached the call log" in capsys.readouterr().out


def test_capacity_counts_first_attempts_and_their_time(tmp_path):
    d = tmp_path / "run"
    _results(
        d,
        f"{L}_full_r1",
        [{"id": "a1", "s": 30}, {"id": "a2", "s": 30, "pred": "ERROR", "retry_of": "first-a2"}],
        wall=33,
    )
    _results(d, f"{E}_full_r1", [{"id": "a1", "s": 10}, {"id": "a2", "s": 10}], wall=10)
    (d / "failed_first_attempts.jsonl").write_text(
        json.dumps(
            {
                "approach": f"{L}_full_r1",
                "entry_id": "a2",
                "elapsed_s": 6.0,
                "predicted": "ERROR",
                "route": "legacy",
                "condition": "full",
                "repeat": 1,
                "run_id": "first-a2",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rep = cap.analyse([d], _args(conditions=["full"]))
    legacy = rep["methods"]["no_requirements"]
    assert legacy["first_attempt_failures"] == 1 and legacy["first_attempt_failure_rate"] == 0.5
    assert legacy["failed_after_retry"] == 1
    assert (
        legacy["seconds_by_condition"]["full"] == 33.0
    )  # (30 + 30 + 6 s of the first attempt) / 2
    assert rep["methods"]["enforced"]["first_attempt_failures"] == 0
    assert any("first-attempt failure rates differ" in w for w in rep["warnings"])


# ── the real harness writes what the report reads ────────────────────────────


class _Stub(BenchmarkApproach):
    name = "vulnhunterx-repo"
    line_anchored = True

    def __init__(self, options):
        self.options = options

    def evaluate(self, entry):
        route = self.options.get("route", "auto")
        return BenchmarkResult(
            entry=entry,
            predicted_label="TP",
            confidence="Low",
            reasoning="stub",
            elapsed_seconds=0.25,
            result_metadata={
                "route": route,
                "decision_source": "policy",
                "models_returned": ["m"],
                "context_path": "ctx",
                "run_id": f"{entry.id}-{route}",
            },
        )


def test_capacity_reads_a_real_harness_directory_shared_by_two_invocations(tmp_path):
    out = tmp_path / "run"
    entries = [
        GroundTruthEntry(
            id=f"e{i}",
            source_dataset="synthetic",
            cwe_id="CWE-89",
            rule_id="java/sql-injection",
            file_path="A.java",
            function_name="",
            start_line=i + 1,
            lang="java",
            label="TP" if i < 2 else "FP",
            code_snippet="",
            metadata={},
            sink_line=i + 1,
        )
        for i in range(3)
    ]
    options = [
        "--model",
        "pinned-model",
        "--provider",
        "vertex",
        "--approach-option",
        "max_iterations=5",
        "--approach-option",
        "force_decision=false",
        "--no-force-decision",
        "--approach-option",
        "temperature=none",
        "--approach-option",
        "seed=none",
        "--approach-option",
        "citation_quote_check=true",
        "--approach-option",
        "policy_rules_prompt=true",
    ]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(rb, "_load_dataset", lambda *a, **k: entries)
        mp.setattr(
            rb,
            "_build_approach",
            lambda name, model, provider, dry, options=None: _Stub(options or {}),
        )
        mp.setattr(rb, "_setup_logging", lambda _d: None)
        for cond in ("full", "function-only"):
            argv = [
                "run_benchmark.py",
                "--dataset",
                "exp-stub",
                "--approach",
                "vulnhunterx-repo",
                "--ignore-quality-check",
                "--skip-preflight",
                "--quiet",
                "--anchor",
                "none",
                "--run-dir",
                str(out),
                "--repeats",
                "2",
                "--condition",
                cond,
                "-j",
                "1",
                "--llm-concurrency",
                "1",
                "--approach-option",
                "route=auto",
                "--approach-option",
                f"context_scope={'function' if cond == 'function-only' else 'full'}",
                *options,
            ]
            mp.setattr(sys, "argv", argv)
            assert rb.main() == 0
    config = json.loads((out / "run_config.json").read_text(encoding="utf-8"))
    assert config["jobs"] == 1 and config["llm_concurrency"] == 1
    walls = [
        json.loads(p.read_text(encoding="utf-8"))["metrics"]["wall_seconds"]
        for p in out.glob("*_results.json")
    ]
    assert len(walls) == 4  # 2 conditions x 2 repeats, all four kept in one directory
    rep = cap.analyse([out], _args())
    assert rep["totals"]["runs"] == 12 and rep["methods"]["enforced"]["seconds_per_run"] == 0.25
    assert rep["totals"]["wall_seconds"] == pytest.approx(sum(walls), abs=0.1)
    assert rep["repeats"]["groups_with_repeats"] == 6 and rep["repeats"]["groups_varying"] == 0
    assert "error" in rep["projection"]["function-only"]  # only the enforced method ran
    invocations = (out / "invocations.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(x)["condition"] for x in invocations] == ["full", "function-only"]


class _Flaky(_Stub):
    """e0 always fails; e1 fails on its first evaluation only; the rest succeed."""

    seen: dict[str, int] = {}

    def evaluate(self, entry):
        # A real approach needs the dataset's entry (snippet, repository metadata),
        # not the stub a checkpoint row is rebuilt from.
        assert entry.code_snippet == "SNIP" and entry.metadata == {"repo_name": "r"}, entry
        n = _Flaky.seen[entry.id] = _Flaky.seen.get(entry.id, 0) + 1
        if entry.id == "e0" or (entry.id == "e1" and n == 1):
            return BenchmarkResult(
                entry=entry,
                predicted_label="ERROR",
                confidence="",
                reasoning="api down",
                elapsed_seconds=0.5,
                result_metadata={
                    "route": "auto",
                    "end_reason": "error",
                    "run_id": f"{entry.id}-{n}",
                    "context_path": "ctx",
                },
            )
        return super().evaluate(entry)


def _run_flaky(out: Path, *extra: str, reset: bool = True) -> None:
    entries = [
        GroundTruthEntry(
            id=f"e{i}",
            source_dataset="synthetic",
            cwe_id="CWE-89",
            rule_id="java/sql-injection",
            file_path="A.java",
            function_name="",
            start_line=i + 1,
            lang="java",
            label="TP",
            code_snippet="SNIP",
            metadata={"repo_name": "r"},
            sink_line=i + 1,
        )
        for i in range(3)
    ]
    if reset:
        _Flaky.seen = {}
    argv = [
        "run_benchmark.py",
        "--dataset",
        "exp-stub",
        "--approach",
        "vulnhunterx-repo",
        "--ignore-quality-check",
        "--skip-preflight",
        "--quiet",
        "--anchor",
        "none",
        "--run-dir",
        str(out),
        "--repeats",
        "1",
        "--condition",
        "full",
        "-j",
        "1",
        "--approach-option",
        "route=auto",
        "--approach-option",
        "context_scope=full",
        "--model",
        "pinned-model",
        "--provider",
        "vertex",
        "--approach-option",
        "max_iterations=5",
        "--approach-option",
        "force_decision=false",
        "--no-force-decision",
        "--approach-option",
        "temperature=none",
        "--approach-option",
        "seed=none",
        "--approach-option",
        "citation_quote_check=true",
        "--approach-option",
        "policy_rules_prompt=true",
        *extra,
    ]
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(rb, "_load_dataset", lambda *a, **k: entries)
        mp.setattr(
            rb,
            "_build_approach",
            lambda name, model, provider, dry, options=None: _Flaky(options or {}),
        )
        mp.setattr(rb, "_setup_logging", lambda _d: None)
        mp.setattr(sys, "argv", argv)
        assert rb.main() == 0


def test_harness_retries_each_failed_run_once_and_keeps_the_first_attempt(tmp_path):
    out = tmp_path / "run"
    _run_flaky(out)
    data = json.loads(next(out.glob("*_results.json")).read_text(encoding="utf-8"))
    rows = {r["entry_id"]: r for r in data["results"]}
    assert len(data["results"]) == 3  # replaced in place, no duplicate row
    assert rows["e1"]["predicted_label"] == "TP"  # recovered by its one retry
    assert rows["e1"]["result_metadata"]["attempt"] == 2
    assert rows["e1"]["result_metadata"]["retry_of_run_id"] == "e1-1"
    assert rows["e0"]["predicted_label"] == "ERROR"  # still failed: kept and counted
    assert rows["e0"]["result_metadata"]["first_attempt_end_reason"] == "error"
    assert "attempt" not in rows["e2"]["result_metadata"]
    assert _Flaky.seen == {"e0": 2, "e1": 2, "e2": 1}  # once more, never twice
    first = [
        json.loads(line)
        for line in (out / "failed_first_attempts.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert sorted(f["entry_id"] for f in first) == ["e0", "e1"]
    assert all("reasoning" not in f for f in first)  # no error text on disk
    assert (
        json.loads((out / "run_config.json").read_text(encoding="utf-8"))["retry_failed_once"]
        is True
    )
    rep = cap.analyse([out], _args())
    assert rep["methods"]["enforced"]["first_attempt_failures"] == 2
    assert rep["methods"]["enforced"]["failed_after_retry"] == 1


def test_an_interrupted_pair_gets_its_retries_on_resume_and_keeps_its_wall_time(tmp_path):
    out = tmp_path / "run"
    _run_flaky(out, "--no-retry-failed")
    # As if the process stopped after the first pass: the pair is still in progress.
    file = next(out.glob("*_results.json"))
    data = json.loads(file.read_text(encoding="utf-8"))
    data["status"] = "in_progress"
    data["metrics"]["wall_seconds"] = 100.0
    file.write_text(json.dumps(data), encoding="utf-8")
    _run_flaky(out, "--resume", reset=False)
    data = json.loads(file.read_text(encoding="utf-8"))
    rows = {r["entry_id"]: r for r in data["results"]}
    assert rows["e1"]["predicted_label"] == "TP" and rows["e1"]["result_metadata"]["attempt"] == 2
    assert rows["e0"]["result_metadata"]["attempt"] == 2
    assert _Flaky.seen == {"e0": 2, "e1": 2, "e2": 1}  # the resume ran only the two retries
    assert data["metrics"]["wall_seconds"] >= 100.0  # the first session's time is kept
    first = (out / "failed_first_attempts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(first) == 2


def test_a_group_whose_every_repeat_failed_blocks_the_no_variation_conclusion(tmp_path):
    d = tmp_path / "run"
    for k in (1, 2, 3):
        _results(
            d,
            f"{E}_full_r{k}",
            [{"id": "a1", "s": 1}, {"id": "a2", "s": 1, "pred": "ERROR"}],
            wall=1,
        )
    rep = cap.analyse([d], _args(conditions=["full"]))["repeats"]
    assert rep["groups_short_of_repeats"] == 1 and "not a conclusion yet" in rep["statement"]


def test_projection_is_provisional_without_smoke_ids_and_says_why(synthetic):
    proj = cap.analyse([synthetic], _args())["projection"]["function-only"]
    assert (
        "no --smoke-ids: the alert population was inferred from the data"
        in proj["provisional_reasons"]
    )


def test_a_pair_run_again_without_resume_is_detected():
    invs = [
        {
            "approaches": ["vulnhunterx-repo"],
            "approach_options": {"route": "auto"},
            "condition": "full",
        },
        {
            "approaches": ["vulnhunterx-repo"],
            "approach_options": {"route": "auto"},
            "condition": "full",
            "resume": True,
        },  # a resume is not a re-run
        {
            "approaches": ["vulnhunterx-repo"],
            "approach_options": {"route": "prompt-only"},
            "condition": "full",
        },
    ]
    assert cap.rerun_pairs(invs) == []
    invs.append(
        {
            "approaches": ["vulnhunterx-repo"],
            "approach_options": {"route": "auto"},
            "condition": "full",
        }
    )
    assert cap.rerun_pairs(invs) == ["vulnhunterx-repo/auto/full/r1"]


def test_interleaved_single_repeat_invocations_are_not_reruns():
    def inv(route, first, **extra):
        return {"approaches": ["vulnhunterx-repo"], "approach_options": {"route": route},
                "condition": "full", "repeats": 1, "first_repeat": first, **extra}  # fmt: skip

    # enforced r1, prompt-only r1, enforced r2, prompt-only r2: all different repeats
    invs = [inv("auto", 1), inv("prompt-only", 1), inv("auto", 2), inv("prompt-only", 2)]
    assert cap.rerun_pairs(invs) == []
    # the same repeat run again without --resume is a re-run; a resume of it is not
    assert cap.rerun_pairs([*invs, inv("auto", 2)]) == ["vulnhunterx-repo/auto/full/r2"]
    assert cap.rerun_pairs([*invs, inv("auto", 2, resume=True)]) == []
    # an invocation of 3 repeats covers r1..r3, so r2 afterwards is a re-run
    assert cap.rerun_pairs([{**inv("auto", 1), "repeats": 3}, inv("auto", 2)]) == [
        "vulnhunterx-repo/auto/full/r2"
    ]


def test_resume_together_with_only_entries_is_a_rerun_of_the_listed_rows():
    def inv(**extra):
        return {"approaches": ["vulnhunterx-repo"], "approach_options": {"route": "auto"},
                "condition": "full", "repeats": 1, "first_repeat": 2, **extra}  # fmt: skip

    # the harness drops and runs again the rows named by --only-entries, even with --resume
    assert cap.rerun_pairs([inv(), inv(resume=True, only_entries="ids.txt")]) == [
        "vulnhunterx-repo/auto/full/r2"
    ]
    assert cap.rerun_pairs([inv(), inv(resume=True)]) == []


def test_freeze_instrument_check_audits_the_calls_of_a_replaced_first_attempt():
    from scripts.exp.b5_data import Run
    from scripts.exp.b5_freeze_checks import instrument

    run = Run(
        alert_id="a1",
        label="TP",
        method="enforced",
        condition="full",
        repeat=1,
        predicted="TP",
        run_id="second",
        models_returned=("m",),
        has_context_path=True,
        retry_of_run_id="first",
    )
    good = {
        "run_id": "second",
        "client_version": "1",
        "params_sent": {},
        "model_returned": "m",
        "usage": {"input_tokens": 1},
    }
    # A successful call of the discarded first attempt that lacks its returned model ID.
    bad_first = {
        "run_id": "first",
        "client_version": "1",
        "params_sent": {},
        "usage": {"input_tokens": 1},
    }
    rep = instrument([run], [good, bad_first])
    assert rep["calls_checked"] == 2 and rep["passed"] is False
    assert any("no returned model id" in p for p in rep["problems"])


def test_no_retry_failed_turns_the_retry_off(tmp_path):
    out = tmp_path / "run"
    _run_flaky(out, "--no-retry-failed")
    assert not (out / "failed_first_attempts.jsonl").exists()
    assert _Flaky.seen == {"e0": 1, "e1": 1, "e2": 1}
