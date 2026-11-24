# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B1 / B1b through the real harness: ``vulnhunterx-repo`` -> engine -> policy
registry -> ``LLMClient`` -> mocked ``litellm.completion``.

Checks that ``route=prompt-only`` takes the model's verdict and records the
diagnostics, that the enforced route computes it, that both see the same prompt,
and that the experiment switches change nothing while they are off.
"""

from __future__ import annotations

import json
from unittest.mock import patch

import exp_world as w
import pytest

_SYSTEM_AND_USER = []


@pytest.fixture()
def world(tmp_path):
    return w.build_world(tmp_path)


def _capture(mock_completion, replies):
    """Make the mocked model return ``replies`` in turn; return the sent prompts."""
    sent: list[str] = []
    queue = list(replies)

    def fake(**kw):
        sent.append(json.dumps(kw["messages"]))
        return w.response(queue.pop(0) if len(queue) > 1 else queue[0])

    mock_completion.side_effect = fake
    return sent


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_prompt_only_route_takes_the_models_verdict_and_records_diagnostics(mock_completion, world):
    sent = _capture(
        mock_completion,
        [w.answer(w.TP_FACTS, verdict="True Positive", confidence_level=4)],
    )
    result = w.approach(world, route="prompt-only").evaluate(w.entry())

    meta = result.result_metadata
    assert meta["decision_source"] == "prompt_only", result.reasoning
    assert meta["route"] == "prompt-only" and meta["policy_rules_prompt"] is True
    assert result.predicted_label == "TP"
    assert meta["end_reason"] == "model_verdict"
    record = meta["policy_decision"]
    assert record["variant"] == "prompt_only" and record["family"] == "sql_injection_java"
    assert record["model_verdict"] == "True Positive" and record["confidence_level"] == 4
    assert record["diagnostic_with_admissibility"] == "True Positive"
    assert record["claimed_facts"]["query_channel"] == "SQL_TEXT_PATH_FOUND"
    assert "Verdict table (apply in this order)" in sent[0]
    assert "A comment is not evidence" in sent[0]


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_prompt_only_dismisses_what_the_evidence_check_would_not(mock_completion, world):
    facts = {
        **w.TP_FACTS,
        "neutralization_coverage": {"value": "ALL_REACHING_PATHS", "evidence": ["D1"]},
    }
    _capture(mock_completion, [w.answer(facts, verdict="False Positive", confidence_level=5)])

    result = w.approach(world, route="prompt-only").evaluate(w.entry())

    assert result.predicted_label == "FP"
    record = result.result_metadata["policy_decision"]
    assert record["diagnostic_without_admissibility"] == "False Positive"
    assert record["diagnostic_with_admissibility"] != "False Positive"


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_enforced_route_computes_the_verdict_and_ignores_the_models(mock_completion, world):
    facts = {
        **w.TP_FACTS,
        "neutralization_coverage": {"value": "ALL_REACHING_PATHS", "evidence": ["D1"]},
    }
    _capture(mock_completion, [w.answer(facts, verdict="False Positive", confidence_level=5)])

    result = w.approach(world, policy_rules_prompt="true").evaluate(w.entry())

    meta = result.result_metadata
    assert meta["decision_source"] == "policy"
    assert result.predicted_label != "FP"  # the evidence check keeps the alert open
    assert meta["policy_decision"]["variant"] == "enforced"
    assert meta["policy_decision"]["model_verdict"] == "False Positive"


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_both_variants_see_the_same_first_prompt(mock_completion, world):
    prompts = {}
    for route in ("auto", "prompt-only"):
        sent = _capture(mock_completion, [w.answer(w.TP_FACTS, verdict="True Positive")])
        w.approach(world, route=route, policy_rules_prompt="true").evaluate(w.entry())
        prompts[route] = sent[0]
    assert prompts["auto"] == prompts["prompt-only"]


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_switches_off_keep_the_production_prompt_and_record(mock_completion, world):
    sent = _capture(mock_completion, [w.answer(w.TP_FACTS)])
    result = w.approach(world).evaluate(w.entry())

    assert "Do NOT decide a free-text verdict" in sent[0]
    assert "Verdict table" not in sent[0]
    meta = result.result_metadata
    assert meta["decision_source"] == "policy"
    assert "variant" not in meta["policy_decision"]  # the production record is unchanged
    assert meta["citation_quote_check"] is False and meta["context_scope"] == "full"


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_quote_check_through_the_harness(mock_completion, world):
    # Bare ids: with the check on, the L citations carry no quote and do not count.
    _capture(mock_completion, [w.answer(w.TP_FACTS)])
    bare = w.approach(world, citation_quote_check="true", policy_rules_prompt="true").evaluate(
        w.entry()
    )
    assert bare.predicted_label != "TP"
    assert bare.result_metadata["policy_decision"]["rejected_citations"]

    # A real code line of the slice counts.
    good = w.quoted(w.TP_FACTS, "st.executeQuery(sql);")
    _capture(mock_completion, [w.answer(good)])
    ok = w.approach(world, citation_quote_check="true", policy_rules_prompt="true").evaluate(
        w.entry()
    )
    assert ok.predicted_label == "TP", ok.reasoning
    assert ok.result_metadata["policy_decision"]["rejected_citations"] == []


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_iteration_limit_without_decision_is_recorded_not_dismissed(mock_completion, world):
    _capture(mock_completion, [json.dumps({"fact_slots": {}, "reasoning": "unsure"})])
    result = w.approach(world, route="prompt-only", max_iterations="2").evaluate(w.entry())
    assert result.predicted_label == "NMD"
    meta = result.result_metadata
    assert meta["decision_source"] == "prompt_only"
    assert meta["policy_decision"]["variant"] == "prompt_only"


def test_unknown_route_and_scope_are_refused(world):
    with pytest.raises(ValueError):
        w.approach(world, route="enforced")
    with pytest.raises(ValueError):
        w.approach(world, context_scope="class")
