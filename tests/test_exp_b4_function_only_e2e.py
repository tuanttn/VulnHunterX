# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B4 end to end: in function-only scope no run retrieves anything outside the
flagged method, whatever the route (no-requirements, enforced, prompt-only).

A sentinel sits in a sibling method, in the caller and in another class. A mocked
model asks for all of them; the sentinel must not reach any message. A control run
with the full scope shows the sentinel does reach the model, so the capture sees
the prompts. Real tree-sitter context CSVs are used.
"""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

import exp_world as w

_SENTINEL = "ZZOUTSIDEZZ"

_A = """package com.acme;

public class A {
    public void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement st)
            throws Exception {
        String id = request.getParameter("id");
        String sql = "SELECT * FROM users WHERE id = '" + id + "'";
        st.executeQuery(sql);
    }

    public String helper() {
        return "ZZOUTSIDEZZ-helper";
    }
}
"""

_B = """package com.acme;

public class B {
    public void call(A a, javax.servlet.http.HttpServletRequest request, java.sql.Statement st)
            throws Exception {
        String note = "ZZOUTSIDEZZ-caller";
        a.run(request, st);
    }
}
"""

_ASKS = ["function:helper", "caller:run", "class:B", "all_callers:run"]


@pytest.fixture()
def world(tmp_path):
    world = w.build_world(tmp_path, {"com/acme/A.java": _A, "com/acme/B.java": _B})
    w.extract_context(world)
    return world


def _legacy_replies():
    ask = {
        "answers": [],
        "verdict": "Needs More Data",
        "confidence": "Low",
        "reasoning": "need more",
        "context_needed": _ASKS,
    }
    done = {
        "answers": [],
        "verdict": "Needs More Data",
        "confidence": "Low",
        "reasoning": "still unsure",
    }
    return [json.dumps(ask), json.dumps(done)]


def _policy_replies():
    open_slot = {
        **w.TP_FACTS,
        "neutralization_coverage": {"value": "UNRESOLVED", "evidence": []},
    }
    requests = [
        {"kind": kind, "subject": subject, "for_slot": "neutralization_coverage"}
        for kind, subject in (
            ("function", "helper"),
            ("caller", "run"),
            ("struct", "B"),
            ("all_callers", "run"),
        )
    ]
    ask = w.answer(open_slot, evidence_requests=requests, verdict="Needs More Data")
    done = w.answer(w.TP_FACTS, verdict="True Positive", confidence_level=4)
    return [ask, done]


def _capture(mock_completion, replies):
    sent: list[str] = []
    queue = list(replies)

    def fake(**kw):
        sent.append(json.dumps(kw["messages"]))
        return w.response(queue.pop(0) if len(queue) > 1 else queue[0])

    mock_completion.side_effect = fake
    return sent


def _entry():
    return w.entry(file="com/acme/A.java", line=8)


_ROUTES = [
    ("legacy", _legacy_replies),
    ("auto", _policy_replies),
    ("prompt-only", _policy_replies),
]


@pytest.mark.parametrize("route, replies", _ROUTES, ids=[r for r, _ in _ROUTES])
@patch("vuln_hunter_x.verification.engine.detect_frameworks_for")
@patch("vuln_hunter_x.verification.engine.commented_out_symbol")
@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_function_scope_retrieves_nothing_outside_the_flagged_method(
    mock_completion, mock_unwired, mock_frameworks, route, replies, world
):
    sent = _capture(mock_completion, replies())
    approach = w.approach(
        world,
        route=route,
        context_scope="function",
        citation_quote_check="true",
        policy_rules_prompt="true",
    )
    result = approach.evaluate(_entry())

    assert result.result_metadata["context_scope"] == "function"
    assert result.predicted_label != "ERROR", result.reasoning
    assert len(sent) >= 2, "the model was never asked a second time"
    everything = "\n".join(sent)
    assert _SENTINEL not in everything
    assert "st.executeQuery(sql);" in everything  # the flagged method is there
    assert "Outside the allowed context" in sent[1]  # the refusals the model saw
    # No repository signal ran either.
    mock_unwired.assert_not_called()
    mock_frameworks.assert_not_called()


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_control_full_scope_does_reach_the_sentinel(mock_completion, world):
    sent = _capture(mock_completion, _legacy_replies())
    result = w.approach(world, route="legacy").evaluate(_entry())
    assert result.predicted_label != "ERROR", result.reasoning
    assert _SENTINEL in "\n".join(sent)


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_function_scope_never_asks_the_repository_provider(mock_completion, world):
    sent = _capture(mock_completion, _legacy_replies())
    with (
        patch(
            "vuln_hunter_x.context.provider.ContextProvider.get_additional_context",
            side_effect=AssertionError("repository provider was used"),
        ),
        patch(
            "vuln_hunter_x.context.provider.ContextProvider.resolve_evidence",
            side_effect=AssertionError("repository provider was used"),
        ),
    ):
        result = w.approach(world, route="legacy", context_scope="function").evaluate(_entry())
    assert result.predicted_label != "ERROR", result.reasoning
    assert sent


# ---- the scope refuses to run on a slice that is not the method ----

_LAMBDA = """package com.acme;

public class C {
    public void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement st) {
        String id = request.getParameter("id");
        Runnable job = () -> {
            try {
                st.executeQuery("SELECT " + id);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        };
        job.run();
    }
}
"""

_FIELD = """package com.acme;

public class D {
    static final String QUERY = "SELECT " + System.getProperty("user.name");

    public void run() {
    }
}
"""


@pytest.mark.parametrize(
    "source, line, why",
    [
        (_LAMBDA, 8, "is not the enclosing method"),
        (_FIELD, 4, "not inside a method"),
    ],
    ids=["lambda-slice", "field-initializer"],
)
@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_slice_that_is_not_the_method_is_an_error_and_makes_no_model_call(
    mock_completion, source, line, why, tmp_path
):
    world = w.build_world(tmp_path, {"com/acme/X.java": source})
    w.extract_context(world)
    result = w.approach(world, context_scope="function").evaluate(
        w.entry(file="com/acme/X.java", line=line, flow=[])
    )
    assert result.predicted_label == "ERROR"
    assert result.result_metadata["end_reason"] == "function_scope_gate"
    assert why in result.reasoning
    mock_completion.assert_not_called()


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_lambda_slice_runs_in_full_scope(mock_completion, tmp_path):
    """The lambda case is a real one: without the scope the same alert is analysed."""
    world = w.build_world(tmp_path, {"com/acme/X.java": _LAMBDA})
    w.extract_context(world)
    _capture(mock_completion, [w.answer(w.TP_FACTS)])
    result = w.approach(world).evaluate(w.entry(file="com/acme/X.java", line=8, flow=[]))
    assert result.predicted_label != "ERROR", result.reasoning
