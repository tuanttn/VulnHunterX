# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""B1: the prompt-only variant next to the enforced one.

Both variants get the same prompt, retrieval steps, budgets and status texts.
They differ only in the evidence check and in who computes the verdict. The
prompt-only variant takes the model's verdict; what the policy table would
decide is recorded for diagnosis and never changes the result.
"""

from __future__ import annotations

import pytest

from vuln_hunter_x.context.evidence import (
    EvidenceResult,
    EvidenceScope,
    EvidenceStatus,
    SourceRef,
)
from vuln_hunter_x.core.types import Finding
from vuln_hunter_x.llm.decision_strategy import Abstain, Finalize, Repair, Retrieve
from vuln_hunter_x.verification.policy.closure import PolicyClosureController
from vuln_hunter_x.verification.policy.ledger import EvidenceLedger
from vuln_hunter_x.verification.policy.loader import load_policy_registry
from vuln_hunter_x.verification.policy.models import FP, NMD, TP
from vuln_hunter_x.verification.policy.prompt_only import PromptOnlyClosureController

_POLICY = load_policy_registry().resolve_family(
    cwe_ids=["CWE-89"], rule_id="java/sql-injection", lang="java"
)
assert _POLICY is not None

_SLICE = 'String sql = "SELECT 1 WHERE n = \'" + p + "\'";\nstmt.executeQuery(sql);\n'

# Every decisive fact of a False Positive, each cited to what the profile accepts.
_FP_SLOTS = {
    "sink_binding": ("QUALIFYING_RELATIONAL_SQL_SINK", ["L1"]),
    "attacker_control": ("PROVEN", ["D1"]),
    "flow_to_sink": ("REACHES", ["D1"]),
    "query_channel": ("SQL_TEXT_PATH_FOUND", ["L1"]),
    "neutralization_coverage": ("ALL_REACHING_PATHS", ["L1"]),
}


def _finding() -> Finding:
    return Finding(
        rule_id="java/sql-injection",
        message="sql",
        file="A.java",
        start_line=2,
        end_line=2,
        repo_name="app",
        lang="java",
        cwe_ids=["CWE-89"],
        dataflow_path=[],
    )


def _ledger() -> EvidenceLedger:
    led = EvidenceLedger()
    led.add_local_slice(SourceRef("app", "java", "A.java", 1, 2), _SLICE)  # L1
    led.add_scanner_dataflow("A.java:1 -> A.java:2")  # D1
    return led


class _Provider:
    def __init__(self, status=EvidenceStatus.FOUND):
        self.status = status
        self.calls: list[str] = []

    def resolve_evidence(self, repo_name, lang, requests):
        out = {}
        for r in requests:
            self.calls.append(r.raw_request)
            out[r.request_key] = EvidenceResult(
                request=r,
                status=self.status,
                prompt_content="int helper = 1;",
                scope=EvidenceScope.REPOSITORY_INDEX,
                exhaustive=False,
            )
        return out


def _make(cls, provider=None, **kw):
    return cls(
        policy=_POLICY,
        provider=provider or _Provider(),
        finding=_finding(),
        model="m",
        ledger=_ledger(),
        **kw,
    )


def _enforced(provider=None, **kw):
    return _make(PolicyClosureController, provider, rules_prompt=True, **kw)


def _prompt_only(provider=None, **kw):
    return _make(PromptOnlyClosureController, provider, **kw)


def _answer(slots=None, *, verdict=None, level=None, requests=None):
    chosen = slots or _FP_SLOTS
    raw: dict = {
        "fact_slots": {
            slot: {"value": value, "evidence": evidence}
            for slot, (value, evidence) in chosen.items()
        },
        "reasoning": "r",
    }
    if verdict is not None:
        raw["verdict"] = verdict
    if level is not None:
        raw["confidence_level"] = level
    if requests:
        raw["evidence_requests"] = requests
    return raw


_UNSUPPORTED_CLAIM = {  # the model claims all-path neutralization but cites only the data flow
    **_FP_SLOTS,
    "neutralization_coverage": ("ALL_REACHING_PATHS", ["D1"]),
}
_ASK = [{"kind": "function", "subject": "helper", "for_slot": "neutralization_coverage"}]


# ---- shared text and parsing ----


def test_prompt_is_identical_in_both_variants():
    assert _enforced().initial_instructions() == _prompt_only().initial_instructions()


def test_prompt_only_always_states_every_rule():
    ctrl = _make(PromptOnlyClosureController)  # no rules_prompt argument
    assert "Verdict table" in ctrl.initial_instructions()


def test_followup_and_repair_texts_are_identical():
    e, p = _enforced(), _prompt_only()
    open_slot = {**_FP_SLOTS, "neutralization_coverage": ("UNRESOLVED", [])}
    answer = _answer(open_slot, verdict=NMD, requests=_ASK)
    ea, pa = e.evaluate(answer), p.evaluate(answer)
    assert isinstance(ea, Retrieve) and isinstance(pa, Retrieve)
    assert ea.followup_prompt == pa.followup_prompt
    assert "scope=repository_index, complete=no" in pa.followup_prompt
    bad = {"fact_slots": {"nope": {"value": "X"}}}
    er, pr = _enforced().evaluate(bad), _prompt_only().evaluate(bad)
    assert isinstance(er, Repair) and isinstance(pr, Repair)
    assert er.repair_prompt == pr.repair_prompt


def test_same_answer_parses_to_the_same_facts():
    answer = _answer(_UNSUPPORTED_CLAIM, verdict=FP, level=4)
    e, p = _enforced(), _prompt_only()
    e.evaluate(answer)
    p.evaluate(answer)
    assert e.last_record["claimed_facts"] == p.last_record["claimed_facts"]
    assert e.last_record["claimed_facts"]["neutralization_coverage"] == "ALL_REACHING_PATHS"
    assert e.last_record["admissible_facts"] == p.last_record["admissible_facts"]


# ---- the two code steps ----


def test_enforced_ignores_the_models_verdict_and_the_evidence_check_blocks_the_claim():
    ctrl = _enforced()
    action = ctrl.evaluate(_answer(_UNSUPPORTED_CLAIM, verdict=FP, level=5))
    assert isinstance(action, Abstain) and action.verdict.verdict == NMD
    assert ctrl.last_record["model_verdict"] == FP


def test_prompt_only_takes_the_models_verdict_without_the_evidence_check():
    ctrl = _prompt_only()
    action = ctrl.evaluate(_answer(_UNSUPPORTED_CLAIM, verdict="False Positive", level=4))
    assert isinstance(action, Finalize) and action.verdict.verdict == FP
    rec = ctrl.last_record
    assert rec["variant"] == "prompt_only"
    assert rec["diagnostic_without_admissibility"] == FP  # the claims alone would close it
    assert rec["diagnostic_with_admissibility"] == NMD  # the evidence check would not
    assert "neutralization_coverage" not in rec["admissible_facts"]
    assert action.verdict.confidence == "High" and action.verdict.confidence_score == 0.8
    assert ctrl.last_decision.terminal_reason == "model_verdict"


def test_prompt_only_true_positive_and_confidence_labels():
    slots = {**_FP_SLOTS, "neutralization_coverage": ("BYPASS_PATH_FOUND", ["L1"])}
    slots["query_channel"] = ("SQL_TEXT_PATH_FOUND", ["L1"])
    for level, label in [(1, "Low"), (2, "Low"), (3, "Medium"), (4, "High"), (5, "High")]:
        ctrl = _prompt_only()
        action = ctrl.evaluate(_answer(slots, verdict="True Positive", level=level))
        assert isinstance(action, Finalize) and action.verdict.verdict == TP
        assert action.verdict.confidence == label


def test_prompt_only_missing_or_invalid_confidence_counts_as_one():
    ctrl = _prompt_only()
    action = ctrl.evaluate(_answer(verdict="False Positive", level="very sure"))
    assert isinstance(action, Finalize)
    assert ctrl.last_record["confidence_level"] == 1
    assert ctrl.last_record["confidence_level_valid"] is False
    assert action.verdict.confidence == "Low"


def test_prompt_only_missing_verdict_is_needs_more_data_without_extra_turn():
    ctrl = _prompt_only()
    action = ctrl.evaluate(_answer())  # no verdict at all
    assert isinstance(action, Abstain) and action.verdict.verdict == NMD
    assert ctrl.last_decision.terminal_reason == "model_verdict_missing"


def test_prompt_only_invalid_verdict_word_is_missing():
    ctrl = _prompt_only()
    action = ctrl.evaluate(_answer(verdict="probably safe"))
    assert isinstance(action, Abstain)
    assert ctrl.last_decision.terminal_reason == "model_verdict_missing"


# ---- budgets: the same retrieval steps ----


def _drive(ctrl, answer, rounds=6):
    """Feed the same answer until the controller stops; return (#retrieves, last action)."""
    retrieves = 0
    for _ in range(rounds):
        action = ctrl.evaluate(answer)
        if not isinstance(action, Retrieve):
            return retrieves, action
        retrieves += 1
        answer = {  # a new subject each round so the request is never a repeat
            **answer,
            "evidence_requests": [
                {
                    "kind": "function",
                    "subject": f"helper{retrieves}",
                    "for_slot": "neutralization_coverage",
                }
            ],
        }
    return retrieves, action


def test_both_variants_stop_retrieving_at_the_same_round():
    answer = _answer(
        {**_UNSUPPORTED_CLAIM, "neutralization_coverage": ("UNRESOLVED", [])},
        verdict=NMD,
        requests=_ASK,
    )
    e_rounds, e_last = _drive(_enforced(), answer)
    p_rounds, p_last = _drive(_prompt_only(), answer)
    assert e_rounds == p_rounds == 3
    assert isinstance(e_last, Abstain) and isinstance(p_last, Abstain)
    assert e_last.verdict.reasoning.endswith(
        "[policy:sql_injection_java retrieval_budget_exhausted]"
    )
    assert p_last.verdict.reasoning.endswith(
        "[policy:sql_injection_java retrieval_budget_exhausted]"
    )


def test_prompt_only_serves_the_slots_the_model_left_open_and_the_ones_it_asked_about():
    prov = _Provider()
    ctrl = _prompt_only(prov)
    answer = _answer(
        {**_FP_SLOTS, "neutralization_coverage": ("UNRESOLVED", [])},
        verdict=NMD,
        requests=[
            {"kind": "function", "subject": "open", "for_slot": "neutralization_coverage"},
            {"kind": "function", "subject": "asked", "for_slot": "sink_binding"},
        ],
    )
    assert isinstance(ctrl.evaluate(answer), Retrieve)
    assert prov.calls == ["function:open", "function:asked"]


def test_a_request_for_a_non_decisive_slot_is_never_served():
    prov = _Provider()
    answer = _answer(
        verdict=NMD,
        requests=[{"kind": "function", "subject": "x", "for_slot": "production_scope"}],
    )
    assert isinstance(_prompt_only(prov).evaluate(answer), Abstain) and prov.calls == []


def test_quote_check_feeds_only_the_diagnostic_in_prompt_only():
    quoted = _prompt_only(require_quotes=True)
    action = quoted.evaluate(_answer(verdict="False Positive", level=3))
    assert isinstance(action, Finalize) and action.verdict.verdict == FP
    assert quoted.last_record["rejected_citations"]  # unquoted L citations
    assert quoted.last_record["diagnostic_with_admissibility"] == NMD


@pytest.mark.parametrize("cls", [PolicyClosureController, PromptOnlyClosureController])
def test_record_exists_before_any_turn(cls):
    assert _make(cls).last_record == {"variant": cls.variant}


def test_a_slot_the_model_claims_but_asks_about_is_served_in_prompt_only():
    """The model claims neutralization on weak evidence and asks for the helper.

    Enforced opens the slot (its citation fails the evidence check); prompt-only has
    no check, so it opens the slot because the model itself asked. Both variants
    then retrieve through the same budget code."""
    claim = {**_FP_SLOTS, "neutralization_coverage": ("ALL_REACHING_PATHS", ["D1"])}
    answer = _answer(claim, verdict=NMD, requests=_ASK)
    e_prov, p_prov = _Provider(), _Provider()
    assert isinstance(_enforced(e_prov).evaluate(answer), Retrieve)
    assert isinstance(_prompt_only(p_prov).evaluate(answer), Retrieve)
    assert e_prov.calls == p_prov.calls == ["function:helper"]
