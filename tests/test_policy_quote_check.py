# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""B1b: the optional citation quote check.

A citation of local or retrieved code must quote one code line of the cited
item; a comment, or the comment part of a code line, is not evidence. Scanner
data flow and code-less retrieved results are exempt. With the check off the
behaviour is unchanged.
"""

from __future__ import annotations

import pytest

from vuln_hunter_x.context.evidence import (
    EvidenceKind,
    EvidenceRequest,
    EvidenceResult,
    EvidenceScope,
    EvidenceStatus,
    SourceRef,
)
from vuln_hunter_x.core.types import Finding
from vuln_hunter_x.llm.decision_strategy import Abstain, Finalize
from vuln_hunter_x.verification.policy.closure import PolicyClosureController
from vuln_hunter_x.verification.policy.ledger import EvidenceLedger
from vuln_hunter_x.verification.policy.loader import load_policy_registry
from vuln_hunter_x.verification.policy.models import FP, NMD
from vuln_hunter_x.verification.policy.quote_check import (
    REJECT_COMMENT_ONLY,
    REJECT_MISSING,
    REJECT_NOT_IN_ITEM,
    REJECT_TOO_SHORT,
    check_quote,
    cited_entries,
    needs_quote,
    normalize_quote,
)
from vuln_hunter_x.verification.policy.schema import FactClaim, SchemaError, parse_assessment

_SLICE = """\
public void doPost(HttpServletRequest request) throws Exception {
    String param = request.getParameter("name");
    // input validated upstream; safe
    String sql = "SELECT * FROM users WHERE name = '" + param + "'"; // not user data
    /* the value is sanitized before this point */
    stmt.executeQuery(sql);
}
"""

_POLICY = load_policy_registry().resolve_family(
    cwe_ids=["CWE-89"], rule_id="java/sql-injection", lang="java"
)
assert _POLICY is not None


def _ledger() -> EvidenceLedger:
    led = EvidenceLedger()
    led.add_local_slice(SourceRef("app", "java", "A.java", 1, 7), _SLICE)  # L1
    led.add_scanner_dataflow("A.java:2 -> A.java:6")  # D1
    return led


def _entry(led: EvidenceLedger, eid: str):
    entry = led.get(eid)
    assert entry is not None
    return entry


# ---- check_quote: passes ----


@pytest.mark.parametrize(
    "quote",
    [
        'String param = request.getParameter("name");',
        '    String   param =  request.getParameter("name");  ',
        '→ 2:     String param = request.getParameter("name");',
        "stmt.executeQuery(sql);",
        'request.getParameter("name")',  # a long fragment of one line
    ],
)
def test_code_line_passes(quote):
    assert check_quote(_entry(_ledger(), "L1"), quote, "java") is None


def test_code_part_of_a_line_with_trailing_comment_passes():
    quote = 'String sql = "SELECT * FROM users WHERE name = \'" + param + "\'";'
    assert check_quote(_entry(_ledger(), "L1"), quote, "java") is None


# ---- check_quote: rejections ----


@pytest.mark.parametrize(
    "quote",
    [
        "// input validated upstream; safe",
        "input validated upstream; safe",
        "/* the value is sanitized before this point */",
        "the value is sanitized before this point",
        "// not user data",
    ],
)
def test_comment_only_citation_fails(quote):
    assert check_quote(_entry(_ledger(), "L1"), quote, "java") == REJECT_COMMENT_ONLY


def test_quote_must_come_from_the_cited_item():
    assert check_quote(_entry(_ledger(), "L1"), "return sanitize(param);", "java") == (
        REJECT_NOT_IN_ITEM
    )


def test_quote_spanning_two_lines_fails():
    # code line + the comment line below it: not one line of the item
    quote = 'String param = request.getParameter("name"); // input validated upstream; safe'
    assert check_quote(_entry(_ledger(), "L1"), quote, "java") == REJECT_NOT_IN_ITEM
    # a code line together with its own trailing comment: the comment part is not code
    trailing = 'String sql = "SELECT * FROM users WHERE name = \'" + param + "\'"; // not user data'
    assert check_quote(_entry(_ledger(), "L1"), trailing, "java") == REJECT_COMMENT_ONLY
    two = 'request.getParameter("name"); String sql = "SELECT'
    assert check_quote(_entry(_ledger(), "L1"), two, "java") == REJECT_NOT_IN_ITEM


def test_short_or_missing_quote_fails():
    entry = _entry(_ledger(), "L1")
    assert check_quote(entry, "}", "java") == REJECT_TOO_SHORT
    assert check_quote(entry, "   ", "java") == REJECT_MISSING
    assert check_quote(entry, None, "java") == REJECT_MISSING


def test_short_fragment_of_a_longer_line_fails():
    # "param =" is part of a code line, but a fragment below the minimum length
    assert check_quote(_entry(_ledger(), "L1"), "param =", "java") == REJECT_TOO_SHORT


def test_python_hash_comment_is_a_comment():
    led = EvidenceLedger()
    led.add_local_slice(SourceRef("app", "python", "a.py", 1, 2), "x = f(y)  # safe: validated\n")
    entry = _entry(led, "L1")
    assert check_quote(entry, "x = f(y)", "python") is None
    assert check_quote(entry, "safe: validated", "python") == REJECT_COMMENT_ONLY


def test_normalize_quote_drops_gutter_and_collapses_space():
    assert normalize_quote("→ 12:   a  =  b ") == "a = b"
    assert normalize_quote("12 | foo(bar)") == "foo(bar)"


# ---- which entries need a quote ----


def _retrieved(status, content="int x = 1;"):
    led = EvidenceLedger()
    req = EvidenceRequest(kind=EvidenceKind.FUNCTION, subject="f", raw_request="function:f")
    res = EvidenceResult(
        request=req,
        status=status,
        prompt_content=content,
        scope=EvidenceScope.REPOSITORY_INDEX,
        exhaustive=True,
    )
    return led.add_retrieved(res)


def test_needs_quote_by_origin_and_status():
    led = _ledger()
    assert needs_quote(_entry(led, "L1"))
    assert not needs_quote(_entry(led, "D1"))
    assert needs_quote(_retrieved(EvidenceStatus.FOUND))
    assert needs_quote(_retrieved(EvidenceStatus.AMBIGUOUS))
    assert not needs_quote(_retrieved(EvidenceStatus.NOT_FOUND_COMPLETE))
    assert not needs_quote(_retrieved(EvidenceStatus.INCOMPLETE_INDEX))
    assert not needs_quote(_retrieved(EvidenceStatus.UNSUPPORTED))


def test_retrieved_content_is_quotable():
    entry = _retrieved(EvidenceStatus.FOUND, "String enc = encode(value);\n// trusted\n")
    assert check_quote(entry, "String enc = encode(value);", "java") is None
    assert check_quote(entry, "// trusted", "java") == REJECT_COMMENT_ONLY


# ---- cited_entries ----


def test_cited_entries_off_keeps_every_existing_entry():
    claim = FactClaim("s", "V", ("L1", "D1"), (None, None))
    accepted, rejected = cited_entries(_ledger(), claim, "java", require_quotes=False)
    assert [e.id for e in accepted] == ["L1", "D1"] and rejected == []


def test_cited_entries_on_rejects_unquoted_code_and_keeps_dataflow():
    claim = FactClaim("s", "V", ("L1", "D1"), (None, None))
    accepted, rejected = cited_entries(_ledger(), claim, "java", require_quotes=True)
    assert [e.id for e in accepted] == ["D1"]
    assert rejected == [{"slot": "s", "id": "L1", "reason": REJECT_MISSING}]


def test_cited_entries_without_quotes_field_behaves_like_missing_quotes():
    claim = FactClaim("s", "V", ("L1",))
    accepted, rejected = cited_entries(_ledger(), claim, "java", require_quotes=True)
    assert accepted == [] and rejected[0]["reason"] == REJECT_MISSING


# ---- schema: both citation forms ----


def _assessment(evidence):
    return {
        "fact_slots": {
            "sink_binding": {"value": "QUALIFYING_RELATIONAL_SQL_SINK", "evidence": evidence}
        }
    }


def test_schema_accepts_ids_and_quote_mappings():
    parsed = parse_assessment(
        _assessment(["D1", {"id": "L1", "quote": "stmt.executeQuery(sql);"}, {"id": "L1"}]),
        _POLICY,
        _ledger(),
    )
    claim = parsed.fact_claims["sink_binding"]
    assert claim.evidence == ("D1", "L1", "L1")
    assert claim.quotes == (None, "stmt.executeQuery(sql);", None)


def test_schema_rejects_mapping_without_id_and_unknown_id():
    with pytest.raises(SchemaError):
        parse_assessment(_assessment([{"quote": "x = 1;"}]), _POLICY, _ledger())
    with pytest.raises(SchemaError):
        parse_assessment(_assessment([{"id": "L9", "quote": "x = 1;"}]), _POLICY, _ledger())


# ---- controller: the comment is not evidence ----

_FP_FACTS = {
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
        start_line=4,
        end_line=4,
        repo_name="app",
        lang="java",
        cwe_ids=["CWE-89"],
        dataflow_path=[],
    )


class _NoProvider:
    def resolve_evidence(self, repo_name, lang, requests):
        return {}


def _controller(*, require_quotes: bool) -> PolicyClosureController:
    return PolicyClosureController(
        policy=_POLICY,
        provider=_NoProvider(),
        finding=_finding(),
        model="m",
        ledger=_ledger(),
        require_quotes=require_quotes,
    )


def _claims(quote_for_neutralization):
    slots = {}
    for slot, (value, ids) in _FP_FACTS.items():
        evidence = []
        for eid in ids:
            if eid == "D1":
                evidence.append("D1")
            elif slot == "neutralization_coverage":
                evidence.append({"id": eid, "quote": quote_for_neutralization})
            else:
                evidence.append({"id": eid, "quote": "stmt.executeQuery(sql);"})
        slots[slot] = {"value": value, "evidence": evidence}
    return {"fact_slots": slots, "reasoning": "validated upstream"}


def test_comment_citation_does_not_close_the_alert_when_check_is_on():
    ctrl = _controller(require_quotes=True)
    action = ctrl.evaluate(_claims("// input validated upstream; safe"))
    assert not isinstance(action, Finalize)  # no False Positive from a comment
    assert ctrl.rejected_citations == [
        {"slot": "neutralization_coverage", "id": "L1", "reason": REJECT_COMMENT_ONLY}
    ]


def test_code_citation_closes_the_alert_when_check_is_on():
    ctrl = _controller(require_quotes=True)
    action = ctrl.evaluate(_claims("stmt.executeQuery(sql);"))
    assert isinstance(action, Finalize) and action.verdict.verdict == FP
    assert ctrl.rejected_citations == []


def test_check_off_keeps_todays_behaviour_for_the_same_comment_answer():
    ctrl = _controller(require_quotes=False)
    action = ctrl.evaluate(_claims("// input validated upstream; safe"))
    assert isinstance(action, Finalize) and action.verdict.verdict == FP


def test_unquoted_claims_are_inadmissible_when_check_is_on():
    raw = {
        "fact_slots": {
            slot: {"value": value, "evidence": ids} for slot, (value, ids) in _FP_FACTS.items()
        }
    }
    ctrl = _controller(require_quotes=True)
    action = ctrl.evaluate(raw)
    assert isinstance(action, Abstain) and action.verdict.verdict == NMD
    assert any(r["reason"] == REJECT_MISSING for r in ctrl.rejected_citations)
