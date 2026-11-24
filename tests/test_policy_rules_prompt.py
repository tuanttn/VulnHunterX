# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""B1: the experiment prompt states every rule of the policy as text.

The prompt-only variant gets the verdict table, the evidence rules, the comment
rule and the confidence scale as text; the enforced variant gets the same text
so the two differ only in the two code steps. With the switch off, the prompt
is the unchanged production prompt.
"""

from __future__ import annotations

import re

import pytest

from vuln_hunter_x.context.evidence import SourceRef
from vuln_hunter_x.verification.policy.closure import (
    CONFIDENCE_LEVELS,
    normalize_model_verdict,
    parse_confidence_level,
    render_assessment_prompt,
    render_policy_rules,
)
from vuln_hunter_x.verification.policy.ledger import EvidenceLedger
from vuln_hunter_x.verification.policy.loader import load_policy_registry
from vuln_hunter_x.verification.policy.models import FP, NMD, TP
from vuln_hunter_x.verification.policy.support import PROFILE_NAMES, PROFILE_TEXT

_POLICIES = list(load_policy_registry()._policies)
_JAVA_FAMILIES = ("sql_injection_java", "command_injection_java", "path_access_java")

# The same guard the production-prompt tests use: no benchmark names, no verdict coaching.
_FORBIDDEN = re.compile(
    r"verdict\s+(?:False|True)\s+Positive|the rule is likely correct"
    r"|\((?:vulnerable|unsafe|safe|insufficient[^)]*)\)"
    r"|OWASP|Juliet|DVWA|WebGoat|NodeGoat",
    re.IGNORECASE,
)


def _ledger() -> EvidenceLedger:
    led = EvidenceLedger()
    led.add_local_slice(SourceRef("r", "java", "A.java", 1, 2), "int x = f(y);")
    led.add_scanner_dataflow("A.java:1 -> A.java:2")
    return led


def _prompt(policy, *, rules=True, quotes=False) -> str:
    return render_assessment_prompt(policy, _ledger(), rules=rules, require_quotes=quotes)


def test_every_profile_has_a_sentence():
    assert set(PROFILE_TEXT) == set(PROFILE_NAMES)
    assert all(text.strip() for text in PROFILE_TEXT.values())


def test_java_families_are_in_the_registry():
    assert set(_JAVA_FAMILIES) <= {p.family for p in _POLICIES}


@pytest.mark.parametrize("policy", _POLICIES, ids=lambda p: p.family)
def test_text_has_every_fact_row_and_rule(policy):
    text = _prompt(policy)
    for slot, values in policy.fact_slots.items():
        assert f"  - {slot}: {', '.join(values)} | UNRESOLVED" in text
        for value in values:
            profile = policy.admissibility[slot][value]
            assert f"  - {slot} = {value}: {PROFILE_TEXT[profile]}" in text
    for slot in policy.decisive_slots:
        assert slot in text.split("Decisive facts:")[1].split("\n")[0]
    for cond in policy.false_positive_if_any:
        for slot, vals in cond.items():
            assert f"{slot} = {' or '.join(sorted(vals))}" in text
    for slot, vals in policy.true_positive.items():
        assert f"       - {slot} = {' or '.join(sorted(vals))}" in text
    assert "1. False Positive if ANY ONE of these holds:" in text
    assert "2. Otherwise True Positive if ALL of these hold:" in text
    assert "3. Otherwise Needs More Data." in text


@pytest.mark.parametrize("policy", _POLICIES, ids=lambda p: p.family)
def test_text_has_comment_rule_nmd_rule_and_confidence_scale(policy):
    text = _prompt(policy)
    assert "A comment is not evidence" in text
    assert "leave it UNRESOLVED" in text and "answer Needs More Data" in text
    for level, meaning in CONFIDENCE_LEVELS:
        assert f"  {level} = {meaning}" in text
    assert "A missing or invalid confidence_level counts as 1." in text
    assert '"verdict": "True Positive|False Positive|Needs More Data"' in text
    assert '"confidence_level": <1-5>' in text


@pytest.mark.parametrize("policy", _POLICIES, ids=lambda p: p.family)
def test_no_benchmark_names_or_verdict_coaching(policy):
    # The rules text is what this change adds; the policy's own guidance is
    # covered by the per-family acceptance tests.
    rules = "\n".join(render_policy_rules(policy, require_quotes=True))
    assert not _FORBIDDEN.search(rules)


@pytest.mark.parametrize("family", _JAVA_FAMILIES)
def test_java_test_families_carry_no_benchmark_names_in_the_whole_prompt(family):
    policy = next(p for p in _POLICIES if p.family == family)
    assert not _FORBIDDEN.search(_prompt(policy, quotes=True))


def test_quote_rule_only_when_requested():
    policy = _POLICIES[0]
    assert "Quote rule" not in _prompt(policy, quotes=False)
    quoted = _prompt(policy, quotes=True)
    assert "Quote rule" in quoted
    assert '{"id": "<id>", "quote": "<one code line copied from that item>"}' in quoted


@pytest.mark.parametrize("policy", _POLICIES, ids=lambda p: p.family)
def test_switch_off_is_the_production_prompt(policy):
    off = render_assessment_prompt(policy, _ledger())
    assert off == render_assessment_prompt(policy, _ledger(), rules=False, require_quotes=True)
    assert "Do NOT decide a free-text verdict." in off
    assert "Verdict table" not in off and "confidence_level" not in off
    assert "  [L1] local_slice: int x = f(y);" in off


def test_rules_text_is_deterministic():
    policy = _POLICIES[0]
    assert _prompt(policy) == _prompt(policy)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("True Positive", TP),
        (" false  positive ", FP),
        ("Needs-More-Data", NMD),
        ("tp", TP),
        ("maybe", None),
        ("", None),
        (None, None),
        (1, None),
    ],
)
def test_normalize_model_verdict(raw, expected):
    assert normalize_model_verdict(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        (3, (3, True)),
        ("4", (4, True)),
        (5.0, (5, True)),
        (0, (1, False)),
        (6, (1, False)),
        (True, (1, False)),
        ("high", (1, False)),
        (None, (1, False)),
        (3.5, (1, False)),
    ],
)
def test_parse_confidence_level(raw, expected):
    assert parse_confidence_level(raw) == expected
