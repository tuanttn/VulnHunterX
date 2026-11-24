# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Prompt-only variant of the closure controller (experiment item B1).

The enforced variant keeps only citations that pass the evidence check, then
computes the verdict from the policy table. This variant keeps every claim the
model makes and takes the verdict the model states itself. Everything else is
shared with :class:`PolicyClosureController`: the prompt (every rule is written
into it for both variants), the retrieval steps and budgets, the status texts
of the follow-up prompt, and the repair prompt.

What the policy table would decide from the model's claims is recorded for
diagnosis only, with and without the evidence check; it never changes the
verdict.
"""

from __future__ import annotations

from collections.abc import Mapping

from vuln_hunter_x.core.types import Verdict
from vuln_hunter_x.llm.decision_strategy import Finalize
from vuln_hunter_x.verification.policy.closure import (
    PolicyClosureController,
    normalize_model_verdict,
    parse_confidence_level,
)
from vuln_hunter_x.verification.policy.models import FP, NMD, TP, PolicyDecision
from vuln_hunter_x.verification.policy.schema import Assessment

# Confidence levels 4-5 read as High, 3 as Medium, 1-2 as Low.
_LABEL_BY_LEVEL = {1: "Low", 2: "Low", 3: "Medium", 4: "High", 5: "High"}


class PromptOnlyClosureController(PolicyClosureController):
    variant = "prompt_only"

    def __init__(self, **kwargs) -> None:
        kwargs["rules_prompt"] = True  # every rule is stated as text for this variant
        super().__init__(**kwargs)
        self._level = 1

    def evaluate(self, parsed: Mapping[str, object], raw_response: str = "", iteration: int = 1):
        assessment = self._parse(parsed, raw_response)
        if not isinstance(assessment, Assessment):
            return assessment

        # The evidence check still runs, but only to fill the diagnostic record.
        admissible, _ = self._admissible_facts(assessment)
        self._record_turn(parsed, assessment, admissible)
        self._level, _ = parse_confidence_level(parsed.get("confidence_level"))

        claimed = assessment.resolved_facts()
        model_verdict = normalize_model_verdict(parsed.get("verdict"))
        if model_verdict in (TP, FP):
            decision = PolicyDecision(
                model_verdict,
                self._policy.family,
                claimed,
                terminal_reason="model_verdict",
                evidence_ids=tuple(
                    eid for claim in assessment.fact_claims.values() for eid in claim.evidence
                ),
            )
            self.last_decision = decision
            return Finalize(self._verdict_from(decision, assessment, raw_response))

        reason = "model_verdict_missing" if model_verdict is None else "model_needs_more_data"
        decision = PolicyDecision(NMD, self._policy.family, claimed, terminal_reason=reason)
        # No evidence check here, so a slot is open when the model left it
        # unresolved or itself asked for more evidence on it (the enforced
        # variant opens the slots whose citation failed the check). Both
        # variants then serve requests through the same budget code.
        asked = {r.for_slot for r in assessment.evidence_requests}
        unresolved = {s for s in self._policy.decisive_slots if s not in claimed or s in asked}
        return self._retrieval_step(assessment, unresolved, raw_response, decision, reason)

    def _verdict_from(
        self, decision: PolicyDecision, assessment: Assessment | None, raw_response: str
    ) -> Verdict:
        verdict = super()._verdict_from(decision, assessment, raw_response)
        if decision.verdict == NMD:
            verdict.confidence = "Low"
        else:
            verdict.confidence = _LABEL_BY_LEVEL[self._level]
            verdict.confidence_score = self._level / 5
        return verdict
