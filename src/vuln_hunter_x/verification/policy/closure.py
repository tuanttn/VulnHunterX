# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Per-sample evidence-closure controller.

Implements the obligation-driven state machine for one model sample on the
policy path: parse the structured assessment, keep only admissibly-supported
fact values, and then either finalize (entailment resolves), retrieve more
evidence (an unresolved decisive slot with a usable request and budget left),
ask for one repair (malformed assessment), or abstain to honest NMD (budget
exhausted, no usable request, or a second malformed assessment).

It is a :class:`DecisionStrategy`: ``evaluate`` is called once per parsed model
turn. Retrieval is resolved here (via the typed provider) and rendered into the
follow-up prompt; the LLM turn execution stays in ``LLMClient``. This is NOT the
``min_iterations`` mechanism — closure is driven by evidence obligations, not a
fixed turn depth.

Two experiment switches (both off by default) serve the paper's comparison of
enforced and prompt-only requirements: ``rules_prompt`` renders every rule as
text into the prompt, and ``require_quotes`` turns on the citation quote check.
The prompt-only variant (``prompt_only.py``) reuses everything here; it differs
only in the evidence check and in who computes the verdict.
"""

from __future__ import annotations

from collections.abc import Mapping

from vuln_hunter_x.context.evidence import (
    ContextProviderProtocol,
    EvidenceKind,
    EvidenceRequest,
    EvidenceResult,
)
from vuln_hunter_x.core.types import Finding, Verdict
from vuln_hunter_x.llm.decision_strategy import Abstain, Finalize, Repair, Retrieve
from vuln_hunter_x.verification.policy.entailment import entail
from vuln_hunter_x.verification.policy.ledger import EvidenceLedger
from vuln_hunter_x.verification.policy.models import (
    FP,
    NMD,
    TP,
    Condition,
    FamilyPolicy,
    PolicyDecision,
)
from vuln_hunter_x.verification.policy.quote_check import cited_entries
from vuln_hunter_x.verification.policy.schema import (
    UNRESOLVED,
    Assessment,
    SchemaError,
    parse_assessment,
)
from vuln_hunter_x.verification.policy.support import PROFILE_TEXT, is_admissible

CONFIDENCE_LEVELS: tuple[tuple[int, str], ...] = (
    (1, "a guess: the evidence does not settle the verdict"),
    (2, "weak: a decisive fact rests on thin or indirect evidence"),
    (3, "moderate: the decisive facts are supported but more code could change one"),
    (4, "strong: every decisive fact is cited with evidence that meets its rule"),
    (5, "certain: every decisive fact is cited with direct code and nothing is left open"),
)

_STATUS_MEANINGS = (
    "status=found: the item was located and is shown. "
    "status=not_found_complete: the search was complete and found nothing. "
    "status=ambiguous: more than one match; none is chosen. "
    "status=incomplete_index or stale_index: the index cannot answer, so absence is not shown. "
    "status=unsupported: the request could not be served and says nothing about the code. "
    "complete=yes means the item covers every path of its kind; complete=no means it may not."
)

_VERDICT_WORDS = "True Positive|False Positive|Needs More Data"

_VERDICT_ALIASES = {
    "true positive": TP,
    "true_positive": TP,
    "tp": TP,
    "false positive": FP,
    "false_positive": FP,
    "fp": FP,
    "needs more data": NMD,
    "needs_more_data": NMD,
    "nmd": NMD,
}


def normalize_model_verdict(raw: object) -> str | None:
    """The model's own verdict as TP/FP/NMD, or None when absent or not a verdict."""
    if not isinstance(raw, str):
        return None
    return _VERDICT_ALIASES.get(" ".join(raw.replace("-", " ").lower().split()))


def parse_confidence_level(raw: object) -> tuple[int, bool]:
    """``(level, valid)``. A missing or invalid level counts as 1 and is not valid."""
    if isinstance(raw, bool):
        return 1, False
    if isinstance(raw, float) and raw.is_integer():
        raw = int(raw)
    if isinstance(raw, str) and raw.strip().isdigit():
        raw = int(raw.strip())
    if isinstance(raw, int) and 1 <= raw <= 5:
        return raw, True
    return 1, False


def _condition_text(cond: Condition) -> str:
    return " AND ".join(f"{slot} = {' or '.join(sorted(vals))}" for slot, vals in cond.items())


def render_policy_rules(policy: FamilyPolicy, *, require_quotes: bool) -> list[str]:
    """Every rule of the policy as text: the decisive facts, the verdict table,
    the evidence rule of each (fact, value), the comment rule and the confidence
    scale. Both experiment variants are shown this same text."""
    decisive = sorted(policy.decisive_slots)
    info = [s for s in policy.fact_slots if s not in policy.decisive_slots]
    lines = ["Decisive facts: " + ", ".join(decisive) + "."]
    if info:
        lines.append(
            "Informational facts (not part of the verdict table): " + ", ".join(info) + "."
        )
    lines += [
        "",
        "Verdict table (apply in this order):",
        "  1. False Positive if ANY ONE of these holds:",
    ]
    lines.extend(f"       - {_condition_text(cond)}" for cond in policy.false_positive_if_any)
    lines.append("  2. Otherwise True Positive if ALL of these hold:")
    lines.extend(
        f"       - {slot} = {' or '.join(sorted(vals))}"
        for slot, vals in policy.true_positive.items()
    )
    lines.append("  3. Otherwise Needs More Data.")
    lines.append(
        "A fact counts toward the table only if its cited evidence meets the evidence "
        "rule below; otherwise treat it as UNRESOLVED."
    )
    lines += ["", "Evidence rules (what a citation must be for a value to count):"]
    for slot, values in policy.fact_slots.items():
        for value in values:
            profile = policy.admissibility.get(slot, {}).get(value)
            text = PROFILE_TEXT.get(profile or "", "no citation can support it")
            lines.append(f"  - {slot} = {value}: {text}")
    lines += ["", "Retrieved items: " + _STATUS_MEANINGS]
    if require_quotes:
        lines.append(
            "Quote rule: for [L..] items and for [R..] items with status=found or ambiguous, "
            "quote one line of code from that item exactly as shown, without its line number. "
            "A citation whose quote is not a code line of the cited item does not count."
        )
    lines.append(
        "A comment is not evidence: a line that is only a comment, or the comment part of "
        "a line, never supports a fact, whatever it says."
    )
    lines.append(
        "If a decisive fact has no cited evidence that meets its rule, leave it UNRESOLVED; "
        "if the verdict table then gives no verdict, answer Needs More Data and request "
        "the code you need."
    )
    lines += ["", "Confidence (confidence_level, an integer from 1 to 5):"]
    lines.extend(f"  {level} = {meaning}" for level, meaning in CONFIDENCE_LEVELS)
    lines.append("A missing or invalid confidence_level counts as 1.")
    return lines


def render_assessment_prompt(
    policy: FamilyPolicy,
    ledger: EvidenceLedger,
    *,
    rules: bool = False,
    require_quotes: bool = False,
) -> str:
    """Render the covered-family assessment instructions + the seeded ledger.

    Appended to the first user turn so the model returns the structured
    ``fact_slots`` assessment (citing evidence by ledger id) instead of a
    free-text verdict. With ``rules`` the prompt also carries the verdict table,
    the evidence rules and the confidence scale, and asks for a verdict and a
    confidence level (the experiment prompt shared by both variants). With
    ``rules=False`` the text is the unchanged production prompt.
    """
    if rules:
        citation = (
            '{"id": "<id>", "quote": "<one code line copied from that item>"}'
            if require_quotes
            else '"<id>"'
        )
        lines = [
            "## Evidence-closure assessment (REQUIRED response format)",
            "",
            "Assess each fact slot below using ONLY the cited evidence, and return strict JSON:",
            '{"fact_slots": {"<slot>": {"value": "<VALUE|UNRESOLVED>", "evidence": '
            f"[{citation}]}}}}, "
            '"evidence_requests": [{"kind": "function", "subject": "<name>", '
            '"for_slot": "<slot>"}], '
            f'"verdict": "{_VERDICT_WORDS}", "confidence_level": <1-5>, "reasoning": "..."}}',
            "",
            "Fact slots and allowed values (use UNRESOLVED if the evidence does not "
            "establish the value):",
        ]
    else:
        lines = [
            "## Evidence-closure assessment (REQUIRED response format)",
            "",
            "Do NOT decide a free-text verdict. Assess each fact slot below using ONLY "
            "the cited evidence, and return strict JSON:",
            '{"fact_slots": {"<slot>": {"value": "<VALUE|UNRESOLVED>", "evidence": '
            '["<id>"]}}, "evidence_requests": [{"kind": "function", "subject": '
            '"<name>", "for_slot": "<slot>"}], "reasoning": "..."}',
            "",
            "Fact slots and allowed values (use UNRESOLVED if the evidence does not "
            "establish the value):",
        ]
    for slot, values in policy.fact_slots.items():
        lines.append(f"  - {slot}: {', '.join(values)} | UNRESOLVED")
    if policy.assessment_guidance:
        lines.append("")
        lines.append("Assessment guidance (how to resolve the slots from the evidence):")
        lines.extend(f"  - {g}" for g in policy.assessment_guidance)
    if rules:
        lines.append("")
        lines.extend(render_policy_rules(policy, require_quotes=require_quotes))
    lines.append("")
    lines.append(
        "Available evidence (cite by id; if a decisive slot is UNRESOLVED, request "
        "more via evidence_requests):"
    )
    for entry in ledger.entries:
        lines.append(f"  [{entry.id}] {entry.origin.value}: {entry.summary}")
    return "\n".join(lines)


class PolicyClosureController:
    variant = "enforced"

    def __init__(
        self,
        *,
        policy: FamilyPolicy,
        provider: ContextProviderProtocol,
        finding: Finding,
        model: str,
        ledger: EvidenceLedger,
        max_retrieval_rounds: int = 3,
        max_unique_requests: int = 8,
        max_repairs: int = 1,
        require_quotes: bool = False,
        rules_prompt: bool = False,
    ) -> None:
        self._policy = policy
        self._provider = provider
        self._finding = finding
        self._model = model
        self._ledger = ledger
        self._max_retrieval_rounds = max_retrieval_rounds
        self._max_unique_requests = max_unique_requests
        self._max_repairs = max_repairs
        self._require_quotes = require_quotes
        self._rules_prompt = rules_prompt
        self._retrieval_rounds = 0
        self._repairs = 0
        self._turns = 0
        self._seen: set[tuple[EvidenceKind, str]] = set()
        self._pending: list[tuple[str, EvidenceResult]] = []  # (entry_id, result)
        self.last_decision: PolicyDecision | None = None
        # Citations the quote check turned away, for the result metadata.
        self.rejected_citations: list[dict[str, str]] = []
        # One record per turn (the last one wins): what the model claimed, what
        # was admissible, and what the policy table gives for each. Written even
        # when the turn limit ends the run before any decision.
        self.last_record: dict[str, object] = {"variant": self.variant}

    def initial_instructions(self) -> str:
        """Fact-slot assessment instructions appended to the first user turn."""
        return render_assessment_prompt(
            self._policy,
            self._ledger,
            rules=self._rules_prompt,
            require_quotes=self._require_quotes,
        )

    def evaluate(self, parsed: Mapping[str, object], raw_response: str = "", iteration: int = 1):
        assessment = self._parse(parsed, raw_response)
        if not isinstance(assessment, Assessment):
            return assessment

        facts, evidence_ids = self._admissible_facts(assessment)
        decision = entail(self._policy, facts, evidence_ids=tuple(evidence_ids))
        self._record_turn(parsed, assessment, facts)

        if decision.verdict != NMD:
            self.last_decision = decision
            return Finalize(self._verdict_from(decision, assessment, raw_response))

        unresolved = {s for s in self._policy.decisive_slots if s not in facts}
        return self._retrieval_step(
            assessment,
            unresolved,
            raw_response,
            decision,
            decision.terminal_reason or "unresolved",
        )

    # ---- internals shared with the prompt-only variant ----

    def _parse(
        self, parsed: Mapping[str, object], raw_response: str
    ) -> Assessment | Repair | Abstain:
        try:
            return parse_assessment(parsed, self._policy, self._ledger)
        except SchemaError as exc:
            if self._repairs < self._max_repairs:
                self._repairs += 1
                return Repair(self._repair_prompt(exc))
            return self._abstain("model_failed_to_assess", raw_response)

    def _admissible_facts(self, assessment: Assessment) -> tuple[dict[str, str], list[str]]:
        facts: dict[str, str] = {}
        evidence_ids: list[str] = []
        for slot, claim in assessment.fact_claims.items():
            if claim.value == UNRESOLVED:
                continue
            cited, rejected = cited_entries(
                self._ledger, claim, self._finding.lang, require_quotes=self._require_quotes
            )
            self.rejected_citations.extend(rejected)
            if is_admissible(self._policy, slot, claim.value, cited):
                facts[slot] = claim.value
                evidence_ids.extend(entry.id for entry in cited)
        return facts, evidence_ids

    def _record_turn(
        self,
        parsed: Mapping[str, object],
        assessment: Assessment,
        admissible: Mapping[str, str],
    ) -> None:
        self._turns += 1
        claimed = assessment.resolved_facts()
        level, valid = parse_confidence_level(parsed.get("confidence_level"))
        self.last_record = {
            "variant": self.variant,
            "turns": self._turns,
            "model_verdict": normalize_model_verdict(parsed.get("verdict")),
            "confidence_level": level,
            "confidence_level_valid": valid,
            "claimed_facts": dict(claimed),
            "admissible_facts": dict(admissible),
            "diagnostic_without_admissibility": entail(self._policy, claimed).verdict,
            "diagnostic_with_admissibility": entail(self._policy, admissible).verdict,
            "rejected_citations": list(self.rejected_citations),
        }

    def _retrieval_step(
        self,
        assessment: Assessment,
        unresolved: set[str],
        raw_response: str,
        decision: PolicyDecision,
        fallback_reason: str,
    ):
        """Retrieve for the open decisive slots within budget, else abstain.

        Both variants run this, so the caps (rounds, unique requests) and the way
        a request is served cannot differ. Which slots count as open is the
        caller's: enforced opens the decisive slots without an admissible claim;
        prompt-only opens those the model left unresolved or asked about."""
        specs = [
            s
            for s in assessment.evidence_requests
            if s.for_slot in unresolved
            and s.kind is not EvidenceKind.UNKNOWN
            and (s.kind, s.subject) not in self._seen
        ]
        can_retrieve = (
            bool(specs)
            and self._retrieval_rounds < self._max_retrieval_rounds
            and len(self._seen) < self._max_unique_requests
        )
        if can_retrieve and self._retrieve(specs):
            self._retrieval_rounds += 1
            return Retrieve(self._retrieve_followup())

        if self._retrieval_rounds >= self._max_retrieval_rounds:
            reason = "retrieval_budget_exhausted"
        else:
            reason = fallback_reason
        return self._abstain(reason, raw_response, decision)

    def _retrieve(self, specs) -> bool:
        requests = []
        # The obligation slots each (kind, subject) retrieval was requested for.
        # One symbol may be asked for by several slots; retrieved evidence is
        # bound to the union so a P5b consumer can tell what it was gathered for.
        slots_for: dict[tuple[EvidenceKind, str], set[str]] = {}
        for s in specs:
            self._seen.add((s.kind, s.subject))
            slots_for.setdefault((s.kind, s.subject), set()).add(s.for_slot)
            requests.append(
                EvidenceRequest(
                    kind=s.kind, subject=s.subject, raw_request=f"{s.kind.value}:{s.subject}"
                )
            )
        results = self._provider.resolve_evidence(
            self._finding.repo_name, self._finding.lang, requests
        )
        self._pending = []
        added = False
        for req in requests:
            res = results.get(req.request_key)
            if res is None:
                continue
            entry = self._ledger.add_retrieved(
                res, requested_for=frozenset(slots_for[(req.kind, req.subject)])
            )
            self._pending.append((entry.id, res))
            added = True
        return added

    def _retrieve_followup(self) -> str:
        if self._rules_prompt:
            blocks = [
                f"[{eid}] ({res.request.raw_request}, status={res.status.value}, "
                f"scope={res.scope.value}, complete={'yes' if res.exhaustive else 'no'}):"
                f"\n{res.prompt_content}"
                for eid, res in self._pending
            ]
        else:
            blocks = [
                f"[{eid}] ({res.request.raw_request}, status={res.status.value}):"
                f"\n{res.prompt_content}"
                for eid, res in self._pending
            ]
        self._pending = []
        return (
            "Additional evidence retrieved (cite by the bracketed id):\n\n"
            + "\n\n".join(blocks)
            + "\n\nRe-assess the fact slots using this evidence and return the JSON assessment."
        )

    def _repair_prompt(self, exc: SchemaError) -> str:
        return (
            "Your assessment was not valid: "
            + "; ".join(exc.errors)
            + ". Return a corrected JSON assessment with the same structure "
            "(fact_slots with declared enum values and evidence ids that exist)."
        )

    def _abstain(self, reason: str, raw_response: str = "", decision=None) -> Abstain:
        facts = dict(decision.facts) if decision else {}
        nmd = PolicyDecision(NMD, self._policy.family, facts, terminal_reason=reason)
        self.last_decision = nmd
        return Abstain(self._verdict_from(nmd, None, raw_response))

    def _verdict_from(
        self, decision: PolicyDecision, assessment: Assessment | None, raw_response: str
    ) -> Verdict:
        bits = []
        if assessment is not None and assessment.reasoning:
            bits.append(assessment.reasoning)
        bits.append(f"[policy:{decision.family} {decision.terminal_reason or 'entailed'}]")
        return Verdict(
            finding=self._finding,
            verdict=decision.verdict,
            confidence="High" if decision.verdict != NMD else "Low",
            reasoning=" ".join(bits),
            answers=[],
            raw_response=raw_response,
            model=self._model,
            data_flow="",
        )
