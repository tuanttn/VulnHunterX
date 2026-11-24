# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Optional citation quote check (experiment item B1b).

The support profiles judge only the *shape* of a citation (which origin, which
status). With ``verification.citation_quote_check`` on, a citation of local or
retrieved code must also quote one line of that code, and the quoted text must
be code: a comment, or the comment part of a code line, never counts.

What this proves is that the quoted line exists in the cited item and is not a
comment. It does not prove that the line supports the claim; the paper states
that limit.

Scanner data flow (``D#``) is exempt: it is scanner output, not source text. A
retrieved item that carries no code (not found, unsupported, incomplete index)
is typed evidence and needs no quote.
"""

from __future__ import annotations

import re

from vuln_hunter_x.context.evidence import EvidenceStatus
from vuln_hunter_x.context.source_ast import code_only_lines
from vuln_hunter_x.verification.policy.ledger import EvidenceEntry, EvidenceLedger, EvidenceOrigin
from vuln_hunter_x.verification.policy.schema import FactClaim

# A line-number gutter the model may copy along with the code: "12:", "→ 12:", "12 |".
_GUTTER_RE = re.compile(r"^\s*(?:→|->|>)?\s*\d+\s*[:|]\s?")
_QUOTED_STATUSES = frozenset({EvidenceStatus.FOUND, EvidenceStatus.AMBIGUOUS})

# A whole line may be short (``return x;``); a fragment of a line must be long
# enough that it cannot match by accident.
MIN_LINE_CHARS = 4
MIN_FRAGMENT_CHARS = 10

REJECT_MISSING = "missing_quote"
REJECT_TOO_SHORT = "too_short"
REJECT_COMMENT_ONLY = "comment_only"
REJECT_NOT_IN_ITEM = "not_in_cited_item"


def needs_quote(entry: EvidenceEntry) -> bool:
    """Whether a citation of ``entry`` must carry a quoted code line."""
    if entry.origin is EvidenceOrigin.LOCAL_SLICE:
        return True
    return entry.origin is EvidenceOrigin.RETRIEVED and entry.status in _QUOTED_STATUSES


def normalize_quote(text: str) -> str:
    """Drop a copied line-number gutter and collapse all whitespace."""
    return " ".join(_GUTTER_RE.sub("", text, count=1).split())


def _normalized_lines(lines: list[str]) -> list[str]:
    return [n for n in (normalize_quote(line) for line in lines) if n]


def check_quote(entry: EvidenceEntry, quote: str | None, lang: str) -> str | None:
    """Return a rejection reason, or None when the quote is a code line of ``entry``."""
    if quote is None:
        return REJECT_MISSING
    wanted = normalize_quote(quote)
    compact = "".join(wanted.split())
    if len(compact) < MIN_LINE_CHARS:
        return REJECT_TOO_SHORT if wanted else REJECT_MISSING

    code_lines = _normalized_lines(code_only_lines(entry.content, lang))
    if wanted in code_lines:
        return None
    in_code = any(wanted in line for line in code_lines)
    if in_code:
        return None if len(compact) >= MIN_FRAGMENT_CHARS else REJECT_TOO_SHORT

    raw_lines = _normalized_lines(entry.content.split("\n"))
    if any(wanted in line for line in raw_lines):
        return REJECT_COMMENT_ONLY
    return REJECT_NOT_IN_ITEM


def cited_entries(
    ledger: EvidenceLedger,
    claim: FactClaim,
    lang: str,
    *,
    require_quotes: bool,
) -> tuple[list[EvidenceEntry], list[dict[str, str]]]:
    """The cited entries of ``claim`` that may count, and the rejected citations.

    With ``require_quotes`` off every existing entry counts (the unchanged
    behaviour). With it on, an entry that needs a quote counts only when its
    quote passes :func:`check_quote`.
    """
    accepted: list[EvidenceEntry] = []
    rejected: list[dict[str, str]] = []
    quotes = claim.quotes or (None,) * len(claim.evidence)
    for eid, quote in zip(claim.evidence, quotes, strict=False):
        entry = ledger.get(eid)
        if entry is None:
            continue
        if require_quotes and needs_quote(entry):
            reason = check_quote(entry, quote, lang)
            if reason is not None:
                rejected.append({"slot": claim.slot, "id": eid, "reason": reason})
                continue
        accepted.append(entry)
    return accepted, rejected
