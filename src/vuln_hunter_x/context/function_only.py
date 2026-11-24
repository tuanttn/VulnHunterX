# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Function-only context scope (experiment item B4).

In this scope the only code a run may see is the method that holds the flagged
line. Every other request, whatever its kind, gets one fixed text and one fixed
typed status, identical for every variant, so no variant learns anything from
the shape of a refusal.

The class implements :class:`ContextProviderProtocol` and deliberately does NOT
subclass ``ContextProvider``. That class carries public helpers that read the
whole repository (callers, name-occurrence scans, framework greps); a subclass
would inherit them. Here any call outside the protocol raises AttributeError
instead of reading a file.

The fixed status is ``UNSUPPORTED``: the request could not be served and says
nothing about the code. It is never ``NOT_FOUND_COMPLETE``, which would turn a
refusal into proof of absence.
"""

from __future__ import annotations

import re

from vuln_hunter_x.context.evidence import (
    EvidenceKind,
    EvidenceRequest,
    EvidenceResult,
    EvidenceScope,
    EvidenceStatus,
    SourceRef,
)

OUTSIDE_ALLOWED_CONTEXT_TEXT = (
    "[Outside the allowed context: in this run only the method that holds the "
    "flagged line is available.]"
)
OUTSIDE_ALLOWED_CONTEXT_STATUS = EvidenceStatus.UNSUPPORTED
OUTSIDE_ALLOWED_CONTEXT_SCOPE = EvidenceScope.SNIPPET

_SIMPLE_NAME_SPLIT = re.compile(r"\.|::|#|->")


def simple_name(subject: str) -> str:
    """``A.run``, ``A::run`` and ``run(String)`` all give ``run``."""
    head = subject.strip().split("(", 1)[0].strip()
    return _SIMPLE_NAME_SPLIT.split(head)[-1].strip()


class FunctionOnlyContextProvider:
    def __init__(self, *, source_ref: SourceRef, function_name: str, code: str) -> None:
        self._source_ref = source_ref
        self._function_name = function_name
        self._code = code

    # ---- ContextProviderProtocol ----

    def get_additional_context(
        self, repo_name: str, lang: str, context_requests: list[str]
    ) -> dict[str, str]:
        out: dict[str, str] = {}
        for raw in context_requests:
            out[raw] = self._resolve_raw(raw).prompt_content
        return out

    def resolve_evidence(
        self, repo_name: str, lang: str, requests: list[EvidenceRequest]
    ) -> dict[str, EvidenceResult]:
        return {req.request_key: self._resolve(req) for req in requests}

    def has_context_for_repo(self, repo_name: str, lang: str) -> bool:
        return True

    def clear_cache(self) -> None:
        return None

    # ---- internals ----

    def _resolve_raw(self, raw: str) -> EvidenceResult:
        parsed = EvidenceRequest.parse(raw)
        if parsed is None:  # malformed (no colon): same refusal as any other request
            parsed = EvidenceRequest(kind=EvidenceKind.UNKNOWN, subject="", raw_request=raw)
        return self._resolve(parsed)

    def _resolve(self, req: EvidenceRequest) -> EvidenceResult:
        if (
            req.kind is EvidenceKind.FUNCTION
            and self._function_name
            and simple_name(req.subject) == simple_name(self._function_name)
        ):
            ref = self._source_ref
            header = f"// Function: {self._function_name} ({ref.file}:{ref.start}-{ref.end})"
            return EvidenceResult(
                request=req,
                status=EvidenceStatus.FOUND,
                prompt_content=f"{header}\n{self._code}",
                scope=OUTSIDE_ALLOWED_CONTEXT_SCOPE,
                exhaustive=False,
                provenance=(ref,),
            )
        return EvidenceResult(
            request=req,
            status=OUTSIDE_ALLOWED_CONTEXT_STATUS,
            prompt_content=OUTSIDE_ALLOWED_CONTEXT_TEXT,
            scope=OUTSIDE_ALLOWED_CONTEXT_SCOPE,
            exhaustive=False,
        )
