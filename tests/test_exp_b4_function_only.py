# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B4: the function-only context provider.

Every request outside the flagged method gets one fixed text and one fixed typed
status, identical for every request shape; the flagged method itself is served
as-is. The provider is not a ``ContextProvider`` and has none of its repository
readers.
"""

from __future__ import annotations

import pytest

from vuln_hunter_x.context.evidence import (
    ContextProviderProtocol,
    EvidenceKind,
    EvidenceRequest,
    EvidenceScope,
    EvidenceStatus,
    SourceRef,
)
from vuln_hunter_x.context.function_only import (
    OUTSIDE_ALLOWED_CONTEXT_SCOPE,
    OUTSIDE_ALLOWED_CONTEXT_STATUS,
    OUTSIDE_ALLOWED_CONTEXT_TEXT,
    FunctionOnlyContextProvider,
    simple_name,
)
from vuln_hunter_x.context.provider import ContextProvider

_CODE = "public void run() {\n    sink(x);\n}"


def _provider() -> FunctionOnlyContextProvider:
    return FunctionOnlyContextProvider(
        source_ref=SourceRef("app", "java", "com/acme/A.java", 4, 6),
        function_name="run",
        code=_CODE,
    )


def _requests(kind: EvidenceKind, subject: str = "helper") -> list[EvidenceRequest]:
    return [EvidenceRequest(kind=kind, subject=subject, raw_request=f"{kind.value}:{subject}")]


@pytest.mark.parametrize("kind", [k for k in EvidenceKind if k is not EvidenceKind.FUNCTION])
def test_every_other_kind_gets_the_fixed_text_and_status(kind):
    results = _provider().resolve_evidence("app", "java", _requests(kind))
    (result,) = results.values()
    assert result.prompt_content == OUTSIDE_ALLOWED_CONTEXT_TEXT
    assert result.status is OUTSIDE_ALLOWED_CONTEXT_STATUS is EvidenceStatus.UNSUPPORTED
    assert result.scope is OUTSIDE_ALLOWED_CONTEXT_SCOPE is EvidenceScope.SNIPPET
    assert result.exhaustive is False and result.provenance == ()


def test_a_function_request_for_another_method_gets_the_fixed_text():
    (result,) = (
        _provider().resolve_evidence("app", "java", _requests(EvidenceKind.FUNCTION)).values()
    )
    assert result.prompt_content == OUTSIDE_ALLOWED_CONTEXT_TEXT
    assert result.status is EvidenceStatus.UNSUPPORTED


@pytest.mark.parametrize(
    "raw",
    [
        "caller:run",
        "all_callers:run",
        "class:A",
        "struct:A",
        "function:helper",
        "frobnicate:x",  # unknown kind
        "no colon at all",  # malformed
        "",
        "framework_sanitizers:repo",
    ],
)
def test_legacy_string_requests_get_the_same_fixed_text(raw):
    assert _provider().get_additional_context("app", "java", [raw]) == {
        raw: OUTSIDE_ALLOWED_CONTEXT_TEXT
    }


def test_other_repository_gets_the_same_text():
    out = _provider().get_additional_context("another-repo", "java", ["function:helper"])
    assert out == {"function:helper": OUTSIDE_ALLOWED_CONTEXT_TEXT}


@pytest.mark.parametrize(
    "subject", ["run", "A.run", "A::run", "run()", "run(String, int)", " run "]
)
def test_the_flagged_method_is_served_as_is(subject):
    (result,) = (
        _provider()
        .resolve_evidence("app", "java", _requests(EvidenceKind.FUNCTION, subject))
        .values()
    )
    assert result.status is EvidenceStatus.FOUND
    assert result.exhaustive is False
    assert result.scope is EvidenceScope.SNIPPET
    assert result.provenance == (SourceRef("app", "java", "com/acme/A.java", 4, 6),)
    header, _, body = result.prompt_content.partition("\n")
    assert header.startswith("//")  # a comment: the quote check never accepts it
    assert body == _CODE


def test_method_alias_and_legacy_string_form_serve_the_flagged_method():
    out = _provider().get_additional_context("app", "java", ["method:run", "func:run"])
    assert all(_CODE in text for text in out.values())


def test_flagged_method_name_does_not_leak_a_neighbour():
    out = _provider().get_additional_context("app", "java", ["function:runner", "function:run2"])
    assert set(out.values()) == {OUTSIDE_ALLOWED_CONTEXT_TEXT}


def test_not_a_context_provider_and_no_repository_readers():
    provider = _provider()
    assert isinstance(provider, ContextProviderProtocol)
    assert not isinstance(provider, ContextProvider)
    for name in (
        "resolve_repo_unique_enclosing_function",
        "resolve_all_recorded_callers",
        "scan_non_test_name_occurrences",
        "scan_js_route_bindings",
        "_grep_repo",
    ):
        assert not hasattr(provider, name)
    assert provider.has_context_for_repo("app", "java") is True
    provider.clear_cache()


def test_the_fixed_text_survives_the_prefetch_filter():
    # The client drops prefetched entries that start with "[No " or "[Unknown".
    assert not OUTSIDE_ALLOWED_CONTEXT_TEXT.startswith(("[No ", "[Unknown"))
    assert "[No " not in OUTSIDE_ALLOWED_CONTEXT_TEXT


@pytest.mark.parametrize(
    "subject, expected",
    [("A.run", "run"), ("A::run", "run"), ("run(int)", "run"), ("A#run", "run"), ("run", "run")],
)
def test_simple_name(subject, expected):
    assert simple_name(subject) == expected
