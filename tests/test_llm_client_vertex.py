# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Tests for the ``vertex`` provider of LLMClient (Vertex AI via LiteLLM).

All calls are mocked; no Google endpoint and no credentials file is touched.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import litellm
import pytest

from vuln_hunter_x.core.constants import SUPPORTED_PROVIDERS
from vuln_hunter_x.core.types import Finding, GuidedQuestions
from vuln_hunter_x.llm import client as client_module
from vuln_hunter_x.llm.client import LLMClient, VertexCallError

MODEL = "deepseek-ai/deepseek-v4.1-flash-1017-maas"
MESSAGES = [{"role": "user", "content": "ok"}]


@pytest.fixture(autouse=True)
def _vertex_env(monkeypatch, tmp_path):
    for name in (
        "VERTEXAI_PROJECT",
        "GOOGLE_CLOUD_PROJECT",
        "VERTEXAI_LOCATION",
        "VERTEXAI_NUM_RETRIES",
    ):
        monkeypatch.delenv(name, raising=False)
    # A path that does not exist: building a client or its kwargs must never
    # need to open the credentials file (google-auth reads it at call time).
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "absent" / "adc.json"))
    monkeypatch.setenv("VERTEXAI_PROJECT", "proj-test")


@pytest.fixture()
def finding_and_questions():
    finding = Finding(
        rule_id="java/sql-injection",
        message="m",
        file="src/A.java",
        start_line=3,
        end_line=3,
        repo_name="repo",
        lang="java",
    )
    questions = GuidedQuestions(
        rule_id="java/sql-injection", short_description="SQLi", questions=["q?"], context_hint=""
    )
    return finding, questions


def test_vertex_is_a_supported_provider():
    assert "vertex" in SUPPORTED_PROVIDERS


def test_model_gets_vertex_prefix_once():
    assert LLMClient(provider="vertex", model=MODEL).model == f"vertex_ai/{MODEL}"
    assert LLMClient(provider="vertex", model=f"vertex_ai/{MODEL}").model == f"vertex_ai/{MODEL}"


def test_missing_project_is_an_error(monkeypatch):
    monkeypatch.delenv("VERTEXAI_PROJECT")
    with pytest.raises(ValueError, match="VERTEXAI_PROJECT"):
        LLMClient(provider="vertex", model=MODEL)


def test_google_cloud_project_is_the_fallback(monkeypatch):
    monkeypatch.delenv("VERTEXAI_PROJECT")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-fallback")
    kwargs = LLMClient(provider="vertex", model=MODEL)._build_completion_kwargs(MESSAGES)
    assert kwargs["vertex_project"] == "proj-fallback"


def test_kwargs_default_to_global_and_carry_no_secret():
    client = LLMClient(provider="vertex", model=MODEL, temperature=None, seed=None)
    kwargs = client._build_completion_kwargs(MESSAGES)

    assert kwargs["model"] == f"vertex_ai/{MODEL}"
    assert kwargs["vertex_project"] == "proj-test"
    assert kwargs["vertex_location"] == "global"
    # ADC only: no key, no credentials object or path, no custom endpoint.
    for absent in ("api_key", "api_base", "vertex_credentials", "temperature", "seed"):
        assert absent not in kwargs
    # Not an OpenAI-compatible base_url route: no json mode / thinking switch.
    assert "response_format" not in kwargs
    assert "enable_thinking" not in kwargs


def test_location_override(monkeypatch):
    monkeypatch.setenv("VERTEXAI_LOCATION", "us-central1")
    kwargs = LLMClient(provider="vertex", model=MODEL)._build_completion_kwargs(MESSAGES)
    assert kwargs["vertex_location"] == "us-central1"


def test_temperature_is_sent_when_fixed():
    kwargs = LLMClient(
        provider="vertex", model=MODEL, temperature=0.3, seed=None
    )._build_completion_kwargs(MESSAGES)
    assert kwargs["temperature"] == 0.3


def _rate_limited(retry_after: str | None = None) -> litellm.RateLimitError:
    exc = litellm.RateLimitError("quota", llm_provider="vertex_ai", model=MODEL)
    if retry_after is not None:
        exc.headers = {"retry-after": retry_after}  # type: ignore[attr-defined]
    return exc


def _client(records: list[dict], sleeps: list[float]) -> LLMClient:
    client = LLMClient(
        provider="vertex",
        model=MODEL,
        temperature=None,
        seed=None,
        num_retries=1,
        call_logger=records.append,
    )
    client._sleep = sleeps.append  # no real waiting in tests
    return client


def test_vertex_retries_are_client_side_not_litellm():
    kwargs = LLMClient(provider="vertex", model=MODEL, num_retries=3)._build_completion_kwargs(
        MESSAGES
    )
    assert "num_retries" not in kwargs and "retry_strategy" not in kwargs


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_each_attempt_is_a_call_log_line(mock_completion):
    ok = _response("{}", returned_model=MODEL)
    mock_completion.side_effect = [_rate_limited(), _rate_limited(), ok]
    records: list[dict] = []
    sleeps: list[float] = []
    client = _client(records, sleeps)

    assert client._completion(client._build_completion_kwargs(MESSAGES)) is ok
    assert [r["attempt"] for r in records] == [1, 2, 3]
    assert {r["max_attempts"] for r in records} == {5}  # default VERTEXAI_NUM_RETRIES=4
    assert [r.get("error", {}).get("status_code") for r in records] == [429, 429, None]
    assert records[2]["model_returned"] == MODEL
    # Backoff 4 s then 8 s, each with < 1 s of jitter.
    assert 4.0 <= sleeps[0] < 5.0 and 8.0 <= sleeps[1] < 9.0


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_retry_after_is_honoured(mock_completion):
    mock_completion.side_effect = [_rate_limited(retry_after="7"), _response("{}", MODEL)]
    sleeps: list[float] = []
    client = _client([], sleeps)
    client._completion(client._build_completion_kwargs(MESSAGES))
    assert 7.0 <= sleeps[0] < 8.0


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_exhausted_retries_raise_after_logging_every_attempt(mock_completion, monkeypatch):
    monkeypatch.setenv("VERTEXAI_NUM_RETRIES", "1")
    mock_completion.side_effect = [_rate_limited(), _rate_limited()]
    records: list[dict] = []
    client = _client(records, [])
    with pytest.raises(VertexCallError, match=r"litellm\.RateLimitError \(HTTP 429\)") as info:
        client._completion(client._build_completion_kwargs(MESSAGES))
    assert info.value.__cause__ is None and info.value.__suppress_context__
    assert [(r["attempt"], r["max_attempts"]) for r in records] == [(1, 2), (2, 2)]


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_non_transient_error_is_not_retried(mock_completion):
    mock_completion.side_effect = litellm.BadRequestError(
        "bad", model=MODEL, llm_provider="vertex_ai"
    )
    records: list[dict] = []
    sleeps: list[float] = []
    client = _client(records, sleeps)
    with pytest.raises(VertexCallError, match="BadRequestError"):
        client._completion(client._build_completion_kwargs(MESSAGES))
    assert len(records) == 1 and sleeps == []


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_a_long_retry_after_is_honoured_past_the_backoff_cap(mock_completion):
    mock_completion.side_effect = [_rate_limited(retry_after="120"), _response("{}", MODEL)]
    sleeps: list[float] = []
    client = _client([], sleeps)
    client._completion(client._build_completion_kwargs(MESSAGES))
    assert 120.0 <= sleeps[0] < 121.0  # not cut to the 60 s backoff cap


# A made-up marker, deliberately not shaped like a real Google token (no "ya29." prefix),
# so secret scanners do not flag the test file.
SECRET = "SENTINEL-NOT-A-TOKEN-0000"


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_credential_path_and_error_text_never_leave_the_client(
    mock_completion, monkeypatch, tmp_path
):
    cred = str(tmp_path / "private" / "sentinel_adc.json")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", cred)
    # google-auth's missing-file error names the file; a body could echo anything.
    mock_completion.side_effect = RuntimeError(f"File {cred} was not found. token={SECRET}")
    records: list[dict] = []
    client = _client(records, [])
    with pytest.raises(VertexCallError) as info:
        client._completion(client._build_completion_kwargs(MESSAGES))
    text = str(info.value)
    assert "sentinel_adc" not in text and SECRET not in text and "RuntimeError" in text
    assert "sentinel_adc" not in repr(records) and SECRET not in repr(records)


def test_engine_style_error_reasoning_carries_no_credential(
    monkeypatch, tmp_path, finding_and_questions
):
    """End to end through analyze(): the Error verdict's reasoning is what reaches results."""
    cred = str(tmp_path / "sentinel_adc.json")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", cred)
    finding, questions = finding_and_questions
    client = _client([], [])
    with patch(
        "vuln_hunter_x.llm.client.litellm.completion",
        side_effect=RuntimeError(f"could not load {cred}"),
    ):
        verdict = client.analyze(
            finding=finding,
            context="x",
            questions=questions,
            func_name="f",
            max_iterations=1,
            quiet=True,
        )
    assert verdict.verdict == "Error" and "sentinel_adc" not in verdict.reasoning


def test_default_gcloud_adc_path_is_redacted_without_the_env_var(monkeypatch):
    import logging

    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS")
    path = r"C:\Users\someone\AppData\Roaming\gcloud\application_default_credentials.json"
    record = logging.LogRecord(
        "LiteLLM", logging.ERROR, __file__, 1, f"cannot parse {path}", None, None
    )
    client_module._redact_litellm_credentials(record)
    assert "application_default_credentials" not in record.getMessage()


def test_a_configured_path_with_spaces_is_removed_whole(monkeypatch):
    path = r"C:\Users\John Doe\secret dir\my key.json"
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
    assert (
        client_module._redact_credentials(f"cannot read {path}.")
        == "cannot read <credentials file>."
    )


def test_an_unknown_adc_path_is_removed_whole(monkeypatch):
    import logging

    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS")
    path = r"E:\private\jdoe\keys\application_default_credentials.json"
    record = logging.LogRecord(
        "LiteLLM", logging.ERROR, __file__, 1, f"bad file '{path}' here", None, None
    )
    client_module._redact_litellm_credentials(record)
    message = record.getMessage()
    assert "jdoe" not in message and "private" not in message and "keys" not in message
    assert message == "bad file '<credentials file>' here"


def test_litellm_log_lines_are_redacted(monkeypatch, tmp_path):
    import logging

    cred = str(tmp_path / "sentinel_adc.json")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", cred)
    record = logging.LogRecord(
        "LiteLLM", logging.ERROR, __file__, 1, "auth failed for %s", (cred,), None
    )
    assert client_module._redact_litellm_credentials(record) is True
    assert "sentinel_adc" not in record.getMessage() and "<credentials file>" in record.getMessage()
    try:
        raise OSError(f"missing {cred}")
    except OSError:
        import sys

        record = logging.LogRecord(
            "LiteLLM", logging.ERROR, __file__, 1, "boom", None, sys.exc_info()
        )
    client_module._redact_litellm_credentials(record)
    assert record.exc_info is None and "traceback withheld" in record.getMessage()


def test_invalid_retry_setting_is_an_error(monkeypatch):
    monkeypatch.setenv("VERTEXAI_NUM_RETRIES", "many")
    with pytest.raises(ValueError, match="VERTEXAI_NUM_RETRIES"):
        LLMClient(provider="vertex", model=MODEL)


def test_other_providers_keep_litellm_retries():
    kwargs = LLMClient(provider="openai", model="gpt-4o", num_retries=2)._build_completion_kwargs(
        MESSAGES
    )
    assert kwargs["num_retries"] == 2


def _response(content: str, returned_model: str) -> MagicMock:
    choice = MagicMock()
    choice.message.content = content
    response = MagicMock()
    response.choices = [choice]
    response.model = returned_model
    response.usage = None
    return response


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_analyze_routes_through_vertex_and_logs_returned_model(mock_completion):
    mock_completion.return_value = _response(
        '{"verdict": "True Positive", "confidence": "High", "reasoning": "r", "answers": ["a"]}',
        returned_model="deepseek-ai/deepseek-v4.1-flash-1017-maas",
    )
    records: list[dict] = []
    client = LLMClient(
        provider="vertex",
        model=MODEL,
        temperature=None,
        seed=None,
        call_logger=records.append,
        call_context={"run_id": "r1"},
    )
    finding = Finding(
        rule_id="java/sql-injection",
        message="m",
        file="src/A.java",
        start_line=3,
        end_line=3,
        repo_name="repo",
        lang="java",
    )
    questions = GuidedQuestions(
        rule_id="java/sql-injection", short_description="SQLi", questions=["q?"], context_hint=""
    )

    verdict = client.analyze(
        finding=finding,
        context='String q = req.getParameter("id");',
        questions=questions,
        func_name="doGet",
        max_iterations=1,
        quiet=True,
    )

    assert verdict.verdict == "True Positive"
    sent = mock_completion.call_args.kwargs
    assert sent["model"] == f"vertex_ai/{MODEL}"
    assert sent["vertex_project"] == "proj-test"
    assert sent["vertex_location"] == "global"
    assert client.models_returned == ["deepseek-ai/deepseek-v4.1-flash-1017-maas"]
    assert records and records[0]["model_returned"] == "deepseek-ai/deepseek-v4.1-flash-1017-maas"
    # The call record never carries the credentials path.
    assert "adc.json" not in repr(records)
