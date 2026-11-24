# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""The harness preflight is a real model call: it must not send a seed or a temperature."""

from __future__ import annotations

from unittest.mock import patch

from benchmarks.scripts import run_benchmark as rb


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_preflight_sends_neither_seed_nor_temperature(mock_completion):
    rb._llm_preflight("openai", "pinned-model")
    sent = mock_completion.call_args.kwargs
    assert "seed" not in sent
    assert "temperature" not in sent
    assert sent["max_tokens"] == 4
