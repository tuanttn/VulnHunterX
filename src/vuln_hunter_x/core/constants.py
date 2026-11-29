# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Centralized default values and constants.

All hardcoded defaults (model names, timeouts, URLs, truncation limits)
should be defined here so they can be easily found and updated.
"""

import multiprocessing

# ── LLM defaults ──────────────────────────────────────────────────────
# Providers accepted by --provider and LLM_PROVIDER. Keep in sync with the
# per-provider branches in llm/client.py and cli/env.py.
SUPPORTED_PROVIDERS = ("openai", "ollama", "anthropic", "deepseek", "gemini", "vertex")
DEFAULT_LLM_PROVIDER = "openai"
# Vertex AI (provider "vertex"): models served by Google, e.g. MaaS partner
# models such as ``deepseek-ai/deepseek-v4.1-flash-1017-maas``. Auth is
# Application Default Credentials only (GOOGLE_APPLICATION_CREDENTIALS or
# ``gcloud auth application-default login``); the client never opens the file.
DEFAULT_VERTEX_LOCATION = "global"
# Retries of a transient Vertex error (429, 5xx, connection, timeout). The client
# retries itself instead of LiteLLM so that every attempt, failed ones included,
# is one line in the call log (override: VERTEXAI_NUM_RETRIES).
DEFAULT_VERTEX_NUM_RETRIES = 4
VERTEX_RETRY_BASE_SECONDS = 4.0
VERTEX_RETRY_MAX_SECONDS = 60.0  # cap of the client's own exponential backoff
# A server-sent Retry-After (seconds) is honoured up to this; only a longer one is cut.
VERTEX_RETRY_AFTER_MAX_SECONDS = 300.0
DEFAULT_LLM_MODEL = "gpt-4o"
# #150: single-pass verification must be reproducible run-to-run, so the
# default is greedy decoding plus a fixed seed (below). The self-consistency
# voting path passes its own elevated temperature explicitly and derives
# per-sample seeds, so it keeps the output diversity it needs.
DEFAULT_LLM_TEMPERATURE = 0.0
# Sent as ``seed`` on every completion where the caller doesn't override it.
# Providers without seed support drop it via litellm.drop_params.
DEFAULT_LLM_SEED = 42
# 4096 was chosen after the 2026-05-15 diversevul benchmark revealed mid-
# verdict JSON truncation at 1500 (case dvul_58f5580c074a): the LLM had
# already enumerated the missing authorization check in its reasoning but
# ran out of budget before closing the JSON object, so the force-decision
# fallback fired and defaulted to FP. 4096 fits a 6-question verdict with
# line-cited answers comfortably.
DEFAULT_LLM_MAX_TOKENS = 4096
# #149: on a truncated verdict envelope (JSON ran past max_tokens mid-object),
# the retry re-issues the turn with a doubled budget capped here, so a length
# artifact gets a real second attempt instead of laundering into a verdict.
PROMPT_RETRY_MAX_TOKENS = 8192
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"

# ── Prompt assembly budget (#151) ─────────────────────────────────────
# When an enclosing-function slice exceeds this many characters (~4 chars/token,
# so ~6k tokens) and the question bank set no explicit snippet window, window the
# slice to ±PROMPT_SLICE_BUDGET_WINDOW_LINES around the flagged line so a
# pathologically large function can't overflow the context window (which
# truncates the response and forces a spurious abstention). Conservative — it
# never fires on normal-sized functions.
PROMPT_SLICE_CHAR_BUDGET = 24000
PROMPT_SLICE_BUDGET_WINDOW_LINES = 80

# ── Verification defaults ─────────────────────────────────────────────
DEFAULT_MAX_ITERATIONS = 10
# Experiment switches of the policy path (all off by default so that every
# existing language and policy keeps its current behaviour). The benchmark
# harness turns them on for experiment runs.
#   citation_quote_check: a citation of local or retrieved code must quote one
#       code line of the cited item; comment-only quotes are rejected.
#   policy_rules_prompt: the assessment prompt carries the verdict table, the
#       evidence rules and the confidence scale as text.
#   policy_variant: "enforced" computes the verdict in code; "prompt_only" takes
#       the model's own verdict.
#   context_scope: "function" serves only the method that holds the flagged line.
DEFAULT_CITATION_QUOTE_CHECK = False
DEFAULT_POLICY_RULES_PROMPT = False
DEFAULT_POLICY_VARIANT = "enforced"
DEFAULT_CONTEXT_SCOPE = "full"
POLICY_VARIANTS = ("enforced", "prompt_only")
CONTEXT_SCOPES = ("full", "function")

# ── Timeout defaults (seconds) ────────────────────────────────────────
TIMEOUT_GIT_CLONE = 300  # 5 minutes
TIMEOUT_CODEQL_DB_CREATE = 1800  # 30 minutes
TIMEOUT_CODEQL_ANALYSIS = 3600  # 1 hour
TIMEOUT_CODEQL_QUERY = 600  # 10 minutes
TIMEOUT_CODEQL_FINALIZE = 120  # 2 minutes
TIMEOUT_SEMGREP_ANALYSIS = 3600  # 1 hour

# ── LLM request timeouts (seconds, forwarded to litellm.completion) ───
# Distinct from the subprocess timeouts above. The verify path is bounded by
# the configurable LLMConfig.request_timeout (#127); these bound the direct
# litellm.completion calls that do NOT go through LLMClient, so a stalled
# backend can't hang the process (#131).
TIMEOUT_LLM_HEALTH_CHECK = 30  # `vhx check` connectivity pings (max_tokens=10) — fail fast
TIMEOUT_LLM_REQUEST = 180  # CodeQL build-help; mirrors LLMConfig.request_timeout default

# ── CodeQL resource defaults ──────────────────────────────────────────
CODEQL_THREADS = min(max(1, multiprocessing.cpu_count()), 8)  # cap at 8 to limit memory pressure
CODEQL_RAM_MB = 8192  # 8 GB — gives JVM ~3.6 GB heap for caching query stages
CODEQL_QUERY_TIMEOUT_SEC = 60  # 1 min per-query timeout (kills hanging queries)
CODEQL_PARALLEL_JOBS = 2  # default number of parallel repo analyses

# ── Truncation limits (characters) ────────────────────────────────────
TRUNCATION_VERBOSE_PROMPT = 1000
TRUNCATION_VERBOSE_MESSAGE = 2000
TRUNCATION_TYPE_CONTEXT = 2000
TRUNCATION_REASONING = 500
TRUNCATION_ERROR_OUTPUT = 2000
