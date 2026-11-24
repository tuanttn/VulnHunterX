# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""Shared synthetic world of the experiment tests (days 6-7).

A tiny Java repository with one method, one flagged line and context CSVs in a
temporary directory. No network, no key, no dataset. Helpers only; no tests.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from benchmarks.adapters.ground_truth import GroundTruthEntry
from benchmarks.approaches.registry import build_approach

REPO = "app-java"
FILE = "com/acme/A.java"
SOURCE = """package com.acme;

public class A {
    public void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement st)
            throws Exception {
        String id = request.getParameter("id");
        String sql = "SELECT * FROM users WHERE id = '" + id + "'";
        st.executeQuery(sql);
    }
}
"""
FLAGGED_LINE = 8

TP_FACTS = {
    "sink_binding": {"value": "QUALIFYING_RELATIONAL_SQL_SINK", "evidence": ["L1"]},
    "attacker_control": {"value": "PROVEN", "evidence": ["D1"]},
    "flow_to_sink": {"value": "REACHES", "evidence": ["D1"]},
    "query_channel": {"value": "SQL_TEXT_PATH_FOUND", "evidence": ["L1"]},
    "neutralization_coverage": {"value": "BYPASS_PATH_FOUND", "evidence": ["L1"]},
    "production_scope": {"value": "PROD", "evidence": ["L1"]},
}


def quoted(facts: dict, quote: str) -> dict:
    """The same facts with every L citation turned into a quoted citation."""
    out = {}
    for slot, claim in facts.items():
        evidence = [
            {"id": e, "quote": quote} if e.startswith("L") else e for e in claim["evidence"]
        ]
        out[slot] = {**claim, "evidence": evidence}
    return out


def response(content: str, model: str = "served-model-2026"):
    choice = MagicMock()
    choice.message.content = content
    choice.finish_reason = "stop"
    usage = SimpleNamespace(
        prompt_tokens=100, completion_tokens=20, total_tokens=120, prompt_tokens_details=None
    )
    return SimpleNamespace(choices=[choice], usage=usage, model=model, id="r1")


def answer(facts: dict, **extra) -> str:
    return json.dumps({"fact_slots": facts, "reasoning": "assessed", **extra})


def entry(
    *, file: str = FILE, line: int = FLAGGED_LINE, repo: str = REPO, flow: list | None = None
) -> GroundTruthEntry:
    return GroundTruthEntry(
        id="alert-1",
        source_dataset="manifest",
        cwe_id="",
        rule_id="java/sql-injection",
        file_path=file,
        function_name="",
        start_line=line,
        lang="java",
        label="TP",
        code_snippet="",
        metadata={
            "repo_name": repo,
            "lang": "java",
            "message": "Query built from a user-provided value.",
            "cwe_ids": ["CWE-564", "CWE-89"],
            "cwe_tags_raw": ["external/cwe/cwe-089", "external/cwe/cwe-564"],
            "dataflow_path": flow
            if flow is not None
            else [{"file": file, "line": n} for n in (6, 7, FLAGGED_LINE)],
        },
        sink_line=line,
    )


def build_world(tmp_path: Path, files: dict[str, str] | None = None, repo: str = REPO):
    """A repos/ and out/ tree under ``tmp_path`` with empty-header context CSVs."""
    repos = tmp_path / "repos"
    for rel, text in (files or {FILE: SOURCE}).items():
        path = repos / "java" / repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    out = tmp_path / "out"
    ctx = out / "java" / repo / "context"
    ctx.mkdir(parents=True, exist_ok=True)
    for name in ("functions.csv", "callers.csv", "classes.csv"):
        (ctx / name).write_text("name,file,start_line,end_line\n", encoding="utf-8")
    return SimpleNamespace(repos=repos, out=out, log=tmp_path / "calls.jsonl")


def extract_context(world, repo: str = REPO) -> None:
    """Replace the empty CSVs with the real tree-sitter index of the repository."""
    from vuln_hunter_x.context.treesitter_extractor import TreeSitterContextExtractor

    TreeSitterContextExtractor(world.repos, world.out).extract_for_repo("java", repo)


def approach(world, **options):
    return build_approach(
        "vulnhunterx-repo",
        options={
            "route": "auto",
            "max_iterations": "5",
            "force_decision": "false",
            "seed": "none",
            "temperature": "none",
            "repos_dir": str(world.repos),
            "output_dir": str(world.out),
            "call_log": str(world.log),
            **options,
        },
    )
