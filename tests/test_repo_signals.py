# SPDX-License-Identifier: MIT
# Copyright (c) 2026 VinSOC Cyber

"""Tests for repo-level verifier signals (framework + unwired detection)."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from vuln_hunter_x.context import repo_signals as rs


@pytest.fixture()
def fake_repo(tmp_path: Path) -> Path:
    """A minimal aiohttp-style repo with a disabled middleware + a live method."""
    (tmp_path / "requirements.txt").write_text("aiohttp==3.5.3\naiohttp-jinja2==1.1.0\n")
    (tmp_path / "app.py").write_text(
        textwrap.dedent("""
        from aiohttp import web
        from mw import session_middleware

        app = web.Application(middlewares=[
            session_middleware,
            # csrf_middleware,
        ])
    """)
    )
    (tmp_path / "mw.py").write_text(
        textwrap.dedent("""
        async def session_middleware(request, handler):
            return await handler(request)

        async def csrf_middleware(request, handler):
            return await handler(request)
    """)
    )
    (tmp_path / "dao.py").write_text(
        textwrap.dedent("""
        # create connection to the database
        async def create(conn, name):
            await conn.execute("INSERT ... '%s'" % name)
    """)
    )
    (tmp_path / "views.py").write_text(
        textwrap.dedent("""
        from dao import create

        async def handler(conn, name):
            await create(conn, name)
    """)
    )
    return tmp_path


def test_detect_frameworks(fake_repo: Path) -> None:
    rs.detect_frameworks.cache_clear()
    fws = rs.detect_frameworks_for(fake_repo / "app.py", "python")
    assert "aiohttp" in fws


def test_commented_out_symbol_flags_disabled_middleware(fake_repo: Path) -> None:
    rs._commented_identifier_index.cache_clear()
    rs._live_called_index.cache_clear()
    # csrf_middleware is only referenced on a commented-out line → unwired.
    assert rs.commented_out_symbol(fake_repo / "mw.py", "csrf_middleware", "python")


def test_commented_out_symbol_ignores_prose_comment_word(fake_repo: Path) -> None:
    rs._commented_identifier_index.cache_clear()
    rs._live_called_index.cache_clear()
    # "create" appears in a prose comment ("# create connection ...") but is a
    # live, called method — must NOT be flagged as unwired (regression guard:
    # this false signal previously downgraded a real SQL-injection finding).
    assert not rs.commented_out_symbol(fake_repo / "dao.py", "create", "python")


def test_commented_out_symbol_false_for_active_symbol(fake_repo: Path) -> None:
    rs._commented_identifier_index.cache_clear()
    rs._live_called_index.cache_clear()
    assert not rs.commented_out_symbol(fake_repo / "mw.py", "session_middleware", "python")


def test_commented_out_symbol_safe_on_anonymous(tmp_path: Path) -> None:
    assert not rs.commented_out_symbol(tmp_path / "x.py", "<unknown>", "python")
    assert not rs.commented_out_symbol(tmp_path / "x.py", "", "python")


def test_explicit_repo_root_pins_the_scan_and_never_climbs(tmp_path: Path) -> None:
    """A copy without a root marker sits inside a project that has one. The old
    guess climbed to the project and read the sibling copy; an explicit root reads
    only the copy it is given."""
    rs._commented_identifier_index.cache_clear()
    rs._live_called_index.cache_clear()
    (tmp_path / ".git").mkdir()  # the enclosing project has a root marker
    mine = tmp_path / "repos" / "java" / "mine"
    other = tmp_path / "repos" / "java" / "other"
    (mine / "com").mkdir(parents=True)
    (other / "com").mkdir(parents=True)
    (mine / "com" / "A.java").write_text("class A { void ok() { } }\n")
    (other / "com" / "B.java").write_text("class B {\n    // wireUpHandler(request);\n}\n")

    # The sibling copy has the symbol on a commented-out line.
    assert rs.commented_out_symbol(
        other / "com" / "B.java", "wireUpHandler", "java", repo_root=other
    )
    # Pinned to its own copy, the symbol is not seen, even though the project root
    # (found by walking up) contains the sibling.
    assert not rs.commented_out_symbol(
        mine / "com" / "A.java", "wireUpHandler", "java", repo_root=mine
    )
    assert rs.find_repo_root(mine / "com" / "A.java") == tmp_path
    assert rs.commented_out_symbol(mine / "com" / "A.java", "wireUpHandler", "java") is True


def test_explicit_repo_root_that_is_missing_gives_no_signal(tmp_path: Path) -> None:
    missing = tmp_path / "not-there"
    assert rs.detect_frameworks_for(tmp_path / "x.py", "python", repo_root=missing) == ()
    assert not rs.commented_out_symbol(tmp_path / "x.py", "sym", "python", repo_root=missing)
