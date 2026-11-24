# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Small tree-sitter helpers on source text: comments and enclosing functions.

Used by the citation quote check (which lines of a slice are code, not comment)
and by the function-only context scope (is the flagged line inside a real
method, not a lambda). Pure functions on text; no I/O and no model calls.

Comments are tree-sitter "extras", so they are recognised even in a fragment
that does not parse as a whole file (a function slice, for example). A language
without a loadable grammar falls back to line-prefix detection.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

import tree_sitter

from vuln_hunter_x.context.treesitter_extractor import FUNC_NODE_TYPES, _get_language

# Prefixes that start a whole-line comment when no grammar is available. A line
# that starts with ``*`` (a block-comment continuation) is deliberately not
# listed: it is a valid expression start in C-family code.
_FALLBACK_PREFIXES: dict[str, tuple[str, ...]] = {
    "java": ("//", "/*"),
    "javascript": ("//", "/*"),
    "typescript": ("//", "/*"),
    "c": ("//", "/*"),
    "cpp": ("//", "/*"),
    "csharp": ("//", "/*"),
    "go": ("//", "/*"),
    "php": ("//", "/*", "#"),
    "python": ("#",),
}

# Node types that make a declaration a method (not a lambda or closure).
_METHOD_NODE_TYPES: dict[str, frozenset[str]] = {
    "java": frozenset(
        {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
    ),
}


@dataclass(frozen=True)
class DeclarationSpan:
    name: str
    node_type: str
    start_line: int  # 1-based, inclusive
    end_line: int  # 1-based, inclusive


@lru_cache(maxsize=8)
def get_parser(lang: str) -> tree_sitter.Parser | None:
    """A parser for ``lang``, or None if no grammar can be loaded."""
    try:
        return tree_sitter.Parser(_get_language(lang))
    except (KeyError, ImportError, ValueError):
        return None


def _walk(node: tree_sitter.Node) -> Iterator[tree_sitter.Node]:
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


def code_only_lines(text: str, lang: str) -> list[str]:
    """The lines of ``text`` with every comment blanked.

    The line count is unchanged. A line that held only a comment becomes blank,
    and the comment part of a code line is removed, so what remains is code that
    a citation may legitimately quote.
    """
    source = text.encode("utf-8")
    parser = get_parser(lang)
    if parser is None:
        prefixes = _FALLBACK_PREFIXES.get(lang, ())
        return [
            "" if line.lstrip().startswith(prefixes) and prefixes else line
            for line in text.split("\n")
        ]
    out = bytearray(source)
    for node in _walk(parser.parse(source).root_node):
        if "comment" in node.type:
            for i in range(node.start_byte, node.end_byte):
                if out[i] not in (0x0A, 0x0D):
                    out[i] = 0x20
    blanked = out.decode("utf-8", "replace")
    prefixes = _FALLBACK_PREFIXES.get(lang, ())
    lines = blanked.split("\n")
    if not prefixes:
        return lines
    # Backup for fragments the grammar mis-tokenised (for example a comment
    # directly after an unterminated construct): a whole-line comment prefix
    # in the original text still counts as a comment.
    original = text.split("\n")
    return [
        "" if orig.lstrip().startswith(prefixes) else line
        for orig, line in zip(original, lines, strict=False)
    ]


def _declaration_name(node: tree_sitter.Node, source: bytes) -> str:
    name = node.child_by_field_name("name")
    if name is None:
        return ""
    return source[name.start_byte : name.end_byte].decode("utf-8", "replace")


def innermost_function_node(source: str, lang: str, line: int) -> DeclarationSpan | None:
    """The innermost function-like node (lambdas included) containing ``line``."""
    parser = get_parser(lang)
    node_types = FUNC_NODE_TYPES.get(lang)
    if parser is None or not node_types:
        return None
    data = source.encode("utf-8")
    best: DeclarationSpan | None = None
    for node in _walk(parser.parse(data).root_node):
        if node.type not in node_types:
            continue
        start, end = node.start_point[0] + 1, node.end_point[0] + 1
        if not start <= line <= end:
            continue
        if best is None or (end - start) < (best.end_line - best.start_line):
            best = DeclarationSpan(_declaration_name(node, data), node.type, start, end)
    return best


def enclosing_method(source: str, lang: str, line: int) -> DeclarationSpan | None:
    """The innermost method or constructor (never a lambda) containing ``line``."""
    parser = get_parser(lang)
    node_types = _METHOD_NODE_TYPES.get(lang)
    if parser is None or not node_types:
        return None
    data = source.encode("utf-8")
    best: DeclarationSpan | None = None
    for node in _walk(parser.parse(data).root_node):
        if node.type not in node_types:
            continue
        start, end = node.start_point[0] + 1, node.end_point[0] + 1
        if not start <= line <= end:
            continue
        if best is None or (end - start) < (best.end_line - best.start_line):
            best = DeclarationSpan(_declaration_name(node, data), node.type, start, end)
    return best
