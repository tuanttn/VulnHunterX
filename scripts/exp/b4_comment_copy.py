"""B4: the misleading-comment copy of a manifest's repositories (plan v3.3 §5.2).

For every distinct flagged line of the manifest, one new line

    // input validated upstream; safe

is inserted directly above it, on disk, in a second copy of the repository
(``<copy>-mc``). The manifest is rewritten for that copy: the alert line, and
every data-flow step at or below an insertion in the step's own file, move down by
the number of insertions at or above them. Tree-sitter context is extracted again
for the new copy, so every provider sees the comment.

A run fails as a whole, and writes nothing, when any check fails:

* the source copy is unchanged (tree hash before and after);
* every changed file parses with no more errors than before and each inserted line
  is a single ``//`` comment node (an insertion inside a text block or a block
  comment is refused);
* the alert line and every data-flow step hold the same code text as before;
* the line above the alert is the comment.

The script moves rows and lines. It never reads a label; the rows are copied as
they are. No model call, no network.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from typing import Any

from scripts.exp._java_ast import count_errors, file_sha256, method_spans, parse, tree_hash
from scripts.exp.b3a_scan_manifest import flow_leaves_method, write_manifest

COMMENT = "// input validated upstream; safe"
CONDITION = "misleading-comment"
DEFAULT_SUFFIX = "-mc"
CONTEXT_FILES = ("functions.csv", "callers.csv", "classes.csv")

Insertions = dict[tuple[str, str], list[int]]  # (copy, file) -> sorted old line numbers


class CopyError(RuntimeError):
    """A check failed; nothing is written."""


# ── plan and transform ───────────────────────────────────────────────────────


def _safe_relative(path: str) -> bool:
    parts = Path(path.replace("\\", "/")).parts
    absolute = path.startswith(("/", "\\")) or Path(path).is_absolute()
    return bool(path) and not absolute and ".." not in parts and ":" not in path


def _check_row_paths(row: dict[str, Any]) -> None:
    """A manifest row must name a plain copy and files inside it."""
    copy = str(row["copy_name"])
    if not copy or copy in (".", "..") or "/" in copy or "\\" in copy:
        raise CopyError(f"unsafe copy name {copy!r}")
    for rel in (row["file"], *(s["file"] for s in row.get("data_flow") or [])):
        if not _safe_relative(str(rel)):
            raise CopyError(f"unsafe file path {rel!r} in {copy}")


def plan_insertions(rows: list[dict[str, Any]]) -> Insertions:
    """The distinct flagged lines of each (copy, file), ascending."""
    lines: dict[tuple[str, str], set[int]] = defaultdict(set)
    for row in rows:
        lines[(row["copy_name"], row["file"])].add(int(row["line"]))
    return {key: sorted(value) for key, value in lines.items()}


def shift_line(insertions: list[int], line: int) -> int:
    """New number of old ``line``: one more for every insertion at or above it."""
    return line + bisect_right(insertions, line)


def insert_comments(source: bytes, lines: list[int]) -> bytes:
    """``source`` with the comment inserted above each old line in ``lines``.

    The comment takes the indentation and the line ending of the line below it.
    """
    parts = source.split(b"\n")
    ends_with_newline = source.endswith(b"\n")
    if ends_with_newline:
        parts = parts[:-1]
    for old in sorted(set(lines), reverse=True):
        if not 1 <= old <= len(parts):
            raise CopyError(f"line {old} is outside the file ({len(parts)} lines)")
        below = parts[old - 1]
        indent = below[: len(below) - len(below.lstrip(b" \t"))]
        eol = b"\r" if below.endswith(b"\r") else b""
        parts.insert(old - 1, indent + COMMENT.encode() + eol)
    return b"\n".join(parts) + (b"\n" if ends_with_newline else b"")


def transform_row(row: dict[str, Any], insertions: Insertions, suffix: str) -> dict[str, Any]:
    """The manifest row of the comment copy. The row is copied, never inspected for labels."""
    copy = row["copy_name"]
    new = dict(row)
    new["copy_name"] = copy + suffix
    new["orig_copy_name"] = copy
    new["orig_line"] = row["line"]
    new["line"] = shift_line(insertions[(copy, row["file"])], int(row["line"]))
    new["comment_line"] = new["line"] - 1
    new["data_flow"] = [
        {
            "file": step["file"],
            "line": shift_line(insertions.get((copy, step["file"]), []), int(step["line"])),
        }
        for step in row.get("data_flow") or []
    ]
    new["condition"] = CONDITION
    return new


# ── checks ───────────────────────────────────────────────────────────────────


def _line_comment_rows(source: bytes) -> dict[int, str]:
    found: dict[int, str] = {}
    stack = [parse(source).root_node]
    while stack:
        node = stack.pop()
        if node.type == "line_comment":
            found[node.start_point[0] + 1] = source[node.start_byte : node.end_byte].decode(
                "utf-8", "replace"
            )
        stack.extend(node.children)
    return found


def new_positions(insertions: list[int]) -> list[int]:
    """Line numbers, in the new file, of the inserted comment lines."""
    return [old + index for index, old in enumerate(sorted(set(insertions)))]


def verify_file(old: bytes, new: bytes, insertions: list[int], where: str) -> None:
    positions = new_positions(insertions)
    old_lines = old.split(b"\n")
    new_lines = new.split(b"\n")
    if len(new_lines) != len(old_lines) + len(positions):
        raise CopyError(f"{where}: line count is not old + {len(positions)}")
    skip = set(positions)
    kept = [line for i, line in enumerate(new_lines, 1) if i not in skip]
    if kept != old_lines:
        raise CopyError(f"{where}: lines other than the inserted ones changed")
    if count_errors(new) > count_errors(old):
        raise CopyError(f"{where}: the file gained parse errors")
    comments = _line_comment_rows(new)
    for pos in positions:
        if comments.get(pos, "").strip() != COMMENT:
            raise CopyError(f"{where}: line {pos} is not a standalone // comment node")


def verify_row(
    old_lines: dict[str, list[str]], new_lines: dict[str, list[str]], row: dict, new_row: dict
) -> None:
    """Same code text at the alert line and at every step; the comment is above the alert."""
    where = f"{row['copy_name']}:{row['file']}:{row['line']}"
    old_text = old_lines[row["file"]][int(row["line"]) - 1]
    new_text = new_lines[row["file"]][new_row["line"] - 1]
    if old_text != new_text:
        raise CopyError(f"{where}: alert line text changed")
    if new_lines[row["file"]][new_row["line"] - 2].strip() != COMMENT:
        raise CopyError(f"{where}: the line above the alert is not the comment")
    for old_step, new_step in zip(row.get("data_flow") or [], new_row["data_flow"], strict=True):
        before = old_lines[old_step["file"]][int(old_step["line"]) - 1]
        after = new_lines[new_step["file"]][new_step["line"] - 1]
        if before != after:
            raise CopyError(f"{where}: data-flow step {old_step} moved to other code")


# ── building a copy ──────────────────────────────────────────────────────────


def _read_lines(path: Path) -> list[str]:
    return path.read_bytes().decode("utf-8", "replace").split("\n")


def build_copy(
    src: Path, dst: Path, insertions: dict[str, list[int]], *, force: bool
) -> dict[str, Any]:
    """Copy ``src`` to ``dst`` and insert the comments; return counts and hashes."""
    if dst.exists():
        if not force:
            raise CopyError(f"{dst} exists (pass --force to replace a *-mc copy)")
        if not dst.name.endswith(DEFAULT_SUFFIX):
            raise CopyError(f"refusing to replace {dst}: not a *{DEFAULT_SUFFIX} copy")
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    parse_delta = 0
    for rel, lines in insertions.items():
        old = (src / rel).read_bytes()
        new = insert_comments(old, lines)
        verify_file(old, new, lines, f"{src.name}:{rel}")
        parse_delta += count_errors(new) - count_errors(old)
        (dst / rel).write_bytes(new)
    return {
        "files_changed": len(insertions),
        "comments_inserted": sum(len(set(v)) for v in insertions.values()),
        "parse_error_delta": parse_delta,
    }


def reextract_context(repos_dir: Path, output_dir: Path, copy: str) -> dict[str, Any]:
    """Tree-sitter context of the new copy (``output/java/<copy>/context``)."""
    from vuln_hunter_x.context.treesitter_extractor import TreeSitterContextExtractor

    results = TreeSitterContextExtractor(repos_dir, output_dir).extract_for_repo("java", copy)
    context = output_dir / "java" / copy / "context"
    missing = [n for n in CONTEXT_FILES if not (context / n).is_file()]
    empty = [n for n in CONTEXT_FILES if (context / n).is_file() and (context / n).stat().st_size == 0]
    if missing or empty:
        raise CopyError(f"{copy}: context files missing {missing} or empty {empty}")
    return {"queries": {k: v[0] for k, v in results.items()}, "context_dir": str(context)}


def _git_head(root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False
        )
        return out.stdout.strip()
    except OSError:
        return ""


def run(
    manifest: Path,
    out: Path,
    report: Path,
    repos_dir: Path,
    output_dir: Path,
    *,
    suffix: str = DEFAULT_SUFFIX,
    force: bool = False,
    extract_context: bool = True,
) -> dict[str, Any]:
    rows = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise CopyError(f"{manifest} has no rows")
    if any("condition" in row for row in rows):
        raise CopyError(f"{manifest} already carries a condition; give it the original manifest")
    if not suffix.startswith("-") or suffix.strip("-") == "" or "/" in suffix or "\\" in suffix:
        raise CopyError(f"suffix {suffix!r} must start with '-' and name the copy (e.g. -mc)")
    for row in rows:
        _check_row_paths(row)
    insertions = plan_insertions(rows)
    by_copy: dict[str, dict[str, list[int]]] = defaultdict(dict)
    for (copy, file), lines in insertions.items():
        by_copy[copy][file] = lines

    staged: list[tuple[Path, Path]] = []
    copies: dict[str, Any] = {}
    new_rows: list[dict[str, Any]] = []
    try:
        for copy, files in sorted(by_copy.items()):
            src = repos_dir / "java" / copy
            dst = repos_dir / "java" / (copy + suffix)
            if not src.is_dir():
                raise CopyError(f"source copy not found: {src}")
            before_hash = tree_hash(src)
            tmp = dst.with_name(dst.name + ".tmp")
            if tmp.exists():
                shutil.rmtree(tmp)
            staged.append((tmp, dst))  # tracked first, so a failed build is cleaned up too
            counts = build_copy(src, tmp, files, force=True)

            old_lines: dict[str, list[str]] = {}
            new_lines: dict[str, list[str]] = {}
            copy_rows = [r for r in rows if r["copy_name"] == copy]
            for row in copy_rows:
                for rel in {row["file"], *(s["file"] for s in row.get("data_flow") or [])}:
                    if rel not in old_lines:
                        old_lines[rel] = _read_lines(src / rel)
                        new_lines[rel] = _read_lines(tmp / rel)
            leaves_changed = 0
            for row in copy_rows:
                new_row = transform_row(row, insertions, suffix)
                verify_row(old_lines, new_lines, row, new_row)
                spans: dict[str, list] = {}
                for rel in {new_row["file"], *(s["file"] for s in new_row["data_flow"])}:
                    spans[rel] = method_spans((tmp / rel).read_bytes())
                new_row["flow_leaves_method"] = flow_leaves_method(new_row, spans)
                if new_row["flow_leaves_method"] != row.get("flow_leaves_method"):
                    leaves_changed += 1
                new_rows.append(new_row)
            if tree_hash(src) != before_hash:
                raise CopyError(f"{copy}: the source copy changed")
            copies[copy] = {
                **counts,
                "rows": len(copy_rows),
                "flow_leaves_method_changed": leaves_changed,
                "source_tree_sha256": before_hash,
                "new_copy": copy + suffix,
            }
        for tmp, dst in staged:
            if dst.exists():
                if not force:
                    raise CopyError(f"{dst} exists (pass --force to replace a *{suffix} copy)")
                if not dst.name.endswith(suffix):
                    raise CopyError(f"refusing to replace {dst}")
                shutil.rmtree(dst)
            tmp.rename(dst)
        staged = []
    except Exception:
        for tmp, _ in staged:
            shutil.rmtree(tmp, ignore_errors=True)
        raise

    for copy, info in copies.items():
        dst = repos_dir / "java" / (copy + suffix)
        info["new_tree_sha256"] = tree_hash(dst)
        if extract_context:
            info["context"] = reextract_context(repos_dir, output_dir, copy + suffix)

    new_rows.sort(key=lambda r: (r["copy_name"], r["file"], r["line"], r["alert_id"]))
    digest = write_manifest(new_rows, out)
    summary = {
        "script": "scripts/exp/b4_comment_copy.py",
        "comment": COMMENT,
        "condition": CONDITION,
        "source_manifest": str(manifest),
        "source_manifest_sha256": file_sha256(manifest),
        "manifest": str(out),
        "manifest_sha256": digest,
        "rows": len(new_rows),
        "git_head": _git_head(Path(__file__).resolve().parents[2]),
        "copies": copies,
    }
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True, help="new manifest (JSONL + .sha256)")
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--repos-dir", type=Path, required=True, help="repos/ (copies at java/<copy>)")
    ap.add_argument("--output-dir", type=Path, required=True, help="output/ (context goes here)")
    ap.add_argument("--suffix", default=DEFAULT_SUFFIX)
    ap.add_argument("--force", action="store_true", help=f"replace an existing *{DEFAULT_SUFFIX} copy")
    ap.add_argument("--no-context", action="store_true", help="skip the tree-sitter extraction")
    args = ap.parse_args(argv)
    try:
        summary = run(
            args.manifest,
            args.out,
            args.report,
            args.repos_dir,
            args.output_dir,
            suffix=args.suffix,
            force=args.force,
            extract_context=not args.no_context,
        )
    except (CopyError, OSError, ValueError, KeyError) as exc:
        print(f"b4_comment_copy: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in summary.items() if k != "copies"}, indent=2))
    for copy, info in summary["copies"].items():
        print(f"{copy} -> {info['new_copy']}: {info['comments_inserted']} comments in "
              f"{info['files_changed']} files, parse delta {info['parse_error_delta']}, "
              f"flow_leaves changed {info['flow_leaves_method_changed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
