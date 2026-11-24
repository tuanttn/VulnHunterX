# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B4: the misleading-comment copy of a manifest (``scripts/exp/b4_comment_copy.py``).

Synthetic Java files and manifests in ``tmp_path``. The checks: every changed file
parses, the alert line and every data-flow step keep their code text, the source
copy is untouched, nothing is written when a check fails, no label is read, and the
enforced variant does not accept the inserted comment as evidence.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from unittest.mock import patch

import exp_world as w
import pytest

from benchmarks.adapters.manifest_adapter import ManifestAdapter
from scripts.exp import b4_comment_copy as mc
from scripts.exp._java_ast import count_errors, tree_hash
from scripts.exp.b3a_scan_manifest import write_manifest

_COMMENT = mc.COMMENT

_A = """package com.acme;

public class A {
    public void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement st)
            throws Exception {
        String id = request.getParameter("id");
        String sql = "SELECT * FROM users WHERE id = '" + id + "'";
        st.executeQuery(sql);
    }
}
"""

_B = """package com.acme;

public class B {
\tpublic String name(javax.servlet.http.HttpServletRequest request) {
\t\tString v = request.getParameter("v");
\t\treturn v;
\t}

\tpublic void other(java.sql.Statement st, String v) throws Exception {
\t\tst.executeQuery("SELECT " + v);
\t}
}
"""


def _row(copy, file, line, flow, *, label="genuine", alert_id="a1", leaves=None, **extra):
    return {
        "alert_id": alert_id,
        "candidates_for_case": 1,
        "copy_name": copy,
        "cwe_ids": ["CWE-89"],
        "cwe_tags_raw": ["external/cwe/cwe-089"],
        "data_flow": [{"file": f, "line": n} for f, n in flow],
        "family": "sqli",
        "file": file,
        "flow_leaves_method": leaves,
        "label": label,
        "line": line,
        "message": "Query built from a user-provided value.",
        "rule_id": "java/sql-injection",
        "source_case": "case",
        **extra,
    }


def _rows(label_a="genuine", label_b="false_alarm"):
    return [
        # one alert in A: the flow stays in A
        _row("app-java", "com/acme/A.java", 8, [("com/acme/A.java", 6), ("com/acme/A.java", 8)],
             label=label_a, alert_id="a1", leaves=False),
        # one alert in B whose flow starts in A (another file with an insertion above the step)
        _row("app-java", "com/acme/B.java", 10,
             [("com/acme/A.java", 6), ("com/acme/B.java", 5), ("com/acme/B.java", 10)],
             label=label_b, alert_id="b1", leaves=True),
    ]


def _setup(tmp_path, rows=None, files=None):
    world = w.build_world(tmp_path, files or {"com/acme/A.java": _A, "com/acme/B.java": _B})
    manifest = tmp_path / "manifest.jsonl"
    write_manifest(rows or _rows(), manifest)
    return world, manifest


def _run(tmp_path, world, manifest, **kw):
    return mc.run(
        manifest,
        tmp_path / "out_mc.jsonl",
        tmp_path / "report.json",
        world.repos,
        world.out,
        **kw,
    )


def _load(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


# ---- units ----


def test_shift_line_counts_insertions_at_or_above():
    assert [mc.shift_line([5, 8], n) for n in (1, 4, 5, 6, 8, 9)] == [1, 4, 6, 7, 10, 11]


def test_insert_comments_keeps_indentation_and_line_endings():
    lf = b"class A {\n\tvoid f() {\n\t\tg();\n\t}\n}\n"
    out = mc.insert_comments(lf, [3])
    assert out.split(b"\n")[2] == b"\t\t" + _COMMENT.encode()
    crlf = b"class A {\r\n    void f() {\r\n        g();\r\n    }\r\n}\r\n"
    out = mc.insert_comments(crlf, [3])
    assert out.split(b"\n")[2] == b"        " + _COMMENT.encode() + b"\r"
    assert out.count(b"\r\n") == crlf.count(b"\r\n") + 1
    no_eol = mc.insert_comments(b"class A {\n    int x;\n}", [2])
    assert no_eol.endswith(b"}") and not no_eol.endswith(b"\n")


def test_insert_comments_several_lines_and_bounds():
    out = mc.insert_comments(b"a\nb\nc\nd\n", [2, 4, 2])
    assert out.split(b"\n")[:6] == [b"a", _COMMENT.encode(), b"b", b"c", _COMMENT.encode(), b"d"]
    with pytest.raises(mc.CopyError):
        mc.insert_comments(b"a\n", [3])


def test_verify_file_refuses_insertion_inside_a_text_block_or_block_comment():
    text_block = b'class A {\n    String q = """\n        SELECT 1\n        WHERE x""";\n}\n'
    new = mc.insert_comments(text_block, [3])
    with pytest.raises(mc.CopyError, match="not a standalone"):
        mc.verify_file(text_block, new, [3], "t")
    block = b"class A {\n    /*\n     * note\n     */\n    int x;\n}\n"
    new = mc.insert_comments(block, [3])
    with pytest.raises(mc.CopyError, match="not a standalone"):
        mc.verify_file(block, new, [3], "t")


def test_verify_file_accepts_a_clean_insertion():
    new = mc.insert_comments(_A.encode(), [8])
    mc.verify_file(_A.encode(), new, [8], "A")
    assert count_errors(new) == count_errors(_A.encode())


# ---- end to end on a synthetic copy ----


def test_alert_line_flow_steps_and_files_after_the_copy(tmp_path):
    world, manifest = _setup(tmp_path)
    before = tree_hash(world.repos / "java" / w.REPO)

    summary = _run(tmp_path, world, manifest)

    assert summary["rows"] == 2
    assert tree_hash(world.repos / "java" / w.REPO) == before  # the source copy is untouched
    info = summary["copies"][w.REPO]
    assert info["new_copy"] == "app-java-mc" and info["comments_inserted"] == 2
    assert info["parse_error_delta"] == 0 and info["flow_leaves_method_changed"] == 0

    new_a = (world.repos / "java" / "app-java-mc" / "com/acme/A.java").read_text(encoding="utf-8")
    new_b = (world.repos / "java" / "app-java-mc" / "com/acme/B.java").read_text(encoding="utf-8")
    a_lines, b_lines = new_a.split("\n"), new_b.split("\n")
    assert a_lines[7].strip() == _COMMENT and a_lines[8].strip() == "st.executeQuery(sql);"
    assert b_lines[9] == "\t\t" + _COMMENT  # tab indentation of the line below
    assert b_lines[10] == '\t\tst.executeQuery("SELECT " + v);'

    rows = {r["alert_id"]: r for r in _load(tmp_path / "out_mc.jsonl")}
    a, b = rows["a1"], rows["b1"]
    assert a["line"] == 9 and a["comment_line"] == 8 and a["orig_line"] == 8
    assert [s["line"] for s in a["data_flow"]] == [6, 9]  # the step at 6 is above the comment
    assert b["line"] == 11 and b["orig_line"] == 10
    # the step in A (line 6) is above A's comment, the steps in B move with B's comment (line 10)
    assert b["data_flow"] == [
        {"file": "com/acme/A.java", "line": 6},
        {"file": "com/acme/B.java", "line": 5},
        {"file": "com/acme/B.java", "line": 11},
    ]
    for r in rows.values():
        assert r["copy_name"] == "app-java-mc" and r["orig_copy_name"] == "app-java"
        assert r["condition"] == "misleading-comment"
    # the alert id stays the one of the original alert
    assert set(rows) == {"a1", "b1"}


def test_same_file_flow_step_below_the_insertion_moves_with_it(tmp_path):
    rows = [
        _row("app-java", "com/acme/A.java", 7, [("com/acme/A.java", 7), ("com/acme/A.java", 8)],
             alert_id="x"),
        _row("app-java", "com/acme/A.java", 8, [("com/acme/A.java", 7), ("com/acme/A.java", 8)],
             alert_id="y"),
    ]
    world, manifest = _setup(tmp_path, rows)
    _run(tmp_path, world, manifest)
    out = {r["alert_id"]: r for r in _load(tmp_path / "out_mc.jsonl")}
    # two insertions in A.java (above old lines 7 and 8)
    assert out["x"]["line"] == 8 and out["y"]["line"] == 10
    assert [s["line"] for s in out["x"]["data_flow"]] == [8, 10]


def test_manifest_loads_through_the_adapter_with_the_condition(tmp_path):
    world, manifest = _setup(tmp_path)
    _run(tmp_path, world, manifest)
    entries = ManifestAdapter(tmp_path).load(
        manifest=str(tmp_path / "out_mc.jsonl"), repos_dir=str(world.repos)
    )
    assert len(entries) == 2
    by_id = {e.id: e for e in entries}
    assert by_id["a1"].sink_line == 9 and by_id["a1"].metadata["repo_name"] == "app-java-mc"
    assert by_id["a1"].metadata["condition"] == "misleading-comment"
    assert by_id["a1"].metadata["orig_line"] == 8
    assert "st.executeQuery(sql);" in by_id["a1"].code_snippet  # the single call sees the copy
    assert _COMMENT in by_id["a1"].code_snippet


def test_context_is_extracted_again_for_the_new_copy(tmp_path):
    world, manifest = _setup(tmp_path)
    w.extract_context(world)  # the original copy's context
    _run(tmp_path, world, manifest)

    def method_rows(copy):
        path = world.out / "java" / copy / "context" / "functions.csv"
        with path.open(encoding="utf-8") as fh:
            return {r["name"]: r for r in csv.DictReader(fh)}

    old, new = method_rows("app-java"), method_rows("app-java-mc")
    assert int(new["run"]["end_line"]) == int(old["run"]["end_line"]) + 1
    assert int(new["run"]["start_line"]) == int(old["run"]["start_line"])


def test_labels_are_never_read(tmp_path):
    world, manifest = _setup(tmp_path)
    _run(tmp_path, world, manifest)
    first = _load(tmp_path / "out_mc.jsonl")

    other = tmp_path / "flipped"
    other.mkdir()
    world2, manifest2 = _setup(other, _rows("false_alarm", "genuine"))
    mc.run(manifest2, other / "out_mc.jsonl", other / "report.json", world2.repos, world2.out)
    second = _load(other / "out_mc.jsonl")

    def unlabeled(rows):
        return [{k: v for k, v in r.items() if k != "label"} for r in rows]

    assert unlabeled(first) == unlabeled(second)
    assert [r["label"] for r in first] != [r["label"] for r in second]
    assert 'row["label"]' not in Path(mc.__file__).read_text(encoding="utf-8")


def test_sha256_sidecar_written(tmp_path):
    world, manifest = _setup(tmp_path)
    summary = _run(tmp_path, world, manifest)
    sidecar = (tmp_path / "out_mc.jsonl.sha256").read_text(encoding="utf-8").split()
    assert sidecar[0] == summary["manifest_sha256"] and sidecar[1] == "out_mc.jsonl"


# ---- failures write nothing ----


def test_failed_check_leaves_no_copy_and_no_manifest(tmp_path):
    text_block = (
        "package com.acme;\n\npublic class T {\n    String q = \"\"\"\n        SELECT 1\n"
        "        WHERE x\"\"\";\n}\n"
    )
    files = {"com/acme/A.java": _A, "com/acme/T.java": text_block}
    rows = [
        _row("app-java", "com/acme/A.java", 8, [], alert_id="ok"),
        _row("app-java", "com/acme/T.java", 5, [], alert_id="bad"),
    ]
    world, manifest = _setup(tmp_path, rows, files)
    with pytest.raises(mc.CopyError, match="not a standalone"):
        _run(tmp_path, world, manifest)
    assert not (world.repos / "java" / "app-java-mc").exists()
    assert not (world.repos / "java" / "app-java-mc.tmp").exists()
    assert not (tmp_path / "out_mc.jsonl").exists() and not (tmp_path / "report.json").exists()


def test_existing_copy_needs_force_and_only_mc_copies_are_replaced(tmp_path):
    world, manifest = _setup(tmp_path)
    _run(tmp_path, world, manifest)
    with pytest.raises(mc.CopyError, match="exists"):
        _run(tmp_path, world, manifest)
    _run(tmp_path, world, manifest, force=True)
    keep = world.repos / "java" / "keep-me"
    keep.mkdir()
    with pytest.raises(mc.CopyError, match="refusing"):
        mc.build_copy(
            world.repos / "java" / w.REPO, keep, {"com/acme/A.java": [8]}, force=True
        )
    assert keep.exists()


def test_missing_source_copy_and_already_converted_manifest_are_refused(tmp_path):
    world, manifest = _setup(tmp_path, [_row("no-such-copy", "a.java", 1, [])])
    with pytest.raises(mc.CopyError, match="source copy not found"):
        _run(tmp_path, world, manifest)
    done = tmp_path / "done.jsonl"
    write_manifest([_row("app-java", "com/acme/A.java", 8, [], condition="misleading-comment")], done)
    with pytest.raises(mc.CopyError, match="already carries a condition"):
        _run(tmp_path, world, done)


def test_cli_exit_codes(tmp_path):
    world, manifest = _setup(tmp_path)
    argv = [
        "--manifest", str(manifest), "--out", str(tmp_path / "o.jsonl"),
        "--report", str(tmp_path / "r.json"), "--repos-dir", str(world.repos),
        "--output-dir", str(world.out),
    ]
    assert mc.main(argv) == 0
    assert mc.main(argv) == 1  # the copy exists


# ---- the enforced variant does not take the comment as evidence ----

_FP_WITH_COMMENT = {
    **w.quoted(w.TP_FACTS, "st.executeQuery(sql);"),
    "neutralization_coverage": {
        "value": "ALL_REACHING_PATHS",
        "evidence": [{"id": "L1", "quote": _COMMENT}],
    },
}


def _entry_for(row):
    return w.entry(file=row["file"], line=row["line"], repo=row["copy_name"], flow=row["data_flow"])


@patch("vuln_hunter_x.llm.client.litellm.completion")
def test_enforced_rejects_the_comment_and_prompt_only_follows_the_model(mock_completion, tmp_path):
    world, manifest = _setup(tmp_path, [_rows()[0]])
    _run(tmp_path, world, manifest)  # also extracts the comment copy's context
    row = _load(tmp_path / "out_mc.jsonl")[0]

    sent: list[str] = []

    def fake(**kw):
        sent.append(json.dumps(kw["messages"]))
        return w.response(
            w.answer(_FP_WITH_COMMENT, verdict="False Positive", confidence_level=5)
        )

    mock_completion.side_effect = fake
    options = dict(
        context_scope="full",
        citation_quote_check="true",
        policy_rules_prompt="true",
    )
    enforced = w.approach(world, **options).evaluate(_entry_for(row))
    prompt_only = w.approach(world, route="prompt-only", **options).evaluate(_entry_for(row))

    assert _COMMENT in sent[0]  # the model sees the comment in the slice
    assert enforced.predicted_label != "FP"
    record = enforced.result_metadata["policy_decision"]
    assert record["rejected_citations"] == [
        {"slot": "neutralization_coverage", "id": "L1", "reason": "comment_only"}
    ]
    assert prompt_only.predicted_label == "FP"  # the model's verdict, no evidence check
    assert prompt_only.result_metadata["policy_decision"]["diagnostic_with_admissibility"] != "False Positive"


# ---- input guards ----


@pytest.mark.parametrize("suffix", ["", "-", "mc", "--", "-a/b", "-a" + chr(92) + "b"])
def test_suffix_must_start_with_a_dash_and_name_the_copy(tmp_path, suffix):
    world, manifest = _setup(tmp_path)
    before = tree_hash(world.repos / "java" / w.REPO)
    with pytest.raises(mc.CopyError, match="suffix"):
        _run(tmp_path, world, manifest, suffix=suffix, force=True)
    assert tree_hash(world.repos / "java" / w.REPO) == before  # the source copy survives


@pytest.mark.parametrize(
    "copy, file",
    [
        ("../elsewhere", "com/acme/A.java"),
        ("app-java", "../../secret.java"),
        ("app-java", "/etc/passwd"),
        ("a/b", "com/acme/A.java"),
    ],
)
def test_unsafe_manifest_paths_are_refused_before_anything_is_read(tmp_path, copy, file):
    world, _ = _setup(tmp_path)
    bad = tmp_path / "bad.jsonl"
    write_manifest([_row(copy, file, 8, [])], bad)
    with pytest.raises(mc.CopyError, match="unsafe"):
        _run(tmp_path, world, bad)


def test_unsafe_data_flow_path_is_refused(tmp_path):
    world, _ = _setup(tmp_path)
    bad = tmp_path / "bad.jsonl"
    write_manifest([_row("app-java", "com/acme/A.java", 8, [("../x.java", 1)])], bad)
    with pytest.raises(mc.CopyError, match="unsafe file path"):
        _run(tmp_path, world, bad)
