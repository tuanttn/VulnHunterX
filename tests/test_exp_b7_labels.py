# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B7 student labelling protocol (synthetic data only; no model, no scan)."""

from __future__ import annotations

import csv
import json
import zipfile
from pathlib import Path

import pytest

from benchmarks.adapters.registry import load_dataset
from scripts.exp import b7_labels as lb

_SECRET = "SECRET-MESSAGE-TEXT"
SEED = "test-seed"
SOURCE = "\n".join(f"code line {n}" for n in range(1, 61)) + "\n"


def _row(
    alert_id: str,
    copy: str,
    *,
    source="realvuln_human",
    label="pending",
    line=20,
    file="src/A.java",
    family="sqli",
):
    return {
        "alert_id": alert_id,
        "candidates_for_case": 1,
        "copy_name": copy,
        "cwe_ids": ["CWE-89"],
        "cwe_tags_raw": ["external/cwe/cwe-089"],
        "data_flow": [
            {"file": file, "line": line - 5, "message": _SECRET},
            {"file": file, "line": line, "message": _SECRET},
        ],
        "family": family,
        "file": file,
        "flow_leaves_method": False,
        "label": label,
        "line": line,
        "message": _SECRET,
        "rule_id": "java/sql-injection",
        "source": source,
        "source_case": "x",
        "source_cwe": "CWE-89",
        "source_id": f"gt-{alert_id}",
        "track": "realapp",
    }


@pytest.fixture()
def world(tmp_path):
    repos = tmp_path / "repos" / "java"
    for copy in ("app-01", "app-02", "app-03"):
        for f in ("A.java", "B.java"):
            path = repos / copy / "src" / f
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(SOURCE, encoding="utf-8")
    pending = [
        _row(
            f"p{n}",
            f"app-0{1 + n % 3}",
            line=10 + n,
            file=f"src/{'AB'[n % 2]}.java",
            family=("sqli", "pathtraver")[n % 2],
        )
        for n in range(20)
    ]
    realapp = [_row(f"h{n}", "app-01", line=30 + n, label="genuine") for n in range(8)]
    realapp += [
        _row(
            f"o{n}",
            "app-02",
            source="openvuln",
            label="genuine" if n < 24 else "false_alarm",
            line=5 + n,
            file="src/B.java",
        )
        for n in range(30)
    ]
    return repos, pending, realapp


def _items(world):
    _, pending, realapp = world
    return lb.select_items(pending, realapp, seed=SEED)


# ── item selection ───────────────────────────────────────────────────────────


def test_selection_composition_and_disjoint(world):
    items = _items(world)
    kinds = {k: [i for i in items if i["kind"] == k] for k in lb.KINDS}
    assert len(kinds["main"]) == 20
    assert len(kinds["calibration"]) == 20
    assert sum(i["reference"] == "false_alarm" for i in kinds["calibration"]) == 4
    assert len(kinds["control"]) == 10
    assert sum(i["reference"] == "false_alarm" for i in kinds["control"]) == 2
    human = [i for i in kinds["control"] if i["row"]["source"] != "openvuln"]
    assert len(human) >= 6
    assert all(i["row"]["source"] == "openvuln" for i in kinds["calibration"])
    ids = [i["item_id"] for i in items]
    assert len(ids) == len(set(ids))


def test_selection_is_reproducible_and_seed_dependent(world):
    _, pending, realapp = world
    a = lb.select_items(pending, realapp, seed=SEED)
    b = lb.select_items(list(reversed(pending)), list(reversed(realapp)), seed=SEED)
    c = lb.select_items(pending, realapp, seed="other")
    key = lambda items: sorted((i["kind"], i["row"]["alert_id"]) for i in items)  # noqa: E731
    assert key(a) == key(b) and key(a) != key(c)


def test_selection_needs_known_false_alarms(world):
    _, pending, realapp = world
    few = [r for r in realapp if not (r["source"] == "openvuln" and r["label"] == "false_alarm")]
    with pytest.raises(ValueError):
        lb.select_items(pending, few, seed=SEED)


def test_item_id_is_opaque_and_stable():
    a = lb.make_item_id(SEED, "alert-1")
    assert a == lb.make_item_id(SEED, "alert-1") != lb.make_item_id(SEED, "alert-2")
    assert "alert-1" not in a


# ── packets ──────────────────────────────────────────────────────────────────


def _packets(world, tmp_path, **kw):
    repos, _, _ = world
    out = tmp_path / "out"
    summary = lb.build_packets(
        _items(world), repos, students=("s1", "s2"), seed=SEED, out_dir=out, **kw
    )
    return out, summary


def test_packets_hide_message_rule_source_and_ground_truth_ids(world, tmp_path):
    out, _ = _packets(world, tmp_path)
    for path in out.glob("*_s?.csv"):
        text = path.read_text(encoding="utf-8-sig")
        for forbidden in (
            _SECRET,
            "java/sql-injection",
            "realvuln",
            "openvuln",
            "gt-",
            "genuine",
            "false_alarm",
            "pending",
            "alert_id",
        ):
            assert forbidden not in text, (path.name, forbidden)
        rows = lb.read_rows(path)
        assert tuple(rows[0]) == lb.ITEM_COLUMNS
        assert all(not r[c] for r in rows for c in lb.RESPONSE_COLUMNS)


def test_both_students_get_the_same_items_in_different_order_clusters_contiguous(world, tmp_path):
    out, _ = _packets(world, tmp_path)
    one, two = lb.read_rows(out / "items_s1.csv"), lb.read_rows(out / "items_s2.csv")
    assert sorted(r["item_id"] for r in one) == sorted(r["item_id"] for r in two)
    assert [r["item_id"] for r in one] != [r["item_id"] for r in two]
    assert len(one) == 30  # 20 main + 10 controls, no calibration
    for rows in (one, two):
        seen, last = set(), None
        for r in rows:
            cluster = (r["copy"], r["location"].split(":")[0])
            if cluster != last:
                assert cluster not in seen, "a (copy, file) cluster is split"
                seen.add(cluster)
                last = cluster
    cal = lb.read_rows(out / "calibration_s1.csv")
    assert len(cal) == 20 and not {r["item_id"] for r in cal} & {r["item_id"] for r in one}


def test_packets_are_reproducible(world, tmp_path):
    a, sa = _packets(world, tmp_path / "a")
    b, sb = _packets(world, tmp_path / "b")
    assert sa["sha256"] == sb["sha256"]
    assert (a / "items_s1.csv").read_bytes() == (b / "items_s1.csv").read_bytes()
    assert (a / "items_s1.csv.sha256").read_text(encoding="utf-8").split()[0] == sa["sha256"][
        "items_s1.csv"
    ]


def test_key_maps_items_back_and_records_orders(world, tmp_path):
    out, _ = _packets(world, tmp_path)
    key = lb.read_rows(out / "labeling_key.csv")
    assert {k["kind"] for k in key} == set(lb.KINDS) - {"dev"}
    by_item = {k["item_id"]: k for k in key}
    for r in lb.read_rows(out / "items_s1.csv"):
        assert by_item[r["item_id"]]["order_s1"] == r["order"]
    assert all(k["reference_label"] for k in key if k["kind"] in ("control", "calibration"))
    assert all(not k["reference_label"] for k in key if k["kind"] == "main")


def test_trace_is_cut_head_and_tail_and_shows_code_not_messages(tmp_path):
    copy = tmp_path / "c"
    (copy / "src").mkdir(parents=True)
    (copy / "src" / "A.java").write_text(SOURCE, encoding="utf-8")
    row = _row("x", "c")
    row["data_flow"] = [{"file": "src/A.java", "line": n, "message": _SECRET} for n in range(1, 31)]
    text = lb.format_trace(row, copy, max_steps=6)
    lines = text.splitlines()
    assert len(lines) == 7 and lines[3] == "... (24 steps left out)"
    assert lines[0] == "src/A.java:1  code line 1" and lines[-1] == "src/A.java:30  code line 30"
    assert _SECRET not in text
    row["data_flow"] = []
    assert "no trace" in lb.format_trace(row, copy)


def test_missing_source_file_stops_packets(world, tmp_path):
    repos, pending, realapp = world
    (repos / "app-01" / "src" / "A.java").unlink()
    with pytest.raises(FileNotFoundError):
        lb.build_packets(
            lb.select_items(pending, realapp, seed=SEED),
            repos,
            students=("s1", "s2"),
            seed=SEED,
            out_dir=tmp_path / "o",
        )


def test_leak_check_catches_a_label_word(world):
    cells = [
        {"item_id": "I1", "copy": "app-01", "question": "q", "location": "src/genuine/A.java:3"}
    ]
    assert lb.leak_problems(cells)
    cells[0]["location"] = "src/A.java:3"
    assert lb.leak_problems(cells) == []


def test_bundle_leaves_out_git_and_keeps_build_files_as_text(world, tmp_path):
    repos, _, _ = world
    (repos / "app-01" / ".git").mkdir()
    (repos / "app-01" / ".git" / "HEAD").write_text("x", encoding="utf-8")
    counts = lb.build_bundle(["app-01", "app-02"], repos, tmp_path / "z" / "code.zip")
    assert counts == {"app-01": 2, "app-02": 2}
    names = zipfile.ZipFile(tmp_path / "z" / "code.zip").namelist()
    assert "code/app-01/src/A.java" in names and not any(".git" in n for n in names)
    (repos / "app-03" / "pom.xml").write_text("<project/>", encoding="utf-8")
    assert lb.build_bundle(["app-03"], repos, tmp_path / "z" / "b.zip")["app-03"] == 3


# ── response checks ──────────────────────────────────────────────────────────


def _answer(label="genuine", reason=None, **kw):
    reason = reason or lb.REASONS[label][0]
    return {
        "label": label,
        "reason": reason,
        "scope": "prod",
        "confidence": "2",
        "minutes": "12",
        "note": "",
        **kw,
    }


def test_check_accepts_a_good_file_and_flags_each_error_kind():
    ids = {"I1", "I2", "I3", "I4"}
    good = [{"item_id": i, **_answer()} for i in ids]
    assert lb.check_responses(good, ids) == []
    assert any("missing" in p for p in lb.check_responses(good[:3], ids))
    assert lb.check_responses(good[:3], ids, partial=True) == []
    bad = {
        "unknown": {"item_id": "IX", **_answer()},
        "label": {"item_id": "I1", **_answer(label="maybe", reason="G")},
        "reason": {"item_id": "I1", **_answer(label="genuine", reason="R1")},
        "scope": {"item_id": "I1", **_answer(scope="")},
        "confidence": {"item_id": "I1", **_answer(confidence="9")},
        "minutes": {"item_id": "I1", **_answer(minutes="0")},
        "note": {"item_id": "I1", **_answer(label="false_alarm", reason="R5")},
    }
    for name, row in bad.items():
        problems = lb.check_responses([row], {"I1"}, partial=True)
        assert problems, name
    dup = [{"item_id": "I1", **_answer()}] * 2
    assert any("twice" in p for p in lb.check_responses(dup, {"I1"}))
    blank = [{"item_id": "I1", "label": "", "reason": ""}]
    assert any("no answer" in p for p in lb.check_responses(blank, {"I1"}))


# ── agreement ────────────────────────────────────────────────────────────────


def test_alpha_known_answers():
    assert lb.krippendorff_alpha_nominal([["a", "a"]] * 5) is None  # no variation
    assert lb.krippendorff_alpha_nominal([]) is None
    assert lb.krippendorff_alpha_nominal([["a"], ["b"]]) is None  # nothing pairable
    # perfect agreement with variation -> 1
    assert lb.krippendorff_alpha_nominal(
        [["a", "a"], ["b", "b"], ["a", "a"], ["b", "b"]]
    ) == pytest.approx(1.0)
    # hand-computed: 10 units, 8 agree (4 a, 4 b), 1 (a,b), 1 (b,a).
    units = [["a", "a"]] * 4 + [["b", "b"]] * 4 + [["a", "b"], ["b", "a"]]
    # n=20, observed=4 (ordered pairs), n_a=n_b=10, expected=200 -> 1 - 19*4/200 = 0.62
    assert lb.krippendorff_alpha_nominal(units) == pytest.approx(0.62)
    assert (
        lb.krippendorff_alpha_nominal([["a", "b"]] * 6 + [["b", "a"]] * 6) < 0
    )  # worse than chance


def test_verdict_thresholds():
    assert lb._verdict(0.85, 0.9).startswith("reliable")
    assert lb._verdict(0.7, 0.8).startswith("tentative")
    assert lb._verdict(0.5, 0.8).startswith("revise")
    assert "exception" in lb._verdict(0.5, 0.96)
    assert lb._verdict(None, 0.5).startswith("undefined")


def _key(n_main=6):
    rows = [
        {
            "item_id": f"M{n}",
            "alert_id": f"p{n}",
            "kind": "main",
            "source": "realvuln_human",
            "copy": "app-01",
            "family": ("sqli", "pathtraver")[n % 2],
            "reference_label": "",
            "order_s1": str(n),
            "order_s2": str(n),
        }
        for n in range(n_main)
    ]
    rows += [
        {
            "item_id": "C1",
            "alert_id": "h1",
            "kind": "control",
            "source": "realvuln_human",
            "copy": "app-01",
            "family": "sqli",
            "reference_label": "genuine",
            "order_s1": "9",
            "order_s2": "9",
        },
        {
            "item_id": "C2",
            "alert_id": "o1",
            "kind": "control",
            "source": "openvuln",
            "copy": "app-02",
            "family": "sqli",
            "reference_label": "false_alarm",
            "order_s1": "10",
            "order_s2": "10",
        },
        {
            "item_id": "K1",
            "alert_id": "o2",
            "kind": "calibration",
            "source": "openvuln",
            "copy": "app-02",
            "family": "sqli",
            "reference_label": "genuine",
            "order_s1": "1",
            "order_s2": "1",
        },
    ]
    return rows


def _resp(labels: dict[str, str]):
    return {i: {"item_id": i, **_answer(label=lab, minutes="10")} for i, lab in labels.items()}


def test_agreement_report_numbers():
    key = _key()
    s1 = _resp(
        {
            "M0": "genuine",
            "M1": "genuine",
            "M2": "false_alarm",
            "M3": "false_alarm",
            "M4": "undecided",
            "M5": "genuine",
            "C1": "genuine",
            "C2": "genuine",
            "K1": "genuine",
        }
    )
    s2 = _resp(
        {
            "M0": "genuine",
            "M1": "false_alarm",
            "M2": "false_alarm",
            "M3": "false_alarm",
            "M4": "genuine",
            "M5": "genuine",
            "C1": "genuine",
            "C2": "false_alarm",
            "K1": "genuine",
        }
    )
    rep = lb.agreement_report(key, {"s1": s1, "s2": s2})
    assert rep["main"]["three_labels"]["n"] == 6
    assert rep["main"]["three_labels"]["raw_agreement"] == pytest.approx(4 / 6, abs=1e-4)
    assert rep["main"]["decided_only"]["n"] == 5
    assert rep["main"]["decided_only"]["raw_agreement"] == pytest.approx(4 / 5)
    assert rep["main"]["confusion"]["genuine|false_alarm"] == 1
    assert rep["undecided"]["s1"]["undecided"] == 1 and rep["undecided"]["s1"]["answered"] == 6
    assert (
        rep["controls"]["s1"]["matches_reference"] == 1
        and rep["controls"]["s1"]["contradicts_reference"] == 1
    )
    assert rep["controls"]["s2"]["contradicts_reference"] == 0
    assert rep["calibration"]["between_students"]["n"] == 1
    assert rep["time"]["s1"]["median_minutes"] == 10
    cap = lb.capacity_projection(rep, main_items=106)
    assert cap["s1"]["remaining_items"] == 100 and cap["s1"]["remaining_hours"] == pytest.approx(
        16.7
    )


# ── adjudication and merge ───────────────────────────────────────────────────


def test_adjudication_lists_only_disagreements_and_final_labels_follow():
    key = _key(4)
    s1 = _resp({"M0": "genuine", "M1": "genuine", "M2": "undecided", "M3": "undecided"})
    s2 = _resp({"M0": "genuine", "M1": "false_alarm", "M2": "genuine", "M3": "undecided"})
    todo = lb.adjudication_todo(key, {"s1": s1, "s2": s2}, {"M1": "src/A.java:5"})
    assert [t["item_id"] for t in todo] == ["M1", "M2"] and todo[0]["location"] == "src/A.java:5"
    assert tuple(todo[0]) == lb.ADJUDICATION_COLUMNS
    # not adjudicated yet -> unresolved
    labels, unresolved = lb.final_labels(key, {"s1": s1, "s2": s2}, {})
    assert labels == {
        "M0": ("genuine", "agreed"),
        "M3": ("undecided", "agreed"),
    } and unresolved == ["M1", "M2"]
    adj = {"M1": {"final_label": "false_alarm"}, "M2": {"final_label": "undecided"}}
    labels, unresolved = lb.final_labels(key, {"s1": s1, "s2": s2}, adj)
    assert (
        unresolved == []
        and labels["M1"] == ("false_alarm", "adjudicated")
        and labels["M2"] == ("undecided", "adjudicated")
    )
    # an invalid adjudicator value is not accepted
    assert lb.final_labels(
        key, {"s1": s1, "s2": s2}, {"M1": {"final_label": "x"}, "M2": adj["M2"]}
    )[1] == ["M1"]
    # an item a student never answered is unresolved
    assert lb.final_labels(key, {"s1": s1, "s2": {"M0": s2["M0"]}}, {})[1] == ["M1", "M2", "M3"]


@pytest.mark.parametrize("handling,expected", [("exclude", 4), ("genuine", 5), ("false_alarm", 5)])
def test_merge_branches_and_sensitivity(handling, expected):
    key = _key(5)
    pending = {f"p{n}": _row(f"p{n}", "app-01", line=10 + n) for n in range(5)}
    labels = {
        "M0": ("genuine", "agreed"),
        "M1": ("false_alarm", "agreed"),
        "M2": ("genuine", "adjudicated"),
        "M3": ("false_alarm", "adjudicated"),
        "M4": ("undecided", "agreed"),
    }
    base = [_row("b0", "app-01", label="genuine", line=1)]
    rows, excluded, rep = lb.merge_labels(base, pending, key, labels, undecided=handling)
    assert len(rows) == 1 + expected and len(excluded) == 1 and rep["undecided_items"] == 1
    added = {r["source_id"]: r for r in rows if "label_source" in r}
    assert added["M2"]["label_source"] == "adjudicated" and added["M0"]["label"] == "genuine"
    if handling == "exclude":
        assert "M4" not in added
    else:
        assert added["M4"]["label"] == handling
    assert all(r["label"] in ("genuine", "false_alarm") for r in rows)
    with pytest.raises(ValueError):
        lb.merge_labels(base, pending, key, labels, undecided="drop")


# ── end to end through the CLI, simulated labels ─────────────────────────────


def _jsonl(path: Path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_cli_full_flow_with_simulated_labels_loads_through_the_adapter(world, tmp_path, capsys):
    repos, pending, realapp = world
    work = tmp_path / "work"
    work.mkdir()
    _jsonl(work / "pending.jsonl", pending)
    _jsonl(work / "realapp.jsonl", realapp)
    out = work / "packets"
    assert (
        lb.main(
            [
                "packets",
                "--pending",
                str(work / "pending.jsonl"),
                "--realapp",
                str(work / "realapp.jsonl"),
                "--repos-dir",
                str(repos),
                "--out-dir",
                str(out),
                "--seed",
                SEED,
                "--bundle",
                str(work / "code.zip"),
            ]
        )
        == 0
    )
    key = lb.read_rows(out / "labeling_key.csv")
    reference = {k["item_id"]: k["reference_label"] for k in key}
    # SIMULATED students (test data only): s1 follows the reference or says genuine; s2 differs on every 4th main item.
    sim: dict[str, list[Path]] = {"s1": [], "s2": []}
    for s in ("s1", "s2"):
        for name in ("items", "calibration"):
            rows = lb.read_rows(out / f"{name}_{s}.csv")
            for n, r in enumerate(rows):
                label = reference.get(r["item_id"]) or "genuine"
                if s == "s2" and not reference.get(r["item_id"]) and n % 4 == 0:
                    label = "false_alarm"
                if s == "s1" and not reference.get(r["item_id"]) and n % 9 == 0:
                    label = "undecided"
                r.update(_answer(label=label, note="n/a" if label == "undecided" else ""))
                if label == "undecided":
                    r["reason"] = "U1"
            path = work / f"{name}_{s}.csv"
            with path.open("w", encoding="utf-8-sig", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(lb.ITEM_COLUMNS))
                w.writeheader()
                w.writerows(rows)
            sim[s].append(path)
    files = [str(p) for ps in sim.values() for p in ps]
    assert lb.main(["check", "--key", str(out / "labeling_key.csv"), *files]) == 0
    assert (
        lb.main(
            [
                "agree",
                "--key",
                str(out / "labeling_key.csv"),
                "--out",
                str(work / "agree.json"),
                *files,
            ]
        )
        == 0
    )
    report = json.loads((work / "agree.json").read_text(encoding="utf-8"))
    assert (
        report["main"]["three_labels"]["n"] == 20
        and report["capacity"]["s1"]["remaining_items"] == 0
    )
    # merging before adjudication must refuse
    merge = [
        "merge",
        "--key",
        str(out / "labeling_key.csv"),
        "--base-manifest",
        str(work / "realapp.jsonl"),
        "--pending",
        str(work / "pending.jsonl"),
        "--out",
        str(work / "final.jsonl"),
    ]
    assert lb.main([*merge, *files]) == 1
    assert (
        lb.main(
            [
                "adjudicate",
                "--key",
                str(out / "labeling_key.csv"),
                "--pending",
                str(work / "pending.jsonl"),
                "--out",
                str(work / "adj.csv"),
                *files,
            ]
        )
        == 0
    )
    adj = lb.read_rows(work / "adj.csv")
    assert adj and all(a["location"] for a in adj)
    for a in adj:
        a["final_label"] = "genuine"
    with (work / "adj_done.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(lb.ADJUDICATION_COLUMNS))
        w.writeheader()
        w.writerows(adj)
    assert lb.main([*merge, "--adjudication", str(work / "adj_done.csv"), *files]) == 0
    final = [
        json.loads(line) for line in (work / "final.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert (
        len(final)
        == len(realapp)
        + 20
        - json.loads((work / "final_merge_report.json").read_text(encoding="utf-8"))[
            "undecided_items"
        ]
    )
    assert (work / "final_undecided.jsonl").is_file()
    entries = load_dataset(
        "alert-manifest",
        Path("."),
        options={"manifest": str(work / "final.jsonl"), "repos_dir": str(repos.parent)},
    )
    assert len(entries) == len(final)
    assert {e.label for e in entries} <= {"TP", "FP"}
    # the zip holds the code the items point to
    assert "code/app-01/src/A.java" in zipfile.ZipFile(work / "code.zip").namelist()
