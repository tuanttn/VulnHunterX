# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""B7 student labelling protocol: packets, checks, agreement, adjudication, merge.

Plan v3.3 §3.2: every alert of the three families that matches no RealVuln ground-truth
entry is labelled by two students working independently from the code, without model
output; Tuannt resolves disagreements; raw agreement is reported; alerts they cannot
settle are left out and counted. Plan v3.1 §3.5 supplies the protocol this follows: a
written rubric, a calibration batch of OpenVuln alerts, three labels with a reason, raw
agreement and Krippendorff's alpha before any discussion, a third person for
disagreements, two sensitivity analyses for the undecided, labels frozen and hashed.

Design choices that guard the measurement:

* a student sees a neutral question for the family, the code around the sink and the
  scanner's trace (file, line, code text). The scanner's message and rule ID are **not**
  shown: they read like a verdict and anchor the label;
* the two students get the same items in a different order (a fixed seed per student);
  alerts of one file stay together so a file is read once;
* known-label alerts (controls, from RealVuln ground truth and OpenVuln) are mixed in to
  measure each rater and to catch careless labelling; they never become labels;
* a calibration batch (OpenVuln) is labelled first and reported separately;
* the label answers one question (is there an exploitable vulnerability of this family in
  the code as written); a separate ``scope`` tag lets test or example code be analysed on
  its own.

Everything is standard library. Files are CSV so they open in any spreadsheet program.
No model is called, and no file written here goes into git.

    python -m scripts.exp.b7_labels packets --pending pending_labels.jsonl \\
        --realapp realapp_manifest.jsonl --repos-dir repos/java --out-dir labeling/
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import statistics
import sys
import zipfile
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from benchmarks.adapters.manifest_adapter import numbered_window
from scripts.exp.b3a_scan_manifest import write_manifest

LABELS = ("genuine", "false_alarm", "undecided")
REASONS: dict[str, tuple[str, ...]] = {
    "genuine": ("G",),
    "false_alarm": ("R1", "R2", "R3", "R4", "R5"),
    "undecided": ("U1", "U2", "U3"),
}
NOTE_REQUIRED = frozenset({"R5", "U1", "U2", "U3"})
SCOPES = ("prod", "test", "example", "generated", "unclear")
CONFIDENCE = ("1", "2", "3")
RESPONSE_COLUMNS = ("label", "reason", "scope", "confidence", "minutes", "note")
ITEM_COLUMNS = (
    "order",
    "item_id",
    "copy",
    "question",
    "location",
    "trace",
    "code",
    *RESPONSE_COLUMNS,
)
QUESTIONS = {
    "sqli": "Có lỗ hổng SQL injection (CWE-89) khai thác được tại vị trí này không?",
    "cmdi": "Có lỗ hổng command injection (CWE-78) khai thác được tại vị trí này không?",
    "pathtraver": "Có lỗ hổng path traversal (CWE-22) khai thác được tại vị trí này không?",
}
KINDS = ("main", "dev", "control", "calibration")
KEY_FIXED = ("item_id", "alert_id", "kind", "source", "copy", "family", "reference_label")
# Words that must not appear in the cells a student reads apart from the code and the trace.
# ("owasp" is a Java package name in the real sources, so it is not on the list.)
FORBIDDEN_IN_META = ("genuine", "false_alarm", "pending", "realvuln", "openvuln", "juliet")
ALPHA_RELIABLE, ALPHA_TENTATIVE, RAW_EXCEPTION = 0.8, 0.667, 0.95


# ── items ────────────────────────────────────────────────────────────────────


def make_item_id(seed: str, alert_id: str) -> str:
    """Opaque ID, equal for both students and not derivable from the alert ID."""
    return "I" + hashlib.sha256(f"{seed}:item:{alert_id}".encode()).hexdigest()[:9]


def select_items(
    pending: list[dict[str, Any]],
    realapp: list[dict[str, Any]],
    *,
    seed: str,
    dev_pending: list[dict[str, Any]] | None = None,
    calibration_n: int = 20,
    calibration_false: int = 4,
    controls_genuine: int = 8,
    controls_false: int = 2,
    min_human_controls: int = 6,
) -> list[dict[str, Any]]:
    """Main, calibration and control items. Each: ``item_id``, ``kind``, ``row``, ``reference``.

    Calibration: OpenVuln alerts (labels from the dataset). Controls: known genuine alerts
    (RealVuln ground truth first, then unused OpenVuln) and known false alarms (OpenVuln
    not used in calibration). The draws are seeded per pool.
    """
    open_rows = sorted(
        (r for r in realapp if r["source"] == "openvuln"), key=lambda r: r["alert_id"]
    )
    human_rows = sorted(
        (r for r in realapp if r["source"] != "openvuln"), key=lambda r: r["alert_id"]
    )
    open_false = [r for r in open_rows if r["label"] == "false_alarm"]
    open_true = [r for r in open_rows if r["label"] == "genuine"]
    if len(open_false) < controls_false:
        raise ValueError(
            f"need {controls_false} OpenVuln false alarms for controls, have {len(open_false)}"
        )

    n_cal_false = min(calibration_false, len(open_false) - controls_false)
    n_cal_true = min(calibration_n - n_cal_false, len(open_true))
    cal_false = random.Random(f"{seed}:cal:false").sample(open_false, n_cal_false)
    cal_true = random.Random(f"{seed}:cal:true").sample(open_true, n_cal_true)
    cal_ids = {r["alert_id"] for r in cal_false + cal_true}
    left_false = [r for r in open_false if r["alert_id"] not in cal_ids]
    left_true = [r for r in open_true if r["alert_id"] not in cal_ids]

    n_human = min(min_human_controls, controls_genuine, len(human_rows))
    ctrl_human = random.Random(f"{seed}:ctrl:human").sample(human_rows, n_human)
    rest_pool = [r for r in human_rows if r not in ctrl_human] + left_true
    rest_pool.sort(key=lambda r: r["alert_id"])
    n_rest = min(controls_genuine - n_human, len(rest_pool))
    ctrl_true = ctrl_human + random.Random(f"{seed}:ctrl:rest").sample(rest_pool, n_rest)
    ctrl_false = random.Random(f"{seed}:ctrl:false").sample(left_false, controls_false)

    def item(kind: str, row: dict[str, Any], reference: str = "") -> dict[str, Any]:
        return {
            "item_id": make_item_id(seed, row["alert_id"]),
            "kind": kind,
            "row": row,
            "reference": reference,
        }

    items = [item("main", r) for r in pending]
    items += [item("dev", r) for r in (dev_pending or [])]
    items += [item("control", r, r["label"]) for r in ctrl_true + ctrl_false]
    items += [item("calibration", r, r["label"]) for r in cal_true + cal_false]
    ids = [i["item_id"] for i in items]
    if len(ids) != len(set(ids)):
        raise ValueError("an alert appears in two item groups, or two alerts share an item ID")
    return items


def _line_text(copy_dir: Path, file: str, line: int) -> str:
    try:
        lines = (copy_dir / file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line - 1].strip() if 1 <= line <= len(lines) else ""


def format_trace(row: dict[str, Any], copy_dir: Path, max_steps: int = 12) -> str:
    """The scanner's data-flow steps as ``file:line  code``, cut to ``max_steps``.

    A long trace keeps its first and last half; the cut is stated. The CodeQL step
    messages are never shown.
    """
    steps = row["data_flow"]
    if not steps:
        return "(the scanner gave no trace)"
    if len(steps) > max_steps:
        half = max_steps // 2
        shown = steps[:half] + [None] + steps[-half:]
        skipped = len(steps) - 2 * half
    else:
        shown, skipped = list(steps), 0
    lines = []
    for step in shown:
        if step is None:
            lines.append(f"... ({skipped} steps left out)")
        else:
            lines.append(
                f"{step['file']}:{step['line']}  {_line_text(copy_dir, step['file'], step['line'])}"
            )
    return "\n".join(lines)


def item_cells(
    item: dict[str, Any], copy_dir: Path, *, window: int, max_steps: int
) -> dict[str, str]:
    """What a student reads for one item. Raises if the source file is not in the copy."""
    row = item["row"]
    source = copy_dir / row["file"]
    if not source.is_file():
        raise FileNotFoundError(f"{item['item_id']}: {row['file']} is not in {copy_dir}")
    text = source.read_text(encoding="utf-8", errors="replace")
    return {
        "item_id": item["item_id"],
        "copy": row["copy_name"],
        "question": QUESTIONS[row["family"]],
        "location": f"{row['file']}:{row['line']}",
        "trace": format_trace(row, copy_dir, max_steps),
        "code": numbered_window(text, row["line"], window),
    }


def leak_problems(cells: Iterable[dict[str, str]]) -> list[str]:
    """Cells other than the code and the trace must carry no label or source word."""
    problems = []
    for cell in cells:
        for column in ("item_id", "copy", "question", "location"):
            low = cell[column].lower()
            problems += [
                f"{cell['item_id']}: {column} contains {w!r}" for w in FORBIDDEN_IN_META if w in low
            ]
    return problems


# ── packets ──────────────────────────────────────────────────────────────────


def order_items(items: list[dict[str, Any]], seed: str, student: str) -> list[dict[str, Any]]:
    """Clusters of one (copy, file) stay together; cluster order is a seeded shuffle."""
    clusters: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in sorted(
        items,
        key=lambda i: (i["row"]["copy_name"], i["row"]["file"], i["row"]["line"], i["item_id"]),
    ):
        clusters.setdefault((item["row"]["copy_name"], item["row"]["file"]), []).append(item)
    keys = sorted(clusters)
    random.Random(f"{seed}:{student}:order").shuffle(keys)
    return [item for key in keys for item in clusters[key]]


def write_csv(rows: Sequence[dict[str, str]], columns: Sequence[str], path: Path) -> str:
    """CSV with a BOM (spreadsheets open it correctly) and a ``.sha256`` next to it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def build_packets(
    items: list[dict[str, Any]],
    repos_dir: Path,
    *,
    students: Sequence[str],
    seed: str,
    out_dir: Path,
    window: int = 30,
    max_steps: int = 12,
    kinds: Sequence[str] = ("main", "control"),
) -> dict[str, Any]:
    """Write one items file and one calibration file per student, and the key.

    ``kinds`` are the kinds in the items file (default: main alerts and controls);
    calibration items go to their own file; other kinds are left out.
    """
    cells = {
        i["item_id"]: item_cells(
            i, repos_dir / i["row"]["copy_name"], window=window, max_steps=max_steps
        )
        for i in items
    }
    problems = leak_problems(cells.values())
    if problems:
        raise ValueError("label or source words in the student cells: " + "; ".join(problems[:5]))
    body = [i for i in items if i["kind"] in kinds]
    calibration = [i for i in items if i["kind"] == "calibration"]
    hashes: dict[str, str] = {}
    orders: dict[str, dict[str, int]] = {}
    for student in students:
        for name, group in (("items", body), ("calibration", calibration)):
            ordered = order_items(group, seed, f"{student}:{name}")
            rows = [
                {"order": str(n), **cells[i["item_id"]], **dict.fromkeys(RESPONSE_COLUMNS, "")}
                for n, i in enumerate(ordered, 1)
            ]
            fname = f"{name}_{student}.csv"
            hashes[fname] = write_csv(rows, ITEM_COLUMNS, out_dir / fname)
            orders.setdefault(student, {}).update(
                {i["item_id"]: n for n, i in enumerate(ordered, 1)}
            )
    key_rows = []
    for i in items:
        row = i["row"]
        key_rows.append(
            {
                "item_id": i["item_id"],
                "alert_id": row["alert_id"],
                "kind": i["kind"],
                "source": row["source"],
                "copy": row["copy_name"],
                "family": row["family"],
                "reference_label": i["reference"],
                **{f"order_{s}": str(orders[s].get(i["item_id"], "")) for s in students},
            }
        )
    key_columns = [*KEY_FIXED, *[f"order_{s}" for s in students]]
    hashes["labeling_key.csv"] = write_csv(
        sorted(key_rows, key=lambda r: r["item_id"]), key_columns, out_dir / "labeling_key.csv"
    )
    summary = {
        "seed": seed,
        "students": list(students),
        "window": window,
        "max_steps": max_steps,
        "items_file_kinds": list(kinds),
        "counts": dict(Counter(i["kind"] for i in items)),
        "copies": sorted(
            {i["row"]["copy_name"] for i in items if i["kind"] in (*kinds, "calibration")}
        ),
        "sha256": hashes,
    }
    (out_dir / "packets.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary


def build_bundle(copy_names: Sequence[str], repos_dir: Path, out_zip: Path) -> dict[str, int]:
    """A zip of the copies the items point to, without ``.git``.

    Build files stay in: students only read them, nothing here is built or run.
    """
    counts: dict[str, int] = {}
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for copy in sorted(copy_names):
            root = repos_dir / copy
            if not root.is_dir():
                raise FileNotFoundError(f"copy not found: {root}")
            n = 0
            for path in sorted(root.rglob("*")):
                if path.is_file() and ".git" not in path.relative_to(root).parts:
                    zf.write(path, Path("code") / copy / path.relative_to(root))
                    n += 1
            counts[copy] = n
    return counts


# ── responses ────────────────────────────────────────────────────────────────


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def check_responses(
    rows: list[dict[str, str]], expected_ids: set[str], *, partial: bool = False
) -> list[str]:
    """Problems in a returned file; an empty list means it can be used."""
    problems: list[str] = []
    seen: set[str] = set()
    for n, row in enumerate(rows, 2):  # row 1 is the header
        iid = (row.get("item_id") or "").strip()
        where = f"row {n} ({iid or '?'})"
        if iid not in expected_ids:
            problems.append(f"{where}: unknown item_id")
            continue
        if iid in seen:
            problems.append(f"{where}: item answered twice")
        seen.add(iid)
        label = (row.get("label") or "").strip()
        reason = (row.get("reason") or "").strip().upper()
        if not label and not reason:
            if not partial:
                problems.append(f"{where}: no answer")
            continue
        if label not in LABELS:
            problems.append(f"{where}: label {label!r} is not one of {LABELS}")
            continue
        if reason not in REASONS[label]:
            problems.append(
                f"{where}: reason {reason!r} does not fit label {label} ({REASONS[label]})"
            )
        if (row.get("scope") or "").strip() not in SCOPES:
            problems.append(f"{where}: scope must be one of {SCOPES}")
        if (row.get("confidence") or "").strip() not in CONFIDENCE:
            problems.append(f"{where}: confidence must be 1, 2 or 3")
        try:
            if float((row.get("minutes") or "").replace(",", ".")) <= 0:
                raise ValueError
        except ValueError:
            problems.append(f"{where}: minutes must be a positive number")
        if reason in NOTE_REQUIRED and not (row.get("note") or "").strip():
            problems.append(f"{where}: reason {reason} needs a note")
    if not partial:
        problems += [f"{i}: missing from the file" for i in sorted(expected_ids - seen)]
    return problems


def responses_by_item(rows: list[dict[str, str]]) -> dict[str, dict[str, str]]:
    return {r["item_id"].strip(): r for r in rows if (r.get("label") or "").strip() in LABELS}


def student_of(path: Path) -> str:
    """``items_s1.csv`` and ``calibration_s1.csv`` both belong to student ``s1``."""
    return path.stem.split("_", 1)[-1]


def expected_ids(key_rows: list[dict[str, str]], path: Path) -> set[str]:
    """The item IDs a returned file must contain, from its name and the key.

    ``calibration_<s>.csv``: the calibration items. ``items_<s>.csv``: every other item
    that has a position in this student's file.
    """
    student = student_of(path)
    if path.stem.startswith("calibration_"):
        return {r["item_id"] for r in key_rows if r["kind"] == "calibration"}
    return {
        r["item_id"]
        for r in key_rows
        if r["kind"] != "calibration" and (r.get(f"order_{student}") or "").strip()
    }


# ── agreement ────────────────────────────────────────────────────────────────


def krippendorff_alpha_nominal(units: Sequence[Sequence[Any]]) -> float | None:
    """Krippendorff's alpha for nominal data from a list of units (each a list of values).

    Units with fewer than two values are not pairable and are dropped. Returns ``None``
    when the alpha is undefined (nothing pairable, or no variation in the values).
    """
    coincidence: dict[tuple[Any, Any], float] = {}
    for unit in units:
        m = len(unit)
        if m < 2:
            continue
        for i, a in enumerate(unit):
            for j, b in enumerate(unit):
                if i != j:
                    coincidence[(a, b)] = coincidence.get((a, b), 0.0) + 1.0 / (m - 1)
    totals: dict[Any, float] = {}
    for (a, _b), weight in coincidence.items():
        totals[a] = totals.get(a, 0.0) + weight
    n = sum(totals.values())
    if n <= 1 or len(totals) < 2:
        return None
    observed = sum(w for (a, b), w in coincidence.items() if a != b)
    expected = sum(totals[a] * totals[b] for a in totals for b in totals if a != b)
    return 1.0 - (n - 1) * observed / expected


def _verdict(alpha: float | None, raw: float | None) -> str:
    if raw is not None and raw >= RAW_EXCEPTION and (alpha is None or alpha < ALPHA_TENTATIVE):
        return "tentative (raw agreement >= 95%, plan v3.1 exception)"
    if alpha is None:
        return "undefined (no variation or nothing pairable)"
    if alpha >= ALPHA_RELIABLE:
        return "reliable (alpha >= 0.8)"
    if alpha >= ALPHA_TENTATIVE:
        return "tentative (0.667 <= alpha < 0.8)"
    return "revise the rubric and label again (alpha < 0.667)"


def _pair_stats(pairs: list[tuple[str, str]]) -> dict[str, Any]:
    if not pairs:
        return {"n": 0, "raw_agreement": None, "alpha": None, "verdict": _verdict(None, None)}
    raw = sum(a == b for a, b in pairs) / len(pairs)
    alpha = krippendorff_alpha_nominal([list(p) for p in pairs])
    return {
        "n": len(pairs),
        "raw_agreement": round(raw, 4),
        "alpha": None if alpha is None else round(alpha, 4),
        "verdict": _verdict(alpha, raw),
    }


def agreement_report(
    key_rows: list[dict[str, str]], resp: dict[str, dict[str, dict[str, str]]]
) -> dict[str, Any]:
    """Agreement before any discussion, for the main items; controls and calibration apart.

    ``resp``: student -> item_id -> response row (only answered items). Needs two students.
    """
    s1, s2 = sorted(resp)
    kind = {r["item_id"]: r["kind"] for r in key_rows}
    family = {r["item_id"]: r["family"] for r in key_rows}
    reference = {r["item_id"]: r["reference_label"] for r in key_rows}

    def pairs(kinds: tuple[str, ...], fam: str | None = None) -> list[tuple[str, str]]:
        return [
            (resp[s1][i]["label"].strip(), resp[s2][i]["label"].strip())
            for i in sorted(set(resp[s1]) & set(resp[s2]))
            if kind.get(i) in kinds and (fam is None or family[i] == fam)
        ]

    main = pairs(("main", "dev"))
    decided = [p for p in main if "undecided" not in p]
    report: dict[str, Any] = {
        "students": [s1, s2],
        "main": {
            "three_labels": _pair_stats(main),
            "decided_only": _pair_stats(decided),
            "by_family": {
                f: _pair_stats(pairs(("main", "dev"), f)) for f in sorted(set(family.values()))
            },
            "confusion": {f"{a}|{b}": n for (a, b), n in sorted(Counter(main).items())},
        },
        "calibration": {
            "between_students": _pair_stats(pairs(("calibration",))),
        },
        "undecided": {},
        "controls": {},
        "time": {},
    }
    for s in (s1, s2):
        own = [i for i in resp[s] if kind.get(i) in ("main", "dev")]
        und = [i for i in own if resp[s][i]["label"].strip() == "undecided"]
        report["undecided"][s] = {
            "answered": len(own),
            "undecided": len(und),
            "share": round(len(und) / len(own), 4) if own else None,
            "reasons": dict(Counter(resp[s][i]["reason"].strip().upper() for i in und)),
        }
        for group in ("control", "calibration"):
            ids = [i for i in resp[s] if kind.get(i) == group]
            right = sum(resp[s][i]["label"].strip() == reference[i] for i in ids)
            wrong = sum(resp[s][i]["label"].strip() not in (reference[i], "undecided") for i in ids)
            entry = {
                "answered": len(ids),
                "matches_reference": right,
                "contradicts_reference": wrong,
                "undecided": len(ids) - right - wrong,
            }
            if group == "control":
                report["controls"][s] = entry
            else:
                report["calibration"].setdefault("against_dataset", {})[s] = entry
        minutes = [
            float(resp[s][i]["minutes"].replace(",", "."))
            for i in resp[s]
            if (resp[s][i].get("minutes") or "").strip()
        ]
        report["time"][s] = {
            "items": len(minutes),
            "total_hours": round(sum(minutes) / 60, 2),
            "median_minutes": round(statistics.median(minutes), 2) if minutes else None,
        }
    return report


def capacity_projection(report: dict[str, Any], main_items: int) -> dict[str, Any]:
    """Hours still needed for the main items at each student's median pace (the capacity gate)."""
    out = {}
    for s, t in report["time"].items():
        done = report["undecided"][s]["answered"]
        pace = t["median_minutes"]
        out[s] = {
            "median_minutes": pace,
            "remaining_items": max(0, main_items - done),
            "remaining_hours": None
            if pace is None
            else round(pace * max(0, main_items - done) / 60, 1),
        }
    return out


# ── adjudication and merge ───────────────────────────────────────────────────

ADJUDICATION_COLUMNS = (
    "item_id",
    "copy",
    "family",
    "location",
    "label_s1",
    "reason_s1",
    "note_s1",
    "label_s2",
    "reason_s2",
    "note_s2",
    "final_label",
    "final_reason",
    "rationale",
)


def adjudication_todo(
    key_rows: list[dict[str, str]],
    resp: dict[str, dict[str, dict[str, str]]],
    locations: dict[str, str],
) -> list[dict[str, str]]:
    """Items on which the two students differ (undecided against a decision included).

    Two students who are both undecided need no adjudication: the item is excluded.
    """
    s1, s2 = sorted(resp)
    todo = []
    for k in sorted(key_rows, key=lambda r: r["item_id"]):
        i = k["item_id"]
        if k["kind"] not in ("main", "dev") or i not in resp[s1] or i not in resp[s2]:
            continue
        a, b = resp[s1][i], resp[s2][i]
        if a["label"].strip() == b["label"].strip():
            continue
        todo.append(
            {
                "item_id": i,
                "copy": k["copy"],
                "family": k["family"],
                "location": locations.get(i, ""),
                "label_s1": a["label"].strip(),
                "reason_s1": a["reason"].strip(),
                "note_s1": a.get("note", "").strip(),
                "label_s2": b["label"].strip(),
                "reason_s2": b["reason"].strip(),
                "note_s2": b.get("note", "").strip(),
                "final_label": "",
                "final_reason": "",
                "rationale": "",
            }
        )
    return todo


def final_labels(
    key_rows: list[dict[str, str]],
    resp: dict[str, dict[str, dict[str, str]]],
    adjudication: dict[str, dict[str, str]],
    kinds: tuple[str, ...] = ("main",),
) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """item_id -> (label, label_source) for the items of ``kinds``, and the unresolved IDs.

    Both students equal: that label (``agreed``). Otherwise the adjudicator's
    ``final_label`` (``adjudicated``). An item both students answered differently and
    nobody adjudicated is unresolved; an item a student did not answer is too.
    """
    s1, s2 = sorted(resp)
    out: dict[str, tuple[str, str]] = {}
    unresolved: list[str] = []
    for k in sorted(key_rows, key=lambda r: r["item_id"]):
        i = k["item_id"]
        if k["kind"] not in kinds:
            continue
        if i not in resp[s1] or i not in resp[s2]:
            unresolved.append(i)
            continue
        a, b = resp[s1][i]["label"].strip(), resp[s2][i]["label"].strip()
        if a == b:
            out[i] = (a, "agreed")
            continue
        final = (adjudication.get(i, {}).get("final_label") or "").strip()
        if final in LABELS:
            out[i] = (final, "adjudicated")
        else:
            unresolved.append(i)
    return out, unresolved


def merge_labels(
    base_rows: list[dict[str, Any]],
    alert_rows: dict[str, dict[str, Any]],
    key_rows: list[dict[str, str]],
    labels: dict[str, tuple[str, str]],
    *,
    undecided: str = "exclude",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Base manifest rows plus the student-labelled alerts.

    ``alert_rows``: alert_id -> pending manifest row. ``undecided``: ``exclude`` (primary
    analysis) | ``genuine`` | ``false_alarm`` (the two sensitivity analyses of plan v3.1).
    Returns (rows, excluded undecided rows, report).
    """
    if undecided not in ("exclude", "genuine", "false_alarm"):
        raise ValueError("undecided must be exclude, genuine or false_alarm")
    alert_of = {k["item_id"]: k["alert_id"] for k in key_rows}
    rows = [dict(r) for r in base_rows]
    excluded: list[dict[str, Any]] = []
    for item, (label, source) in sorted(labels.items()):
        row = {**alert_rows[alert_of[item]], "source_id": item, "label_source": source}
        if label == "undecided":
            excluded.append({**row, "label": "undecided"})
            if undecided == "exclude":
                continue
            label = undecided
        rows.append({**row, "label": label})
    rows.sort(key=lambda r: (r["copy_name"], r["file"], r["line"], r["rule_id"]))
    added = Counter(
        f"{r['family']}:{r['label']}:{r['label_source']}" for r in rows if "label_source" in r
    )
    report = {
        "undecided_handling": undecided,
        "base_rows": len(base_rows),
        "student_rows_added": sum(added.values()),
        "student_rows_by_family_label_source": dict(sorted(added.items())),
        "undecided_items": len(excluded),
        "undecided_by_family": dict(sorted(Counter(r["family"] for r in excluded).items())),
    }
    return rows, excluded, report


# ── CLI ──────────────────────────────────────────────────────────────────────


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]


def _load_responses(paths: Sequence[Path]) -> dict[str, dict[str, dict[str, str]]]:
    """Answered items by student; the items file and the calibration file of one student merge."""
    resp: dict[str, dict[str, dict[str, str]]] = {}
    for path in paths:
        resp.setdefault(student_of(path), {}).update(responses_by_item(read_rows(path)))
    if len(resp) != 2:
        raise SystemExit(f"error: need the files of exactly two students, got {sorted(resp)}")
    return resp


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("packets", help="write the student files, the key and the packet summary")
    p.add_argument("--pending", type=Path, required=True, help="pending_labels.jsonl (test alerts)")
    p.add_argument(
        "--realapp", type=Path, required=True, help="realapp_manifest.jsonl (controls, calibration)"
    )
    p.add_argument("--dev-pending", type=Path, default=None, help="dev_pending.jsonl (wave 2)")
    p.add_argument("--repos-dir", type=Path, required=True)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--students", default="s1,s2")
    p.add_argument("--seed", default="vhx-label-v33-seed1")
    p.add_argument("--window", type=int, default=30)
    p.add_argument("--wave", choices=["1", "2"], default="1", help="2 adds the development alerts")
    p.add_argument("--bundle", type=Path, default=None, help="also write the code zip here")

    p = sub.add_parser("check", help="validate returned files")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--partial", action="store_true")

    p = sub.add_parser("agree", help="agreement, controls, calibration, time")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument(
        "files", nargs="+", type=Path, help="items_<s>.csv and calibration_<s>.csv of both students"
    )

    p = sub.add_parser("adjudicate", help="write the disagreements for the third person")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument(
        "--pending", type=Path, nargs="*", default=[], help="to print each item's location"
    )
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("files", nargs="+", type=Path)

    p = sub.add_parser("merge", help="final labels into a manifest")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--base-manifest", type=Path, required=True)
    p.add_argument("--pending", type=Path, nargs="+", required=True)
    p.add_argument("--adjudication", type=Path, default=None)
    p.add_argument("--kinds", default="main", help="main, dev or main,dev")
    p.add_argument("--undecided", choices=["exclude", "genuine", "false_alarm"], default="exclude")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("files", nargs="+", type=Path)
    args = ap.parse_args(argv)

    if args.command == "packets":
        pending = _jsonl(args.pending)
        dev = _jsonl(args.dev_pending) if args.wave == "2" and args.dev_pending else []
        items = select_items(pending, _jsonl(args.realapp), seed=args.seed, dev_pending=dev)
        kinds = ("main", "control") if args.wave == "1" else ("main", "dev", "control")
        summary = build_packets(
            items,
            args.repos_dir,
            students=args.students.split(","),
            seed=args.seed,
            out_dir=args.out_dir,
            window=args.window,
            kinds=kinds,
        )
        if args.bundle:
            summary["bundle"] = build_bundle(summary["copies"], args.repos_dir, args.bundle)
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    key_rows = read_rows(args.key)
    if args.command == "check":
        bad = 0
        for path in args.files:
            problems = check_responses(
                read_rows(path), expected_ids(key_rows, path), partial=args.partial
            )
            print(f"{path.name}: {'OK' if not problems else f'{len(problems)} problem(s)'}")
            for line in problems[:50]:
                print("  ", line)
            bad += bool(problems)
        return 1 if bad else 0

    resp = _load_responses(args.files)
    if args.command == "agree":
        report = agreement_report(key_rows, resp)
        report["capacity"] = capacity_projection(report, sum(r["kind"] == "main" for r in key_rows))
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        print(
            json.dumps(
                {k: report[k] for k in ("main", "controls", "capacity")}, indent=2, sort_keys=True
            )
        )
        return 0
    if args.command == "adjudicate":
        by_alert = {r["alert_id"]: r for path in args.pending for r in _jsonl(path)}
        locations = {
            k["item_id"]: f"{by_alert[k['alert_id']]['file']}:{by_alert[k['alert_id']]['line']}"
            for k in key_rows
            if k["alert_id"] in by_alert
        }
        todo = adjudication_todo(key_rows, resp, locations)
        write_csv(todo, ADJUDICATION_COLUMNS, args.out)
        print(f"{len(todo)} item(s) need adjudication -> {args.out}")
        return 0
    adjudication = {}
    if args.adjudication:
        adjudication = {r["item_id"]: r for r in read_rows(args.adjudication)}
    kinds = tuple(args.kinds.split(","))
    labels, unresolved = final_labels(key_rows, resp, adjudication, kinds)
    if unresolved:
        print(
            f"error: {len(unresolved)} item(s) unresolved (not answered or not adjudicated): "
            f"{unresolved[:5]}",
            file=sys.stderr,
        )
        return 1
    alert_rows = {r["alert_id"]: r for path in args.pending for r in _jsonl(path)}
    rows, excluded, report = merge_labels(
        _jsonl(args.base_manifest), alert_rows, key_rows, labels, undecided=args.undecided
    )
    report["sha256"] = write_manifest(rows, args.out)
    write_manifest(excluded, args.out.with_name(args.out.stem + "_undecided.jsonl"))
    args.out.with_name(args.out.stem + "_merge_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
