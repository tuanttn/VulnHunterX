"""Table replay of final recorded claims (scripts/exp/b5_table_replay.py): synthetic results only."""

from __future__ import annotations

import json

import pytest

from scripts.exp import b5_table_replay as tr
from scripts.exp.b5_data import DataError

NMD, FP, TP = "Needs More Data", "False Positive", "True Positive"

MANIFEST = {
    "g1": {"family": "sqli", "label": "genuine"},
    "g2": {"family": "sqli", "label": "genuine"},
    "f1": {"family": "cmdi", "label": "false_alarm"},
    "f2": {"family": "cmdi", "label": "false_alarm"},
}


def _row(alert, condition, with_adm, without, *, route="auto", missing=False):
    decision = (
        {}
        if missing
        else {
            "diagnostic_with_admissibility": with_adm,
            "diagnostic_without_admissibility": without,
        }
    )
    return {
        "entry_id": alert,
        "predicted_label": "NMD",
        "result_metadata": {"route": route, "condition": condition, "policy_decision": decision},
    }


def _write(tmp_path, name, rows):
    (tmp_path / name).write_text(json.dumps({"results": rows}), encoding="utf-8")


def test_the_replay_counts_decided_dismissed_and_wrongly_dismissed_under_both_verdicts(tmp_path):
    _write(
        tmp_path,
        "a_results.json",
        [
            _row("g1", "full", NMD, TP),  # replay decides it, the check did not
            _row("g2", "full", NMD, FP),  # replay would dismiss a genuine alert
            _row("f1", "full", NMD, FP),  # replay would dismiss a false alarm
            _row("f2", "full", FP, FP),  # already decided
        ],
    )
    cell = tr.replay(tmp_path, MANIFEST)["cells"]["full"]["pooled"]
    assert cell["enforced_runs"] == 4 and cell["without_diagnostics"] == 0
    assert cell["actual"]["decided_share"] == 0.25
    assert cell["replay"]["decided_share"] == 1.0
    assert (
        cell["actual"]["false_alarm_dismissal"] == 0.5
        and cell["replay"]["false_alarm_dismissal"] == 1.0
    )
    assert cell["actual"]["genuine_wrongly_dismissed"] == 0.0
    assert cell["replay"]["genuine_wrongly_dismissed"] == 0.5  # the replay is not only flattering


def test_runs_without_the_diagnostics_leave_both_figures_and_are_counted(tmp_path):
    _write(
        tmp_path,
        "a_results.json",
        [_row("g1", "full", NMD, TP), _row("g2", "full", None, None, missing=True)],
    )
    cell = tr.replay(tmp_path, MANIFEST)["cells"]["full"]["pooled"]
    assert cell["enforced_runs"] == 2 and cell["without_diagnostics"] == 1
    assert cell["actual"]["runs"] == cell["replay"]["runs"] == 1  # same runs in both figures


def test_prompt_only_runs_are_not_replayed_and_conditions_and_families_are_separate(tmp_path):
    _write(
        tmp_path,
        "a_results.json",
        [
            _row("g1", "full", NMD, TP, route="prompt-only"),
            _row("g1", "function-only", NMD, NMD),
            _row("f1", "full", FP, FP),
        ],
    )
    cells = tr.replay(tmp_path, MANIFEST)["cells"]
    assert cells["full"]["pooled"]["enforced_runs"] == 1
    assert set(cells["full"]) == {"cmdi", "pooled"} and set(cells) == {
        "full",
        "function-only",
        "all",
    }
    assert cells["all"]["pooled"]["enforced_runs"] == 2


def test_an_unknown_alert_or_an_empty_directory_is_a_data_error(tmp_path):
    with pytest.raises(DataError, match="no .*results.json"):
        tr.replay(tmp_path, MANIFEST)
    _write(tmp_path, "a_results.json", [_row("zzz", "full", NMD, NMD)])
    with pytest.raises(DataError, match="not in the manifest"):
        tr.replay(tmp_path, MANIFEST)


def test_the_report_is_written_once_and_never_replaced(tmp_path, capsys):
    run = tmp_path / "run"
    run.mkdir()
    _write(run, "a_results.json", [_row("g1", "full", NMD, TP)])
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        "".join(json.dumps({"alert_id": k, **v}) + "\n" for k, v in MANIFEST.items()),
        encoding="utf-8",
    )
    out = tmp_path / "out" / "replay.json"
    args = ["--results", str(run), "--manifest", str(manifest), "--out", str(out)]
    assert tr.main(args) == 0 and out.is_file()
    assert "decided actual" in capsys.readouterr().out
    assert tr.main(args) == 1 and "exists" in capsys.readouterr().err.lower()
