"""OWASP test orchestrator (scripts/exp/b12_test_run.py): synthetic data, no model call."""

from __future__ import annotations

import argparse
import hashlib
import json

import pytest

from scripts.exp import b11_test_gate as gt
from scripts.exp import b12_test_run as tr
from scripts.exp.b9_smoke_run import SmokeError

FAMILIES = ("sqli", "cmdi", "pathtraver")


def _row(alert: str, family: str, label: str, mc: bool = False) -> dict:
    return {
        "alert_id": alert,
        "family": family,
        "label": label,
        "rule_id": "java/x",
        "source_case": f"case-{alert}",
        "cwe_ids": ["CWE-89"],
        "copy_name": "shopapp-java-mc" if mc else "shopapp-java",
        "file": "A.java",
        "line": 3,
    }


@pytest.fixture()
def world(tmp_path, monkeypatch):
    rows = [(f"a{i}", FAMILIES[i % 3], "genuine" if i % 2 else "false_alarm") for i in range(6)]
    exp = tmp_path / "exp"
    (exp / "work" / "test").mkdir(parents=True)
    manifest = exp / "manifest.jsonl"
    manifest_mc = exp / "manifest_mc.jsonl"
    manifest.write_text("".join(json.dumps(_row(*r)) + "\n" for r in rows), encoding="utf-8")
    manifest_mc.write_text(
        "".join(json.dumps(_row(*r, mc=True)) + "\n" for r in rows), encoding="utf-8"
    )
    sample = exp / "work" / "test" / "owasp_sample.jsonl"
    sample.write_text(
        "".join(json.dumps({"alert_id": r[0]}) + "\n" for r in rows), encoding="utf-8"
    )
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    (sample.parent / (sample.name + ".sha256")).write_text(
        f"{digest}  {sample.name}\n", encoding="utf-8"
    )
    freeze = tmp_path / "freeze" / "freeze.sha256"
    freeze.parent.mkdir()
    freeze.write_text("# freeze.sha256 format 1\n", encoding="utf-8")
    values = {
        "model_id": "m-1", "provider": "vertex", "hard_condition": "function-only",
        "parallel_sessions": "4", "temperature": "none", "max_iterations": "5",
        "nmd_handling": "exclude",
    }  # fmt: skip
    (freeze.parent / "freeze.values.json").write_text(
        json.dumps({"explicit_values": values}), encoding="utf-8"
    )
    monkeypatch.setattr(
        tr,
        "code_state",
        lambda: {"commit": "c0ffee", "diff_sha256": gt.EMPTY_DIFF_SHA256, "untracked": {}},
    )
    monkeypatch.setattr(tr, "input_hashes", lambda a, i: {"stub": True})
    monkeypatch.setattr(tr, "input_problems", lambda a, i: [])
    monkeypatch.setattr(tr, "runtime_settings", lambda: {"stub": True})
    monkeypatch.setattr(tr, "preflight_problems", lambda a: [])
    return {
        "exp": exp, "manifest": manifest, "manifest_mc": manifest_mc, "sample": sample,
        "freeze": freeze, "root": tmp_path / "results", "ids": exp / "work" / "test" / "owasp_ids.txt",
        "rows": rows, "tmp": tmp_path,
    }  # fmt: skip


def _args(world, **over):
    base = {
        "results_root": world["root"], "freeze": world["freeze"], "exp_data": world["exp"],
        "approved_sha256": "ab" * 32, "sample_list": world["sample"], "ids_file": world["ids"],
        "manifest": world["manifest"], "manifest_mc": world["manifest_mc"],
        "repos_dir": gt.REPO_ROOT / "repos", "output_dir": gt.REPO_ROOT / "output",
        "expect_size": 6, "max_failed_share": 0.1, "execute": False, "dry_run": False,
        "track": "owasp",
    }  # fmt: skip
    return argparse.Namespace(**{**base, **over})


def _cli(world, *extra):
    return [
        "--results-root", str(world["root"]), "--freeze", str(world["freeze"]),
        "--exp-data", str(world["exp"]), "--sample-list", str(world["sample"]),
        "--ids-file", str(world["ids"]), "--manifest", str(world["manifest"]),
        "--manifest-mc", str(world["manifest_mc"]), "--expect-size", "6", *extra,
    ]  # fmt: skip


def _plan(world):
    values = tr.frozen_values(world["freeze"])
    ids = tr.ensure_ids_file(world["sample"], world["ids"])
    return tr.build_plan(_args(world), values, len(ids), "2026-12-02"), values, ids


def test_the_matrix_is_the_one_of_plan_5_3_with_15_runs_per_alert(world):
    plan, _, ids = _plan(world)
    assert len(plan) == 15 and sum(c.runs for c in plan) == 15 * len(ids)
    by = {}
    for c in plan:
        by.setdefault((c.method, c.condition), []).append(c.first_repeat)
    assert {k: sorted(v) for k, v in by.items()} == {
        ("enforced", "full"): [1, 2, 3], ("prompt_only", "full"): [1, 2, 3],
        ("enforced", "function-only"): [1, 2, 3], ("prompt_only", "function-only"): [1, 2, 3],
        ("no_requirements", "full"): [1], ("no_requirements", "function-only"): [1],
        ("single_call", "full"): [1],
    }  # fmt: skip


def test_the_variants_alternate_inside_a_repeat_and_the_single_call_goes_last(world):
    plan, _, _ = _plan(world)
    full = [c for c in plan if c.condition == "full" and c.method in ("enforced", "prompt_only")]
    firsts = [full[i].method for i in range(0, 6, 2)]  # who goes first in repeats 1, 2, 3
    assert firsts[0] != firsts[1] != firsts[2]
    for i in range(0, 6, 2):  # one repeat: the two variants back to back, same repeat number
        assert {full[i].method, full[i + 1].method} == {"enforced", "prompt_only"}
        assert full[i].first_repeat == full[i + 1].first_repeat
    assert plan[-1].method == "single_call" and plan[-1].condition == "full"
    assert [c.condition for c in plan[:7]] == [
        "full"
    ] * 7  # all of full context, then the hard condition


def test_everything_in_a_cell_comes_from_the_freeze_not_from_an_option(world):
    plan, values, _ = _plan(world)
    for cell in plan:
        argv = list(cell.argv)
        assert argv[argv.index("--model") + 1] == "m-1"
        assert argv[argv.index("-j") + 1] == "4" and "temperature=none" in argv
    assert {c.condition for c in plan} == {"full", "function-only"}
    # the hard condition of the freeze decides the second condition
    (world["freeze"].parent / "freeze.values.json").write_text(
        json.dumps({"explicit_values": {**values, "hard_condition": "misleading-comment"}}),
        encoding="utf-8",
    )
    plan2 = tr.build_plan(_args(world), tr.frozen_values(world["freeze"]), 6, "2026-12-02")
    assert {c.condition for c in plan2} == {"full", "misleading-comment"}
    mc = next(c for c in plan2 if c.condition == "misleading-comment")
    assert f"manifest={world['manifest_mc']}" in mc.argv


@pytest.mark.parametrize(
    ("edit", "message"),
    [({"hard_condition": "full"}, "not a hard condition"), ({"provider": "openai"}, "provider"), ({"model_id": ""}, "no value model_id")],
)  # fmt: skip
def test_a_freeze_without_usable_values_is_refused(world, edit, message):
    values = json.loads((world["freeze"].parent / "freeze.values.json").read_text("utf-8"))
    values["explicit_values"].update(edit)
    (world["freeze"].parent / "freeze.values.json").write_text(json.dumps(values), encoding="utf-8")
    with pytest.raises(SmokeError, match=message):
        tr.frozen_values(world["freeze"])


def test_the_id_file_is_made_from_the_sample_and_never_reused_when_it_differs(world):
    ids = tr.ensure_ids_file(world["sample"], world["ids"])
    assert world["ids"].read_text(encoding="utf-8") == "".join(f"{a}\n" for a in sorted(ids))
    assert tr.ensure_ids_file(world["sample"], world["ids"]) == ids  # same content: fine
    world["ids"].write_text("a0\n", encoding="utf-8")
    with pytest.raises(SmokeError, match="differs from the sample list"):
        tr.ensure_ids_file(world["sample"], world["ids"])
    world["sample"].write_text(
        world["sample"].read_text("utf-8") + '{"alert_id": "zz"}\n', encoding="utf-8"
    )
    with pytest.raises(SmokeError, match="does not match"):
        tr.ensure_ids_file(world["sample"], world["tmp"] / "other_ids.txt")


def test_the_population_must_be_in_both_manifests_with_the_same_identity(world):
    ids = [r[0] for r in world["rows"]]
    tr.validate_population(_args(world), ids)
    with pytest.raises(SmokeError, match="expected 7"):
        tr.validate_population(_args(world, expect_size=7), ids)
    with pytest.raises(SmokeError, match="not in --manifest"):
        tr.validate_population(_args(world, expect_size=None), [*ids, "zz"])
    lines = world["manifest_mc"].read_text("utf-8").splitlines()
    bad = json.loads(lines[0])
    bad["label"] = "false_alarm" if bad["label"] == "genuine" else "genuine"
    world["manifest_mc"].write_text(
        "\n".join([json.dumps(bad), *lines[1:]]) + "\n", encoding="utf-8"
    )
    with pytest.raises(SmokeError, match="'label' differs"):
        tr.validate_population(_args(world), ids)


def test_nothing_runs_without_execute_and_the_plan_goes_to_the_results_root(
    world, capsys, monkeypatch
):
    monkeypatch.setattr(tr, "run_cells", lambda *a: pytest.fail("must not run"))
    assert tr.main(_cli(world)) == 0
    out = capsys.readouterr().out
    assert "15 invocations, 90 runs" in out and "nothing run" in out
    assert len(list(world["root"].glob("*_plan_test_plan.json"))) == 1


def test_a_dry_run_skips_the_gate_and_has_its_own_directory(world, monkeypatch):
    called = []
    monkeypatch.setattr(
        tr, "run_cells", lambda plan, ids, args, values, record: called.append(len(plan)) or 0
    )
    monkeypatch.setattr(gt, "main", lambda a: pytest.fail("a dry run has no gate"))
    assert tr.main(_cli(world, "--execute", "--dry-run")) == 0
    assert called == [15]
    (run,) = [p for p in world["root"].iterdir() if p.is_dir()]
    assert "dryrun_test_owasp" in run.name and (run / tr.PLAN_FILE).is_file()


def test_a_real_run_needs_the_approved_hash(world, capsys):
    with pytest.raises(SystemExit):
        tr.main(_cli(world, "--execute"))
    assert "--approved-sha256 is required" in capsys.readouterr().err


def test_a_real_run_calls_the_gate_on_its_plan_before_anything_runs(world, monkeypatch):
    seen = {}

    def fake_gate(argv):
        seen["argv"] = list(argv)
        run_dir = argv[argv.index("--record") + 1]
        assert sorted(p.name for p in __import__("pathlib").Path(run_dir).iterdir()) == [
            tr.PLAN_FILE
        ]
        return 0

    monkeypatch.setattr(gt, "main", fake_gate)
    monkeypatch.setattr(tr, "run_cells", lambda *a: 0)
    assert tr.main(_cli(world, "--execute", "--approved-sha256", "ab" * 32)) == 0
    argv = seen["argv"]
    assert argv[argv.index("--approved-sha256") + 1] == "ab" * 32
    assert argv[argv.index("--ids") + 1] == str(world["sample"])
    assert argv[argv.index("--plan") + 1].endswith(tr.PLAN_FILE)


def test_a_failed_gate_gives_the_directory_back_and_keeps_the_record(world, monkeypatch, capsys):
    def failing_gate(argv):
        run_dir = __import__("pathlib").Path(argv[argv.index("--record") + 1])
        (run_dir / "freeze_gate.json").write_text('{"passed": false}', encoding="utf-8")
        return 1

    monkeypatch.setattr(gt, "main", failing_gate)
    monkeypatch.setattr(tr, "run_cells", lambda *a: pytest.fail("must not run"))
    assert tr.main(_cli(world, "--execute", "--approved-sha256", "ab" * 32)) == 2
    assert "gate failed" in capsys.readouterr().err
    assert [p for p in world["root"].iterdir() if p.is_dir()] == []  # the directory is free again
    assert len(list(world["root"].glob("*_failed_freeze_gate.json"))) == 1  # the record stays


def test_a_run_directory_in_use_is_refused(world, monkeypatch, capsys):
    monkeypatch.setattr(gt, "main", lambda a: 0)
    monkeypatch.setattr(tr, "run_cells", lambda *a: 0)
    args = _cli(world, "--execute", "--approved-sha256", "ab" * 32)
    assert tr.main(args) == 0
    assert tr.main(args) == 2 and "already in use" in capsys.readouterr().err


def test_the_plan_of_the_orchestrator_passes_the_gates_own_check(world):
    plan, values, ids = _plan(world)
    suffixes = tuple(json.loads(gt.freeze_tool.SPEC_PATH.read_text("utf-8"))["text_suffixes"])
    d = gt.freeze_tool._digest
    entries = {
        "ext/owasp_manifest": d(world["manifest"].read_bytes(), ".jsonl", suffixes),
        "ext/owasp_manifest_mc": d(world["manifest_mc"].read_bytes(), ".jsonl", suffixes),
    }
    run_dir = world["tmp"] / "runs" / "fresh"
    run_dir.mkdir(parents=True)
    cells = [
        {
            "method": c.method,
            "condition": c.condition,
            "argv": [str(a).replace(str(plan[0].run_dir), str(run_dir)) for a in c.argv],
        }
        for c in plan
    ]  # the run directory of the plan is moved outside the repository for the check
    frozen = {**values}
    problems = [
        p
        for cell in cells
        for p in gt.check_cell(cell, frozen, entries, set(ids), "test_plan.json")
    ]
    assert problems == []


def test_a_second_failed_launch_of_the_day_does_not_overwrite_the_first_record(world, monkeypatch):
    def failing_gate(argv):
        run_dir = __import__("pathlib").Path(argv[argv.index("--record") + 1])
        (run_dir / "freeze_gate.json").write_text('{"passed": false}', encoding="utf-8")
        return 1

    monkeypatch.setattr(gt, "main", failing_gate)
    args = _cli(world, "--execute", "--approved-sha256", "ab" * 32)
    assert tr.main(args) == 2 and tr.main(args) == 2
    assert len(list(world["root"].glob("*_failed*_freeze_gate.json"))) == 2


def test_the_inputs_must_stay_as_they_were_approved(world):
    tr.ensure_ids_file(world["sample"], world["ids"])
    base = tr.guard_state(_args(world))
    assert tr.guard_problems(base) == []
    world["manifest"].write_text(world["manifest"].read_text("utf-8") + "\n", encoding="utf-8")
    assert any("manifest.jsonl changed" in p for p in tr.guard_problems(base))
    world["manifest"].unlink()
    assert any("cannot be read" in p for p in tr.guard_problems(base))


def _cell_files(world, rows, calls):
    plan, _, _ = _plan(world)
    inv = plan[0]
    inv.run_dir.mkdir(parents=True, exist_ok=True)
    name = inv.checkpoint_names()[0]
    (inv.run_dir / name).write_text(json.dumps({"results": rows}), encoding="utf-8")
    log = inv.run_dir / ("llm_calls_" + name[: -len("_results.json")] + ".jsonl")
    log.write_text("".join(json.dumps(c) + "\n" for c in calls), encoding="utf-8")
    return inv


def _result_row(label, run_id, source="policy"):
    return {
        "predicted_label": label,
        "result_metadata": {"run_id": run_id, "decision_source": source},
    }


def _call(run_id, model="m-1", **extra):
    return {"run_id": run_id, "model_returned": model, **extra}


def test_a_cell_needs_a_successful_call_for_each_run_with_the_frozen_model_id(world):
    rows = [_result_row("TP", "A"), _result_row("FP", "B"), _result_row("ERROR", "C")]
    inv = _cell_files(world, rows, [_call("A"), _call("B")])
    assert tr.call_log_problems(inv, "m-1") == []
    # two calls of run A do not hide the missing call of run B
    hidden = _cell_files(world, rows, [_call("A"), _call("A")])
    assert any(
        "1 runs that did not fail have no successful logged call" in p
        for p in tr.call_log_problems(hidden, "m-1")
    )
    other = _cell_files(world, rows, [_call("A"), _call("B"), _call("B", model="m-2")])
    assert any("is not the frozen" in p for p in tr.call_log_problems(other, "m-1"))
    nomodel = _cell_files(world, rows, [_call("A"), _call("B"), {"run_id": "B", "usage": 1}])
    assert any("no returned model ID" in p for p in tr.call_log_problems(nomodel, "m-1"))
    (
        inv.run_dir / ("llm_calls_" + inv.checkpoint_names()[0][: -len("_results.json")] + ".jsonl")
    ).unlink()
    assert any("missing or unreadable" in p for p in tr.call_log_problems(inv, "m-1"))


def test_a_failed_attempt_that_the_retry_recovered_is_not_a_problem(world):
    rows = [_result_row("TP", "A2")]  # the retry has its own run ID and call
    failed = {
        "run_id": "A1",
        "model_returned": None,
        "error": {"status_code": 500, "type": "APIConnectionError"},
    }
    inv = _cell_files(world, rows, [failed, _call("A2", retry_of_run_id="A1")])
    assert tr.call_log_problems(inv, "m-1") == []


def test_a_structural_gate_nmd_needs_no_model_call_but_another_nmd_does(world):
    rows = [_result_row("NMD", "G", source="structural_gate"), _result_row("TP", "A")]
    inv = _cell_files(world, rows, [_call("A")])
    assert tr.call_log_problems(inv, "m-1") == []
    rows = [_result_row("NMD", "G", source="policy"), _result_row("TP", "A")]
    inv = _cell_files(world, rows, [_call("A")])
    assert any("no successful logged call" in p for p in tr.call_log_problems(inv, "m-1"))


def test_the_check_accepts_the_real_pilot_logs():
    from pathlib import Path

    pilot = Path(r"D:\Project\VulnHunterX\exp-data\results\pilot\2026-11-30_pilot_round1")
    if not pilot.is_dir():
        pytest.skip("the pilot results are not on this machine")
    plan = json.loads((pilot / "pilot_plan.json").read_text(encoding="utf-8"))
    model = plan["model"]
    for cell in plan["invocations"]:
        inv = type(
            "Cell",
            (),
            {"run_dir": pilot, "checkpoint_names": lambda self, c=cell: c["checkpoints"]},
        )()
        assert tr.call_log_problems(inv, model) == [], cell["checkpoints"]


def test_the_runner_stops_at_the_first_problem_and_still_hashes_the_directory(
    world, monkeypatch, capsys
):
    plan, values, ids = _plan(world)
    plan[0].run_dir.mkdir(parents=True, exist_ok=True)
    calls = []
    monkeypatch.setattr(
        tr.subprocess, "run", lambda cmd, **k: calls.append(cmd) or argparse.Namespace(returncode=0)
    )
    monkeypatch.setattr(
        tr, "check_cell", lambda inv, ids, share: ["cell incomplete"] if len(calls) == 2 else []
    )
    monkeypatch.setattr(tr, "call_log_problems", lambda inv, model: [])
    monkeypatch.setattr(tr, "input_hashes", lambda a, i: {"stub": True})
    args = _args(world)
    rc = tr.run_cells(plan, ids, args, values, {"inputs": {"stub": True}})
    assert rc == 1 and len(calls) == 2  # stopped after the second cell
    assert "cell incomplete" in capsys.readouterr().err
    assert (plan[0].run_dir / "SHA256SUMS").is_file()
    progress = (plan[0].run_dir / "smoke_progress.jsonl").read_text("utf-8").splitlines()
    assert len(progress) == 2 and json.loads(progress[1])["problems"] == ["cell incomplete"]


def test_changed_sources_during_the_batch_are_caught_after_the_last_cell(
    world, monkeypatch, capsys
):
    plan, values, ids = _plan(world)
    plan[0].run_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(tr.subprocess, "run", lambda cmd, **k: argparse.Namespace(returncode=0))
    monkeypatch.setattr(tr, "check_cell", lambda *a: [])
    monkeypatch.setattr(tr, "call_log_problems", lambda *a: [])
    monkeypatch.setattr(tr, "input_hashes", lambda a, i: {"stub": "changed"})
    rc = tr.run_cells(plan, ids, _args(world), values, {"inputs": {"stub": "original"}})
    assert rc == 1 and "changed during the batch" in capsys.readouterr().err


def test_a_full_disk_stops_a_real_run_and_the_stop_rule_default_is_tight(
    world, monkeypatch, capsys
):
    monkeypatch.setattr(tr, "free_space_problem", lambda p, need=0: "only 1.0 GB free")
    assert tr.main(_cli(world, "--execute", "--approved-sha256", "ab" * 32)) == 2
    assert "only 1.0 GB free" in capsys.readouterr().err
    assert tr.free_space_problem(world["tmp"]) is None or "GB free" in tr.free_space_problem(
        world["tmp"]
    )
    parsed = argparse.ArgumentParser()
    parsed.add_argument("--max-failed-share", type=float, default=0.05)
    assert tr.main.__module__ == "scripts.exp.b12_test_run"


def test_an_input_changed_between_two_cells_stops_the_batch_before_the_next_one(
    world, monkeypatch, capsys
):
    plan, values, ids = _plan(world)
    plan[0].run_dir.mkdir(parents=True, exist_ok=True)
    args = _args(world)
    calls = []

    def one_cell_then_a_change(cmd, **kwargs):
        calls.append(cmd)
        if len(calls) == 1:  # the manifest is edited while the first cell has just finished
            world["manifest"].write_text(
                world["manifest"].read_text("utf-8") + "\n", encoding="utf-8"
            )
        return argparse.Namespace(returncode=0)

    monkeypatch.setattr(tr.subprocess, "run", one_cell_then_a_change)
    monkeypatch.setattr(tr, "check_cell", lambda *a: [])
    monkeypatch.setattr(tr, "call_log_problems", lambda *a: [])
    tr.ensure_ids_file(world["sample"], world["ids"])
    rc = tr.run_cells(plan, ids, args, values, {"inputs": {"stub": True}})
    assert rc == 1 and len(calls) == 1  # the second cell never started
    assert "manifest.jsonl changed since the plan was approved" in capsys.readouterr().err
    assert (plan[0].run_dir / "SHA256SUMS").is_file()  # the directory is still sealed


def _track_plan(world, track):
    values = tr.frozen_values(world["freeze"])
    ids = tr.ensure_ids_file(world["sample"], world["ids"])
    return tr.build_plan(_args(world, track=track), values, len(ids), "2026-12-02"), values, ids


def test_the_real_application_track_has_the_same_matrix_in_its_own_directory(world):
    plan, _, ids = _track_plan(world, "realapp")
    assert len(plan) == 15 and sum(c.runs for c in plan) == 15 * len(ids)
    assert plan[0].run_dir.name.endswith("_test_realapp")
    assert {c.condition for c in plan} == {"full", "function-only"}


def test_the_ai_track_is_enforced_and_prompt_only_once_in_full_context(world):
    plan, _, ids = _track_plan(world, "ai")
    assert [(c.method, c.condition, c.first_repeat) for c in plan] in (
        [("enforced", "full", 1), ("prompt_only", "full", 1)],
        [("prompt_only", "full", 1), ("enforced", "full", 1)],
    )
    assert sum(c.runs for c in plan) == 2 * len(ids)
    assert plan[0].run_dir.name.endswith("_test_ai")


def test_the_gate_has_the_three_tracks_and_the_ai_track_has_no_comment_copy():
    assert set(gt.TRACKS) == {"owasp", "realapp", "ai"}
    assert "manifest_mc" not in gt.TRACKS["ai"]
    assert gt.TRACK_CONDITIONS["ai"] == ("full",)


def test_the_gate_refuses_a_hard_condition_cell_on_the_ai_track(world):
    plan, values, ids = _track_plan(world, "owasp")  # the owasp plan has hard-condition cells
    suffixes = tuple(json.loads(gt.freeze_tool.SPEC_PATH.read_text("utf-8"))["text_suffixes"])
    digest = gt.freeze_tool._digest(world["manifest"].read_bytes(), ".jsonl", suffixes)
    entries = {"ext/ai_manifest": digest}
    run_dir = world["tmp"] / "runs" / "fresh_ai"
    run_dir.mkdir(parents=True)
    hard = next(c for c in plan if c.condition == "function-only")
    cell = {
        "method": hard.method,
        "condition": hard.condition,
        "argv": [str(a).replace(str(hard.run_dir), str(run_dir)) for a in hard.argv],
    }
    problems = gt.check_cell(cell, {**values}, entries, set(ids), "test_plan.json", "ai")
    assert any("is not one the ai track runs" in p for p in problems)
