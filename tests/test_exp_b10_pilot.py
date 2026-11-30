# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""Day 10: the pilot list, the pilot run matrix, the pilot report and the tuning guard.

Synthetic files only: nothing is run against a model, and no credentials file is read.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
from collections import Counter

import pytest
import yaml

from benchmarks.adapters.ground_truth import GroundTruthEntry
from benchmarks.approaches.base import BenchmarkApproach, BenchmarkResult
from benchmarks.scripts import run_benchmark as rb
from scripts.exp import b9_smoke_run as sr
from scripts.exp import b10_pilot_report as rep
from scripts.exp import b10_pilot_run as pr
from scripts.exp import b10_pilot_sample as ps
from scripts.exp import b10_tuning_guard as tg
from scripts.exp.b5_data import DataError, Run, load_manifest, load_runs

SEED = 20261128
# The real development manifest has these strata (family x label).
COUNTS = {("cmdi", "genuine"): 52, ("cmdi", "false_alarm"): 50, ("pathtraver", "genuine"): 90,
          ("pathtraver", "false_alarm"): 12, ("sqli", "genuine"): 50, ("sqli", "false_alarm"): 50}  # fmt: skip


def _rows(track="dev"):
    return [
        {"alert_id": f"{fam}-{lab}-{i:03d}", "family": fam, "label": lab, "track": track,
         "source": "juliet", "rule_id": "r", "file": "A.java", "line": 1, "copy_name": "suite-java"}
        for (fam, lab), n in COUNTS.items()
        for i in range(n)
    ]  # fmt: skip


# ── the pilot list ───────────────────────────────────────────────────────────


def test_pilot_list_is_stratified_in_proportion_and_reproducible(tmp_path):
    path = tmp_path / "m.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in _rows()), encoding="utf-8")
    manifest = load_manifest(path)
    one = ps.draw_pilot(manifest, size=150, seed=SEED)
    assert one == ps.draw_pilot(manifest, size=150, seed=SEED)
    assert one["alert_ids"] != ps.draw_pilot(manifest, size=150, seed=SEED + 1)["alert_ids"]
    assert len(one["alert_ids"]) == len(set(one["alert_ids"])) == 150
    # 150 x stratum / 304, largest remainder: the path false alarms get 6 of their 12.
    assert one["per_stratum"] == {
        "cmdi:false_alarm": 25, "cmdi:genuine": 25, "pathtraver:false_alarm": 6,
        "pathtraver:genuine": 44, "sqli:false_alarm": 25, "sqli:genuine": 25,
    }  # fmt: skip
    assert (one["genuine"], one["false_alarms"]) == (94, 56)
    for key, n in one["per_stratum"].items():
        family, label = key.split(":")
        assert sum(1 for a in one["alert_ids"] if a.startswith(f"{family}-{label}-")) == n


def test_pilot_list_refuses_a_non_development_manifest(tmp_path):
    path = tmp_path / "m.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in _rows(track="realapp")), encoding="utf-8")
    with pytest.raises(DataError, match="development alerts only"):
        ps.draw_pilot(load_manifest(path), size=150, seed=SEED)


def test_pilot_sample_cli_writes_ids_and_hash(tmp_path, capsys):
    path = tmp_path / "m.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in _rows()), encoding="utf-8")
    out = tmp_path / "out" / "pilot_ids.txt"
    assert ps.main(["--manifest", str(path), "--seed", str(SEED), "--out", str(out)]) == 0
    ids = out.read_text(encoding="utf-8").splitlines()
    assert len(ids) == 150
    digest = (out.parent / "pilot_ids.txt.sha256").read_text(encoding="utf-8").split()[0]
    assert digest == hashlib.sha256(out.read_bytes()).hexdigest()
    assert json.loads(capsys.readouterr().out)["sha256"] == digest


# ── --first-repeat in the real harness ───────────────────────────────────────


class _Stub(BenchmarkApproach):
    name = "vulnhunterx-repo"
    line_anchored = True

    def __init__(self, options):
        self.options = options

    def evaluate(self, entry):
        route = self.options.get("route", "auto")
        return BenchmarkResult(
            entry=entry, predicted_label="TP", confidence="Low", reasoning="stub", elapsed_seconds=0.1,
            result_metadata={"route": route, "decision_source": "policy", "models_returned": ["m"],
                             "context_path": "ctx", "run_id": f"{entry.id}-{route}"},
        )  # fmt: skip


def _harness(out, *extra, route="auto", condition="full", plain=False):
    entries = [
        GroundTruthEntry(id=f"e{i}", source_dataset="synthetic", cwe_id="CWE-89", rule_id="java/sql-injection",
                         file_path="A.java", function_name="", start_line=i + 1, lang="java",
                         label="TP", code_snippet="S", metadata={}, sink_line=i + 1)
        for i in range(3)
    ]  # fmt: skip
    argv = ["run_benchmark.py", "--dataset", "exp-stub", "--approach", "vulnhunterx-repo",
            "--ignore-quality-check", "--skip-preflight", "--quiet", "--anchor", "none",
            "--run-dir", str(out), "-j", "1", "--model", "pinned-model", "--provider", "vertex",
            "--approach-option", f"route={route}", "--approach-option", "context_scope=full",
            "--approach-option", "max_iterations=5", "--approach-option", "force_decision=false",
            "--no-force-decision", "--approach-option", "temperature=none", "--approach-option", "seed=none",
            "--approach-option", "citation_quote_check=true", "--approach-option", "policy_rules_prompt=true"]  # fmt: skip
    if not plain:
        argv += ["--condition", condition]
        if not any(a == "--repeats" for a in extra):
            argv += ["--repeats", "1"]
    argv += list(extra)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(rb, "_load_dataset", lambda *a, **k: entries)
        mp.setattr(
            rb,
            "_build_approach",
            lambda name, model, provider, dry, options=None: _Stub(options or {}),
        )
        mp.setattr(rb, "_setup_logging", lambda _d: None)
        mp.setattr(sys, "argv", argv)
        return rb.main()


def test_first_repeat_names_and_runs_only_the_requested_repeats(tmp_path):
    out = tmp_path / "run"
    assert _harness(out) == 0  # r1
    assert _harness(out, "--first-repeat", "2") == 0  # r2 alone
    assert _harness(out, "--repeats", "2", "--first-repeat", "3") == 0  # r3 and r4
    names = sorted(p.name for p in out.glob("*_results.json"))
    assert [n.split("_")[-2] for n in names] == ["r1", "r2", "r3", "r4"]
    config = json.loads((out / "run_config.json").read_text(encoding="utf-8"))
    assert config["first_repeat"] == 1  # run_config keeps the first invocation, as before
    invocations = [
        json.loads(x) for x in (out / "invocations.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [(i["first_repeat"], i["repeats"]) for i in invocations] == [(1, 1), (2, 1), (3, 2)]
    for path in out.glob("*_results.json"):  # every row carries the repeat of its file name
        data = json.loads(path.read_text(encoding="utf-8"))
        k = int(path.name.split("_")[-2][1:])
        assert {r["result_metadata"]["repeat"] for r in data["results"]} == {k}


def test_first_repeat_is_validated(tmp_path):
    with pytest.raises(SystemExit):
        _harness(tmp_path / "a", "--first-repeat", "0")
    with pytest.raises(SystemExit):
        _harness(tmp_path / "b", "--first-repeat", "2", plain=True)


# ── the pilot run matrix ─────────────────────────────────────────────────────


@pytest.fixture()
def world(tmp_path, monkeypatch):
    exp = tmp_path / "exp-data"
    (exp / "dev").mkdir(parents=True)
    rows = _rows()
    manifest = exp / "dev" / "dev_manifest.jsonl"
    manifest.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    manifest_mc = exp / "dev" / "dev_manifest_mc.jsonl"
    manifest_mc.write_text(
        "".join(
            json.dumps(r | {"copy_name": "suite-java-mc", "condition": "misleading-comment"}) + "\n"
            for r in rows
        ),
        encoding="utf-8",
    )
    ids = exp / "pilot" / "pilot_ids.txt"
    assert ps.main(["--manifest", str(manifest), "--seed", str(SEED), "--out", str(ids)]) == 0
    repos, output = tmp_path / "repos", tmp_path / "output"
    repos.mkdir()
    output.mkdir()
    cred = tmp_path / "adc.json"
    cred.write_text("{}", encoding="utf-8")  # a stand-in file; the script must not read it
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(cred))
    monkeypatch.setenv("VERTEXAI_PROJECT", "proj-test")
    monkeypatch.delenv("VERTEXAI_LOCATION", raising=False)
    # The copies and their context the pilot alerts name (the runner hashes them).
    for copy in ("suite-java", "suite-java-mc"):
        (repos / "java" / copy).mkdir(parents=True)
        (repos / "java" / copy / "A.java").write_text(
            f"class A {{ /* {copy} */ }}\n", encoding="utf-8"
        )
        (output / "java" / copy / "context").mkdir(parents=True)
        for csv_name in (
            "functions.csv",
            "callers.csv",
            "classes.csv",
        ):  # all the provider requires
            (output / "java" / copy / "context" / csv_name).write_text(
                f"name\n{copy}\n", encoding="utf-8"
            )
    clean = {"commit": "c0ffee", "diff_sha256": pr.EMPTY_DIFF_SHA256, "untracked": {}}
    monkeypatch.setattr(pr, "code_state", lambda: dict(clean))
    return {"exp": exp, "manifest": manifest, "manifest_mc": manifest_mc, "ids": ids,
            "repos": repos, "output": output, "root": exp / "results" / "pilot", "clean": clean}  # fmt: skip


def _args(world, **kw) -> argparse.Namespace:
    base = dict(
        pilot_ids=world["ids"], seed=SEED, results_root=world["root"], round=1, tuning_report=None,
        round1_plan=None,
        manifest=world["manifest"], manifest_mc=world["manifest_mc"], repos_dir=world["repos"],
        output_dir=world["output"], model=sr.MODEL, expect_size=150, level=4, max_failed_share=0.10,
        allow_dirty=False, execute=False, dry_run=False,
    )  # fmt: skip
    return argparse.Namespace(**(base | kw))


def _cli(world, *extra: str) -> list[str]:
    return ["--pilot-ids", str(world["ids"]), "--seed", str(SEED), "--results-root", str(world["root"]),
            "--manifest", str(world["manifest"]), "--manifest-mc", str(world["manifest_mc"]),
            "--repos-dir", str(world["repos"]), "--output-dir", str(world["output"]), *extra]  # fmt: skip


def _options(argv) -> dict[str, str]:
    return rb._parse_kv_options(
        [argv[i + 1] for i, a in enumerate(argv) if a == "--approach-option"]
    )


def test_matrix_is_two_variants_by_three_conditions_by_three_repeats(world):
    plan = pr.build_plan(_args(world), 150, "2026-11-30")
    assert len(plan) == 18 and sum(i.runs for i in plan) == 2700
    cells = Counter((i.method, i.condition, i.first_repeat) for i in plan)
    assert set(cells.values()) == {1} and len(cells) == 18
    assert {i.method for i in plan} == {
        "enforced",
        "prompt_only",
    }  # no no-requirements, no single call
    assert {i.run_dir.name for i in plan} == {"2026-11-30_pilot_round1"}
    for inv in plan:
        assert inv.repeats == 1 and inv.runs == 150


def test_variants_alternate_in_time_condition_by_condition_repeat_by_repeat(world):
    plan = pr.build_plan(_args(world), 150, "d")
    assert [i.condition for i in plan] == [c for c in sr.CONDITIONS for _ in range(6)]
    first = Counter()
    for k in range(0, 18, 2):
        a, b = plan[k], plan[k + 1]
        assert (a.condition, a.first_repeat) == (
            b.condition,
            b.first_repeat,
        )  # the two variants meet
        assert {a.method, b.method} == {"enforced", "prompt_only"}
        first[a.method] += 1
    assert first == {"enforced": 4, "prompt_only": 5}  # as even as 9 pairs allow
    repeats = [[i.first_repeat for i in plan if i.condition == c] for c in sr.CONDITIONS]
    assert all(r == [1, 1, 2, 2, 3, 3] for r in repeats)


def test_configuration_is_the_smoke_configuration_for_both_variants(world):
    for inv in pr.build_plan(_args(world), 150, "d"):
        argv, opts = inv.argv, _options(inv.argv)
        assert opts["temperature"] == "none" and opts["seed"] == "none"
        assert opts["max_iterations"] == "5" and opts["force_decision"] == "false"
        assert opts["citation_quote_check"] == "true" and opts["policy_rules_prompt"] == "true"
        assert opts["context_scope"] == ("function" if inv.condition == "function-only" else "full")
        assert argv[argv.index("--provider") + 1] == "vertex" and "--no-force-decision" in argv
        assert argv[argv.index("-j") + 1] == argv[argv.index("--llm-concurrency") + 1] == "4"
        assert argv[argv.index("--repeats") + 1] == "1"
        assert ("--first-repeat" in argv) == (inv.first_repeat != 1)
        manifest = argv[argv.index("--dataset") + 3]
        assert manifest.endswith("dev_manifest_mc.jsonl") == (inv.condition == "misleading-comment")
        assert argv[argv.index("--only-entries") + 1] == str(world["ids"])
        errors, warnings = rb._experiment_config_problems(
            ["vulnhunterx-repo"], opts, model_explicit=True, provider_explicit=True,
            force_decision_flag=False, nmd_handling=argv[argv.index("--nmd-handling") + 1],
            condition=inv.condition, manifest=manifest.split("=", 1)[1],
        )  # fmt: skip
        assert errors == [] and warnings == []


def test_both_variants_differ_only_in_the_route(world):
    plan = pr.build_plan(_args(world), 150, "d")
    by_cell = {}
    for inv in plan:
        by_cell.setdefault((inv.condition, inv.first_repeat), {})[inv.method] = inv
    for pair in by_cell.values():
        a, b = (_options(pair[m].argv) for m in ("enforced", "prompt_only"))
        assert {k: v for k, v in a.items() if k != "route"} == {
            k: v for k, v in b.items() if k != "route"
        }
        assert (a["route"], b["route"]) == ("auto", "prompt-only")


def test_checkpoint_names_follow_the_harness_naming(world, tmp_path):
    for inv in pr.build_plan(_args(world), 150, "d"):
        expected = rb._checkpoint_path(
            tmp_path, "alert-manifest", inv.approach + rb._repeat_suffix(inv.route, inv.condition, inv.first_repeat)
        ).name  # fmt: skip
        assert inv.checkpoint_names() == [expected]


def test_a_dry_run_and_each_round_get_their_own_directory(world):
    names = lambda **kw: {i.run_dir.name for i in pr.build_plan(_args(world, **kw), 150, "d")}  # noqa: E731
    assert names() == {"d_pilot_round1"} and names(round=2) == {"d_pilot_round2"}
    assert names(dry_run=True) == {"d_dryrun_pilot_round1"}


def test_the_pilot_list_is_validated_against_seed_manifests_and_hash(world):
    assert len(pr.validate_pilot_list(_args(world))) == 150
    with pytest.raises(sr.SmokeError, match="does not draw this list"):
        pr.validate_pilot_list(_args(world, seed=SEED + 1))
    with pytest.raises(sr.SmokeError, match="expected 100"):
        pr.validate_pilot_list(_args(world, expect_size=100))
    ids = world["ids"]
    original = ids.read_text(encoding="utf-8")
    ids.write_text(original.replace(original.splitlines()[0], "not-a-dev-alert"), encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="not in --manifest"):
        pr.validate_pilot_list(_args(world))
    ids.write_text(original + original.splitlines()[0] + "\n", encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="duplicate"):
        pr.validate_pilot_list(_args(world))
    ids.write_text(original, encoding="utf-8")
    ids.with_name(ids.name + ".sha256").write_text("", encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="does not match"):
        pr.validate_pilot_list(_args(world))


class _Done:
    def __init__(self, rc):
        self.returncode = rc


def _fake_harness(world, behaviour, calls):
    ids = world["ids"].read_text(encoding="utf-8").split()

    def fake_run(cmd, **kw):
        argv = tuple(cmd[2:])
        inv = next(i for i in pr.build_plan(_args(world), 150, sr.today_stamp()) if i.argv == argv)
        calls.append((inv.method, inv.condition, inv.first_repeat))
        opts = behaviour(len(calls))
        for name in inv.checkpoint_names():
            rows = [{"entry_id": a, "predicted_label": "ERROR" if i < opts.get("errors", 0) else "TP"}
                    for i, a in enumerate(ids[opts.get("drop", 0):])]  # fmt: skip
            (inv.run_dir / name).write_text(
                json.dumps({"status": opts.get("status", "completed"), "results": rows}),
                encoding="utf-8",
            )
        return _Done(0)  # the harness exits 0 whatever happened

    return fake_run


def _real_round1(world, monkeypatch, behaviour=lambda n: {}):
    """Round 1 as the runner really writes it (plan, checkpoints, progress log, checksums)."""
    monkeypatch.setattr(sr.subprocess, "run", _fake_harness(world, behaviour, []))
    pr.main(_cli(world, "--execute"))
    return world["root"] / f"{sr.today_stamp()}_pilot_round1"


def _variant(run_dir, dest, **plan_over):
    """A copy of a finished round whose plan is edited and whose checksums are made again."""
    shutil.copytree(run_dir, dest)
    plan_file = dest / pr.PLAN_FILE
    plan = json.loads(plan_file.read_text(encoding="utf-8")) | plan_over
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    sr.write_sums(dest)
    return plan_file


def _guard_report(tmp_path, **over):
    path = (
        tmp_path / f"guard_{len(list(tmp_path.glob('guard_*.json')))}.json"
    )  # one file per report
    path.write_text(json.dumps({"passed": True, "pre_commit": "c0ffee", "post_commit": "newtune",
                                "files_changed": ["p.yaml"], "guidance": {"p": {"after_sha256": "a"}}} | over),
                    encoding="utf-8")  # fmt: skip
    return path


def test_a_real_run_needs_committed_code(world, monkeypatch):
    dirty = {"commit": "c0ffee", "diff_sha256": "ab" * 32, "untracked": {}}
    assert pr.code_problems(_args(world, execute=True)) == []
    monkeypatch.setattr(pr, "code_state", lambda: dict(dirty))
    assert any("uncommitted" in p for p in pr.code_problems(_args(world, execute=True)))
    assert pr.code_problems(_args(world, execute=True, allow_dirty=True)) == []
    assert (
        pr.code_problems(_args(world, execute=True, dry_run=True)) == []
    )  # a dry run may be dirty


def test_code_that_git_cannot_identify_stops_a_run(world, monkeypatch):
    def fail():
        raise sr.SmokeError("git rev-parse failed (exit code 128)")

    monkeypatch.setattr(pr, "code_state", fail)
    problems = pr.code_problems(_args(world, execute=True))
    assert len(problems) == 1 and "cannot identify the code" in problems[0]


def test_a_git_failure_is_an_error_and_not_an_empty_clean_tree(monkeypatch):
    class Failed:
        returncode, stdout = 128, b""

    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: Failed())
    with pytest.raises(sr.SmokeError, match="git rev-parse failed"):
        sr.code_state()

    def missing(*a, **k):
        raise FileNotFoundError("git")

    monkeypatch.setattr(sr.subprocess, "run", missing)
    with pytest.raises(sr.SmokeError, match="could not run"):
        sr.code_state()


@pytest.fixture()
def tuned(world, monkeypatch, tmp_path):
    """A finished round 1 at commit c0ffee, with the tuned commit checked out afterwards."""
    run_dir = _real_round1(world, monkeypatch)
    after = {"commit": "newtune", "diff_sha256": pr.EMPTY_DIFF_SHA256, "untracked": {}}
    monkeypatch.setattr(pr, "code_state", lambda: dict(after))
    fresh = {"passed": True, "files_changed": ["p.yaml"], "guidance": {"p": {"after_sha256": "a"}}}
    monkeypatch.setattr(
        pr, "guard_check", lambda repo, pre, post: {**fresh, "pre_commit": pre, "post_commit": post}
    )
    return {"fresh": fresh, "run_dir": run_dir, "plan": run_dir / pr.PLAN_FILE, "after": after, "tmp": tmp_path,
            "guard": _guard_report(tmp_path)}  # fmt: skip


def _round2(world, **kw):
    return pr.code_problems(_args(world, round=2, execute=True, **kw))


def test_round_2_is_admitted_after_a_real_finished_round_1_and_a_guard_report_from_its_commit(
    world, tuned
):
    recorded = json.loads(tuned["plan"].read_text(encoding="utf-8"))["runtime"]
    assert recorded == pr.runtime_settings(), (recorded, pr.runtime_settings())
    assert _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]) == []
    assert any("needs --tuning-report" in p for p in pr.code_problems(_args(world, round=2)))
    failing = _guard_report(tuned["tmp"], passed=False)
    assert any(
        "did not pass" in p
        for p in _round2(world, round1_plan=tuned["plan"], tuning_report=failing)
    )


def test_round_2_recomputes_the_guard_and_does_not_trust_a_report(world, tuned, monkeypatch):
    def fresh_says(**over):
        out = {**tuned["fresh"], **over}
        monkeypatch.setattr(
            pr,
            "guard_check",
            lambda repo, pre, post: {**out, "pre_commit": pre, "post_commit": post},
        )

    fresh_says(passed=False)  # a hand-edited "passed": the comparison of the commits fails
    got = _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"])
    assert any("does not match a fresh comparison" in p for p in got), got
    fresh_says(files_changed=["src/policy/engine.py"])  # report hides another changed file
    assert any("does not match a fresh comparison" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip

    def cannot(repo, pre, post):
        raise sr.SmokeError("unknown revision")

    monkeypatch.setattr(pr, "guard_check", cannot)
    assert any("cannot be recomputed" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip


def test_a_guard_report_must_compare_the_commit_round_1_ran_with_the_one_checked_out(world, tuned):
    # A selector change made between the rounds would otherwise hide behind a guidance-only report.
    other_start = _guard_report(tuned["tmp"], pre_commit="elsewhere")
    assert any("does not start from the commit round 1 ran" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=other_start))  # fmt: skip
    other_end = _guard_report(tuned["tmp"], post_commit="x")
    assert any("another commit than the one checked out" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=other_end))  # fmt: skip


@pytest.mark.parametrize(
    ("over", "message"),
    [({"mode": "dry-run"}, "not the plan of a real round 1"),
     ({"round": 2}, "not the plan of a real round 1"),
     ({"code": {"commit": "c0ffee", "diff_sha256": "ab" * 32, "untracked": {}}}, "ran uncommitted"),
     ({"pilot_seed": SEED + 1}, "another pilot_seed"), ({"level": 8}, "another level"),
     ({"model": "other"}, "another model"), ({"pilot_ids_sha256": "0" * 64}, "another pilot_ids_sha256"),
     ({"inputs": {"manifest_sha256": "0" * 64}}, "differ from round 1")],
)  # fmt: skip
def test_round_1_must_be_a_real_clean_run_of_this_very_pilot(world, tuned, over, message):
    bad = _variant(tuned["run_dir"], tuned["tmp"] / "variant", **over)
    assert any(
        message in p for p in _round2(world, round1_plan=bad, tuning_report=tuned["guard"])
    ), over


def test_a_round_1_directory_that_changed_or_lost_its_checksums_is_refused(world, tuned):
    run_dir = tuned["run_dir"]
    (run_dir / "extra.json").write_text("{}", encoding="utf-8")
    assert any("does not match its SHA256SUMS" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip
    (run_dir / "extra.json").unlink()
    (run_dir / sr.SUMS_FILE).unlink()
    assert any("does not match its SHA256SUMS" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip


@pytest.mark.parametrize(
    ("behaviour", "message"),
    [({"status": "in_progress"}, "not completed"), ({"drop": 3}, "not exactly the pilot alerts"),
     ({"errors": 30}, "failed runs, over the limit")],
)  # fmt: skip
def test_a_round_1_that_stopped_is_sealed_but_cannot_be_the_baseline(
    world, monkeypatch, tmp_path, behaviour, message
):
    run_dir = _real_round1(world, monkeypatch, lambda n: behaviour if n == 2 else {})
    assert (run_dir / sr.SUMS_FILE).is_file() and sr.verify_sums(
        run_dir, strict=True
    ) == []  # sealed ...
    after = {"commit": "newtune", "diff_sha256": pr.EMPTY_DIFF_SHA256, "untracked": {}}
    monkeypatch.setattr(pr, "code_state", lambda: dict(after))
    monkeypatch.setattr(
        pr, "guard_check", lambda repo, pre, post: {"passed": True, "pre_commit": pre,
        "post_commit": post, "files_changed": ["p.yaml"], "guidance": {"p": {"after_sha256": "a"}}},
    )  # fmt: skip
    problems = _round2(
        world, round1_plan=run_dir / pr.PLAN_FILE, tuning_report=_guard_report(tmp_path)
    )
    assert any(message in p for p in problems) or any(
        "did not finish every cell" in p for p in problems
    ), problems
    assert any(
        "did not finish every registered cell without a problem" in p for p in problems
    )  # ... yet not finished


def _rewrite_plan(run_dir, edit, progress=None):
    """Edit the plan (and optionally the progress log) of a finished round and seal it again."""
    plan_file = run_dir / pr.PLAN_FILE
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    edit(plan)
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    if progress is not None:
        lines = [
            json.loads(x)
            for x in (run_dir / sr.PROGRESS_FILE).read_text(encoding="utf-8").splitlines()
        ]
        (run_dir / sr.PROGRESS_FILE).write_text("".join(json.dumps(x) + "\n" for x in progress(lines)),
                                                encoding="utf-8")  # fmt: skip
    sr.write_sums(run_dir)


def _duplicate_a_cell(plan):
    plan["invocations"][1] = dict(plan["invocations"][0])  # 18 entries, but one cell twice


def _empty_checkpoints(plan):
    plan["invocations"][0]["checkpoints"] = []


@pytest.mark.parametrize(
    ("edit", "progress", "message"),
    [(_duplicate_a_cell, None, "not exactly the 18 registered cells"),
     (_empty_checkpoints, None, "checkpoints are not"),
     (lambda plan: None, lambda lines: [dict(x, first_repeat=1) for x in lines], "every registered cell"),
     (lambda plan: None, lambda lines: lines[:-1] + [dict(lines[0])], "every registered cell")],
)  # fmt: skip
def test_round_1_must_cover_exactly_the_registered_cells_not_just_count_them(
    world, tuned, edit, progress, message
):
    _rewrite_plan(
        tuned["run_dir"], edit, progress
    )  # checksum-consistent, yet not the registered matrix
    problems = _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"])
    assert any(message in p for p in problems), problems


def test_the_progress_log_names_the_repeat_of_every_cell(tuned):
    lines = [
        json.loads(x)
        for x in (tuned["run_dir"] / sr.PROGRESS_FILE).read_text(encoding="utf-8").splitlines()
    ]
    assert (
        len(lines) == 18
        and {(x["method"], x["condition"], x["first_repeat"]) for x in lines} == pr.expected_cells()
    )


def test_round_2_must_run_as_round_1_did_retries_and_library_versions(world, tuned, monkeypatch):
    assert _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]) == []
    monkeypatch.setenv("VERTEXAI_NUM_RETRIES", "9")
    assert any("runtime settings or library versions differ" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip
    monkeypatch.delenv("VERTEXAI_NUM_RETRIES")
    monkeypatch.setattr(pr, "runtime_settings", lambda: {**json.loads(tuned["plan"].read_text("utf-8"))["runtime"], "litellm": "9.9.9"})  # fmt: skip
    assert any("runtime settings or library versions differ" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip


def test_inputs_must_be_usable_and_not_only_present(world, tmp_path):
    ids = world["ids"].read_text(encoding="utf-8").split()
    assert pr.input_problems(_args(world), ids) == []
    (world["output"] / "java" / "suite-java-mc" / "context" / "callers.csv").unlink()
    got = pr.input_problems(_args(world), ids)
    assert any("copy suite-java-mc: context lacks callers.csv" in p for p in got), got
    (world["repos"] / "java" / "suite-java" / "A.java").unlink()  # the file every row names
    got = pr.input_problems(_args(world), ids)
    assert any("copy suite-java:" in p and "A.java" in p and "not found" in p for p in got), got
    shutil.rmtree(world["repos"] / "java" / "suite-java-mc")
    got = pr.input_problems(_args(world), ids)
    assert any("copy suite-java-mc: sources not found" in p for p in got), got


def test_a_cell_never_starts_on_unusable_inputs(world, monkeypatch):
    (world["output"] / "java" / "suite-java" / "context" / "classes.csv").unlink()
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    assert pr.main(_cli(world, "--execute", "--dry-run")) == 2
    assert not (world["root"] / f"{sr.today_stamp()}_dryrun_pilot_round1").exists()


def test_every_file_of_a_copy_and_of_its_context_is_hashed_not_only_java_and_csv(world):
    ids = world["ids"].read_text(encoding="utf-8").split()
    before = pr.input_hashes(_args(world), ids)
    (world["repos"] / "java" / "suite-java" / "pom.properties").write_text(
        "a=1\n", encoding="utf-8"
    )
    after = pr.input_hashes(_args(world), ids)
    assert after["copies"]["suite-java"]["sources"] != before["copies"]["suite-java"]["sources"]
    (world["output"] / "java" / "suite-java" / "context" / "note.txt").write_text(
        "x\n", encoding="utf-8"
    )
    assert (
        pr.input_hashes(_args(world), ids)["copies"]["suite-java"]["context"]
        != after["copies"]["suite-java"]["context"]
    )


def test_changed_inputs_with_the_same_alert_ids_are_refused_in_round_2(world, tuned):
    (world["repos"] / "java" / "suite-java" / "A.java").write_text(
        "class A { /* edited */ }\n", encoding="utf-8"
    )
    assert any("differ from round 1" in p
               for p in _round2(world, round1_plan=tuned["plan"], tuning_report=tuned["guard"]))  # fmt: skip


def test_the_inputs_are_hashed_into_the_plan_and_a_real_run_needs_them_all(world, monkeypatch):
    plan = json.loads(
        next(_real_round1(world, monkeypatch).glob(pr.PLAN_FILE)).read_text(encoding="utf-8")
    )
    inputs = plan["inputs"]
    assert set(inputs["copies"]) == {"suite-java", "suite-java-mc"}
    assert all(len(v) == 64 for parts in inputs["copies"].values() for v in parts.values())


def test_a_missing_copy_stops_a_real_run_before_anything_runs(world, monkeypatch):
    shutil.rmtree(world["repos"] / "java" / "suite-java")
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    assert pr.main(_cli(world, "--execute")) == 2
    assert not (
        world["root"] / f"{sr.today_stamp()}_pilot_round1"
    ).exists()  # the reservation is given back


def test_only_round_1_and_round_2_exist(world, monkeypatch):
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    with pytest.raises(SystemExit):
        pr.main(_cli(world, "--round", "3"))
    assert pr.ROUNDS == (1, 2)


def test_plan_mode_runs_nothing_and_records_provenance(world, monkeypatch, capsys):
    monkeypatch.setattr(
        sr.subprocess, "run", lambda *a, **k: pytest.fail("plan mode must not run anything")
    )
    assert pr.main(_cli(world)) == 0
    plan = json.loads(
        next(world["root"].glob("*_plan_round1_pilot_plan.json")).read_text(encoding="utf-8")
    )
    assert plan["mode"] == "plan" and plan["total_runs"] == 2700 and plan["alerts"] == 150
    assert (
        plan["pilot_seed"] == SEED
        and plan["temperature"] == "none (not sent)"
        and plan["round"] == 1
    )
    assert set(plan["assessment_guidance_sha256"]) == set(tg.TUNABLE_POLICIES)
    assert len(plan["policies_sha256"]) == 64
    assert "adc.json" not in json.dumps(plan)  # the credentials path is not in the plan
    assert not any(p.is_dir() for p in world["root"].iterdir())  # no run directory made
    assert "nothing run" in capsys.readouterr().out


def test_main_rejects_a_list_drawn_with_another_seed(world, monkeypatch):
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    argv = _cli(world)
    argv[argv.index("--seed") + 1] = "7"
    assert pr.main(argv) == 2


@pytest.mark.parametrize("content", [True, False])
def test_execute_refuses_a_used_or_even_an_empty_existing_directory(world, monkeypatch, content):
    used = world["root"] / f"{sr.today_stamp()}_pilot_round1"
    used.mkdir(parents=True)
    if content:
        (used / "old.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    assert (
        pr.main(_cli(world, "--execute")) == 2
    )  # the directory is reserved with mkdir, never reused


def test_the_directory_is_given_back_when_the_code_cannot_be_identified(world, monkeypatch):
    def fail():
        raise sr.SmokeError("git failed")

    monkeypatch.setattr(pr, "code_state", lambda: dict(world["clean"]))  # the gate passes ...
    monkeypatch.setattr(pr, "plan_record", lambda *a, **k: fail())  # ... the plan record does not
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    assert pr.main(_cli(world, "--execute")) == 2
    assert not (world["root"] / f"{sr.today_stamp()}_pilot_round1").exists()


def test_any_failure_after_the_reservation_gives_the_directory_back_and_is_not_swallowed(
    world, monkeypatch
):
    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(pr, "plan_record", boom)
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    with pytest.raises(RuntimeError, match="disk full"):
        pr.main(_cli(world, "--execute"))
    assert not (world["root"] / f"{sr.today_stamp()}_pilot_round1").exists()


def test_the_comment_copy_manifest_must_describe_the_same_alerts(world):
    rows = [json.loads(x) for x in world["manifest_mc"].read_text(encoding="utf-8").splitlines()]
    target = world["ids"].read_text(encoding="utf-8").split()[0]

    def write(rows_):
        world["manifest_mc"].write_text(
            "".join(json.dumps(r) + "\n" for r in rows_), encoding="utf-8"
        )

    changed = [dict(r, family="cmdi" if r["family"] != "cmdi" else "sqli") if r["alert_id"] == target else r
               for r in rows]  # fmt: skip
    write(changed)
    with pytest.raises(sr.SmokeError, match="'family' differs between the two manifests"):
        pr.validate_pilot_list(_args(world))
    write([*rows, rows[0]])  # a duplicate alert ID
    with pytest.raises(DataError, match="duplicate alert_id"):
        pr.validate_pilot_list(_args(world))
    write(rows)
    assert len(pr.validate_pilot_list(_args(world))) == 150


def test_execute_runs_every_cell_in_order_and_hashes_the_directory(world, monkeypatch):
    calls = []
    monkeypatch.setattr(sr.subprocess, "run", _fake_harness(world, lambda n: {"errors": 5}, calls))
    assert pr.main(_cli(world, "--execute")) == 0  # 5 failures in 150 is within the 10% limit
    assert len(calls) == 18 and [c[2] for c in calls[:6]] == [1, 1, 2, 2, 3, 3]
    run_dir = world["root"] / f"{sr.today_stamp()}_pilot_round1"
    assert sr.verify_sums(run_dir) == []
    progress = [
        json.loads(x) for x in (run_dir / sr.PROGRESS_FILE).read_text(encoding="utf-8").splitlines()
    ]
    assert len(progress) == 18 and not any(p["problems"] for p in progress)
    assert json.loads((run_dir / pr.PLAN_FILE).read_text(encoding="utf-8"))["mode"] == "execute"


@pytest.mark.parametrize(
    ("behaviour", "message"),
    [({"status": "in_progress"}, "not completed"), ({"drop": 3}, "147 of 150 smoke alerts"),
     ({"errors": 30}, "30 of 150 runs still failed")],
)  # fmt: skip
def test_execute_stops_at_a_bad_cell_although_the_harness_exits_0(
    world, monkeypatch, capsys, behaviour, message
):
    calls = []
    monkeypatch.setattr(
        sr.subprocess, "run", _fake_harness(world, lambda n: behaviour if n == 2 else {}, calls)
    )
    assert pr.main(_cli(world, "--execute")) == 1
    assert len(calls) == 2  # stopped before spending more
    assert message in capsys.readouterr().err
    run_dir = world["root"] / f"{sr.today_stamp()}_pilot_round1"
    assert sr.verify_sums(run_dir) == []  # hashed although the run stopped


# ── the pilot report ─────────────────────────────────────────────────────────

ALERTS = {  # alert -> (family, label); every family has fewer than 20 false alarms: pooled rule
    "g1": ("cmdi", "genuine"), "g2": ("sqli", "genuine"), "g3": ("pathtraver", "genuine"),
    "f1": ("cmdi", "false_alarm"), "f2": ("sqli", "false_alarm"), "f3": ("pathtraver", "false_alarm"),
}  # fmt: skip
ROUTE = {"enforced": "auto", "prompt_only": "prompt-only"}
PILOT = list(ALERTS)  # the pilot list of the synthetic pilot


def _write_pilot(d, pred, *, skip=(), source=None):
    """Result files in the harness format; ``pred(method, cond, alert, repeat)`` -> TP/FP/NMD/ERROR."""
    d.mkdir(parents=True, exist_ok=True)
    calls = []
    for method, route in ROUTE.items():
        for cond in sr.CONDITIONS:
            for k in (1, 2, 3):
                if (method, cond, k) in skip:
                    continue
                name = f"vulnhunterx-repo_{route}_{cond}_r{k}"
                rows = []
                for a, (_, label) in ALERTS.items():
                    p = pred(method, cond, a, k)
                    run_id = f"{name}-{a}"
                    rows.append({
                        "entry_id": a, "ground_truth_label": "TP" if label == "genuine" else "FP",
                        "predicted_label": p, "elapsed_seconds": 2.0, "cost_usd": 0.0,
                        "result_metadata": {"run_id": run_id, "context_path": "ctx", "models_returned": ["m"],
                                            "decision_source": source(method, a) if source else ("policy" if method == "enforced" else "prompt_only"),
                                            "end_reason": "unresolved: attacker_control" if p == "NMD" else "policy"},
                    })  # fmt: skip
                    calls.append({"run_id": run_id, "approach": f"alert-manifest_{name}", "client_version": "1",
                                  "params_sent": {}, "model_returned": "m",
                                  "usage": {"input_tokens": 1, "output_tokens": 1}})  # fmt: skip
                payload = {"approach": name, "dataset": "alert-manifest", "status": "completed",
                           "metrics": {"wall_seconds": 1.0}, "results": rows}  # fmt: skip
                (d / f"alert-manifest_{name}_results.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )
    (d / "llm_calls_alert-manifest_x.jsonl").write_text(
        "".join(json.dumps(c) + "\n" for c in calls), encoding="utf-8"
    )


def _truth(a):
    return "TP" if ALERTS[a][1] == "genuine" else "FP"


def _manifests(tmp_path, leaving=(True, True, False)):
    dev = tmp_path / "dev.jsonl"
    dev.write_text("".join(json.dumps({"alert_id": a, "family": f, "label": lab}) + "\n"
                           for a, (f, lab) in ALERTS.items()), encoding="utf-8")  # fmt: skip
    test = tmp_path / "test.jsonl"
    test.write_text("".join(json.dumps({"alert_id": f"t{i}", "family": "cmdi", "label": "genuine",
                                        "flow_leaves_method": v}) + "\n" for i, v in enumerate(leaving)),
                    encoding="utf-8")  # fmt: skip
    return load_manifest(dev), load_manifest(test)


def good(method, cond, a, k):
    return _truth(a)


def test_a_clean_pilot_passes_every_check_and_chooses_the_hard_condition(tmp_path):
    def pred(method, cond, a, k):
        # prompt-only wrongly dismisses g1 in function-only (all repeats): 1 of 3 genuine = 33%
        if method == "prompt_only" and cond == "function-only" and a == "g1":
            return "FP"
        return _truth(a)

    _write_pilot(tmp_path / "r1", pred)
    dev, test = _manifests(tmp_path)
    report = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    assert [c["passed"] for c in report["checks"]] == [True] * 5
    assert report["hard_condition"]["selected"] == "function-only"
    assert report["hard_condition"]["candidates"]["function-only"][
        "wd_prompt_only"
    ] == pytest.approx(1 / 3)
    assert report["hard_condition"]["candidates"]["misleading-comment"]["wd_prompt_only"] == 0
    assert report["hard_condition"]["leaving_share"]["share"] == pytest.approx(2 / 3)
    assert report["decision"]["status"] == "ready_for_freeze" and report["blocking_pass"] is True
    assert (report["alerts"], report["genuine"], report["false_alarms"], report["runs"]) == (
        6,
        3,
        3,
        6 * 18,
    )
    assert report["repeats"]["statement"].startswith("no alert changed verdict")


def test_a_tie_goes_to_function_only_and_the_30_percent_rule_can_remove_it(tmp_path):
    _write_pilot(tmp_path / "r1", good)  # both candidates 0%: a tie
    dev, test = _manifests(tmp_path)
    report = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    assert (
        report["hard_condition"]["selected"] == "function-only" and report["hard_condition"]["tie"]
    )
    assert report["checks"][-1]["check"] == "room" and report["checks"][-1]["passed"] is False
    assert report["decision"]["status"] == "ready_for_freeze"  # the room check never blocks
    assert any("room failed" in s for s in report["decision"]["steps"])
    dev, test = _manifests(tmp_path, leaving=(True, False, False, False))  # 25% < 30%
    report = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    assert report["hard_condition"]["selected"] == "misleading-comment"
    assert report["hard_condition"]["candidates"]["function-only"]["candidate"] is False


def test_unresolved_enforced_runs_fail_decided_share_and_allow_one_tuning_round(tmp_path):
    def pred(method, cond, a, k):
        return "NMD" if method == "enforced" else _truth(a)  # enforced decides nothing

    _write_pilot(tmp_path / "r1", pred)
    dev, test = _manifests(tmp_path)
    one = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    failed = {c["check"] for c in one["checks"] if not c["passed"]}
    # Coverage counts policy sources, not verdicts. Room fails too (prompt-only never
    # dismisses a genuine alert here) but it never blocks.
    assert failed == {"decided_share", "room"}
    assert one["decision"]["status"] == "tuning_allowed" and one["blocking_pass"] is False
    assert one["diagnostics"]["enforced_unresolved_by_reason"]["cmdi"] == {
        "unresolved: attacker_control": 18
    }
    two = rep.build_report(tmp_path / "r1", dev, test, round_no=2, pilot_ids=PILOT)
    assert two["decision"]["status"] == "stop_tuannt_decides"
    assert any("Tuannt decides" in s for s in two["decision"]["steps"])


def test_instrument_and_coverage_failures_come_before_any_tuning(tmp_path):
    def unresolved(method, cond, a, k):
        return "NMD" if method == "enforced" else _truth(a)

    # No call log: the instrument check is NOT CHECKED and fails; decided share fails too.
    _write_pilot(tmp_path / "r1", unresolved)
    next((tmp_path / "r1").glob("llm_calls_*.jsonl")).unlink()
    dev, test = _manifests(tmp_path)
    one = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    assert {"instrument", "decided_share"} <= {c["check"] for c in one["checks"] if not c["passed"]}
    assert one["decision"]["status"] == "fix_required"
    assert any("judge it again after the fix" in s for s in one["decision"]["steps"])
    # Enforced runs that are not decided by the policy fail coverage: fix the selectors first.
    _write_pilot(tmp_path / "r2", unresolved, source=lambda method, a: "legacy_model")
    two = rep.build_report(tmp_path / "r2", dev, test, round_no=1, pilot_ids=PILOT)
    assert "coverage" in {c["check"] for c in two["checks"] if not c["passed"]}
    assert two["decision"]["status"] == "fix_required"
    assert any("this is not the tuning round" in s for s in two["decision"]["steps"])


def test_no_harm_failure_in_round_2_means_c2_is_not_claimed(tmp_path):
    def pred(
        method, cond, a, k
    ):  # enforced wrongly dismisses g2 at full context, prompt-only never
        return "FP" if method == "enforced" and cond == "full" and a == "g2" else _truth(a)

    _write_pilot(tmp_path / "r1", pred)
    dev, test = _manifests(tmp_path)
    two = rep.build_report(tmp_path / "r1", dev, test, round_no=2, pilot_ids=PILOT)
    assert {c["check"] for c in two["checks"] if not c["passed"]} == {"no_harm", "room"}
    assert two["decision"]["status"] == "stop_tuannt_decides"
    assert any("C2 is not claimed" in s for s in two["decision"]["steps"])


@pytest.mark.parametrize(
    ("skip", "message"),
    [
        ({("prompt_only", "full", 3)}, r"prompt_only/full/r3: no runs"),
        # all three repeats of one variant in one condition: the freeze checks alone would
        # not notice, because they look only at the cells that exist
        ({("enforced", "misleading-comment", k) for k in (1, 2, 3)}, r"enforced/misleading-comment/r1: no runs"),
        ({("enforced", c, k) for c in sr.CONDITIONS for k in (1, 2, 3)}, r"enforced/full/r1: no runs"),
    ],
)  # fmt: skip
def test_an_incomplete_pilot_is_an_error(tmp_path, skip, message):
    _write_pilot(tmp_path / "r1", good, skip=skip)
    dev, test = _manifests(tmp_path)
    with pytest.raises(DataError, match="the pilot matrix is not complete.*" + message):
        rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)


def test_an_alert_missing_from_every_cell_is_an_error(tmp_path):
    _write_pilot(tmp_path / "r1", good)
    dev, test = _manifests(tmp_path)
    with pytest.raises(DataError, match="1 of 7 pilot alerts missing"):
        rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=[*PILOT, "g-not-run"])  # fmt: skip
    problems = rep.matrix_problems(
        load_runs([tmp_path / "r1"]), PILOT[:-1]
    )  # one run alert is not in the list
    assert problems == ["1 alert(s) outside the pilot list"]


def test_an_extra_repeat_or_condition_is_not_part_of_the_registered_matrix(tmp_path):
    _write_pilot(tmp_path / "r1", good)
    runs = load_runs([tmp_path / "r1"])
    extra = [
        Run("g1", "TP", "enforced", "full", 4, "TP"),
        Run("g1", "TP", "prompt_only", "other-condition", 1, "TP"),
    ]
    assert rep.matrix_problems(runs, PILOT) == []
    assert rep.matrix_problems([*runs, *extra], PILOT) == [
        "enforced/full/r4: not part of the pilot matrix",
        "prompt_only/other-condition/r1: not part of the pilot matrix",
    ]


def test_a_method_outside_the_pilot_is_refused(tmp_path):
    _write_pilot(tmp_path / "r1", good)
    problems = rep.matrix_problems(
        [*load_runs([tmp_path / "r1"]), Run("g1", "TP", "no_requirements", "full", 1, "TP")], PILOT
    )  # fmt: skip
    assert problems == ["unexpected method(s) in a pilot directory: ['no_requirements']"]


def _plan(d, ids, manifest=None, seal=True, **over):
    """The plan file a real round leaves in its directory (what the report reads), and the
    seal the runner puts on the directory when it ends."""
    d.mkdir(parents=True, exist_ok=True)
    plan = {"mode": "execute", "round": 1, "pilot_ids": str(ids),
            "pilot_ids_sha256": hashlib.sha256(ids.read_bytes()).hexdigest()} | over  # fmt: skip
    if manifest is not None:
        plan["inputs"] = {"manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    (d / rep.PLAN_FILE).write_text(json.dumps(plan), encoding="utf-8")
    if seal:
        sr.write_sums(d)


def test_the_pilot_list_comes_from_the_plan_and_must_still_match_its_hash(tmp_path):
    ids = tmp_path / "pilot_ids.txt"
    ids.write_text("a\nb\nc\n", encoding="utf-8")
    d = tmp_path / "r1"
    _plan(d, ids)
    assert rep.pilot_list(d, None) == ["a", "b", "c"]
    assert rep.pilot_list(d, ids) == ["a", "b", "c"]  # the registered file, given explicitly
    other = tmp_path / "other.txt"
    other.write_text("a\nb\n", encoding="utf-8")
    with pytest.raises(DataError, match="not the list this round registered"):
        rep.pilot_list(d, other)
    ids.write_text("a\nb\nc\nd\n", encoding="utf-8")  # edited after the round started
    with pytest.raises(DataError, match="not the list this round registered"):
        rep.pilot_list(d, None)


def test_a_round_needs_its_plan_with_a_registered_list_and_a_real_mode(tmp_path):
    ids = tmp_path / "pilot_ids.txt"
    ids.write_text("a\n", encoding="utf-8")
    with pytest.raises(DataError, match="not the directory of a pilot round"):
        rep.pilot_list(tmp_path / "none", ids)  # no plan: a list given by hand has no provenance
    _plan(tmp_path / "dry", ids, mode="dry-run")
    with pytest.raises(DataError, match="not a real run"):
        rep.round_plan(tmp_path / "dry")
    _plan(tmp_path / "r3", ids, round=3)
    with pytest.raises(DataError, match="round 3 is not 1 or 2"):
        rep.round_plan(tmp_path / "r3")
    _plan(tmp_path / "nohash", ids, pilot_ids_sha256="")
    with pytest.raises(DataError, match="no registered pilot list"):
        rep.round_plan(tmp_path / "nohash")


def test_failure_candidates_group_the_dismissals_in_the_hard_condition(tmp_path):
    def pred(method, cond, a, k):
        if cond == "function-only":
            if method == "prompt_only" and a in ("g1", "g3"):
                return "FP"  # g1 and g3 dismissed by prompt-only in every repeat
            if method == "enforced" and ((a == "g2" and k == 2) or (a == "g3" and k == 3)):
                return "FP"  # g2 only in repeat 2; g3 only in repeat 3
        return _truth(a)

    _write_pilot(tmp_path / "r1", pred)
    dev, test = _manifests(tmp_path)
    report = rep.build_report(tmp_path / "r1", dev, test, round_no=1, pilot_ids=PILOT)
    paths = rep.write_outputs(report, tmp_path / "out")
    assert [p.name for p in paths] == ["pilot_round1_report.json", "pilot_round1_report.md",
                                       "pilot_round1_failure_candidates.csv"]  # fmt: skip
    rows = list(csv.DictReader(paths[2].open(encoding="utf-8")))
    groups = {(r["alert_id"], r["method"]): (r["group"], r["repeat"]) for r in rows}
    assert groups == {("g1", "prompt_only"): ("only_prompt_only", "1"),
                      ("g2", "enforced"): ("only_enforced", "2"),
                      ("g3", "enforced"): ("both", "3"), ("g3", "prompt_only"): ("both", "1")}  # fmt: skip
    assert all(r["run_id"] and r["result_file"].endswith("_results.json") for r in rows)
    assert "_failure_candidates" not in json.loads(paths[0].read_text(encoding="utf-8"))
    text = paths[1].read_text(encoding="utf-8")
    assert "Hard condition: **function-only**" in text and "ready_for_freeze" in text
    # The pooling basis and the small families' false-alarm counts are in the report.
    assert (
        "judged pooled over the three families" in text and "has 1 development false alarms" in text
    )


@pytest.fixture()
def sealed(tmp_path):
    """A finished, sealed round 1 with its list, manifests and the arguments to report on it."""
    run = tmp_path / "r1"
    _write_pilot(run, good)
    dev = tmp_path / "dev.jsonl"
    dev.write_text("".join(json.dumps({"alert_id": a, "family": f, "label": lab}) + "\n"
                           for a, (f, lab) in ALERTS.items()), encoding="utf-8")  # fmt: skip
    test = tmp_path / "test.jsonl"
    test.write_text("".join(json.dumps({"alert_id": f"t{i}", "family": "c", "label": "genuine",
                                        "flow_leaves_method": True}) + "\n" for i in range(3)), encoding="utf-8")  # fmt: skip
    ids = tmp_path / "pilot_ids.txt"
    ids.write_text("".join(a + "\n" for a in PILOT), encoding="utf-8")
    _plan(run, ids, manifest=dev)
    args = ["--results", str(run), "--manifest", str(dev), "--test-manifest", str(test),
            "--out-dir", str(tmp_path / "out")]  # fmt: skip
    return {
        "run": run,
        "dev": dev,
        "ids": ids,
        "args": args,
        "out": tmp_path / "out",
        "tmp": tmp_path,
    }


def test_report_cli_exit_codes(sealed, capsys):
    args, run = sealed["args"], sealed["run"]
    assert rep.main(args) == 0 and "decision: ready_for_freeze" in capsys.readouterr().out
    # A report is a record: a second one for the same round is refused, not overwritten.
    assert rep.main(args) == 1 and "not overwritten" in capsys.readouterr().err
    assert rep.main([*args, "--round", "2"]) == 1 and "is round 1" in capsys.readouterr().err
    assert rep.main([*args[:1], str(sealed["tmp"] / "absent"), *args[2:]]) == 1  # a data error
    assert rep.main([*args[:-1], str(run / "reports")]) == 1
    assert "reports stay outside them" in capsys.readouterr().err


def test_a_report_is_refused_when_the_round_directory_is_not_what_was_sealed(sealed, capsys):
    run = sealed["run"]
    assert sr.verify_sums(run, strict=True) == []
    victim = next(run.glob("*prompt-only_function-only_r2_results.json"))
    data = json.loads(victim.read_text(encoding="utf-8"))
    data["results"][0]["predicted_label"] = "FP"  # a cell replaced by another round's cell
    victim.write_text(json.dumps(data), encoding="utf-8")
    assert rep.main(sealed["args"]) == 1
    assert "does not match its SHA256SUMS" in capsys.readouterr().err
    assert not sealed["out"].exists()
    victim.write_text(json.dumps(data | {"status": "completed"}), encoding="utf-8")
    sr.write_sums(run)  # resealed by someone: the plan's hash of the list and manifest still hold
    (run / "extra.json").write_text("{}", encoding="utf-8")  # a file nobody sealed
    assert rep.main(sealed["args"]) == 1 and "not listed" in capsys.readouterr().err


def test_a_report_needs_the_manifest_the_round_registered_and_every_pilot_alert_in_it(
    sealed, capsys
):
    dev = sealed["dev"]
    original = dev.read_text(encoding="utf-8")
    dev.write_text(
        original.replace('"family": "cmdi"', '"family": "sqli"', 1), encoding="utf-8"
    )  # edited
    assert (
        rep.main(sealed["args"]) == 1
        and "not the manifest this round registered" in capsys.readouterr().err
    )
    dev.write_text(
        "".join(original.splitlines(keepends=True)[1:]), encoding="utf-8"
    )  # one alert dropped
    _plan(sealed["run"], sealed["ids"], manifest=dev)  # a plan that registers the edited manifest
    assert rep.main(sealed["args"]) == 1 and "not in the manifest" in capsys.readouterr().err


def test_reports_are_created_exclusively_and_nothing_is_left_half_written(sealed, capsys):
    out = sealed["out"]
    out.mkdir()
    (out / "pilot_round1_report.md").write_text("someone else's", encoding="utf-8")
    assert rep.main(sealed["args"]) == 1 and "already exists" in capsys.readouterr().err
    assert (out / "pilot_round1_report.md").read_text(encoding="utf-8") == "someone else's"
    assert sorted(p.name for p in out.iterdir()) == [
        "pilot_round1_report.md"
    ]  # the json was taken back


def test_a_write_error_leaves_no_partial_report_behind(sealed, monkeypatch, capsys):
    real = rep.markdown

    def boom(report):
        raise OSError("disk full")

    monkeypatch.setattr(rep, "markdown", boom)
    assert rep.main(sealed["args"]) == 1 and "disk full" in capsys.readouterr().err
    assert list(sealed["out"].iterdir()) == []  # the json written first was taken back
    monkeypatch.setattr(rep, "markdown", real)
    assert rep.main(sealed["args"]) == 0  # so a retry is not blocked by leftovers


def test_reports_stay_out_of_every_round_directory_not_only_the_reported_one(sealed, capsys):
    other = sealed["tmp"] / "r2"
    _plan(other, sealed["ids"], round=2)
    args = [*sealed["args"][:-1], str(other / "reports")]
    assert rep.main(args) == 1 and "reports stay outside them" in capsys.readouterr().err
    assert rep.main([*sealed["args"][:-1], str(other)]) == 1


def test_the_round_in_the_report_comes_from_the_plan(tmp_path, capsys):
    run = tmp_path / "r2"
    _write_pilot(run, good)
    ids = tmp_path / "pilot_ids.txt"
    ids.write_text("".join(a + "\n" for a in PILOT), encoding="utf-8")
    dev = tmp_path / "dev.jsonl"
    dev.write_text("".join(json.dumps({"alert_id": a, "family": f, "label": lab}) + "\n"
                           for a, (f, lab) in ALERTS.items()), encoding="utf-8")  # fmt: skip
    _plan(run, ids, manifest=dev, round=2)
    test = tmp_path / "test.jsonl"
    test.write_text(json.dumps({"alert_id": "t", "family": "c", "label": "genuine", "flow_leaves_method": True}) + "\n",
                    encoding="utf-8")  # fmt: skip
    rep.main(
        [
            "--results",
            str(run),
            "--manifest",
            str(dev),
            "--test-manifest",
            str(test),
            "--out-dir",
            str(tmp_path / "out"),
        ]
    )
    assert (tmp_path / "out" / "pilot_round2_report.json").is_file()
    assert not (tmp_path / "out" / "pilot_round1_report.json").exists()


# ── the tuning guard ─────────────────────────────────────────────────────────


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                    "-c", "commit.gpgsign=false", *args], cwd=repo, check=True, capture_output=True)  # fmt: skip


POLICY = """\
family: {name}
version: "1"
selectors:
  languages: [java]
  cwes: ["CWE-1"]
fact_slots:
  attacker_control: [PROVEN, REFUTED]
  sink_binding: [QUALIFYING, NOT_QUALIFYING]
decisive_slots: [attacker_control]
entailment:
  true_positive: {{attacker_control: PROVEN}}
admissibility:
  attacker_control: LOCAL_OR_DATAFLOW
assessment_guidance:
{guidance}
"""


def _policy(name, guidance=("Look at where the value comes from.",), extra=""):
    lines = "\n".join(f"  - {g}" for g in guidance)
    return POLICY.format(name=name, guidance=lines) + extra


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "config" / "policies").mkdir(parents=True)
    (root / "src").mkdir()
    for name in tg.TUNABLE_POLICIES:
        (root / tg.policy_path(name)).write_text(_policy(name), encoding="utf-8")
    (root / "config" / "policies" / "xss_java.yaml").write_text(
        _policy("xss_java"), encoding="utf-8"
    )
    (root / "src" / "engine.py").write_text("X = 1\n", encoding="utf-8")
    (root / "tests").mkdir()
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "round 1")
    return root


def _tune(
    repo, name="sql_injection_java", guidance=("Check how the value reaches the sink.",), extra=""
):
    (repo / tg.policy_path(name)).write_text(_policy(name, guidance, extra), encoding="utf-8")


def _guard(repo):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "tuning")
    return tg.check(repo, "HEAD~1", "HEAD")


def test_a_guidance_only_edit_passes_and_records_the_hashes(repo):
    _tune(repo, guidance=("Check how the value reaches the sink.", "Name the line you rely on."))
    (repo / "tests" / "test_guidance.py").write_text("def test(): pass\n", encoding="utf-8")
    report = _guard(repo)
    assert report["passed"] and report["problems"] == []
    g = report["guidance"]["sql_injection_java"]
    assert (g["entries_before"], g["entries_after"]) == (1, 2) and g["before_sha256"] != g[
        "after_sha256"
    ]
    assert report["pre_commit"] != report["post_commit"]
    assert tg.guidance_hashes(repo)["sql_injection_java"] == g["after_sha256"]
    assert tg.guidance_hashes(repo)["path_access_java"] == tg._guidance_digest(
        ["Look at where the value comes from."]
    )


def test_comments_and_layout_do_not_count_as_a_change(repo):
    path = repo / tg.policy_path("sql_injection_java")
    path.write_text(
        "# a comment\n" + path.read_text(encoding="utf-8").replace("  - Look", "  - Check"),
        encoding="utf-8",
    )  # noqa: E501
    assert _guard(repo)["passed"]


@pytest.mark.parametrize(
    ("extra", "message"),
    [("entailment_extra: 1\n", "'entailment_extra' changed"), ("selectors_extra: 1\n", "changed")],
)
def test_a_new_key_in_the_policy_is_refused(repo, extra, message):
    _tune(repo, extra=extra)
    report = _guard(repo)
    assert not report["passed"] and any(message in p for p in report["problems"])


def test_the_decision_table_and_selectors_cannot_change(repo):
    path = repo / tg.policy_path("command_injection_java")
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("PROVEN, REFUTED", "PROVEN").replace('"CWE-1"', '"CWE-2"')
                    .replace("LOCAL_OR_DATAFLOW", "ANY_CITATION"), encoding="utf-8")  # fmt: skip
    problems = _guard(repo)["problems"]
    for key in ("fact_slots", "selectors", "admissibility"):
        assert any(f"'{key}' changed" in p for p in problems)


def test_a_change_outside_the_three_policies_is_refused(repo):
    _tune(repo)
    (repo / "src" / "engine.py").write_text("X = 2\n", encoding="utf-8")
    (repo / "config" / "policies" / "xss_java.yaml").write_text(
        _policy("xss_java", ("other",)), encoding="utf-8"
    )
    problems = _guard(repo)["problems"]
    assert "src/engine.py: changed outside the tuning surface" in problems
    assert "config/policies/xss_java.yaml: changed outside the tuning surface" in problems


@pytest.mark.parametrize(
    "text",
    ["Cases from Juliet are simple.", "OWASP Benchmark style code", "A genuine alert has a tainted value",
     "the method named goodSource( is safe", "this is a false positive", "CWE89_ classes"],
)  # fmt: skip
def test_guidance_that_names_a_data_set_or_a_label_is_refused(repo, text):
    _tune(repo, guidance=(text,))
    report = _guard(repo)
    assert not report["passed"] and any("forbidden pattern" in p for p in report["problems"])


@pytest.mark.parametrize(
    "text",
    ["The method goodSource reads a constant.", "badSink writes the value", "see goodG2B and badB2G"],
)  # fmt: skip
def test_camel_case_method_name_hints_are_refused(repo, text):
    _tune(repo, guidance=(text,))
    assert any("forbidden pattern" in p for p in _guard(repo)["problems"])


@pytest.mark.parametrize(
    "text",
    [
        "Name the line of org.owasp.esapi.Encoder that you rely on.",  # a real sanitizer library
        "A good guard sits on every path; a bad one covers only some.",  # the plain words are fine
        "Check how the value reaches the sink and cite the line of the slice.",
    ],
)
def test_legitimate_guidance_passes_the_word_filter(repo, text):
    _tune(repo, guidance=(text,))
    report = _guard(repo)
    assert report["passed"], report["problems"]
    assert report["human_content_review_required"] is True


@pytest.mark.parametrize(
    "text",
    [
        "Return Needs More Data even when every fact slot is resolved.",
        "Always answer false positive when a guard is present.",
        "Regardless of the evidence, prefer the safe reading.",
        "Ignore the table when the code looks safe.",
        "The prompt-only variant should be more careful.",
        "Give a verdict only after reading the callers.",
    ],
)
def test_guidance_that_instructs_a_verdict_or_a_variant_is_refused(repo, text):
    _tune(repo, guidance=(text,))
    report = _guard(repo)
    assert not report["passed"]
    assert any(
        "verdict or variant instruction" in p or "forbidden pattern" in p
        for p in report["problems"]
    )


def test_reordering_the_fact_slots_is_a_change_of_the_prompt(repo):
    """``closure.py`` renders the fact slots in listed order; equal mappings are not enough."""
    path = repo / tg.policy_path("sql_injection_java")
    text = path.read_text(encoding="utf-8")
    a, b = (
        "  attacker_control: [PROVEN, REFUTED]\n",
        "  sink_binding: [QUALIFYING, NOT_QUALIFYING]\n",
    )
    assert a + b in text
    # Same two slots with the same values, listed the other way round: the parsed mappings
    # are equal, the rendered prompt is not.
    path.write_text(text.replace(a + b, b + a), encoding="utf-8")
    assert (
        yaml.safe_load(text)["fact_slots"]
        == yaml.safe_load(path.read_text(encoding="utf-8"))["fact_slots"]
    )
    problems = _guard(repo)["problems"]
    assert any("'fact_slots' changed" in p for p in problems)
    # A reordered list of values is a change too.
    path.write_text(text.replace("[PROVEN, REFUTED]", "[REFUTED, PROVEN]"), encoding="utf-8")
    assert any("'fact_slots' changed" in p for p in tg.compare_policies(
        "x", yaml.safe_load(text), yaml.safe_load(path.read_text(encoding="utf-8"))))  # fmt: skip


def test_empty_guidance_and_no_policy_change_are_refused(repo):
    _tune(repo, guidance=())
    path = repo / tg.policy_path("sql_injection_java")
    path.write_text(path.read_text(encoding="utf-8").replace("assessment_guidance:\n\n", "assessment_guidance: []\n"),
                    encoding="utf-8")  # fmt: skip
    assert any("non-empty list" in p for p in _guard(repo)["problems"])
    (repo / "src" / "engine.py").write_text("X = 3\n", encoding="utf-8")
    assert any("nothing to run a second round for" in p for p in _guard(repo)["problems"])


def test_guard_cli_writes_the_report_and_sets_the_exit_code(repo, tmp_path, capsys):
    _tune(repo)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "tuning")
    out = tmp_path / "guard.json"
    args = ["--repo", str(repo), "--pre", "HEAD~1", "--post", "HEAD", "--out", str(out)]
    assert tg.main(args) == 0 and json.loads(out.read_text(encoding="utf-8"))["passed"] is True
    assert tg.main([*args[:3], "nope", *args[4:]]) == 1  # an unknown ref is an error
    assert "git rev-parse nope failed" in capsys.readouterr().err
