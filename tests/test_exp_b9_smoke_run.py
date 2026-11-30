# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""Day 9: the smoke run matrix. Synthetic files only; nothing is run and no model is called."""

from __future__ import annotations

import argparse
import json
from collections import Counter

import pytest

from benchmarks.scripts import run_benchmark as rb
from scripts.exp import b9_smoke_run as sr
from scripts.exp import b9_smoke_sample as smoke

SEED = 20261130
COUNTS = {("cmdi", "genuine"): 8, ("cmdi", "false_alarm"): 8, ("pathtraver", "genuine"): 8,
          ("pathtraver", "false_alarm"): 4, ("sqli", "genuine"): 8, ("sqli", "false_alarm"): 8}  # fmt: skip


@pytest.fixture()
def world(tmp_path, monkeypatch):
    exp = tmp_path / "exp-data"
    (exp / "dev").mkdir(parents=True)
    rows = [
        {"alert_id": f"{fam}-{lab}-{i:02d}", "family": fam, "label": lab, "track": "dev",
         "source": "juliet", "rule_id": "r", "file": "A.java", "line": 1, "copy_name": "suite-java"}
        for (fam, lab), n in COUNTS.items()
        for i in range(n)
    ]  # fmt: skip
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
    ids = exp / "smoke" / "smoke_ids.txt"
    assert smoke.main(["--manifest", str(manifest), "--seed", str(SEED), "--out", str(ids)]) == 0
    repos, output = tmp_path / "repos", tmp_path / "output"
    repos.mkdir()
    output.mkdir()
    cred = tmp_path / "adc.json"
    cred.write_text("{}", encoding="utf-8")  # a stand-in file; the script must not read it
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(cred))
    monkeypatch.setenv("VERTEXAI_PROJECT", "proj-test")
    monkeypatch.delenv("VERTEXAI_LOCATION", raising=False)
    monkeypatch.setattr(
        sr, "code_state", lambda: {"commit": "c", "diff_sha256": "d", "untracked": {}}
    )
    return {"exp": exp, "manifest": manifest, "manifest_mc": manifest_mc, "ids": ids,
            "repos": repos, "output": output, "root": exp / "results" / "smoke"}  # fmt: skip


def _args(world, **kw) -> argparse.Namespace:
    base = dict(
        smoke_ids=world["ids"], seed=SEED, results_root=world["root"], manifest=world["manifest"],
        manifest_mc=world["manifest_mc"], repos_dir=world["repos"], output_dir=world["output"],
        model=sr.MODEL, levels=[4], probe_levels=[], execute=False, dry_run=False,
        expect_size=20, max_failed_share=0.10,
    )  # fmt: skip
    return argparse.Namespace(**(base | kw))


def _cli(world, *extra: str) -> list[str]:
    return ["--smoke-ids", str(world["ids"]), "--seed", str(SEED), "--results-root", str(world["root"]),
            "--manifest", str(world["manifest"]), "--manifest-mc", str(world["manifest_mc"]),
            "--repos-dir", str(world["repos"]), "--output-dir", str(world["output"]), *extra]  # fmt: skip


def _options(argv) -> dict[str, str]:
    return rb._parse_kv_options(
        [argv[i + 1] for i, a in enumerate(argv) if a == "--approach-option"]
    )


# ── the matrix ───────────────────────────────────────────────────────────────


def test_matrix_has_every_method_and_condition_with_the_plan_repeats(world):
    plan = sr.build_plan(_args(world), 20, "2026-11-30")
    assert len(plan) == 10 and set(Counter((i.method, i.condition) for i in plan).values()) == {1}
    assert sum(i.runs for i in plan) == 440  # 22 runs per alert
    runs = {(i.method, i.condition): i.runs for i in plan}
    assert (
        runs[("enforced", "function-only")] == 60
        and runs[("no_requirements", "misleading-comment")] == 20
    )
    assert ("single_call", "function-only") not in runs  # the single call runs at full context only
    assert {i.run_dir.name for i in plan} == {"2026-11-30_matrix_j4"}


def test_method_order_rotates_by_condition_and_level(world):
    plan = sr.build_plan(_args(world, levels=[2, 4]), 20, "d")
    first = Counter()
    for level in ("j2", "j4"):
        for cond in sr.CONDITIONS:
            cell = [
                i.method for i in plan if i.run_dir.name.endswith(level) and i.condition == cond
            ]
            first[cell[0]] += 1
            if "single_call" in cell:
                assert cell[-1] == "single_call"
    # Over 6 (level, condition) blocks each repository method comes first twice.
    assert first == {"enforced": 2, "prompt_only": 2, "no_requirements": 2}


def test_fixed_configuration_and_fair_variants(world):
    for inv in sr.build_plan(_args(world), 20, "d"):
        opts = _options(inv.argv)
        assert opts["temperature"] == "none" and opts["seed"] == "none"
        assert inv.argv[inv.argv.index("--provider") + 1] == "vertex"
        assert (
            inv.argv[inv.argv.index("--model") + 1] == "deepseek-ai/deepseek-v4.1-flash-1017-maas"
        )
        assert (
            inv.argv[inv.argv.index("-j") + 1]
            == inv.argv[inv.argv.index("--llm-concurrency") + 1]
            == "4"
        )
        manifest = inv.argv[inv.argv.index("--dataset") + 3]
        assert manifest.endswith("dev_manifest_mc.jsonl") == (inv.condition == "misleading-comment")
        if inv.method == "single_call":
            assert set(opts) == {"temperature", "seed"}
            continue
        assert opts["max_iterations"] == "5" and opts["force_decision"] == "false"
        assert opts["context_scope"] == ("function" if inv.condition == "function-only" else "full")
        assert "--no-force-decision" in inv.argv
        has_requirements = "citation_quote_check" in opts and "policy_rules_prompt" in opts
        # The no-requirements variant is the one without them; the two others share them.
        assert has_requirements == (inv.method in ("enforced", "prompt_only"))


def test_every_invocation_passes_the_harness_experiment_gate(world):
    for inv in sr.build_plan(_args(world), 20, "d"):
        argv = inv.argv
        approach = argv[argv.index("--approach") + 1]
        errors, warnings = rb._experiment_config_problems(
            [approach], _options(argv), model_explicit=True, provider_explicit=True,
            force_decision_flag="--no-force-decision" not in argv and approach == "vulnhunterx-repo",
            nmd_handling=argv[argv.index("--nmd-handling") + 1],
            condition=argv[argv.index("--condition") + 1],
            manifest=argv[argv.index("--dataset") + 3].split("=", 1)[1],
        )  # fmt: skip
        assert errors == [] and warnings == [], (inv.method, inv.condition, errors, warnings)


def test_checkpoint_names_follow_the_harness_naming(world, tmp_path):
    for inv in sr.build_plan(_args(world), 20, "d"):
        expected = [
            rb._checkpoint_path(tmp_path, "alert-manifest",
                                inv.approach + rb._repeat_suffix(inv.route, inv.condition, k)).name
            for k in range(1, inv.repeats + 1)
        ]  # fmt: skip
        assert inv.checkpoint_names() == expected


def test_a_dry_run_uses_its_own_directories(world):
    real = {i.run_dir.name for i in sr.build_plan(_args(world, probe_levels=[8]), 20, "d")}
    dry = {
        i.run_dir.name for i in sr.build_plan(_args(world, probe_levels=[8], dry_run=True), 20, "d")
    }
    assert real == {"d_matrix_j4", "d_probe_j8"} and dry == {
        "d_dryrun_matrix_j4",
        "d_dryrun_probe_j8",
    }


def test_probe_runs_one_cell_per_level_in_its_own_directory(world):
    plan = sr.build_plan(_args(world, probe_levels=[8, 16]), 20, "d")
    probes = [i for i in plan if "probe" in i.run_dir.name]
    assert [(i.method, i.condition, i.runs, i.run_dir.name) for i in probes] == [
        ("enforced", "full", 20, "d_probe_j8"), ("enforced", "full", 20, "d_probe_j16")]  # fmt: skip


# ── checks before anything runs ──────────────────────────────────────────────


def test_results_inside_the_repository_are_refused(world):
    problems = sr.preflight_problems(
        _args(world, results_root=sr.REPO_ROOT / "benchmarks" / "results")
    )
    assert any("inside the repository" in p for p in problems)


@pytest.mark.parametrize(
    ("levels", "probes", "message"),
    [([4, 4], [], "listed twice"), ([4], [8, 8], "listed twice"), ([4], [4], "above every"),
     ([8], [4], "above every"), ([0], [], "at least 1")],
)  # fmt: skip
def test_level_rules(world, levels, probes, message):
    problems = sr.preflight_problems(_args(world, levels=levels, probe_levels=probes))
    assert any(message in p for p in problems)


def test_execute_needs_credentials_env_and_project(world, monkeypatch):
    assert sr.preflight_problems(_args(world, execute=True)) == []
    monkeypatch.delenv("VERTEXAI_PROJECT")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(world["exp"] / "absent.json"))
    problems = sr.preflight_problems(_args(world, execute=True))
    assert "VERTEXAI_PROJECT is not set" in problems
    assert "GOOGLE_APPLICATION_CREDENTIALS does not name an existing file" in problems
    assert not any("absent.json" in p for p in problems)  # the path itself is never printed
    monkeypatch.setenv("VERTEXAI_LOCATION", "us-east5")
    assert any("must be global" in p for p in sr.preflight_problems(_args(world, execute=True)))


def test_a_credentials_override_is_refused_and_its_value_never_printed(world, monkeypatch):
    monkeypatch.setenv("VERTEXAI_CREDENTIALS", "secret-override-value")
    problems = sr.preflight_problems(_args(world, execute=True))
    assert any("VERTEXAI_CREDENTIALS is set" in p for p in problems)
    assert not any("secret-override-value" in p for p in problems)
    assert not any(
        "VERTEXAI_CREDENTIALS" in p
        for p in sr.preflight_problems(_args(world, execute=True, dry_run=True))
    )


def test_the_smoke_list_is_validated_against_seed_manifests_and_hash(world):
    assert len(sr.validate_smoke_list(_args(world))) == 20
    with pytest.raises(sr.SmokeError, match="does not draw this list"):
        sr.validate_smoke_list(_args(world, seed=SEED + 1))
    with pytest.raises(sr.SmokeError, match="expected 25"):
        sr.validate_smoke_list(_args(world, expect_size=25))
    ids = world["ids"]
    original = ids.read_text(encoding="utf-8")
    ids.write_text(original.replace(original.splitlines()[0], "not-a-dev-alert"), encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="not in --manifest"):
        sr.validate_smoke_list(_args(world))
    ids.write_text(original + original.splitlines()[0] + "\n", encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="duplicate"):
        sr.validate_smoke_list(_args(world))
    ids.write_text(original, encoding="utf-8")
    ids.with_name(ids.name + ".sha256").write_text("0" * 64 + "  smoke_ids.txt\n", encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="does not match"):
        sr.validate_smoke_list(_args(world))


def test_main_rejects_a_smoke_list_drawn_with_another_seed(world, monkeypatch):
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    argv = _cli(world)
    argv[argv.index("--seed") + 1] = "7"
    assert sr.main(argv) == 2


# ── plan mode and execution ──────────────────────────────────────────────────


def test_plan_mode_runs_nothing_and_writes_the_plan(world, monkeypatch, capsys):
    monkeypatch.setattr(
        sr.subprocess, "run", lambda *a, **k: pytest.fail("plan mode must not run anything")
    )
    assert sr.main(_cli(world)) == 0
    plans = list(world["root"].glob("*_plan_smoke_plan.json"))
    plan = json.loads(plans[0].read_text(encoding="utf-8"))
    assert plan["mode"] == "plan" and plan["total_runs"] == 440 and plan["alerts"] == 20
    assert plan["smoke_seed"] == SEED and plan["temperature"] == "none (not sent)"
    assert "adc.json" not in json.dumps(plan)  # the credentials path is not in the plan
    assert not any(p.is_dir() for p in world["root"].iterdir())  # no run directory made
    assert "nothing run" in capsys.readouterr().out


def test_execute_refuses_a_used_directory(world, monkeypatch):
    used = world["root"] / f"{sr.today_stamp()}_matrix_j4"
    used.mkdir(parents=True)
    (used / "old.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sr.subprocess, "run", lambda *a, **k: pytest.fail("must not start"))
    assert sr.main(_cli(world, "--execute")) == 2


class _Done:
    def __init__(self, rc):
        self.returncode = rc


def _write_cell(inv, ids, *, status="completed", drop=0, errors=0):
    for name in inv.checkpoint_names():
        rows = [{"entry_id": a, "predicted_label": "ERROR" if i < errors else "TP"}
                for i, a in enumerate(ids[drop:])]  # fmt: skip
        (inv.run_dir / name).write_text(
            json.dumps({"status": status, "results": rows}), encoding="utf-8"
        )


def _fake_harness(world, behaviour, calls):
    ids = world["ids"].read_text(encoding="utf-8").split()

    def fake_run(cmd, **kw):
        argv = cmd[2:]
        inv = next(i for i in sr.build_plan(_args(world), 20, sr.today_stamp())
                   if i.argv == tuple(argv))  # fmt: skip
        calls.append((inv.method, inv.condition))
        _write_cell(inv, ids, **behaviour(len(calls)))
        return _Done(0)  # the harness exits 0 whatever happened

    return fake_run


@pytest.mark.parametrize(
    ("behaviour", "message"),
    [({"status": "in_progress"}, "not completed"), ({"drop": 3}, "17 of 20 smoke alerts"),
     ({"errors": 3}, "3 of 20 runs still failed")],
)  # fmt: skip
def test_execute_stops_at_an_incomplete_cell_although_the_harness_exits_0(
    world, monkeypatch, capsys, behaviour, message
):
    calls = []
    monkeypatch.setattr(
        sr.subprocess, "run", _fake_harness(world, lambda n: behaviour if n == 2 else {}, calls)
    )
    assert sr.main(_cli(world, "--execute")) == 1
    assert len(calls) == 2  # stopped right after the bad cell, before spending more
    assert message in capsys.readouterr().err
    run_dir = world["root"] / f"{sr.today_stamp()}_matrix_j4"
    assert sr.verify_sums(run_dir) == []  # hashed although the run stopped
    progress = [
        json.loads(x) for x in (run_dir / sr.PROGRESS_FILE).read_text(encoding="utf-8").splitlines()
    ]
    assert len(progress) == 2 and progress[-1]["problems"] and not progress[0]["problems"]
    assert json.loads((run_dir / sr.PLAN_FILE).read_text(encoding="utf-8"))["mode"] == "execute"


def test_execute_runs_every_cell_when_each_is_complete(world, monkeypatch):
    calls = []
    monkeypatch.setattr(sr.subprocess, "run", _fake_harness(world, lambda n: {"errors": 1}, calls))
    assert sr.main(_cli(world, "--execute")) == 0  # 1 failure in 20 is within the 10% limit
    assert len(calls) == 10


# ── backups ──────────────────────────────────────────────────────────────────


def test_sums_detect_a_changed_or_missing_file(tmp_path):
    d = tmp_path / "run"
    (d / "sub").mkdir(parents=True)
    (d / "a.json").write_text("1", encoding="utf-8")
    (d / "sub" / "b.jsonl").write_text("2", encoding="utf-8")
    sr.write_sums(d)
    assert sr.verify_sums(d) == []
    (d / "a.json").write_text("changed", encoding="utf-8")
    (d / "sub" / "b.jsonl").unlink()
    assert sorted(sr.verify_sums(d)) == ["differs: a.json", "missing: sub/b.jsonl"]


def test_strict_verification_flags_a_file_that_was_added_after_hashing(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (d / "a.json").write_text("1", encoding="utf-8")
    sr.write_sums(d)
    (d / "late.json").write_text("2", encoding="utf-8")
    assert sr.verify_sums(d) == []  # a backup may hold more
    assert sr.verify_sums(d, strict=True) == ["not listed: late.json"]


def test_sums_refuse_paths_outside_the_directory(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (tmp_path / "outside.txt").write_text("x", encoding="utf-8")
    (d / sr.SUMS_FILE).write_text(f"{'0' * 64}  ../outside.txt\n{'0' * 64}  {tmp_path / 'outside.txt'}\n",
                                  encoding="utf-8")  # fmt: skip
    bad = sr.verify_sums(d)
    assert len(bad) == 2 and all("outside the directory" in b for b in bad)


def test_an_empty_hash_sidecar_is_a_clear_error(world):
    world["ids"].with_name(world["ids"].name + ".sha256").write_text("", encoding="utf-8")
    with pytest.raises(sr.SmokeError, match="does not match"):
        sr.validate_smoke_list(_args(world))


def test_sums_refuse_a_linked_directory_component(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "x.json").write_text("1", encoding="utf-8")
    try:
        (d / "sub").symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks is not permitted here")
    (d / sr.SUMS_FILE).write_text(f"{'0' * 64}  sub/x.json\nnot-a-sum-line\n", encoding="utf-8")
    bad = sr.verify_sums(d)
    assert "link or outside the directory: sub/x.json" in bad and any("malformed" in b for b in bad)


def test_verify_needs_no_other_argument(tmp_path, capsys):
    d = tmp_path / "run"
    d.mkdir()
    (d / "a.json").write_text("1", encoding="utf-8")
    sr.write_sums(d)
    assert sr.main(["--verify", str(d)]) == 0
    assert "all files match" in capsys.readouterr().out
