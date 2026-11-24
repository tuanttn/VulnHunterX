"""Mock result files for the analysis script and the freeze checks (plan v3.3 day 8).

Writes ``*_results.json`` files in the exact format of ``run_benchmark.py`` plus a
manifest, from a fixed seed. The numbers are invented: they exercise the pipeline and
say nothing about the system. No model, no network.

    python -m scripts.exp.b5_mock_results --out DIR --seed 7 --genuine 120 --false-alarms 80
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

DATASET = "alert-manifest"
FAMILIES = ("sqli", "cmdi", "pathtraver")
ROUTE_OF = {"enforced": "auto", "prompt_only": "prompt-only", "no_requirements": "legacy"}

# Default rates: (dismiss, unresolved, failed) of one run, by method, condition and label.
DEFAULT_RATES: dict[tuple[str, str, str], tuple[float, float, float]] = {}
for _cond, _po_wd in (("full", 0.10), ("function-only", 0.30)):
    DEFAULT_RATES[("enforced", _cond, "TP")] = (0.04, 0.10, 0.01)
    DEFAULT_RATES[("enforced", _cond, "FP")] = (0.45, 0.20, 0.01)
    DEFAULT_RATES[("prompt_only", _cond, "TP")] = (_po_wd, 0.05, 0.01)
    DEFAULT_RATES[("prompt_only", _cond, "FP")] = (0.70, 0.05, 0.01)
    DEFAULT_RATES[("no_requirements", _cond, "TP")] = (0.15, 0.05, 0.01)
    DEFAULT_RATES[("no_requirements", _cond, "FP")] = (0.60, 0.05, 0.01)
DEFAULT_RATES[("single_call", "full", "TP")] = (0.12, 0.0, 0.0)
DEFAULT_RATES[("single_call", "full", "FP")] = (0.55, 0.0, 0.0)


def make_alerts(n_genuine: int, n_false: int, seed: int, copy: str = "mock-copy") -> list[dict[str, Any]]:
    rng = random.Random(seed)
    rows = []
    for i in range(n_genuine + n_false):
        genuine = i < n_genuine
        family = FAMILIES[i % 3]
        rows.append(
            {
                "alert_id": f"a{i:04d}",
                "candidates_for_case": 1,
                "copy_name": copy,
                "cwe_ids": ["CWE-89"],
                "cwe_tags_raw": [],
                "data_flow": [],
                "family": family,
                "file": f"src/F{i:04d}.java",
                "flow_leaves_method": bool(rng.random() < 0.7),
                "label": "genuine" if genuine else "false_alarm",
                "line": 10 + i % 40,
                "message": "mock",
                "rule_id": "java/sql-injection",
                "source": "mock",
                "track": "owasp",
            }
        )
    return rows


def _result(alert: dict[str, Any], method: str, cond: str, repeat: int, rng: random.Random,
            rates: tuple[float, float, float], propensity: float, *, context: bool = True) -> dict[str, Any]:
    dismiss, unresolved, failed = rates
    x = rng.random()
    p_d = min(1.0, dismiss * 2.0 * propensity)
    if x < failed:
        predicted, source, end = "ERROR", "legacy_model", "error"
    elif x < failed + unresolved:
        predicted, source, end = "NMD", "policy", "retrieval_budget_exhausted"
    elif rng.random() < p_d:
        predicted, source, end = "FP", "policy", "entailed"
    else:
        predicted, source, end = "TP", "policy", "entailed"
    if method == "prompt_only":
        source = "prompt_only"
    if method in ("no_requirements", "single_call"):
        source = "legacy_model" if method == "no_requirements" else ""
    meta: dict[str, Any] = {
        "repeat": repeat,
        "condition": cond,
        "route": ROUTE_OF.get(method, ""),
        "run_id": f"{method}-{cond}-{alert['alert_id']}-r{repeat}",
        "decision_source": source,
        "end_reason": end,
        "models_returned": ["mock-model-2026"] if predicted != "ERROR" else [],
        "context_path": "output/java/mock/context" if context and method != "single_call" else "",
    }
    if predicted == "ERROR":
        # a crash row of the harness carries only the run labels: no route, no model ids
        for key in ("route", "models_returned", "context_path", "decision_source", "end_reason"):
            meta.pop(key, None)
    if method in ("enforced", "prompt_only") and predicted != "ERROR":
        level = 1 + int(rng.random() * 5)
        meta["policy_decision"] = {
            "variant": "enforced" if method == "enforced" else "prompt_only",
            "confidence_level": level,
            "model_verdict": {"TP": "True Positive", "FP": "False Positive", "NMD": "Needs More Data"}[predicted],
            "diagnostic_without_admissibility": {"TP": "True Positive", "FP": "False Positive", "NMD": "Needs More Data"}[predicted],
            "diagnostic_with_admissibility": "Needs More Data" if (predicted == "FP" and rng.random() < 0.3) else {"TP": "True Positive", "FP": "False Positive", "NMD": "Needs More Data"}[predicted],
            "rejected_citations": [{"slot": "x", "id": "L1", "reason": "missing_quote"}] if rng.random() < 0.1 else [],
            "terminal_reason": end,
        }
    return {
        "entry_id": alert["alert_id"],
        "source_dataset": DATASET,
        "ground_truth_label": "TP" if alert["label"] == "genuine" else "FP",
        "predicted_label": predicted,
        "confidence": "Medium",
        "cost_usd": 0.05,
        "elapsed_seconds": 60.0,
        "result_metadata": meta,
    }


def write_mock(
    out_dir: Path,
    *,
    seed: int = 7,
    n_genuine: int = 120,
    n_false: int = 80,
    conditions: tuple[str, ...] = ("full", "function-only"),
    repeats: int = 3,
    rates: dict[tuple[str, str, str], tuple[float, float, float]] | None = None,
    approach: str = "vulnhunterx-repo",
) -> list[dict[str, Any]]:
    """Write result files for every method and condition; return the manifest rows."""
    rates = {**DEFAULT_RATES, **(rates or {})}
    out_dir.mkdir(parents=True, exist_ok=True)
    alerts = make_alerts(n_genuine, n_false, seed)
    rng = random.Random(seed + 1)
    prop = {(a["alert_id"], c): rng.random() for a in alerts for c in conditions}
    plan: list[tuple[str, str, int]] = []
    for cond in conditions:
        for method, reps in (("enforced", repeats), ("prompt_only", repeats), ("no_requirements", 1)):
            plan += [(method, cond, r) for r in range(1, reps + 1)]
    plan.append(("single_call", "full", 1))
    for method, cond, repeat in plan:
        results = [
            _result(a, method, cond, repeat, rng, rates[(method, cond, "TP" if a["label"] == "genuine" else "FP")],
                    prop.get((a["alert_id"], cond), 0.5))
            for a in alerts
        ]
        base = "single-shot-cwe" if method == "single_call" else approach
        route = ROUTE_OF.get(method)
        # the harness writes the effective name (approach + route + condition + repeat)
        effective = base + "_" + "_".join([*([route] if route else []), cond, f"r{repeat}"])
        file = out_dir / f"{DATASET}_{effective}_results.json"
        file.write_text(
            json.dumps({"approach": effective, "dataset": DATASET, "status": "completed", "results": results}, indent=1),
            encoding="utf-8",
        )
    return alerts


def write_manifest(rows: list[dict[str, Any]], path: Path) -> None:
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--genuine", type=int, default=120)
    ap.add_argument("--false-alarms", type=int, default=80)
    args = ap.parse_args(argv)
    rows = write_mock(args.out, seed=args.seed, n_genuine=args.genuine, n_false=args.false_alarms)
    write_manifest(rows, args.out / "manifest.jsonl")
    print(f"wrote mock results and manifest.jsonl ({len(rows)} alerts) to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
