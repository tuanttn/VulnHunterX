"""OWASP sample list (plan v3.3 section 3.1 and 6): a stratified draw with a fixed seed.

If run capacity cannot cover every alert, the test uses a sample "drawn with a fixed
seed, stratified by family and label, with at least 300 genuine alerts". The size is
fixed at the freeze, before any test run. The list holds alert ids only (no label, no
family): the manifest outside the copies carries those.

    python -m scripts.exp.b5_sample --manifest manifest.jsonl --genuine 400 --seed N --out sample.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_analysis import load_config
from scripts.exp.b5_data import DataError, load_manifest


def allocate(sizes: Mapping[str, int], target: int) -> dict[str, int]:
    """Largest-remainder split of ``target`` over strata in proportion to their sizes."""
    total = sum(sizes.values())
    if target > total:
        raise DataError(f"target {target} exceeds the {total} alerts available")
    if total == 0:
        return {k: 0 for k in sizes}
    quotas = {k: target * n / total for k, n in sizes.items()}
    take = {k: int(q) for k, q in quotas.items()}
    left = target - sum(take.values())
    order = sorted(sizes, key=lambda k: (-(quotas[k] - take[k]), k))
    for k in order[:left]:
        take[k] += 1
    return take


def draw_sample(
    manifest: Mapping[str, Mapping[str, Any]], *, genuine: int, seed: int, min_genuine: int = 300
) -> dict[str, Any]:
    """Draw ``genuine`` genuine alerts and the same share of false alarms, per stratum."""
    if genuine < min_genuine:
        raise DataError(f"a sample needs at least {min_genuine} genuine alerts, not {genuine}")
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for alert, row in manifest.items():
        strata[(str(row["family"]), str(row["label"]))].append(alert)
    n_genuine = sum(len(v) for (_, lab), v in strata.items() if lab == "genuine")
    n_false = sum(len(v) for (_, lab), v in strata.items() if lab == "false_alarm")
    if genuine > n_genuine:
        raise DataError(f"{genuine} genuine alerts requested, {n_genuine} exist")
    share = genuine / n_genuine
    false_target = round(share * n_false)
    plan: dict[str, int] = {}
    for label, target in (("genuine", genuine), ("false_alarm", false_target)):
        sizes = {f"{fam}:{lab}": len(v) for (fam, lab), v in strata.items() if lab == label}
        plan.update(allocate(sizes, target))
    rng = random.Random(seed)
    chosen: list[str] = []
    for key in sorted(plan):
        fam, lab = key.split(":")
        ids = sorted(strata[(fam, lab)])
        if plan[key] == 0 and ids:
            raise DataError(f"stratum {key} would get no alert")
        chosen += rng.sample(ids, plan[key])
    chosen.sort()
    return {
        "alert_ids": chosen,
        "seed": seed,
        "genuine": genuine,
        "false_alarms": false_target,
        "per_stratum": dict(sorted(plan.items())),
        "available": {f"{fam}:{lab}": len(v) for (fam, lab), v in sorted(strata.items())},
    }


def write_sample(result: Mapping[str, Any], out: Path) -> str:
    text = "".join(json.dumps({"alert_id": a}) + "\n" for a in result["alert_ids"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text.encode("utf-8"))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    out.with_name(out.name + ".sha256").write_text(f"{digest}  {out.name}\n", encoding="utf-8")
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--genuine", type=int, required=True)
    ap.add_argument("--seed", type=int, help="default: sample_seed of analysis_config.json")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        cfg = load_config()
        result = draw_sample(
            load_manifest(args.manifest),
            genuine=args.genuine,
            seed=cfg["sample_seed"] if args.seed is None else args.seed,
            min_genuine=cfg["owasp_sample_min_genuine"],
        )
        digest = write_sample(result, args.out)
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b5_sample: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({k: v for k, v in result.items() if k != "alert_ids"} | {"sha256": digest, "alerts": len(result["alert_ids"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
