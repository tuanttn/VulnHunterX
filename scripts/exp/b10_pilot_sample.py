"""Pilot alert list (plan v3.3 section 5.3, config.md P7): 150 development alerts.

The pilot runs the enforced and prompt-only variants on development alerts only. The
list is drawn from the labelled development manifest with a fixed seed, stratified by
family and label in proportion to the stratum sizes (largest-remainder split, the
same ``allocate`` as the OWASP sample), so every policy and both labels are exercised.
A manifest row that is not development data is refused. The output is the
``--only-entries`` file of ``run_benchmark.py`` (one alert ID per line) with its
SHA-256 next to it.

    python -m scripts.exp.b10_pilot_sample --manifest dev_manifest.jsonl --seed 20261128 --out pilot_ids.txt
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_data import DataError, load_manifest
from scripts.exp.b5_sample import allocate
from scripts.exp.b9_smoke_sample import DEVELOPMENT_TRACK, write_ids

PILOT_SIZE = 150


def draw_pilot(
    manifest: Mapping[str, Mapping[str, Any]], *, size: int, seed: int
) -> dict[str, Any]:
    """``size`` alerts, stratified by family x label in proportion to the strata."""
    tracks = {str(row.get("track", "")) for row in manifest.values()}
    if tracks != {DEVELOPMENT_TRACK}:
        raise DataError(
            f"the pilot uses development alerts only; the manifest has track(s) {sorted(tracks)}"
        )
    if size < 1:
        raise DataError("size must be at least 1")
    strata: dict[str, list[str]] = defaultdict(list)
    for alert, row in manifest.items():
        strata[f"{row['family']}:{row['label']}"].append(alert)
    plan = allocate({k: len(v) for k, v in strata.items()}, size)
    empty = sorted(k for k, n in plan.items() if n == 0 and strata[k])
    if empty:
        raise DataError(f"stratum {empty[0]} would get no alert; the sample is too small")
    rng = random.Random(seed)
    chosen: list[str] = []
    for key in sorted(plan):
        chosen += rng.sample(sorted(strata[key]), plan[key])
    chosen.sort()
    labels = Counter(str(manifest[a]["label"]) for a in chosen)
    return {
        "alert_ids": chosen,
        "seed": seed,
        "size": size,
        "genuine": labels["genuine"],
        "false_alarms": labels["false_alarm"],
        "per_stratum": dict(sorted(plan.items())),
        "available": {k: len(v) for k, v in sorted(strata.items())},
        "sources": dict(sorted(Counter(str(manifest[a].get("source")) for a in chosen).items())),
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", type=Path, required=True, help="development manifest")
    ap.add_argument("--size", type=int, default=PILOT_SIZE, help="alerts in the list (plan: 150)")
    ap.add_argument("--seed", type=int, required=True, help="fixed seed, recorded in the run log")
    ap.add_argument("--out", type=Path, required=True, help="--only-entries file to write")
    args = ap.parse_args(argv)
    try:
        result = draw_pilot(load_manifest(args.manifest), size=args.size, seed=args.seed)
        digest = write_ids(result["alert_ids"], args.out)
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b10_pilot_sample: {exc}", file=sys.stderr)
        return 1
    summary = {k: v for k, v in result.items() if k != "alert_ids"}
    print(json.dumps(summary | {"sha256": digest, "out": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
