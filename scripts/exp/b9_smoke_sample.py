"""Smoke alert list (plan v3.3 section 6): 20 development alerts, every family and label.

The smoke day runs every method and condition on a few development alerts to measure
capacity. The list is drawn with a fixed seed, spread as evenly as the strata allow
over family x label, so each policy and each label is exercised. Development data
only: a test-track manifest is refused. The output is the ``--only-entries`` file
of ``run_benchmark.py`` (one alert id per line), with its SHA-256 next to it.

    python -m scripts.exp.b9_smoke_sample --manifest dev_manifest.jsonl --size 20 --seed N --out smoke_ids.txt
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_data import DataError, load_manifest

DEVELOPMENT_TRACK = "dev"


def even_split(sizes: Mapping[str, int], target: int) -> dict[str, int]:
    """``target`` dealt one at a time over the strata in name order; a full stratum is skipped."""
    if target > sum(sizes.values()):
        raise DataError(f"size {target} exceeds the {sum(sizes.values())} alerts available")
    take = {k: 0 for k in sizes}
    order = sorted(sizes)
    left = target
    while left:
        for k in order:
            if left and take[k] < sizes[k]:
                take[k] += 1
                left -= 1
    return take


def draw_smoke(
    manifest: Mapping[str, Mapping[str, Any]], *, size: int, seed: int
) -> dict[str, Any]:
    tracks = {str(row.get("track", "")) for row in manifest.values()}
    if tracks != {DEVELOPMENT_TRACK}:
        raise DataError(
            f"smoke uses development alerts only; the manifest has track(s) {sorted(tracks)}"
        )
    if size < 1:
        raise DataError("size must be at least 1")
    strata: dict[str, list[str]] = defaultdict(list)
    for alert, row in manifest.items():
        strata[f"{row['family']}:{row['label']}"].append(alert)
    plan = even_split({k: len(v) for k, v in strata.items()}, size)
    rng = random.Random(seed)
    chosen: list[str] = []
    for key in sorted(plan):
        chosen += rng.sample(sorted(strata[key]), plan[key])
    chosen.sort()
    return {
        "alert_ids": chosen,
        "seed": seed,
        "size": size,
        "per_stratum": dict(sorted(plan.items())),
        "available": {k: len(v) for k, v in sorted(strata.items())},
        "sources": dict(sorted(Counter(str(manifest[a].get("source")) for a in chosen).items())),
    }


def write_ids(alert_ids: Sequence[str], out: Path) -> str:
    text = "".join(f"{a}\n" for a in alert_ids)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text.encode("utf-8"))
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    out.with_name(out.name + ".sha256").write_text(f"{digest}  {out.name}\n", encoding="utf-8")
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", type=Path, required=True, help="development manifest")
    ap.add_argument("--size", type=int, default=20, help="alerts in the list (plan: 20)")
    ap.add_argument("--seed", type=int, required=True, help="fixed seed, recorded in the run log")
    ap.add_argument("--out", type=Path, required=True, help="--only-entries file to write")
    args = ap.parse_args(argv)
    try:
        result = draw_smoke(load_manifest(args.manifest), size=args.size, seed=args.seed)
        digest = write_ids(result["alert_ids"], args.out)
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b9_smoke_sample: {exc}", file=sys.stderr)
        return 1
    summary = {k: v for k, v in result.items() if k != "alert_ids"}
    print(json.dumps(summary | {"sha256": digest, "out": str(args.out)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
