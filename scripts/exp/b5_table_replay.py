"""Table replay of the final recorded claims (plan v3.3 section 5.2, freeze item: analysis script).

For every enforced run the result file records two verdicts of the policy table: the one it
reached with the admissibility check (``diagnostic_with_admissibility``, the run's real
outcome) and the one it would reach if every claim the model made in its final assessment
counted (``diagnostic_without_admissibility``). This script reports, per condition and
family, the decided share, the dismissal rate of false alarms and the wrong-dismissal rate
of genuine alerts under both.

The replay is a diagnostic, not a measurement of a variant. It applies the table to the
final recorded claims of runs that were driven by the check: a run without the check could
have stopped earlier, asked for other code or ended differently. The paper must call it
"table replay of final recorded claims". It is specified here, before any test run.

Rules fixed before the data:
- Runs: enforced runs only (``route`` auto, ``decision_source`` policy or a policy run that
  ended without a verdict). Prompt-only decides with the model's own verdict, so it has no replay.
- Denominator: every enforced run of the cell whose result has both diagnostics. Runs without
  them (``ERROR`` runs, runs not decided by the policy path) are left out of both figures and
  counted in ``without_diagnostics``; both figures use the same runs.
- Decided = the verdict is not Needs More Data.
- Families come from the manifest; ``pooled`` is all three families together.
- Reported for every condition. The freeze check on decided share uses full context.

    python -m scripts.exp.b5_table_replay --results DIR --manifest manifest.jsonl --out replay.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.exp.b5_data import DataError, load_manifest

NMD = "Needs More Data"
DISMISS = "False Positive"
KEEP = "True Positive"


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 6) if whole else None


def replay(results: Path, manifest: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    files = sorted(results.glob("*_results.json"))
    if not files:
        raise DataError(f"no *_results.json in {results}")
    cells: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {
            "runs": 0,
            "without_diagnostics": 0,
            "actual": defaultdict(int),
            "replay": defaultdict(int),
        }
    )
    for file in files:
        try:
            rows = json.loads(file.read_text(encoding="utf-8"))["results"]
        except (OSError, ValueError, KeyError) as exc:
            raise DataError(f"{file.name}: unreadable ({exc})") from exc
        for row in rows:
            meta = row.get("result_metadata") or {}
            if meta.get("route") != "auto":
                continue
            alert = str(row.get("entry_id"))
            if alert not in manifest:
                raise DataError(f"{file.name}: alert {alert} is not in the manifest")
            family = str(manifest[alert]["family"])
            label = str(manifest[alert]["label"])
            decision = meta.get("policy_decision") or {}
            with_adm = decision.get("diagnostic_with_admissibility")
            without = decision.get("diagnostic_without_admissibility")
            for key in (str(meta.get("condition")), "all"):
                for fam in (family, "pooled"):
                    cell = cells[(key, fam)]
                    cell["runs"] += 1
                    if with_adm is None or without is None:
                        cell["without_diagnostics"] += 1
                        continue
                    for name, verdict in (("actual", with_adm), ("replay", without)):
                        bucket = cell[name]
                        bucket["n"] += 1
                        bucket["decided"] += verdict != NMD
                        if label == "false_alarm":
                            bucket["false_alarm_runs"] += 1
                            bucket["false_alarm_dismissed"] += verdict == DISMISS
                        else:
                            bucket["genuine_runs"] += 1
                            bucket["genuine_dismissed"] += verdict == DISMISS
    out: dict[str, Any] = {}
    for (condition, family), cell in sorted(cells.items()):
        entry: dict[str, Any] = {
            "enforced_runs": cell["runs"],
            "without_diagnostics": cell["without_diagnostics"],
        }
        for name in ("actual", "replay"):
            b = cell[name]
            entry[name] = {
                "runs": b["n"],
                "decided_share": _share(b["decided"], b["n"]),
                "false_alarm_dismissal": _share(b["false_alarm_dismissed"], b["false_alarm_runs"]),
                "genuine_wrongly_dismissed": _share(b["genuine_dismissed"], b["genuine_runs"]),
                "counts": dict(b),
            }
        out.setdefault(condition, {})[family] = entry
    return {
        "name": "table replay of final recorded claims",
        "note": "diagnostic, not a measurement of a variant: a run without the check could have ended differently",
        "cells": out,
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        report = replay(args.results, load_manifest(args.manifest))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as fh:  # a record: never replaced
            fh.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    except (DataError, OSError, ValueError, KeyError) as exc:
        print(f"b5_table_replay: {exc}", file=sys.stderr)
        return 1
    for condition, fams in report["cells"].items():
        pooled = fams["pooled"]
        print(
            f"{condition:20} decided actual {pooled['actual']['decided_share']} "
            f"replay {pooled['replay']['decided_share']} (runs {pooled['actual']['runs']}, "
            f"without diagnostics {pooled['without_diagnostics']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
