"""Loading result files and manifests for the analysis script (B5).

A run is one verification of one alert by one method in one condition and repeat.
Results come from ``<dataset>_<approach>[_<route>_<condition>_r<k>]_results.json``
files written by ``benchmarks/scripts/run_benchmark.py``. The label of an alert is
the one stored in the result file (``ground_truth_label``), cross-checked against
the manifest when one is given; no method ever reads it.

Encoding of a prediction: ``TP`` kept, ``FP`` dismissed, ``NMD`` unresolved (no
verdict), ``ERROR`` the run failed. Only ``FP`` is a dismissal.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PRED_DISMISS = "FP"
PRED_KEEP = "TP"
PRED_UNRESOLVED = "NMD"
PRED_FAILED = "ERROR"

METHOD_BY_ROUTE = {"auto": "enforced", "prompt-only": "prompt_only", "legacy": "no_requirements"}
METHODS = ("enforced", "prompt_only", "no_requirements", "single_call")
LABELS = {"genuine": "TP", "false_alarm": "FP"}


class DataError(ValueError):
    """The input is not acceptable for the analysis (it names the file and the reason)."""


@dataclass(frozen=True)
class Run:
    alert_id: str
    label: str  # TP (genuine) | FP (false alarm)
    method: str
    condition: str
    repeat: int
    predicted: str
    confidence_level: int = 1
    decision_source: str = ""
    end_reason: str = ""
    run_id: str = ""
    cost_usd: float = 0.0
    seconds: float = 0.0
    has_context_path: bool = False
    models_returned: tuple[str, ...] = ()
    record: Mapping[str, Any] | None = field(default=None, compare=False, hash=False)
    source_file: str = ""
    # Set when this run replaced a failed first attempt (harness retry): that run's ID.
    retry_of_run_id: str = ""

    @property
    def dismissed(self) -> bool:
        return self.predicted == PRED_DISMISS


# ``run_benchmark.py`` writes the effective name into the file: with --repeats/--condition
# the "approach" field is e.g. ``vulnhunterx-repo_auto_full_r1`` or ``single-shot-cwe_full_r1``.
_NAME_RE = re.compile(
    r"^(?P<base>vulnhunterx-repo|single-shot-cwe)"
    r"(?:_(?P<route>auto|prompt-only|legacy))?"
    r"(?:_(?P<condition>full|function-only|misleading-comment))?"
    r"(?:_r(?P<repeat>\d+))?$"
)


def parse_approach_name(approach: str) -> dict[str, str | None]:
    """``{base, route, condition, repeat}`` of an effective approach name (None when absent)."""
    m = _NAME_RE.match(approach)
    if not m:
        return {"base": approach, "route": None, "condition": None, "repeat": None}
    return m.groupdict()


def _agree(what: str, from_meta: object, from_name: object, where: str) -> str | None:
    if from_meta in (None, "") or from_name in (None, ""):
        value = from_meta if from_meta not in (None, "") else from_name
        return None if value in (None, "") else str(value)
    if str(from_meta) != str(from_name):
        raise DataError(f"{where}: {what} is {from_meta!r} in the result but {from_name!r} in the approach name")
    return str(from_meta)


def method_of(approach: str, meta: Mapping[str, Any], where: str = "") -> str:
    name = parse_approach_name(approach)
    base = name["base"]
    if base == "single-shot-cwe":
        return "single_call"
    if base == "vulnhunterx-repo":
        route = _agree("route", meta.get("route"), name["route"], where or approach)
        if route not in METHOD_BY_ROUTE:
            raise DataError(f"{where or approach}: vulnhunterx-repo result with unknown route {route!r}")
        return METHOD_BY_ROUTE[route]
    return str(base)


def condition_and_repeat(approach: str, meta: Mapping[str, Any], where: str) -> tuple[str, int]:
    """Condition and repeat of a run, from its metadata and its file's approach name.
    A repository-mode run with neither source is an error: a default would be a trap."""
    name = parse_approach_name(approach)
    cond = _agree("condition", meta.get("condition"), name["condition"], where)
    rep = _agree("repeat", meta.get("repeat"), name["repeat"], where)
    if name["base"] in ("vulnhunterx-repo", "single-shot-cwe") and (cond is None or rep is None):
        raise DataError(f"{where}: no condition or repeat in the result or in the approach name {approach!r}")
    return cond or "full", int(rep) if rep is not None else 1


def _confidence_level(meta: Mapping[str, Any]) -> int:
    record = meta.get("policy_decision") or {}
    level = record.get("confidence_level") if isinstance(record, Mapping) else None
    if isinstance(level, bool) or not isinstance(level, int) or not 1 <= level <= 5:
        return 1  # a missing or invalid level counts as the lowest
    return level


def load_runs(paths: Iterable[Path], *, allow_partial: bool = False) -> list[Run]:
    """Every run of every ``*_results.json`` file under the given files or directories."""
    files: list[Path] = []
    for p in paths:
        p = Path(p)
        files += sorted(p.glob("*_results.json")) if p.is_dir() else [p]
    runs: list[Run] = []
    seen: dict[tuple[str, str, str, int], str] = {}
    label_seen: dict[str, tuple[str, str]] = {}
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise DataError(f"{file.name}: not readable ({exc})") from exc
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise DataError(f"{file.name}: not a results file")
        if data.get("status") != "completed" and not allow_partial:
            raise DataError(f"{file.name}: status is {data.get('status')!r}, not 'completed'")
        approach = str(data.get("approach", ""))
        for item in data["results"]:
            meta = item.get("result_metadata") or {}
            label = item.get("ground_truth_label")
            alert = str(item["entry_id"])
            where = f"{file.name}: {alert}"
            if label not in ("TP", "FP"):
                raise DataError(f"{where}: label {label!r}")
            if label_seen.setdefault(alert, (label, file.name))[0] != label:
                raise DataError(f"{where}: label {label} here but {label_seen[alert][0]} in {label_seen[alert][1]}")
            method = method_of(approach, meta, where)
            condition, repeat = condition_and_repeat(approach, meta, where)
            key = (alert, method, condition, repeat)
            if key in seen:
                raise DataError(
                    f"{where}: appears twice for {method}/{condition}/r{repeat} "
                    f"(also in {seen[key]}); a retried run must replace the first one"
                )
            seen[key] = file.name
            predicted = str(item.get("predicted_label", ""))
            if predicted not in (PRED_KEEP, PRED_DISMISS, PRED_UNRESOLVED, PRED_FAILED):
                raise DataError(f"{where}: unknown prediction {predicted!r}")
            record = meta.get("policy_decision")
            runs.append(
                Run(
                    alert_id=alert,
                    label=label,
                    method=method,
                    condition=condition,
                    repeat=repeat,
                    predicted=predicted,
                    confidence_level=_confidence_level(meta),
                    decision_source=str(meta.get("decision_source", "")),
                    end_reason=str(meta.get("end_reason", "")),
                    run_id=str(meta.get("run_id", "")),
                    cost_usd=float(item.get("cost_usd") or 0.0),
                    seconds=float(item.get("elapsed_seconds") or 0.0),
                    has_context_path=bool(meta.get("context_path")),
                    models_returned=tuple(str(m) for m in meta.get("models_returned") or ()),
                    record=record if isinstance(record, Mapping) else None,
                    source_file=file.name,
                    retry_of_run_id=str(meta.get("retry_of_run_id") or ""),
                )
            )
    return runs


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    """``{alert_id: row}`` of a manifest JSONL. Labels other than genuine/false_alarm fail."""
    rows: dict[str, dict[str, Any]] = {}
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("label") not in LABELS:
            raise DataError(f"{Path(path).name}:{number}: label {row.get('label')!r}")
        alert = str(row["alert_id"])
        if alert in rows:
            raise DataError(f"{Path(path).name}:{number}: duplicate alert_id {alert}")
        rows[alert] = row
    return rows


def load_sample(path: Path) -> list[str]:
    """Alert ids of a sample list (one JSON object with ``alert_id`` per line, or a plain id)."""
    ids: list[str] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ids.append(str(json.loads(line)["alert_id"]) if line.startswith("{") else line)
    return ids


def check_labels(runs: Iterable[Run], manifest: Mapping[str, Mapping[str, Any]]) -> None:
    """The label stored in a result must be the manifest's label for that alert."""
    for run in runs:
        row = manifest.get(run.alert_id)
        if row is None:
            raise DataError(f"{run.source_file}: {run.alert_id} is not in the manifest")
        if LABELS[row["label"]] != run.label:
            raise DataError(
                f"{run.source_file}: {run.alert_id} has label {run.label} in the result but "
                f"{row['label']} in the manifest"
            )
