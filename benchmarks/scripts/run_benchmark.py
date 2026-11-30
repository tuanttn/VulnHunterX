#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber

"""Main benchmark orchestrator.

Usage examples:
    # Smoke test (no LLM, instant):
    python benchmarks/scripts/run_benchmark.py \\
        --dataset secllmholmes --approach raw-sast --limit 10

    # Dry-run (mock LLM, no API cost):
    python benchmarks/scripts/run_benchmark.py \\
        --dataset secllmholmes --approach all --limit 20 --dry-run

    # Real run with gpt-4.1 (cost-effective frontier):
    python benchmarks/scripts/run_benchmark.py \\
        --dataset secllmholmes --approach all --model gpt-4.1 --limit 50

    # Full benchmark:
    python benchmarks/scripts/run_benchmark.py \\
        --dataset all --approach all --model gpt-5

    # Resumable run — target a named directory, resume after interruption:
    python benchmarks/scripts/run_benchmark.py \\
        --dataset all --approach all --model gpt-5 \\
        --run-dir benchmarks/results/my_run
    # ... Ctrl+C ...
    python benchmarks/scripts/run_benchmark.py \\
        --dataset all --approach all --model gpt-5 \\
        --run-dir benchmarks/results/my_run --resume

    # Iteration sweep (VulnHunterX at max_iterations=1,2,3):
    python benchmarks/scripts/run_benchmark.py \\
        --dataset secllmholmes --approach vulnhunterx \\
        --model gpt-4.1 --iteration-sweep
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
import warnings
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

# Allow running as script without installing the package
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "src"))
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# Load .env before argparse so LLM_MODEL / LLM_PROVIDER become default values
from dotenv import load_dotenv  # noqa: E402

load_dotenv(_REPO_ROOT / ".env")

# Load benchmark.yaml defaults (CLI flags override these)
_BENCHMARK_CFG: dict = {}
_BENCHMARK_YAML = _REPO_ROOT / "benchmarks" / "config" / "benchmark.yaml"
if _BENCHMARK_YAML.exists():
    try:
        import yaml  # type: ignore[import-untyped]
        _BENCHMARK_CFG = yaml.safe_load(_BENCHMARK_YAML.read_text()) or {}
    except Exception:
        pass  # yaml not installed or parse error — fall back to hard-coded defaults

_DEFAULT_MAX_ITERATIONS: int = (
    _BENCHMARK_CFG.get("verification", {}).get("max_iterations", 10)
)

from benchmarks.adapters.ground_truth import GroundTruthEntry, load_entries  # noqa: E402
from benchmarks.adapters.redaction import has_redaction_rules, redact_entries  # noqa: E402
from benchmarks.approaches.base import (  # noqa: E402
    PRED_ERROR,
    BenchmarkApproach,
    BenchmarkResult,
    filter_for_approach,
)
from benchmarks.metrics import deepseek_v4_cost  # noqa: E402
from benchmarks.metrics.evaluator import ApproachMetrics, evaluate  # noqa: E402
from benchmarks.scripts._progress import (  # noqa: E402
    ProgressDisplay,
    print_run_footer,
    print_run_header,
)
from vuln_hunter_x.core.constants import DEFAULT_VERTEX_NUM_RETRIES  # noqa: E402

logger = logging.getLogger(__name__)


def _setup_logging(run_dir: Path) -> None:
    """Configure logging: full INFO to file, WARNING+ to stderr.

    Keeps the terminal clean (progress bar / verbose lines only) while writing
    a complete audit trail — including per-finding entries and LiteLLM messages —
    to <run_dir>/benchmark.log.
    """
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)

    # File handler — full INFO+ log for debugging / post-analysis
    fh = logging.FileHandler(run_dir / "benchmark.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        datefmt="%H:%M:%S",
    ))
    root.addHandler(fh)

    # Stderr handler — WARNING+ only so the progress bar is never interrupted
    sh = logging.StreamHandler(sys.stderr)
    sh.setLevel(logging.WARNING)
    sh.setFormatter(logging.Formatter("%(levelname)-8s  %(message)s"))
    root.addHandler(sh)

    # Silence noisy third-party loggers (still captured in the log file)
    for lib in ("LiteLLM", "httpx", "httpcore", "openai", "anthropic"):
        logging.getLogger(lib).setLevel(logging.WARNING)

DATASETS_DIR = _REPO_ROOT / "benchmarks" / "datasets"
RESULTS_DIR = _REPO_ROOT / "benchmarks" / "results"


# ── Dataset loaders ──────────────────────────────────────────────────────────

def _load_fixture(
    fixture: Path,
    limit: int = 0,
    langs: list[str] | None = None,
    cwes: list[str] | None = None,
) -> list[GroundTruthEntry]:
    """Load fixture file with filters applied. Warns that fixture data is being used."""
    logger.warning(
        "Dataset not downloaded — using fixture file (%s). "
        "Download the full dataset for meaningful results.",
        fixture.name,
    )
    entries = load_entries(fixture)
    if langs:
        entries = [e for e in entries if e.lang in langs]
    if cwes:
        cwe_set = set(cwes)
        entries = [e for e in entries if e.cwe_id in cwe_set]
    if limit:
        entries = entries[:limit]
    return entries


def _parse_kv_options(items: list[str] | None) -> dict[str, str]:
    """Parse ``KEY=VALUE`` strings from ``action="append"`` argparse args.

    Returns a dict mapping key -> raw string value (further coercion happens
    inside the registry's ``option_schema``). A bare key with no ``=`` is
    treated as ``key=true`` so flag-shaped options stay convenient.
    """
    result: dict[str, str] = {}
    for raw in items or []:
        if "=" in raw:
            key, _, value = raw.partition("=")
        else:
            key, value = raw, "true"
        key = key.strip()
        if not key:
            continue
        result[key] = value.strip()
    return result


# Dataset on-disk directory mapping is read from benchmarks/datasets.yaml
# (the single source of truth shared with setup_datasets.py). If the
# manifest is missing or a dataset isn't listed, we fall back to using
# the registered name as the directory name.
_MANIFEST_PATH = _REPO_ROOT / "benchmarks" / "datasets.yaml"
_DATASET_DIRNAMES: dict[str, str] = {}
if _MANIFEST_PATH.is_file():
    try:
        import yaml as _yaml
        _raw = _yaml.safe_load(_MANIFEST_PATH.read_text(encoding="utf-8")) or {}
        _DATASET_DIRNAMES = {
            n: cfg["dirname"]
            for n, cfg in (_raw.get("datasets") or {}).items()
            if "dirname" in cfg
        }
    except Exception:  # noqa: BLE001
        logger.warning("Failed to load benchmark dataset manifest", exc_info=True)


def _resolve_dataset_path(name: str) -> Path:
    if name == "security-rules":
        # In-repo finding-shaped fixtures (Go/PHP/JS/Python). No download —
        # the adapter walks the project's own custom-rule vuln/clean pairs.
        return _REPO_ROOT / "tests" / "fixtures" / "security-rules"
    return DATASETS_DIR / _DATASET_DIRNAMES.get(name, name)


def _load_dataset(
    name: str,
    limit: int,
    options: dict[str, Any] | None = None,
    langs: list[str] | None = None,
    fallback_cwes: list[str] | None = None,
) -> list[GroundTruthEntry]:
    """Load entries for a given dataset name via the registry.

    Falls back to a fixture file under ``benchmarks/fixtures/`` if the
    dataset has not been downloaded. The ``options`` dict is validated
    against the adapter's ``option_schema`` by ``load_dataset()``; unknown
    keys produce a warning.
    """
    from benchmarks.adapters.registry import get_adapter, load_dataset

    options = dict(options or {})
    ds_path = _resolve_dataset_path(name)
    fixture = _REPO_ROOT / "benchmarks" / "fixtures" / f"{name}_sample.json"

    # An explicit manifest (e.g. cvefixes-diff) names its own data; never
    # substitute the synthetic fixture for it.
    built_manifest_dirs = (
        _REPO_ROOT / "benchmarks" / "manifests",
        _REPO_ROOT / "output" / "revpair",
    )
    has_built_manifest = name == "cvefixes-diff" and any(
        any(d.glob("cvefixes-*.jsonl")) for d in built_manifest_dirs
    )
    if ds_path.exists() or options.get("manifest") or has_built_manifest:
        return load_dataset(name, ds_path, limit=limit, options=options)

    if fixture.exists():
        return _load_fixture(fixture, limit=limit, langs=langs, cwes=fallback_cwes)

    # OWASP variants share a single bundled fixture
    if name.startswith("owasp-"):
        shared = _REPO_ROOT / "benchmarks" / "fixtures" / "owasp_benchmark_sample.json"
        if shared.exists():
            lang = name.split("-", 1)[1]
            entries = _load_fixture(shared, limit=0, langs=[lang], cwes=fallback_cwes)
            return entries[: limit or len(entries)]

    # Touch the adapter to surface a clean KeyError if the name is unknown
    # before reporting a missing-dataset error.
    get_adapter(name)
    raise FileNotFoundError(
        f"Dataset {name!r} not found at {ds_path}. "
        f"Run: python benchmarks/scripts/setup_datasets.py --dataset {name}"
    )


def _parse_cutoff(value: str | None, flag: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise SystemExit(f"{flag} must be YYYY-MM-DD, got {value!r}") from exc


def _entry_cve_date(entry: GroundTruthEntry) -> date | None:
    raw = entry.metadata.get("cve_published")
    if not raw:
        return None
    try:
        return date.fromisoformat(str(raw).strip()[:10])
    except ValueError:
        return None


def _apply_cutoff_filter(
    entries: list[GroundTruthEntry],
    after: date | None,
    before: date | None,
) -> list[GroundTruthEntry]:
    """Keep entries whose ``metadata["cve_published"]`` is after/before the dates.

    ``after`` keeps ``published > after``; ``before`` keeps ``published < before``
    (both strict). Entries lacking a parseable date are dropped (and counted in a
    log line) whenever either filter is set — they cannot be shown to be outside
    a model's training window.
    """
    if after is None and before is None:
        return entries
    kept: list[GroundTruthEntry] = []
    n_missing = 0
    for e in entries:
        d = _entry_cve_date(e)
        if d is None:
            n_missing += 1
            continue
        if after is not None and d <= after:
            continue
        if before is not None and d >= before:
            continue
        kept.append(e)
    logger.info(
        "cutoff filter (after=%s, before=%s): kept %d/%d; dropped %d without cve_published",
        after, before, len(kept), len(entries), n_missing,
    )
    return kept


def _maybe_anchor_dataset(
    name: str,
    entries: list[GroundTruthEntry],
    approach_names: list[str],
    anchor_mode: str,
    anchor_alignment: str,
    dry_run: bool,
) -> list[GroundTruthEntry]:
    """Give function-granularity datasets real scanner-derived anchors (#125).

    Runs OpenGrep over the dataset files and anchors each entry on an actual
    finding in its file, so line-anchored LLM approaches evaluate real
    scanner-shaped findings instead of silently dropping the whole dataset.
    Entries the scanner never flags are dropped — for EVERY approach, raw-sast
    included — so baseline-relative metrics (FP-reduction, TP-preservation)
    compare identical populations.

    Returns the (possibly reduced) entry list; returns ``entries`` unchanged
    whenever anchoring does not apply.
    """
    from benchmarks.adapters.scanner_anchor import anchor_entries, opengrep_binary
    from benchmarks.approaches.registry import get_approach

    if anchor_mode == "none":
        return entries

    def _line_anchored(approach_name: str) -> bool:
        try:
            return bool(getattr(get_approach(approach_name), "line_anchored", False))
        except KeyError:
            return False

    if not any(_line_anchored(a) for a in approach_names):
        return entries

    unanchored = [e for e in entries if not e.is_line_anchored]
    if not unanchored:
        return entries

    if anchor_mode == "auto":
        if dry_run:
            logger.info(
                "anchor: skipping scanner anchoring for %s on --dry-run "
                "(pass --anchor opengrep to force)", name,
            )
            return entries
        if len(unanchored) < len(entries):
            # Partially anchored dataset (e.g. realvuln): the adapter already
            # provides real anchors where they exist; don't reshape it.
            return entries

    ds_path = _resolve_dataset_path(name)
    if not ds_path.is_dir():
        # Fixture-backed load: entry file paths don't exist on disk.
        logger.warning(
            "anchor: dataset %s is fixture-backed (no files at %s); cannot "
            "derive scanner anchors — LLM approaches will skip it", name, ds_path,
        )
        return entries

    if opengrep_binary() is None:
        msg = (
            f"anchor: opengrep not found — cannot anchor {name}; line-anchored "
            "LLM approaches will evaluate 0 entries (set OPENGREP_PATH or "
            "install opengrep)"
        )
        if anchor_mode == "opengrep":
            raise SystemExit(msg)
        logger.warning("%s", msg)
        return entries

    anchored, stats = anchor_entries(entries, ds_path, alignment=anchor_alignment)
    logger.warning(
        "anchor: %s — %s. The benchmark population for ALL approaches is now "
        "the scanner-flagged subset (%d entries).",
        name, stats.summary(), len(anchored),
    )
    if not anchored:
        logger.error(
            "anchor: %s — the scanner flagged nothing; no LLM benchmark is "
            "possible on this dataset with the vendored offline rules. "
            "Consider --anchor-alignment any, or the product pipeline with "
            "CodeQL (`vuln-hunter-x scan --profile extended`).",
            name,
        )
    return anchored


# ── Approach factory ─────────────────────────────────────────────────────────

def _build_approach(
    name: str,
    model: str,
    provider: str,
    dry_run: bool,
    options: dict[str, Any] | None = None,
) -> BenchmarkApproach:
    """Construct an approach instance via the registry.

    Per-approach knobs (``max_iterations``, ``force_decision``,
    ``use_slicing``) live in ``options`` and are validated against the
    approach's ``option_schema``. Unknown options for the chosen approach
    produce a warning, not a crash — see ``build_approach`` in the
    approach registry.
    """
    from benchmarks.approaches.registry import LLMConfig, build_approach

    return build_approach(
        name,
        llm=LLMConfig(provider=provider, model=model, dry_run=dry_run),
        options=options or {},
    )


# ── Checkpoint helpers ────────────────────────────────────────────────────────

def _checkpoint_path(run_dir: Path, dataset: str, approach: str) -> Path:
    return run_dir / f"{dataset}_{approach}_results.json"


def _atomic_write_json(path: Path, data: object) -> None:
    """Write JSON atomically: write to .tmp then replace, preventing corruption."""
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)  # atomic on POSIX; best-effort on Windows


def _save_checkpoint(
    run_dir: Path,
    dataset: str,
    approach: str,
    results: list[BenchmarkResult],
    metrics: ApproachMetrics,
    *,
    status: str = "completed",
    raw_sast_tp: int | None = None,
    raw_sast_fp: int | None = None,
    total_expected: int | None = None,
) -> None:
    path = _checkpoint_path(run_dir, dataset, approach)
    processed_ids = [r.entry.id for r in results]
    payload: dict = {
        "approach": approach,
        "dataset": dataset,
        # ── Resume metadata (new) ──────────────────────────────────────────
        "status": status,
        "processed_entry_ids": processed_ids,
        # The true number of entries this pair expects to process. For an
        # in_progress save this MUST be the full target (done + remaining),
        # not len(results) — otherwise generate_report's "stuck" detector
        # (entries_done >= entries_expected) treats every partial run as
        # finished. Completed saves fall back to len(results) == total.
        "total_entries_expected": (
            total_expected if total_expected is not None else len(results)
        ),
        "updated_at": datetime.now(tz=UTC).isoformat(),
        # ── Existing fields (backward-compatible) ─────────────────────────
        "metrics": metrics.summary_dict(
            raw_sast_tp=raw_sast_tp, raw_sast_fp=raw_sast_fp,
        ),
        "results": [r.to_dict() for r in results],
    }
    _atomic_write_json(path, payload)
    if status == "completed":
        logger.info("Checkpoint saved (%s): %s", status, path.name)
    else:
        logger.debug("Checkpoint saved (%s): %s  [%d entries]", status, path.name, len(results))


def _checkpoint_wall_seconds(run_dir: Path, dataset: str, approach: str) -> float:
    """Wall time stored in a pair's checkpoint (0 when absent or unreadable)."""
    try:
        data = json.loads(_checkpoint_path(run_dir, dataset, approach).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0.0
    wall = (data.get("metrics") or {}).get("wall_seconds") if isinstance(data, dict) else None
    return float(wall) if isinstance(wall, int | float) else 0.0


def _load_checkpoint(
    run_dir: Path, dataset: str, approach: str
) -> tuple[str, set[str], list[BenchmarkResult]] | None:
    """Load an existing checkpoint and return (status, processed_ids, results).

    Returns None if no checkpoint exists.
    Deduplicates results by entry_id (last occurrence wins, tolerating interrupted writes).
    Old checkpoints without a ``status`` field are treated as ``completed``.
    """
    path = _checkpoint_path(run_dir, dataset, approach)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Could not read checkpoint %s: %s — starting fresh", path.name, exc)
        return None

    status = data.get("status", "completed")  # backward compat: no status → completed
    raw_results: list[dict] = data.get("results", [])

    # Deduplicate by entry_id — last occurrence wins
    seen: dict[str, dict] = {}
    for r in raw_results:
        eid = r.get("entry_id", "")
        if eid:
            seen[eid] = r

    prior_results = [BenchmarkResult.from_dict(r) for r in seen.values()]
    processed_ids = {r.entry.id for r in prior_results}
    return status, processed_ids, prior_results


# ── Per-finding log ───────────────────────────────────────────────────────────

def _log_finding(findings_log: Path, entry: GroundTruthEntry, result: BenchmarkResult) -> None:
    """Append one structured JSON line per evaluated entry to findings.jsonl."""
    record = {
        "id": entry.id,
        "cwe_id": entry.cwe_id,
        "gt_label": entry.label,
        "predicted": result.predicted_label,
        "confidence": result.confidence,
        "tokens_used": result.tokens_used,
        "cost_usd": result.cost_usd,
        "elapsed_s": round(result.elapsed_seconds, 2),
    }
    meta = result.result_metadata or {}
    for key in ("run_id", "repeat", "condition", "route", "decision_source", "end_reason"):
        if key in meta:
            record[key] = meta[key]
    with open(findings_log, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


# ── Run config helpers ────────────────────────────────────────────────────────

def _save_run_config(run_dir: Path, config: dict) -> None:
    path = run_dir / "run_config.json"
    if not path.exists():
        # Only write on first creation; never overwrite so resume can detect drift
        config["started_at"] = datetime.now(tz=UTC).isoformat()
        _atomic_write_json(path, config)


INVOCATIONS_LOG = "invocations.jsonl"
_INVOCATION_KEYS = (
    "model", "provider", "approaches", "approach_options", "condition", "repeats",
    "first_repeat", "jobs", "llm_concurrency", "retry_failed_once", "vertex_num_retries", "max_iterations",
    "resume", "only_entries",
)


def _append_invocation(
    run_dir: Path, config: dict, *, resume: bool = False, only_entries: str | None = None
) -> None:
    """One line per harness invocation of this directory.

    ``run_config.json`` is written by the first invocation only, so a later one with
    other parallelism or retry settings would be described wrongly; this log keeps
    every invocation's own settings (read by the smoke capacity report)."""
    record = {k: config.get(k) for k in _INVOCATION_KEYS if k in config}
    record["resume"] = bool(resume)
    record["only_entries"] = only_entries
    record["started_at"] = datetime.now(tz=UTC).isoformat()
    with open(run_dir / INVOCATIONS_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")


def _check_run_config_drift(run_dir: Path, current: dict) -> None:
    """Warn if key args differ from the stored run config."""
    path = run_dir / "run_config.json"
    if not path.exists():
        return
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return
    drift = [
        k
        for k in (
            "model", "provider", "nmd_handling", "anchor", "anchor_alignment",
            "jobs", "llm_concurrency", "retry_failed_once", "vertex_num_retries",
        )
        # `k in stored` keeps resumes of pre-anchor-era runs warning-free.
        if k in stored and stored.get(k) != current.get(k)
    ]
    if drift:
        logger.warning(
            "Resume: stored run config differs on %s. "
            "Stored: %s. Current: %s. Proceeding with current args.",
            drift,
            {k: stored.get(k) for k in drift},
            {k: current.get(k) for k in drift},
        )


# ── Pre-flight guards ─────────────────────────────────────────────────────────

def _validate_entries(name: str, entries: list[GroundTruthEntry]) -> None:
    """Refuse to start a (potentially expensive) LLM run when the dataset's
    adapter is producing degenerate output. Two checks:

    * ≥50% of entries with no rule_id  → everything falls to default questions
    * ≥30% of entries with a stringified-list cwe_id (`CWE-[...]`)

    Skipped on samples smaller than 20 entries — the ratios aren't
    statistically meaningful on tiny smoke runs, and datasets with naturally
    sparse CWE labels (DiverseVul has ~30% unlabelled rows) would otherwise
    trip the guard by chance on a `--limit 5`.

    Bypass entirely with ``--ignore-quality-check`` when intentionally running
    a dataset whose adapter hasn't been improved yet.
    """
    if not entries or len(entries) < 20:
        return
    no_rule = sum(1 for e in entries if not e.rule_id)
    bad_cwe = sum(1 for e in entries if "[" in (e.cwe_id or ""))
    total = len(entries)
    if no_rule / total > 0.50:
        raise ValueError(
            f"{name}: {no_rule}/{total} entries have empty rule_id "
            f"({no_rule / total * 100:.0f}%). This forces 100% of LLM "
            "verifications to the default-question fallback and severely "
            "degrades recall. Fix the adapter (see "
            "benchmarks/adapters/diversevul_adapter.py for the cpp/ rule "
            "synthesis pattern) or rerun with --ignore-quality-check."
        )
    if bad_cwe / total > 0.30:
        raise ValueError(
            f"{name}: {bad_cwe}/{total} entries have malformed cwe_id "
            f"(stringified list like 'CWE-[...]'). The adapter is "
            "str()-converting a list field instead of unwrapping it. "
            "Fix the adapter or rerun with --ignore-quality-check."
        )


def _llm_preflight(provider: str, model: str, call_log: Path | None = None) -> None:
    """Burn one ~4-token completion to fail fast on auth / quota / network
    issues. Cheaper than discovering them after 800+ failed entries.

    Uses ``LLMClient`` so the call goes through the same provider-prefix
    routing that real verifications use (e.g. an OpenAI-compatible endpoint
    set via ``OPENAI_API_BASE`` requires the ``openai/`` model prefix that
    LLMClient adds automatically).
    """
    from vuln_hunter_x.core.config import _load_ollama_api_keys
    from vuln_hunter_x.llm.call_log import shared_call_log
    from vuln_hunter_x.llm.client import LLMClient

    try:
        client = LLMClient(
            provider=provider,
            model=model,
            # The probe must not send what the experiment forbids (a fixed seed or
            # temperature): it is a real model call and shows up in the call log.
            temperature=None,
            seed=None,
            max_tokens=4,
            ollama_api_keys=_load_ollama_api_keys(),
            # The preflight is a real model call: record its returned model ID too.
            call_logger=shared_call_log(call_log) if call_log else None,
            call_context={"phase": "preflight"},
        )
        kwargs = client._build_completion_kwargs(
            [{"role": "user", "content": "ok"}],
        )
        # Route through _completion so a saturated first key rotates rather
        # than aborting the whole run before the first entry.
        client._completion(kwargs)
    except Exception as exc:  # noqa: BLE001 - surface any provider error
        raise SystemExit(
            f"LLM pre-flight failed for {provider}/{model}: {exc}\n"
            "Fix credentials / quota / network before retrying. Skip the "
            "check with --skip-preflight if the failure is a benign one-off."
        )


# ── Main runner ───────────────────────────────────────────────────────────────

_CONDITION_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def _attach_run_labels(
    result: BenchmarkResult, labels: dict[str, Any] | None
) -> BenchmarkResult:
    """Record the repeat/condition labels and a run ID on a result.

    Values the approach already wrote win (e.g. its own ``run_id``). Results of
    a run without labels (no ``--repeats``/``--condition``) are left unchanged.
    """
    if not labels:
        return result
    meta = dict(result.result_metadata or {})
    for key, value in labels.items():
        meta.setdefault(key, value)
    meta.setdefault("run_id", uuid.uuid4().hex)
    result.result_metadata = meta
    return result


def _model_client_info() -> dict[str, Any]:
    """Model client version and settings that apply to every call of the run."""
    import litellm

    from vuln_hunter_x.llm.call_log import litellm_version

    return {
        "client": "litellm",
        "client_version": litellm_version(),
        "drop_params": bool(getattr(litellm, "drop_params", False)),
        "litellm_cache_enabled": getattr(litellm, "cache", None) is not None,
    }


def _seed_option_problems(
    approaches: list[str], options: dict[str, str]
) -> tuple[list[str], list[str]]:
    """Check the ``seed`` option of every approach that declares one.

    Returns ``(missing, fixed)``: approaches whose seed is unset or ``default``
    (the client would send its built-in seed 42), and approaches given a fixed
    number. Experiment runs must say ``seed=none`` (v3.3: no reliance on seed).
    """
    from benchmarks.approaches.registry import get_approach

    missing: list[str] = []
    fixed: list[str] = []
    for name in approaches:
        try:
            schema = get_approach(name).option_schema
        except KeyError:
            continue
        if "seed" not in schema:
            continue
        value = str(options.get("seed", "default")).strip().lower()
        if value in ("", "default"):
            missing.append(name)
        elif value != "none":
            fixed.append(name)
    return missing, fixed


_EXPERIMENT_MAX_ITERATIONS = "5"
EXPERIMENT_CONDITIONS = ("full", "function-only", "misleading-comment")
# Condition -> the context scope an approach must run with.
_CONDITION_SCOPE = {"full": "full", "function-only": "function", "misleading-comment": "full"}
MANIFEST_DATASET = "alert-manifest"


def _manifest_condition_problems(manifest: str, condition: str) -> list[str]:
    """Rows of a manifest carry ``condition`` only in the misleading-comment copy.

    The condition of the run must agree with the manifest it reads: the comment
    copy is run under ``misleading-comment`` and nothing else, and no other
    condition may read it."""
    path = Path(manifest)
    if not path.is_file():
        return [f"manifest not found for the condition check: {path}"]
    total = tagged = 0
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            row = json.loads(raw)
            total += 1
            tagged += 1 if row.get("condition") == "misleading-comment" else 0
    if condition == "misleading-comment" and tagged != total:
        return [
            f"--condition misleading-comment needs a comment-copy manifest: only {tagged} of "
            f"{total} rows of {path.name} carry condition=misleading-comment"
        ]
    if condition != "misleading-comment" and tagged:
        return [
            f"{path.name} is a misleading-comment manifest ({tagged} rows) but the condition "
            f"is {condition!r}"
        ]
    return []


def _experiment_config_problems(
    approaches: list[str],
    options: dict[str, str],
    *,
    model_explicit: bool,
    provider_explicit: bool,
    force_decision_flag: bool,
    nmd_handling: str,
    condition: str = "full",
    manifest: str | None = None,
) -> tuple[list[str], list[str]]:
    """Check an experiment run (``--repeats``/``--condition``, real model) against
    the fixed configuration of plan v3.3 / ``config.md``.

    Every item below has a harness default that is wrong for the experiment, so
    leaving the option out would silently change the run. Returns
    ``(errors, warnings)``: an error stops the run, a warning is logged.
    """
    from benchmarks.adapters.registry import _to_bool
    from benchmarks.approaches.registry import get_approach

    errors: list[str] = []
    warnings_: list[str] = []
    if condition not in EXPERIMENT_CONDITIONS:
        errors.append(
            f"--condition {condition!r} is not one of {', '.join(EXPERIMENT_CONDITIONS)}"
        )
    elif manifest:
        try:
            errors += _manifest_condition_problems(manifest, condition)
        except (OSError, ValueError) as exc:
            errors.append(f"manifest could not be read for the condition check: {exc}")
    if not model_explicit:
        errors.append(
            "no model chosen: pass --model (or set LLM_MODEL); the harness would use its "
            "built-in gpt-4.1, and the model ID is a decision of the study (plan §9 #1)"
        )
    if not provider_explicit:
        errors.append("no provider chosen: pass --provider (or set LLM_PROVIDER)")
    if nmd_handling != "exclude":
        errors.append(
            f"--nmd-handling {nmd_handling} counts Needs-More-Data as False Positive; "
            "an unresolved run must never be scored as a dismissal (use exclude)"
        )

    missing_seed, fixed_seed = _seed_option_problems(approaches, options)
    if missing_seed:
        errors.append(
            "seed is not set for " + ", ".join(missing_seed) + ": the client would send "
            "its built-in seed 42; pass --approach-option seed=none"
        )
    warnings_ += [
        f"approach {name} runs with a fixed seed; v3.3 does not rely on a seed"
        for name in fixed_seed
    ]

    wants_force_flag = False
    for name in approaches:
        try:
            schema = get_approach(name).option_schema
        except KeyError:
            continue
        if "max_iterations" in schema:
            value = options.get("max_iterations")
            if value is None:
                errors.append(
                    f"{name}: max_iterations is not set; the harness would use its "
                    f"default of 10 (pass --approach-option max_iterations="
                    f"{_EXPERIMENT_MAX_ITERATIONS})"
                )
            elif value.strip() != _EXPERIMENT_MAX_ITERATIONS:
                errors.append(
                    f"{name}: max_iterations={value}, the plan fixes "
                    f"{_EXPERIMENT_MAX_ITERATIONS} for every variant"
                )
        if "force_decision" in schema:
            wants_force_flag = True
            value = options.get("force_decision")
            try:
                forced = True if value is None else _to_bool(value)
            except ValueError:
                forced = True
            if forced:
                errors.append(
                    f"{name}: forced choice is on (option force_decision "
                    f"{'missing' if value is None else value}); a run without a verdict must "
                    "stay unresolved (pass --approach-option force_decision=false)"
                )
        if "temperature" in schema:
            # The value is a decision of the study (plan §9 #4, config.md §1.6), so
            # the harness only insists that the run states one: ``none`` (send
            # nothing, the service decides) or a number. ``default`` / absent would
            # silently send the client's built-in 0.0.
            raw_temperature = options.get("temperature", "default").strip().lower()
            if raw_temperature in ("", "default"):
                errors.append(
                    f"{name}: temperature is not set; the client would send its built-in "
                    "0.0. State the study's choice with --approach-option temperature=none "
                    "(not sent) or temperature=<number>"
                )
            elif raw_temperature != "none":
                try:
                    float(raw_temperature)
                except ValueError:
                    errors.append(
                        f"{name}: temperature={raw_temperature!r} is neither 'none' nor a number"
                    )
        route = options.get("route", schema["route"].default if "route" in schema else "")
        for flag in ("citation_quote_check", "policy_rules_prompt"):
            if flag in schema and route != "legacy":
                try:
                    on = _to_bool(options.get(flag, "false"))
                except ValueError:
                    on = False
                if not on:
                    errors.append(
                        f"{name}: {flag} is off; the enforced and prompt-only variants run "
                        f"with it on (pass --approach-option {flag}=true)"
                    )
        if "context_scope" in schema and condition in _CONDITION_SCOPE:
            wanted = _CONDITION_SCOPE[condition]
            actual = options.get("context_scope", "full").strip().lower()
            if actual != wanted:
                errors.append(
                    f"{name}: condition {condition!r} needs context_scope={wanted} "
                    f"(got {actual})"
                )
        if "require_context" in schema:
            try:
                needed = _to_bool(options.get("require_context", "true"))
            except ValueError:
                needed = True
            if not needed:
                errors.append(
                    f"{name}: require_context=false allows the snippet fallback; missing "
                    "context must be an error"
                )
    if wants_force_flag and force_decision_flag:
        errors.append("pass --no-force-decision as well (the run record keeps the flag)")
    return errors, warnings_


def _repeat_suffix(route: str | None, condition: str, repeat: int) -> str:
    """Name part of one repeat: ``_<route>_<condition>_r<k>`` (route if the approach has one)."""
    parts = [route] if route else []
    parts += [condition, f"r{repeat}"]
    return "_" + "_".join(parts)


FIRST_ATTEMPTS_LOG = "failed_first_attempts.jsonl"


def _archived_first_attempts(run_dir: Path) -> set[tuple[str, str, str]]:
    """``(approach, entry_id, run_id)`` already in the first-attempt archive."""
    path = run_dir / FIRST_ATTEMPTS_LOG
    seen: set[tuple[str, str, str]] = set()
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            seen.add((str(row.get("approach")), str(row.get("entry_id")), str(row.get("run_id"))))
    return seen


def _retry_failed_once(
    results: list[BenchmarkResult],
    evaluate_entry: Callable[[GroundTruthEntry], BenchmarkResult],
    run_dir: Path,
    dataset_name: str,
    approach_name: str,
    findings_log: Path,
    save_progress: Callable[[list[BenchmarkResult]], None],
    entry_by_id: dict[str, GroundTruthEntry],
) -> int:
    """Run every not-yet-retried ``ERROR`` row of ``results`` once more, in place.

    A row is retried when it failed and carries no ``attempt`` mark, so rows loaded by
    ``--resume`` are covered and an interrupted retry pass resumes where it stopped:
    each replacement is checkpointed at once through ``save_progress``. The first
    attempt goes to ``failed_first_attempts.jsonl`` once per run ID (labels and end
    reason, not the error text, which can name local files or echo request data).
    Retries run one at a time after the first pass, so a burst of throttling has had
    time to pass. Returns the number of rows retried.
    """
    failed = [
        i
        for i, r in enumerate(results)
        if r.predicted_label == PRED_ERROR and "attempt" not in (r.result_metadata or {})
    ]
    if not failed:
        return 0
    logger.info(
        "Retrying %d failed run(s) of %s × %s once", len(failed), dataset_name, approach_name
    )
    archived = _archived_first_attempts(run_dir)
    first_log = run_dir / FIRST_ATTEMPTS_LOG
    for i in failed:
        first = results[i]
        # The dataset's own entry: a row loaded by --resume carries only a stub
        # (no snippet, no repository metadata), which no approach can verify.
        entry = entry_by_id.get(first.entry.id)
        if entry is None:
            logger.warning(
                "[%s] failed run not retried: the entry is no longer in the dataset",
                first.entry.id,
            )
            continue
        first_meta = first.result_metadata or {}
        key = (approach_name, entry.id, str(first_meta.get("run_id")))
        if key not in archived:
            record = {
                "dataset": dataset_name,
                "approach": approach_name,
                "entry_id": entry.id,
                "predicted": first.predicted_label,
                "elapsed_s": round(first.elapsed_seconds, 2),
                **{
                    k: first_meta[k]
                    for k in ("run_id", "repeat", "condition", "route", "end_reason")
                    if k in first_meta
                },
            }
            with open(first_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
            archived.add(key)
        retry = evaluate_entry(entry)
        meta = dict(retry.result_metadata or {})
        meta["attempt"] = 2
        meta["retry_of_run_id"] = first_meta.get("run_id")
        meta["first_attempt_end_reason"] = first_meta.get("end_reason")
        retry.result_metadata = meta
        results[i] = retry
        _log_finding(findings_log, entry, retry)
        save_progress(results)
        logger.info(
            "[%s] retry → %s (first attempt: %s)",
            entry.id, retry.predicted_label, first_meta.get("end_reason", "?"),
        )
    return len(failed)


def run_one(
    dataset_name: str,
    approach_name: str,
    entries: list[GroundTruthEntry],
    approach: BenchmarkApproach,
    run_dir: Path,
    nmd_handling: str,
    resume: bool,
    checkpoint_every: int = 1,
    verbose: bool = False,
    quiet: bool = False,
    jobs: int = 1,
    llm_concurrency: int = 0,
    only_entries: set[str] | None = None,
    model: str | None = None,
    retry_failed: bool = False,
) -> tuple[ApproachMetrics, list[BenchmarkResult]] | None:
    """Evaluate one (dataset, approach) pair with incremental checkpointing.

    Returns (metrics, all_results) or None when the pair was skipped.

    With ``retry_failed`` (plan v3.3: "each failed run retried once"), every run of
    this session that ended ``ERROR`` is run once more after the first pass, in a new
    session, and its row is replaced. The first attempt is kept in
    ``failed_first_attempts.jsonl`` so every failure stays reportable. The rule is the
    same for every method; an unresolved run (``NMD``) is a result and is not retried.

    When ``only_entries`` is set, restrict execution to those entry IDs and
    drop any prior checkpoint rows for them so they are re-run from scratch
    (used by `failed_entries.txt` re-runs).
    """
    # Line-anchored approaches must not see function-granularity (line-unanchored)
    # entries: a fabricated anchor makes the line-aware verifier reject real bugs (#125).
    entries, _n_unanchored = filter_for_approach(entries, approach)
    if _n_unanchored:
        logger.warning(
            "Excluded %d line-unanchored entr%s from line-anchored approach %s on %s "
            "(function-granularity dataset; not a real scanner anchor) (#125)",
            _n_unanchored, "y" if _n_unanchored == 1 else "ies",
            approach_name, dataset_name,
        )
    if not entries and _load_checkpoint(run_dir, dataset_name, approach_name) is None:
        # A pair with nothing to evaluate must fail loudly, not save an empty
        # "completed" checkpoint that renders as a perfect score (e.g.
        # FP-Reduction 100.0% over 0 entries — see
        # benchmarks/results/secllmholmes_anchored/REPORT.md §3).
        logger.error(
            "SKIP %s × %s: 0 evaluable entries (%d excluded as line-unanchored). "
            "No checkpoint written. Anchor the dataset with real scanner "
            "findings (--anchor opengrep) or run it with raw-sast only.",
            dataset_name, approach_name, _n_unanchored,
        )
        return None

    # Full dataset entries by ID, before resume trims ``entries`` to the rest: a
    # failed row from an earlier session is retried on its real entry.
    dataset_entries = {e.id: e for e in entries}
    prior_results: list[BenchmarkResult] = []
    processed_ids: set[str] = set()

    checkpoint_data = _load_checkpoint(run_dir, dataset_name, approach_name)
    if checkpoint_data is not None:
        ck_status, processed_ids, prior_results = checkpoint_data
        if only_entries:
            # Re-run only the listed IDs: drop their stale rows so they
            # get re-executed even if the checkpoint marked the pair as
            # completed (typical case: ERROR rows from a transport blip).
            prior_results = [r for r in prior_results if r.entry.id not in only_entries]
            processed_ids = {r.entry.id for r in prior_results}
        if resume:
            if ck_status == "completed" and not only_entries:
                logger.info("SKIP (completed): %s × %s", dataset_name, approach_name)
                return None
            # in_progress: resume from where we left off
            remaining = [e for e in entries if e.id not in processed_ids]
            logger.info(
                "Resuming %s × %s — %d/%d entries already done, %d remaining",
                approach_name, dataset_name, len(prior_results), len(entries), len(remaining),
            )
            # Handle dataset drift (entries removed/changed since checkpoint)
            orphaned = processed_ids - {e.id for e in entries}
            if orphaned:
                logger.warning(
                    "%d checkpoint entry IDs not found in current dataset; "
                    "those results are kept but won't be re-evaluated.",
                    len(orphaned),
                )
            entries = remaining
        elif not only_entries:
            # Plain overwrite (no --resume, no --only-entries): discard the
            # whole prior checkpoint. With --only-entries set we instead keep
            # the rows trimmed above so non-listed results survive the re-run.
            logger.info(
                "Overwriting existing checkpoint for %s × %s (--resume not set)",
                approach_name, dataset_name,
            )
            prior_results = []
            processed_ids = set()

    if only_entries:
        before = len(entries)
        entries = [e for e in entries if e.id in only_entries]
        missing = only_entries - {e.id for e in entries} - processed_ids
        if missing:
            logger.warning(
                "--only-entries listed %d ID(s) not present in dataset %s: %s",
                len(missing), dataset_name, ", ".join(sorted(missing)[:5]),
            )
        logger.info(
            "--only-entries: %s × %s — running %d of %d dataset entries",
            approach_name, dataset_name, len(entries), before,
        )
        if not entries:
            logger.info("Nothing to do for %s × %s after --only-entries filter", dataset_name, approach_name)
            return None

    logger.info(
        "Running %s × %s on %d entries …",
        approach_name, dataset_name, len(entries),
    )

    # Full target for this pair (already-done rows + the rows we will run this
    # session). Used both for the progress total and for the in_progress
    # checkpoint's total_entries_expected.
    pair_total = len(prior_results) + len(entries)

    progress = ProgressDisplay(
        dataset=dataset_name,
        approach=approach_name,
        total=pair_total,
        verbose=verbose,
        quiet=quiet,
    )
    progress.start(resumed_count=len(prior_results))

    # Wall-clock anchor for this (dataset, approach) pair. Distinct from the
    # sum-of-per-entry `total_elapsed` so parallel runs report honest
    # wall-time in summaries. Rows kept from an earlier session bring that
    # session's wall time with them (moved anchor), so a resumed pair reports
    # the time of all its rows, not only of this session's.
    carry_wall = bool(prior_results) and resume and not only_entries
    if prior_results and only_entries:
        logger.warning(
            "%s × %s: --only-entries re-run keeps earlier rows; the pair's wall time covers "
            "this session only (use a fresh --run-dir for capacity measurements)",
            dataset_name, approach_name,
        )
    pair_wall_start = time.monotonic() - (
        _checkpoint_wall_seconds(run_dir, dataset_name, approach_name) if carry_wall else 0.0
    )
    findings_log = run_dir / "findings.jsonl"
    # Pre-allocate slots so completion order doesn't reshuffle output order.
    slots: list[BenchmarkResult | None] = [None] * len(entries)
    state_lock = threading.Lock()
    done_count = 0

    # Concurrency gate for LLM-using approaches. ThreadPoolExecutor still runs
    # at --jobs parallelism (cheap work like raw-sast fans out freely), but the
    # actual model call is funnelled through a bounded semaphore so a low-RPM
    # proxy doesn't see 30 simultaneous requests and 429 everyone.
    llm_gate: threading.BoundedSemaphore | None = None
    if llm_concurrency and llm_concurrency > 0 and approach_name != "raw-sast":
        effective = min(llm_concurrency, max(jobs, 1))
        llm_gate = threading.BoundedSemaphore(effective)

    def _evaluate(entry: GroundTruthEntry) -> BenchmarkResult:
        # A crash in approach.evaluate (a programming/interface error, not an
        # LLM-API error — those are already converted to an Error verdict
        # inside the engine) must not abort the entire pair and discard every
        # result computed so far. Convert it to an ERROR row, log it loudly so
        # it stays visible in benchmark.log, and let the run continue.
        try:
            if llm_gate is None:
                result = approach.evaluate(entry)
            else:
                with llm_gate:
                    result = approach.evaluate(entry)
        except Exception as exc:  # noqa: BLE001 — isolate one bad entry
            logger.exception(
                "approach %s crashed on entry %s — recording ERROR",
                approach_name, entry.id,
            )
            result = BenchmarkResult(
                entry=entry,
                predicted_label=PRED_ERROR,
                confidence="",
                reasoning=f"approach.evaluate raised {type(exc).__name__}: {exc}",
                elapsed_seconds=0.0,
            )
        return _attach_run_labels(result, getattr(approach, "run_labels", None))

    def _completed_results() -> list[BenchmarkResult]:
        return [r for r in slots if r is not None]

    if jobs <= 1 or len(entries) <= 1:
        try:
            for i, entry in enumerate(entries, 1):
                result = _evaluate(entry)
                slots[i - 1] = result
                progress.update(result)
                _log_finding(findings_log, entry, result)
                logger.info(
                    "[%s] %s → %s (%s) | %d tok  $%.4f  %.1fs",
                    entry.id, entry.cwe_id, result.predicted_label,
                    result.confidence or "?", result.tokens_used,
                    result.cost_usd, result.elapsed_seconds,
                )
                if quiet and (i % 10 == 0 or i == len(entries)):
                    logger.info(
                        "  %d/%d done",
                        len(prior_results) + i,
                        len(prior_results) + len(entries),
                    )
                if i % checkpoint_every == 0 or i == len(entries):
                    all_so_far = prior_results + _completed_results()
                    partial_metrics = evaluate(
                        all_so_far, approach_name, dataset_name, nmd_handling
                    )
                    partial_metrics.wall_seconds = time.monotonic() - pair_wall_start
                    _save_checkpoint(
                        run_dir, dataset_name, approach_name,
                        all_so_far, partial_metrics, status="in_progress",
                        total_expected=pair_total,
                    )
        except KeyboardInterrupt:
            completed = _completed_results()
            if completed:
                all_so_far = prior_results + completed
                partial_metrics = evaluate(
                    all_so_far, approach_name, dataset_name, nmd_handling
                )
                partial_metrics.wall_seconds = time.monotonic() - pair_wall_start
                _save_checkpoint(
                    run_dir, dataset_name, approach_name,
                    all_so_far, partial_metrics, status="in_progress",
                    total_expected=pair_total,
                )
                logger.info(
                    "Interrupted. Progress saved (%d/%d entries).",
                    len(all_so_far), len(prior_results) + len(entries),
                )
            raise
    else:
        pool = ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="vhx-bench")
        try:
            futures = {
                pool.submit(_evaluate, entry): idx
                for idx, entry in enumerate(entries)
            }
            try:
                for future in as_completed(futures):
                    idx = futures[future]
                    entry = entries[idx]
                    result = future.result()
                    with state_lock:
                        slots[idx] = result
                        done_count += 1
                        local_done = done_count
                        progress.update(result)
                        _log_finding(findings_log, entry, result)
                    logger.info(
                        "[%s] %s → %s (%s) | %d tok  $%.4f  %.1fs",
                        entry.id, entry.cwe_id, result.predicted_label,
                        result.confidence or "?", result.tokens_used,
                        result.cost_usd, result.elapsed_seconds,
                    )
                    if quiet and (local_done % 10 == 0 or local_done == len(entries)):
                        logger.info(
                            "  %d/%d done",
                            len(prior_results) + local_done,
                            len(prior_results) + len(entries),
                        )
                    if local_done % checkpoint_every == 0 or local_done == len(entries):
                        with state_lock:
                            all_so_far = prior_results + _completed_results()
                        partial_metrics = evaluate(
                            all_so_far, approach_name, dataset_name, nmd_handling
                        )
                        partial_metrics.wall_seconds = time.monotonic() - pair_wall_start
                        _save_checkpoint(
                            run_dir, dataset_name, approach_name,
                            all_so_far, partial_metrics, status="in_progress",
                            total_expected=pair_total,
                        )
            except KeyboardInterrupt:
                pool.shutdown(cancel_futures=True, wait=True)
                with state_lock:
                    completed = _completed_results()
                if completed:
                    all_so_far = prior_results + completed
                    partial_metrics = evaluate(
                        all_so_far, approach_name, dataset_name, nmd_handling
                    )
                    partial_metrics.wall_seconds = time.monotonic() - pair_wall_start
                    _save_checkpoint(
                        run_dir, dataset_name, approach_name,
                        all_so_far, partial_metrics, status="in_progress",
                        total_expected=pair_total,
                    )
                    logger.info(
                        "Interrupted. Progress saved (%d/%d entries).",
                        len(all_so_far), len(prior_results) + len(entries),
                    )
                raise
        finally:
            pool.shutdown(wait=True)

    all_results = prior_results + _completed_results()
    if retry_failed and approach_name != "raw-sast":

        def _save_retry_progress(rows: list[BenchmarkResult]) -> None:
            partial = evaluate(rows, approach_name, dataset_name, nmd_handling)
            partial.wall_seconds = time.monotonic() - pair_wall_start
            _save_checkpoint(
                run_dir, dataset_name, approach_name, rows, partial,
                status="in_progress", total_expected=pair_total,
            )

        _retry_failed_once(
            all_results, _evaluate, run_dir, dataset_name, approach_name, findings_log,
            _save_retry_progress, dataset_entries,
        )
    # Back-fill cost for DeepSeek V4 models LiteLLM can't price yet (benchmark-only
    # hard-coded prices; no-op for other models / rows LiteLLM already priced).
    deepseek_v4_cost.backfill(model or "", all_results)
    metrics = evaluate(all_results, approach_name, dataset_name, nmd_handling)
    metrics.wall_seconds = time.monotonic() - pair_wall_start
    progress.finish(metrics)
    return metrics, all_results


def main() -> int:
    parser = argparse.ArgumentParser(
        description="VulnHunterX Benchmark Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    # ``--dataset`` and ``--approach`` accept any name registered with the
    # respective registry, plus ``all`` and family tags (e.g. ``owasp``).
    # No closed ``choices`` list — keeping the parser open lets a newly-
    # added adapter or approach work without editing this file.
    from benchmarks.adapters.registry import all_adapter_names
    from benchmarks.approaches.registry import all_approach_names

    _adapter_names = all_adapter_names()
    _approach_names = all_approach_names()
    parser.add_argument(
        "--dataset",
        default="secllmholmes",
        metavar="DATASET",
        help=(
            f"Dataset name: one of {_adapter_names!r}, a family tag, or "
            f"'all'. (Adapters auto-discovered from the registry.)"
        ),
    )
    parser.add_argument(
        "--approach",
        nargs="+",
        default=["all"],
        metavar="APPROACH",
        help=(
            f"One or more of: {' '.join(_approach_names)} all. "
            "'ablation' expands to vulnhunterx + ablation-generic + ablation-zero "
            "(the guided-question ablation; specific arm = vulnhunterx, not re-run)."
        ),
    )
    # Defaults are resolved after parsing so an experiment run can tell a chosen
    # model from the built-in fallback (see _experiment_config_problems).
    parser.add_argument("--model", default=None, help="Model ID (default: $LLM_MODEL or gpt-4.1)")
    parser.add_argument(
        "--provider", default=None, help="Provider (default: $LLM_PROVIDER or openai)"
    )
    parser.add_argument("--limit", type=int, default=0, help="Cap entries per dataset (0=all)")
    parser.add_argument(
        "--lang",
        nargs="+",
        choices=["c", "cpp", "python", "javascript", "php", "java", "go"],
        default=None,
        metavar="LANG",
        help=(
            "Filter fixture entries by language(s). "
            "E.g. --lang c cpp python. Default: all languages."
        ),
    )
    parser.add_argument(
        "--cwe",
        nargs="+",
        default=None,
        metavar="CWE",
        help=(
            "DiverseVul only: filter by CWE ID(s). "
            "E.g. --cwe CWE-787 CWE-416. Default: all CWEs."
        ),
    )
    parser.add_argument(
        "--include-unknown-cwe",
        action="store_true",
        help=(
            "DiverseVul only: keep records whose CVE has no CWE mapping. "
            "By default these are dropped because they pollute per-CWE "
            "stratification and force generic-fallback guided questions."
        ),
    )
    parser.add_argument(
        "--diversevul-negative-fraction",
        type=float,
        default=None,
        metavar="FRAC",
        help=(
            "DiverseVul only: rebalance returned entries to include this "
            "fraction of target=0 (non-vulnerable) records. e.g. 0.5 for a "
            "50/50 positive/negative mix. Required to make FP-Reduction a "
            "meaningful metric — by default raw-sast hits 100%% precision "
            "by construction because the dataset is filtered to positives."
        ),
    )
    parser.add_argument(
        "--juliet-per-cwe",
        type=int,
        default=20,
        metavar="N",
        help=(
            "Juliet only: max entries per CWE, balanced TP/FP (N//2 each). "
            "Default 20 → 160 total across 8 CWEs (~$5.50). "
            "Use 10 for a quick run (80 entries, ~$2.70). "
            "Use 0 for all entries across all 15 target CWEs (local model recommended)."
        ),
    )
    parser.add_argument("--max-iterations", type=int, default=_DEFAULT_MAX_ITERATIONS,
                        help=f"Max iterations for multi-turn approaches (default: {_DEFAULT_MAX_ITERATIONS}, from benchmarks/config/benchmark.yaml). "
                             "Deprecated; prefer --approach-option max_iterations=N.")
    parser.add_argument(
        "--dataset-option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help=(
            "Set a dataset-adapter option (repeatable). The key is "
            "validated against the chosen dataset's option_schema; "
            "unknown keys warn. Examples: "
            "--dataset-option negative_fraction=0.5 (diversevul), "
            "--dataset-option per_cwe_limit=20 (juliet), "
            "--dataset-option include_unknown_cwe=true (diversevul)."
        ),
    )
    parser.add_argument(
        "--approach-option",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help=(
            "Set an approach option (repeatable). Validated against the "
            "chosen approach's option_schema. Examples: "
            "--approach-option max_iterations=4 (vulnhunterx/ablation), "
            "--approach-option force_decision=false (vulnhunterx), "
            "--approach-option use_slicing=true (vulnhunterx)."
        ),
    )
    parser.add_argument(
        "--anchor",
        choices=["auto", "opengrep", "none"],
        default="auto",
        help=(
            "Derive real sink-line anchors for function-granularity datasets "
            "(SecLLMHolmes, Juliet, …) by running OpenGrep over the dataset "
            "files, so line-anchored LLM approaches can evaluate them (#125). "
            "'auto' (default): anchor when an LLM approach is requested, the "
            "dataset is fully line-unanchored, and opengrep is installed — "
            "skipped on --dry-run. 'opengrep': always anchor; error if the "
            "binary is missing. 'none': never anchor (LLM approaches then "
            "skip line-unanchored datasets entirely, with an error). "
            "Anchoring restricts ALL approaches (raw-sast included) to the "
            "scanner-flagged subset so baseline-relative metrics compare "
            "identical populations."
        ),
    )
    parser.add_argument(
        "--anchor-alignment",
        choices=["strict", "any"],
        default="strict",
        help=(
            "With --anchor: 'strict' (default) anchors an entry only on a "
            "finding whose rule carries the entry's CWE tag — a mismatched "
            "finding (e.g. a generic dangerous-function hit in a "
            "path-traversal scenario) would score correct verdicts as "
            "failures. 'any' also anchors on unaligned findings and records "
            "metadata.rule_aligned=false for slicing in reports."
        ),
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help=(
            "Disable label-leak redaction (FLAW/FIX comments, bad()/good() names, CWE-"
            "numbered file names, p_/n_ prefixes) for datasets that have redaction rules "
            "(juliet, secllmholmes). Redaction is ON by default and runs after anchoring."
        ),
    )
    parser.add_argument(
        "--cutoff-after",
        default=None,
        metavar="YYYY-MM-DD",
        help="Keep only entries with metadata.cve_published after this date "
             "(entries lacking the field are dropped, with a logged count).",
    )
    parser.add_argument(
        "--cutoff-before",
        default=None,
        metavar="YYYY-MM-DD",
        help="Keep only entries with metadata.cve_published before this date.",
    )
    parser.add_argument(
        "--nmd-handling",
        choices=["exclude", "fp"],
        default="exclude",
        help="How to count Needs-More-Data verdicts in metrics",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Mock LLM responses for testing without API costs",
    )
    parser.add_argument(
        "--ignore-quality-check",
        action="store_true",
        help=(
            "Bypass the adapter quality gate (>50%% empty rule_id or "
            ">30%% malformed cwe_id). Use when intentionally running an "
            "adapter with known gaps."
        ),
    )
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help=(
            "Skip the one-shot LLM connectivity check before each "
            "(provider, model) pair. Useful for offline tests."
        ),
    )
    parser.add_argument(
        "--no-retry-failed",
        action="store_true",
        help=(
            "Experiment runs (--repeats/--condition) retry every failed (ERROR) run "
            "once after the first pass (plan v3.3); this turns that off."
        ),
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "Resume an interrupted run. Skips completed pairs; "
            "continues in-progress pairs from their last checkpoint."
        ),
    )
    parser.add_argument(
        "--only-entries",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Re-run only the entry IDs listed in PATH (one ID per line, "
            "blank lines and `#` comments ignored). Existing checkpoint rows "
            "for those IDs are dropped and re-executed; other rows are kept. "
            "Typically used with the `failed_entries.txt` emitted alongside "
            "REPORT.md to retry LLM API failures."
        ),
    )
    parser.add_argument(
        "--run-dir",
        type=Path,
        default=None,
        help=(
            "Explicit output directory for this run. "
            "Use the same path with --resume to continue an interrupted run. "
            "Defaults to benchmarks/results/<timestamp>."
        ),
    )
    parser.add_argument(
        "--run-id",
        default=None,
        help="Timestamp alias for --run-dir (e.g. 20260305_113225). "
             "Resolves to benchmarks/results/<run-id>.",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Run every (dataset, approach) pair N times as separate runs. Each "
            "repeat gets its own checkpoint "
            "<dataset>_<approach>[_<route>]_<condition>_r<k>_results.json and a "
            "fresh approach (no state shared between repeats). Default: one run "
            "with the historic file name."
        ),
    )
    parser.add_argument(
        "--first-repeat",
        type=int,
        default=1,
        metavar="K",
        help=(
            "Number of the first repeat of --repeats (default 1): run repeats K .. "
            "K+N-1, named _r<K> .. _r<K+N-1>. With --repeats 1 it runs a single "
            "named repeat, so the runs of two variants can alternate in time "
            "(enforced r1, prompt-only r1, enforced r2, ...) instead of one "
            "variant running all its repeats before the other starts."
        ),
    )
    parser.add_argument(
        "--condition",
        default=None,
        metavar="LABEL",
        help=(
            "Condition label recorded in results and file names (lower case, "
            "digits and '-', e.g. full). Turns on the repeat naming; defaults to "
            "'full' when --repeats is given."
        ),
    )
    parser.add_argument(
        "--checkpoint-every",
        type=int,
        default=1,
        metavar="N",
        help="Save incremental checkpoint every N entries (default: 1).",
    )
    parser.add_argument(
        "-j", "--jobs",
        type=int,
        default=4,
        metavar="N",
        help="Concurrent benchmark entries to evaluate (default: 4; set 1 to disable).",
    )
    parser.add_argument(
        "--llm-concurrency",
        type=int,
        default=4,
        metavar="N",
        help=(
            "Cap concurrent in-flight LLM calls (default: 4). Independent of "
            "--jobs: threads still spawn at --jobs parallelism, but the model "
            "call is gated by a semaphore so rate-limited proxies don't see "
            "all N requests at once. Set 0 to disable the cap. Has no effect "
            "on the raw-sast approach."
        ),
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print a detailed line per entry during the run.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress display; only emit log lines.",
    )
    parser.add_argument(
        "--force-decision",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Force a TP/FP decision when LLM returns Needs More Data (default: enabled)",
    )
    parser.add_argument(
        "--sliced-context",
        action="store_true",
        help="Use variable-aware code slicing for VulnHunterX approach",
    )
    parser.add_argument(
        "--iteration-sweep",
        action="store_true",
        help="Run vulnhunterx at max_iterations=1,2,3 to show multi-turn contribution",
    )
    args = parser.parse_args()

    model_explicit = args.model is not None or "LLM_MODEL" in os.environ
    provider_explicit = args.provider is not None or "LLM_PROVIDER" in os.environ
    args.model = args.model or os.environ.get("LLM_MODEL", "gpt-4.1")
    args.provider = args.provider or os.environ.get("LLM_PROVIDER", "openai")

    if args.repeats is not None and args.repeats < 1:
        parser.error("--repeats must be >= 1")
    if args.condition is not None and not _CONDITION_RE.match(args.condition):
        parser.error("--condition must match [a-z0-9][a-z0-9-]*")
    repeat_naming = args.repeats is not None or args.condition is not None
    if repeat_naming and args.iteration_sweep:
        parser.error("--repeats/--condition cannot be combined with --iteration-sweep")
    repeats = args.repeats or 1
    first_repeat = args.first_repeat
    if first_repeat < 1:
        parser.error("--first-repeat must be at least 1")
    if first_repeat != 1 and not repeat_naming:
        parser.error("--first-repeat needs --repeats or --condition (repeat names)")
    condition = args.condition or "full"

    # Determine datasets and approaches via the registries.
    # ``all`` expands to every registered adapter. A family tag (e.g.
    # ``owasp``) expands to every adapter whose ``family`` attribute
    # matches — discovered from the registry, not hard-coded. A specific
    # adapter name is used as-is.
    from benchmarks.adapters.registry import (
        adapters_in_family,
        all_adapter_names,
    )
    from benchmarks.approaches.registry import all_approach_names

    if args.dataset == "all":
        datasets = all_adapter_names()
    else:
        family_expansion = adapters_in_family(args.dataset)
        datasets = family_expansion if family_expansion else [args.dataset]
    approaches = (
        all_approach_names()
        if "all" in args.approach
        else list(dict.fromkeys(args.approach))
    )

    # "ablation" is a meta-name for the guided-question ablation study: it holds
    # the pipeline constant (identical to vulnhunterx) and varies only the
    # guided questions. The "specific" arm IS vulnhunterx, so it is reused
    # rather than re-run — expand to that trio (dedup preserves order and
    # prevents a duplicate vulnhunterx pass if vulnhunterx was also requested).
    if "ablation" in approaches:
        expanded: list[str] = []
        for a in approaches:
            if a == "ablation":
                expanded += ["vulnhunterx", "ablation-generic", "ablation-zero"]
            else:
                expanded.append(a)
        approaches = list(dict.fromkeys(expanded))

    if args.iteration_sweep:
        approaches = ["vulnhunterx"]

    # Experiment runs (--repeats/--condition) with a real model must not rely on a
    # harness default that differs from the fixed configuration: model, provider,
    # seed, iteration limit, forced choice, context requirement, NMD scoring.
    manifest_run = MANIFEST_DATASET in datasets
    # One predicate for everything that makes a run an experiment run: the
    # configuration gate, the failed-run retry and what run_config records.
    experiment_run = repeat_naming or manifest_run
    retry_failed = experiment_run and not args.no_retry_failed and not args.dry_run
    if experiment_run and not args.dry_run:
        errors, config_warnings = _experiment_config_problems(
            approaches,
            _parse_kv_options(args.approach_option),
            model_explicit=model_explicit,
            provider_explicit=provider_explicit,
            force_decision_flag=args.force_decision,
            nmd_handling=args.nmd_handling,
            condition=condition,
            manifest=_parse_kv_options(args.dataset_option).get("manifest")
            if manifest_run
            else None,
        )
        if errors:
            parser.error(
                "experiment run is not fully configured:\n  - " + "\n  - ".join(errors)
                + "\n(or use --dry-run)"
            )
        for message in config_warnings:
            logger.warning(message)

    # Resolve run directory (Phase 1)
    if args.run_dir is not None:
        run_dir = args.run_dir.expanduser().resolve()
    elif args.run_id is not None:
        run_dir = RESULTS_DIR / args.run_id
    elif args.resume:
        # --resume without an explicit dir: pick the latest existing run that
        # has at least one checkpoint. Without this, we'd create a fresh
        # timestamped dir, find no checkpoints, and silently start over.
        candidates = sorted(
            (d for d in RESULTS_DIR.glob("*") if d.is_dir() and any(d.glob("*_results.json"))),
            key=lambda d: d.stat().st_mtime,
        )
        if not candidates:
            print(
                f"error: --resume given but no resumable run found under {RESULTS_DIR}. "
                "Pass --run-dir or --run-id to point at a specific run.",
                file=sys.stderr,
            )
            return 2
        run_dir = candidates[-1]
        print(f"--resume: continuing latest run {run_dir.name}", file=sys.stderr)
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        run_dir = RESULTS_DIR / ts
    run_dir.mkdir(parents=True, exist_ok=True)
    if args.resume and not any(run_dir.glob("*_results.json")):
        print(
            f"error: --resume given but {run_dir} has no checkpoints to resume from.",
            file=sys.stderr,
        )
        return 2

    # --only-entries: load the ID list once. Resolve relative paths against
    # run_dir so the typical workflow (re-run failed_entries.txt sitting next
    # to the checkpoint) works without an absolute path.
    only_entries_set: set[str] | None = None
    if args.only_entries is not None:
        only_path = args.only_entries
        if not only_path.is_absolute() and not only_path.exists():
            candidate = run_dir / only_path
            if candidate.exists():
                only_path = candidate
        if not only_path.exists():
            print(f"error: --only-entries file not found: {only_path}", file=sys.stderr)
            return 2
        only_entries_set = {
            line.strip()
            for line in only_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        if not only_entries_set:
            print(f"error: --only-entries file is empty: {only_path}", file=sys.stderr)
            return 2
        print(
            f"--only-entries: restricting to {len(only_entries_set)} entry ID(s) from {only_path}",
            file=sys.stderr,
        )
    _setup_logging(run_dir)
    logger.info("Run directory: %s", run_dir)

    # Persist run config; warn on config drift when resuming (Phase 1)
    current_config = {
        "model": args.model,
        "provider": args.provider,
        "nmd_handling": args.nmd_handling,
        "limit": args.limit,
        "max_iterations": args.max_iterations,
        "datasets": datasets,
        "approaches": approaches,
        "dry_run": args.dry_run,
        "anchor": args.anchor,
        "anchor_alignment": args.anchor_alignment,
        "redact": not args.no_redact,
        "cutoff_after": args.cutoff_after,
        "cutoff_before": args.cutoff_before,
        "approach_options": _parse_kv_options(args.approach_option),
        "force_decision": args.force_decision,
        # Parallelism of the run: a measured throughput (smoke day, plan v3.3
        # section 6) only means something next to the sessions that produced it.
        "jobs": args.jobs,
        "llm_concurrency": args.llm_concurrency,
    }
    current_config["retry_failed_once"] = retry_failed
    if args.provider == "vertex":
        current_config["vertex_num_retries"] = os.environ.get(
            "VERTEXAI_NUM_RETRIES", str(DEFAULT_VERTEX_NUM_RETRIES)
        )
    if repeat_naming:
        current_config["repeats"] = repeats
        current_config["first_repeat"] = first_repeat
        current_config["condition"] = condition
    current_config["model_client"] = _model_client_info()
    if current_config["model_client"]["litellm_cache_enabled"] and not args.dry_run:
        # v3.3: no cache between repeats. A litellm cache would answer a repeat
        # from an earlier run, so refuse to start rather than log it.
        print(
            "error: litellm.cache is enabled; repeats must be separate model calls.",
            file=sys.stderr,
        )
        return 2
    _save_run_config(run_dir, current_config)
    _append_invocation(
        run_dir,
        current_config,
        resume=args.resume,
        only_entries=str(args.only_entries) if args.only_entries else None,
    )
    if args.resume:
        _check_run_config_drift(run_dir, current_config)

    # Count already-completed pairs for header display
    completed_before = sum(
        1 for ds in datasets for ap in approaches
        if _load_checkpoint(run_dir, ds, ap) is not None
        and (_load_checkpoint(run_dir, ds, ap) or (None,))[0] == "completed"
    )
    total_pairs = len(datasets) * len(approaches)

    print_run_header(
        run_dir, args.model, args.provider, datasets, approaches,
        resuming=args.resume,
        completed_pairs=completed_before,
        total_pairs=total_pairs,
        quiet=args.quiet,
    )

    all_metrics: list[ApproachMetrics] = []
    wall_start = time.monotonic()

    # One-shot LLM pre-flight before the run starts. Skip when dry-running or
    # when only raw-sast (no LLM) was requested.
    if (
        not args.dry_run
        and not args.skip_preflight
        and any(a != "raw-sast" for a in approaches)
    ):
        _llm_preflight(args.provider, args.model, run_dir / "llm_calls_preflight.jsonl")

    # Statistical-noise guard: rebalancing diversevul to a fixed positive/
    # negative fraction with a small --limit produces per-CWE F1 numbers
    # that swing by ~25pp per misclassification. The 2026-05-15 16:45 run
    # used --limit 40 and over half its CWEs ended up with n<5 — drawing
    # conclusions from that is meaningless. Warn loudly so the user picks
    # a real sample size.
    if (
        args.diversevul_negative_fraction is not None
        and "diversevul" in datasets
        and 0 < args.limit < 100
    ):
        logger.warning(
            "--diversevul-negative-fraction is set but --limit=%d is small. "
            "Per-CWE F1 will be noise at this sample size (e.g. 4 ground-"
            "truth TPs in CWE-264 → ±25pp swing per misclassification). "
            "Recommend --limit 200 or higher for stable numbers.",
            args.limit,
        )

    # Merge --dataset-option / --approach-option KEY=VALUE entries (free-
    # form) with deprecated per-dataset / per-approach flags. The
    # deprecated flags still work for one release but emit a warning and
    # only apply to the target they were originally scoped to.
    user_dataset_options = _parse_kv_options(args.dataset_option)
    user_approach_options = _parse_kv_options(args.approach_option)

    def _options_for_dataset(name: str) -> dict[str, Any]:
        opts: dict[str, Any] = dict(user_dataset_options)
        if name == "diversevul":
            if args.include_unknown_cwe and "include_unknown_cwe" not in opts:
                warnings.warn(
                    "--include-unknown-cwe is deprecated; use "
                    "--dataset-option include_unknown_cwe=true",
                    DeprecationWarning, stacklevel=2,
                )
                opts["include_unknown_cwe"] = True
            if (args.diversevul_negative_fraction is not None
                    and "negative_fraction" not in opts):
                warnings.warn(
                    "--diversevul-negative-fraction is deprecated; use "
                    "--dataset-option negative_fraction=<float>",
                    DeprecationWarning, stacklevel=2,
                )
                opts["negative_fraction"] = args.diversevul_negative_fraction
            if args.cwe and "cwes" not in opts:
                opts["cwes"] = list(args.cwe)
        elif name == "juliet":
            if "per_cwe_limit" not in opts and args.juliet_per_cwe != 20:
                warnings.warn(
                    "--juliet-per-cwe is deprecated; use "
                    "--dataset-option per_cwe_limit=N",
                    DeprecationWarning, stacklevel=2,
                )
                opts["per_cwe_limit"] = args.juliet_per_cwe
            opts.setdefault("per_cwe_limit", args.juliet_per_cwe)
            opts.setdefault("benchmark_cwes_only", args.juliet_per_cwe > 0)
        return opts

    cutoff_after = _parse_cutoff(args.cutoff_after, "--cutoff-after")
    cutoff_before = _parse_cutoff(args.cutoff_before, "--cutoff-before")

    try:
        for dataset_name in datasets:
            logger.info("Loading dataset: %s (limit=%d)", dataset_name, args.limit)
            try:
                entries = _load_dataset(
                    dataset_name,
                    args.limit,
                    options=_options_for_dataset(dataset_name),
                    langs=args.lang,
                    fallback_cwes=args.cwe,
                )
            except FileNotFoundError as exc:
                logger.error("%s", exc)
                continue
            logger.info("  %d entries loaded", len(entries))

            if cutoff_after or cutoff_before:
                entries = _apply_cutoff_filter(entries, cutoff_after, cutoff_before)
                if not entries:
                    logger.error("Skipping dataset %s: no entries after cutoff filter.",
                                 dataset_name)
                    continue

            # Tier 2A: refuse to start a real (LLM) run on a degenerate dataset.
            # Allow dry-run through unconditionally and let --ignore-quality-check
            # override deliberately.
            if not args.dry_run and not args.ignore_quality_check:
                try:
                    _validate_entries(dataset_name, entries)
                except ValueError as exc:
                    logger.error("Adapter quality check failed: %s", exc)
                    continue

            # Real scanner-derived anchors for function-granularity datasets
            # (#125) — without this, line-anchored LLM approaches would drop
            # every entry and the "LLM benchmark" would make zero LLM calls.
            entries = _maybe_anchor_dataset(
                dataset_name,
                entries,
                approaches,
                args.anchor,
                args.anchor_alignment,
                args.dry_run,
            )
            if not entries:
                logger.error(
                    "Skipping dataset %s: no entries left after anchoring.",
                    dataset_name,
                )
                continue

            # Label-leak redaction AFTER anchoring: anchoring locates files on disk via
            # the original file_path, and blanking keeps line counts so sink_line holds.
            if not args.no_redact and has_redaction_rules(dataset_name):
                entries = redact_entries(entries, dataset_name)
                logger.info("  redacted %d entries (label-leak hints neutralised)", len(entries))

            iteration_values = [1, 2, 3] if args.iteration_sweep else [args.max_iterations]

            # Collect all approach results for this dataset so we can compute
            # fp_reduction_rate and tp_preservation_rate relative to raw-sast.
            dataset_runs: list[tuple[str, ApproachMetrics, list[BenchmarkResult]]] = []

            run_plan = [
                (approach_name, max_iters, repeat)
                for approach_name in approaches
                for max_iters in iteration_values
                for repeat in range(first_repeat, first_repeat + repeats)
            ]
            for approach_name, max_iters, repeat in run_plan:
                effective_name = (
                    f"{approach_name}_iter{max_iters}"
                    if args.iteration_sweep
                    else approach_name
                )
                approach_options = dict(user_approach_options)
                # Deprecation shims: the historic CLI flags still set
                # these options unless the user passed them explicitly
                # via --approach-option. We only propagate options the
                # chosen approach actually declares — otherwise raw-sast
                # (which has an empty option_schema) would spam warnings
                # for every default flag value.
                from benchmarks.approaches.registry import get_approach
                schema = get_approach(approach_name).option_schema
                if "max_iterations" in schema:
                    approach_options.setdefault("max_iterations", max_iters)
                if (
                    "force_decision" in schema
                    and "force_decision" not in approach_options
                ):
                    approach_options["force_decision"] = args.force_decision
                if (
                    "use_slicing" in schema
                    and args.sliced_context
                    and "use_slicing" not in approach_options
                ):
                    approach_options["use_slicing"] = True
                if repeat_naming:
                    route = approach_options.get("route") if "route" in schema else None
                    if "route" in schema and route is None:
                        route = schema["route"].default
                    effective_name += _repeat_suffix(route, condition, repeat)
                # One JSONL record per model call, next to the checkpoint
                # (B6). Off for dry runs, which make no call.
                if (
                    "call_log" in schema
                    and "call_log" not in approach_options
                    and not args.dry_run
                ):
                    approach_options["call_log"] = str(
                        run_dir / f"llm_calls_{dataset_name}_{effective_name}.jsonl"
                    )
                approach = _build_approach(
                    approach_name,
                    args.model,
                    args.provider,
                    args.dry_run,
                    options=approach_options,
                )
                if repeat_naming:
                    approach.run_labels = {
                        "repeat": repeat,
                        "condition": condition,
                        "repeat_of": repeats,
                        "batch_id": uuid.uuid4().hex,
                    }
                approach.name = effective_name

                result = run_one(
                    dataset_name,
                    effective_name,
                    entries,
                    approach,
                    run_dir,
                    args.nmd_handling,
                    args.resume,
                    checkpoint_every=args.checkpoint_every,
                    verbose=args.verbose,
                    quiet=args.quiet,
                    jobs=args.jobs,
                    llm_concurrency=args.llm_concurrency,
                    only_entries=only_entries_set,
                    model=args.model,
                    retry_failed=retry_failed,
                )
                if result is not None:
                    metrics, results = result
                    dataset_runs.append((effective_name, metrics, results))

            # Find raw-sast baseline counts for this dataset
            raw_sast_tp: int | None = None
            raw_sast_fp: int | None = None
            for name, m, _ in dataset_runs:
                if name == "raw-sast":
                    raw_sast_tp = m.true_labels_tp
                    raw_sast_fp = m.true_labels_fp
                    break
            # On --resume, raw-sast may have been skipped this session because
            # it was already completed, so it's absent from dataset_runs above.
            # Recover the baseline counts from its on-disk checkpoint; otherwise
            # the resumed LLM arms get re-saved without fp_reduction_rate /
            # tp_preservation_rate (those require the baseline TP/FP).
            if raw_sast_tp is None:
                rs_ckpt = _load_checkpoint(run_dir, dataset_name, "raw-sast")
                if rs_ckpt is not None:
                    _, _, rs_results = rs_ckpt
                    rs_metrics = evaluate(
                        rs_results, "raw-sast", dataset_name, args.nmd_handling
                    )
                    raw_sast_tp = rs_metrics.true_labels_tp
                    raw_sast_fp = rs_metrics.true_labels_fp

            # Save final completed checkpoints with baseline-relative metrics (Phase 6)
            for name, m, results in dataset_runs:
                _save_checkpoint(
                    run_dir, dataset_name, name, results, m,
                    status="completed",
                    raw_sast_tp=raw_sast_tp, raw_sast_fp=raw_sast_fp,
                )
                all_metrics.append(m)

    except KeyboardInterrupt:
        logger.info("Benchmark interrupted by user. Partial progress saved to %s", run_dir)
        # Fall through to write partial summary

    wall_elapsed = time.monotonic() - wall_start

    # Find per-dataset raw-sast baselines for summary
    raw_sast_by_dataset: dict[str, tuple[int, int]] = {}
    for m in all_metrics:
        if m.approach_name == "raw-sast":
            raw_sast_by_dataset[m.dataset_name] = (m.true_labels_tp, m.true_labels_fp)

    # Build summary from completed checkpoints on disk (Phase 6)
    # This is more accurate than just all_metrics (which may be empty on interrupt)
    completed_summaries = []
    incomplete_runs = []
    for f in sorted(run_dir.glob("*_results.json")):
        try:
            ck = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if ck.get("status", "completed") == "completed" and "metrics" in ck:
            completed_summaries.append(ck["metrics"])
        elif ck.get("status") == "in_progress":
            incomplete_runs.append({
                "file": f.name,
                "approach": ck.get("approach"),
                "dataset": ck.get("dataset"),
                "entries_done": len(ck.get("processed_entry_ids", [])),
                "entries_expected": ck.get("total_entries_expected"),
            })

    total_cost = sum(
        s.get("total_cost_usd", 0.0) for s in completed_summaries
    )

    summary: dict = {
        "run_dir": str(run_dir),
        "model": args.model,
        "provider": args.provider,
        "dry_run": args.dry_run,
        "wall_seconds": round(wall_elapsed, 2),
        "approaches_run": list({s.get("approach") for s in completed_summaries}),
        "summary": completed_summaries,
    }
    if incomplete_runs:
        summary["incomplete_runs"] = incomplete_runs

    summary_path = run_dir / "summary.json"
    _atomic_write_json(summary_path, summary)
    logger.info("Summary written: %s", summary_path)

    print_run_footer(
        run_dir, wall_elapsed, total_cost,
        quiet=args.quiet,
    )

    # Auto-generate report with charts after run completes
    try:
        from benchmarks.scripts.generate_report import generate_report as _generate_report
        report_path = _generate_report(run_dir, include_charts=True)
        logger.info("Report generated: %s", report_path)
    except Exception:
        logger.warning("Report generation failed", exc_info=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
