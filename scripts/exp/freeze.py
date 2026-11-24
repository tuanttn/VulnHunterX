"""Freeze tool (plan v3.3 section 5.2 and 6): SHA-256 of everything that must not change.

    python -m scripts.exp.freeze build  --exp-data DIR --out freeze.sha256 \\
        --value model_id=... --value provider=... --value temperature=none \\
        --value hard_condition=function-only --external sample_list=work/sample.jsonl \\
        --external code_book=work/code_book.md
    python -m scripts.exp.freeze verify --freeze freeze.sha256 --exp-data DIR

``build`` hashes the repository files of ``freeze_spec.json`` (prompts, policies,
questions, code, analysis script and its constants), the external manifests and the
sample list, and canonical values (model ID, client version, temperature, hard
condition and every seed). The file has one line ``<sha256>  <name>`` per item, sorted
by name, with no timestamp: building twice from the same inputs gives the same bytes.
Text files are hashed with CRLF read as LF, so a checkout on another machine does not
change the hash. A companion ``freeze.values.json`` records the values and the external
paths so that ``verify`` can rebuild the file and report what changed. Before each batch
of test runs, ``verify`` must report no difference.

``freeze.values.json`` (the values, the external paths, the file lists) is not hashed and
``verify`` needs it: commit it next to ``freeze.sha256``. A freeze built with --allow-missing
records ``value/complete = false`` and ``verify`` reports it as INCOMPLETE. Hashed besides the
files: the import closure of the harness, the .ql queries, pyproject.toml, one line per copy
tree and per context directory, the Python, tree-sitter and litellm versions, and the seeds.

Nothing here reads a result, a label or a model. Raw results stay outside git; commit
``freeze.sha256`` and the hashes of the result files.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SPEC_PATH = Path(__file__).with_name("freeze_spec.json")
CONFIG_PATH = Path(__file__).with_name("analysis_config.json")
REPO_ROOT = Path(__file__).resolve().parents[2]
FORMAT = 1
HEADER = f"# freeze.sha256 format {FORMAT}"
AUTO_VALUES = ("bootstrap_seed", "sample_seed", "failure_sample_seed", "bootstrap_resamples", "repeats")
HARD_CONDITIONS = ("function-only", "misleading-comment")
# Versions read from the environment at every build and verify: a different Python,
# tree-sitter or litellm changes what a run does, so it is a difference of the freeze.
ENV_PACKAGES = ("tree-sitter", "tree-sitter-java", "litellm")


class FreezeError(ValueError):
    """The freeze cannot be built or does not match."""


def _digest(data: bytes, suffix: str, text_suffixes: Sequence[str]) -> str:
    if suffix.lower() in text_suffixes:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def client_version() -> str:
    from vuln_hunter_x.llm.call_log import litellm_version

    return litellm_version()


def expand(root: Path, patterns: Sequence[str]) -> list[str]:
    """Sorted repository-relative posix paths matched by the patterns. A pattern that
    matches nothing is an error: a frozen file that vanished must not pass silently."""
    found: set[str] = set()
    for pattern in patterns:
        matches = [p for p in root.glob(pattern) if p.is_file()]
        if not matches:
            raise FreezeError(f"freeze pattern matches no file: {pattern}")
        found.update(p.relative_to(root).as_posix() for p in matches)
    return sorted(found)


def import_closure(root: Path, entries: Sequence[str]) -> list[str]:
    """Repository files (repo-relative, posix) that the entry modules import, transitively.

    Static ``import`` and ``from ... import`` statements are followed, lazy imports inside
    functions included. Modules of the packages that live in the repository are resolved to
    their file; anything else (stdlib, third party) is not a repository file."""
    top = {"benchmarks", "scripts", "vuln_hunter_x"}
    src = root / "src"

    def locate(module: str) -> list[Path]:
        parts = module.split(".")
        if parts[0] not in top:
            return []
        base = src if parts[0] == "vuln_hunter_x" else root
        found = []
        for i in range(1, len(parts) + 1):  # every package on the way is imported too
            target = base.joinpath(*parts[:i])
            if (target / "__init__.py").is_file():
                found.append(target / "__init__.py")
            if target.with_suffix(".py").is_file():
                found.append(target.with_suffix(".py"))
        return found

    seen: dict[str, Path] = {}
    todo = [root / e for e in entries]
    while todo:
        path = todo.pop()
        key = path.relative_to(root).as_posix()
        if key in seen or not path.is_file():
            continue
        seen[key] = path
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
            for name in names:
                todo.extend(p for p in locate(name) if p.relative_to(root).as_posix() not in seen)
    return sorted(seen)


def _tree_digest(path: Path, text_suffixes: Sequence[str], only: Sequence[str] = ()) -> str:
    """One digest for a directory: its files' relative paths and (line-ending normalised)
    content hashes, in sorted order. ``only`` restricts it to files with those suffixes (the
    Java sources of a copy and the CSVs of its context); hashing runs on several threads."""
    from concurrent.futures import ThreadPoolExecutor

    files = sorted(p for p in path.rglob("*") if p.is_file() and (not only or p.suffix.lower() in only))

    def one(f: Path) -> str:
        return _digest(f.read_bytes(), f.suffix, text_suffixes)

    with ThreadPoolExecutor(max_workers=8) as pool:
        digests = list(pool.map(one, files))
    h = hashlib.sha256()
    for f, d in zip(files, digests, strict=True):
        h.update(f.relative_to(path).as_posix().encode())
        h.update(b"\0")
        h.update(d.encode())
    return h.hexdigest()


def env_values() -> dict[str, str]:
    from importlib import metadata

    out = {"python_version": ".".join(str(x) for x in sys.version_info[:3])}
    for pkg in ENV_PACKAGES:
        try:
            out[f"package_{pkg}"] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            out[f"package_{pkg}"] = ""
    return out


def _check_sidecar(path: Path) -> None:
    side = path.with_name(path.name + ".sha256")
    if not side.is_file():
        return
    wanted = side.read_text(encoding="utf-8").split()[0].lower()
    if hashlib.sha256(path.read_bytes()).hexdigest() != wanted:
        raise FreezeError(f"{path.name}: its .sha256 sidecar does not match the file")


def resolve_external(exp_data: Path | None, given: str) -> Path:
    p = Path(given)
    if p.is_absolute():
        return p
    if exp_data is None:
        raise FreezeError(f"external path {given!r} is relative: pass --exp-data")
    return exp_data / p


def auto_values(config_path: Path = CONFIG_PATH) -> dict[str, Any]:
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    return {k: cfg[k] for k in AUTO_VALUES}


def build_entries(
    *,
    root: Path = REPO_ROOT,
    exp_data: Path | None,
    values: Mapping[str, str],
    externals: Mapping[str, str],
    spec: Mapping[str, Any] | None = None,
    allow_missing: bool = False,
) -> tuple[dict[str, str], dict[str, Any]]:
    """``({name: sha256}, meta)``. Raises FreezeError when something required is absent."""
    spec = spec or json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    text = tuple(spec["text_suffixes"])
    entries: dict[str, str] = {}
    groups: dict[str, list[str]] = {}
    missing: list[str] = []
    for group, patterns in sorted(spec["groups"].items()):
        files = expand(root, patterns)
        groups[group] = files
        for rel in files:
            entries[f"repo/{rel}"] = _digest((root / rel).read_bytes(), Path(rel).suffix, text)
    if spec.get("closure_entries"):
        closure = import_closure(root, spec["closure_entries"])
        groups["import_closure"] = closure
        for rel in closure:
            entries[f"repo/{rel}"] = _digest((root / rel).read_bytes(), Path(rel).suffix, text)
    for pattern in spec.get("trees", []):
        found = sorted(p for p in root.glob(pattern) if p.is_dir())
        if not found:
            if allow_missing:
                missing.append(f"tree:{pattern}")
                continue
            raise FreezeError(f"freeze tree pattern matches no directory: {pattern}")
        for d in found:
            entries[f"tree/{d.relative_to(root).as_posix()}"] = _tree_digest(d, text, tuple(spec.get("tree_suffixes", ())))

    ext_paths = {**spec["externals"], **externals}
    required = [k for k in spec["required_externals"] if k not in ext_paths]
    if required and not allow_missing:
        raise FreezeError(f"missing required external files: {', '.join(required)} (pass --external NAME=PATH)")
    missing += required
    for label, given in sorted(ext_paths.items()):
        try:
            path = resolve_external(exp_data, given)
        except FreezeError:
            if not allow_missing:
                raise
            missing.append(label)
            continue
        if not path.exists():
            if allow_missing:
                missing.append(label)
                continue
            raise FreezeError(f"external file not found: {label} -> {path}")
        files = sorted(p for p in path.rglob("*") if p.is_file()) if path.is_dir() else [path]
        for f in files:
            _check_sidecar(f)
            name = f"ext/{label}" if path.is_file() else f"ext/{label}/{f.relative_to(path).as_posix()}"
            entries[name] = _digest(f.read_bytes(), f.suffix, text)

    merged: dict[str, Any] = {}
    auto = auto_values()
    for key, value in values.items():
        if key in auto and str(auto[key]) != str(value):
            raise FreezeError(f"value {key}={value!r} contradicts analysis_config.json ({auto[key]!r})")
    merged.update(auto)
    merged.update(env_values())
    merged.update(values)
    hard = merged.get("hard_condition")
    if hard not in (None, "") and hard not in HARD_CONDITIONS:
        raise FreezeError(f"hard_condition {hard!r} is not one of {HARD_CONDITIONS}")
    if "client_version" not in merged:
        version = client_version()
        if version:
            merged["client_version"] = version
    needed = [k for k in (*spec["required_values"], "client_version") if k not in merged or merged[k] in ("", None)]
    if needed and not allow_missing:
        raise FreezeError(f"missing required values: {', '.join(needed)} (pass --value NAME=VALUE)")
    missing += needed
    merged["complete"] = "false" if missing else "true"
    for key, value in sorted(merged.items()):
        entries[f"value/{key}"] = hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()
    meta = {"groups": groups, "values": merged, "explicit_values": dict(values), "externals": dict(sorted(ext_paths.items())), "missing": sorted(set(missing))}
    return dict(sorted(entries.items())), meta


def render(entries: Mapping[str, str]) -> str:
    return HEADER + "\n" + "".join(f"{d}  {n}\n" for n, d in sorted(entries.items()))


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        digest, _, name = line.partition("  ")
        if len(digest) != 64 or not name:
            raise FreezeError(f"malformed freeze line: {line!r}")
        out[name] = digest
    return out


def diff(old: Mapping[str, str], new: Mapping[str, str]) -> list[str]:
    changes = []
    for name in sorted(set(old) | set(new)):
        if name not in new:
            changes.append(f"MISSING  {name}")
        elif name not in old:
            changes.append(f"ADDED    {name}")
        elif old[name] != new[name]:
            changes.append(f"CHANGED  {name}")
    return changes


def build(out: Path, *, exp_data: Path | None, values: Mapping[str, str], externals: Mapping[str, str], root: Path = REPO_ROOT, allow_missing: bool = False) -> dict[str, Any]:
    entries, meta = build_entries(root=root, exp_data=exp_data, values=values, externals=externals, allow_missing=allow_missing)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(render(entries).encode("utf-8"))
    side = out.with_name("freeze.values.json")
    side.write_bytes((json.dumps({"format": FORMAT, **meta}, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return {"entries": len(entries), "missing": meta["missing"], "sha256": hashlib.sha256(out.read_bytes()).hexdigest()}


def verify(freeze: Path, *, exp_data: Path | None, root: Path = REPO_ROOT, allow_missing: bool = False) -> list[str]:
    """Rebuild from the companion file and return the differences (empty = identical)."""
    meta = json.loads(freeze.with_name("freeze.values.json").read_text(encoding="utf-8"))
    # The client version is read from the installed package again, so a changed
    # litellm shows up as a difference; every other value is the one that was given.
    entries, _ = build_entries(root=root, exp_data=exp_data, values=meta["explicit_values"],
                               externals=meta["externals"], allow_missing=allow_missing or bool(meta.get("missing")))
    old = parse(freeze.read_text(encoding="utf-8"))
    changes = diff(old, entries)
    state = hashlib.sha256(_canonical("false").encode("utf-8")).hexdigest()
    if old.get("value/complete") == state:
        changes.insert(0, "INCOMPLETE  built with --allow-missing: " + ", ".join(meta.get("missing", [])))
    return changes


def check_run_against_freeze(freeze: Path, *, config_path: Path | None, hard_condition: str, runs: Sequence[Any]) -> dict[str, Any]:
    """Before an analysis: the config in use is the frozen one, the hard condition is the
    frozen one, and the model IDs the service returned begin with the frozen model ID.
    The first two are errors; the third is reported."""
    entries = parse(freeze.read_text(encoding="utf-8"))
    values = json.loads(freeze.with_name("freeze.values.json").read_text(encoding="utf-8"))["values"]
    config = Path(config_path) if config_path else CONFIG_PATH
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    actual = _digest(config.read_bytes(), config.suffix, tuple(spec["text_suffixes"]))
    wanted = entries.get("repo/scripts/exp/analysis_config.json")
    if actual != wanted:
        raise FreezeError(f"the analysis config {config} is not the frozen one")
    if values.get("hard_condition") != hard_condition:
        raise FreezeError(f"hard condition {hard_condition!r} differs from the frozen {values.get('hard_condition')!r}")
    model = str(values.get("model_id", ""))
    seen = sorted({m for r in runs for m in r.models_returned})
    unexpected = [m for m in seen if model and not m.startswith(model)]
    return {"freeze_sha256": hashlib.sha256(freeze.read_bytes()).hexdigest(), "complete": values.get("complete") == "true",
            "model_id": model, "returned_model_ids": seen, "returned_ids_not_matching_the_frozen_model": unexpected}


def _kv(items: Sequence[str], what: str) -> dict[str, str]:
    out = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise FreezeError(f"--{what} expects NAME=VALUE, got {item!r}")
        out[key] = value
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--exp-data", type=Path)
    b.add_argument("--value", action="append", default=[], metavar="NAME=VALUE")
    b.add_argument("--external", action="append", default=[], metavar="NAME=PATH")
    b.add_argument("--allow-missing", action="store_true", help="for mocks and dry runs only")
    v = sub.add_parser("verify")
    v.add_argument("--freeze", type=Path, required=True)
    v.add_argument("--exp-data", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "build":
            info = build(args.out, exp_data=args.exp_data, values=_kv(args.value, "value"), externals=_kv(args.external, "external"), allow_missing=args.allow_missing)
            print(json.dumps(info, indent=2))
            return 0
        changes = verify(args.freeze, exp_data=args.exp_data)
    except (FreezeError, OSError, ValueError, KeyError) as exc:
        print(f"freeze: {exc}", file=sys.stderr)
        return 2
    for c in changes:
        print(c)
    print("freeze matches" if not changes else f"{len(changes)} differences")
    return 0 if not changes else 1


if __name__ == "__main__":
    raise SystemExit(main())
