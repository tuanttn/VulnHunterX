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

Nothing here reads a result, a label or a model. Raw results stay outside git; commit
``freeze.sha256`` and the hashes of the result files.
"""

from __future__ import annotations

import argparse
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
    merged.update(values)
    if "client_version" not in merged:
        version = client_version()
        if version:
            merged["client_version"] = version
    needed = [k for k in (*spec["required_values"], "client_version") if k not in merged or merged[k] in ("", None)]
    if needed and not allow_missing:
        raise FreezeError(f"missing required values: {', '.join(needed)} (pass --value NAME=VALUE)")
    missing += needed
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
    return diff(parse(freeze.read_text(encoding="utf-8")), entries)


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
