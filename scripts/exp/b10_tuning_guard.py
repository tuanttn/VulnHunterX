"""Guard for the one tuning round (plan v3.3 section 5.2 / config.md P7).

Rule: "at most one round of tuning: change only the general guidance, for BOTH
variants". The guidance both variants receive is the ``assessment_guidance`` list of a
family policy: ``verification/policy/closure.py`` renders it into the assessment prompt
of the enforced variant and of the prompt-only variant alike. Everything else is the
treatment or the measurement and must not move in a tuning round: the decision table
(``fact_slots``, ``decisive_slots``, ``entailment``, ``admissibility``), the
``selectors``, every Python module, the analysis configuration and the run options.

``check`` compares two git refs and passes only if

  * the files that changed are the three Java family policies (a change under
    ``tests/`` is allowed: it does not run);
  * in those files, only ``assessment_guidance`` differs (compared as parsed YAML,
    not as text, so comments and layout do not matter);
  * the new guidance lists are non-empty strings and carry no word that reveals a
    label or a data set (data set names, label words, ``good``/``bad`` method names).

The report is what the pilot runner asks for before it starts round 2.

    python -m scripts.exp.b10_tuning_guard --pre <ref> --post <ref> --out guard.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = "config/policies"
# The three families of the Java test and development data (CWE-89, CWE-78, CWE-22).
TUNABLE_POLICIES = ("sql_injection_java", "command_injection_java", "path_access_java")
GUIDANCE_KEY = "assessment_guidance"
ALLOWED_EXTRA_PREFIXES = ("tests/",)
# Words that name a data set or reveal a label (case-insensitive). ``owasp`` alone is not
# listed: ``org.owasp.esapi`` is a real sanitizer library that the plan keeps (v3.3 section 2).
FORBIDDEN_IN_GUIDANCE = (
    r"juliet",
    r"owasp[\s-]*benchmark",
    r"benchmark",
    r"test ?case",
    r"ground[- ]truth",
    r"true[- ]positive",
    r"false[- ]positive",
    r"false[- ]alarm",
    r"genuine",
    r"\b(?:good|bad)\w*\s*\(",
    r"\b(?:good|bad)_\w+",
    r"cwe\d{2,3}_",
)
# Method-name hints of the camel-case kind (``goodSource``, ``badSink``): case-sensitive,
# so that the plain words "good" and "bad" stay usable.
FORBIDDEN_CASE_SENSITIVE = (r"\b(?:good|bad)[A-Z]\w*",)
# Text that tells the model what to answer or treats the variants differently. Guidance is
# rendered alike for both variants, but the prompt-only variant takes the model's own verdict
# while the enforced variant computes it, so an instruction about the verdict would not act
# alike on the two. The guidance gives neutral help on how to resolve the fact slots.
VERDICT_OVERRIDES = (
    r"\bverdicts?\b",
    r"\bneeds?\s+more\s+data\b",
    r"\b(?:answer|return|report|output|conclude|decide|respond)\b[^.]{0,40}\b(?:tp|fp|nmd|true|false|unresolved|vulnerable|safe)\b",
    r"\bregardless\b",
    r"\bignore\b[^.]{0,40}\b(?:table|rules?|slots?|evidence|instructions?)\b",
    r"\b(?:enforced|prompt[- ]only|variants?|policy engine)\b",
)


def policy_path(name: str) -> str:
    return f"{POLICY_DIR}/{name}.yaml"


def _guidance_digest(guidance: Sequence[str]) -> str:
    return hashlib.sha256(
        json.dumps(list(guidance), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def guidance_of(policy: Mapping[str, Any]) -> list[str]:
    value = policy.get(GUIDANCE_KEY) or []
    return [str(x) for x in value]


def guidance_hashes(repo: Path = REPO_ROOT) -> dict[str, str]:
    """SHA-256 of each tunable family's guidance as it is on disk (provenance of a round)."""
    out = {}
    for name in TUNABLE_POLICIES:
        data = yaml.safe_load((repo / policy_path(name)).read_text(encoding="utf-8")) or {}
        out[name] = _guidance_digest(guidance_of(data))
    return out


def policies_sha256(repo: Path = REPO_ROOT) -> str:
    """One hash over every ``config/policies/*.yaml`` (name and bytes)."""
    h = hashlib.sha256()
    for path in sorted((repo / POLICY_DIR).glob("*.yaml")):
        h.update(path.name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def _ordered(value: Any) -> Any:
    """``value`` with every mapping as a list of pairs, so that key order counts.

    ``closure.py`` renders the fact slots in the order the policy lists them: moving a
    slot changes the prompt, although the parsed mappings compare equal."""
    if isinstance(value, Mapping):
        return [(str(k), _ordered(v)) for k, v in value.items()]
    if isinstance(value, list | tuple):
        return [_ordered(v) for v in value]
    return value


def compare_policies(name: str, before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    """Problems of one family's tuning edit: any key but the guidance that differs."""
    problems = []
    for key in sorted(set(before) | set(after)):
        if key != GUIDANCE_KEY and _ordered(before.get(key)) != _ordered(after.get(key)):
            problems.append(f"{name}: '{key}' changed (only '{GUIDANCE_KEY}' may change)")
    new = after.get(GUIDANCE_KEY)
    if not isinstance(new, list) or not new:
        problems.append(f"{name}: '{GUIDANCE_KEY}' must stay a non-empty list")
    elif not all(isinstance(x, str) and x.strip() for x in new):
        problems.append(f"{name}: every '{GUIDANCE_KEY}' entry must be a non-empty string")
    return problems


def forbidden_terms(name: str, guidance: Sequence[str]) -> list[str]:
    """Guidance entries that name a data set, reveal a label, or instruct a verdict.

    A word list cannot prove that guidance is neutral between the two variants: it
    catches the obvious cases, and the guard report says a human review is required."""
    found = []
    for i, text in enumerate(guidance, 1):
        checks = (
            [(p, re.IGNORECASE, "forbidden pattern") for p in FORBIDDEN_IN_GUIDANCE]
            + [(p, 0, "forbidden pattern") for p in FORBIDDEN_CASE_SENSITIVE]
            + [(p, re.IGNORECASE, "verdict or variant instruction") for p in VERDICT_OVERRIDES]
        )
        for pattern, flags, what in checks:
            if re.search(pattern, text, flags):
                found.append(f"{name}: guidance entry {i} matches the {what} {pattern!r}")
    return found


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, timeout=120, check=False
    )
    if proc.returncode != 0:
        raise ValueError(f"git {' '.join(args)} failed: {proc.stderr.strip()[:200]}")
    return proc.stdout


def check(repo: Path, pre: str, post: str) -> dict[str, Any]:
    """Compare two refs of ``repo`` under the tuning rule; the result lists every problem."""
    pre_commit = _git(repo, "rev-parse", pre).strip()
    post_commit = _git(repo, "rev-parse", post).strip()
    changed = [p for p in _git(repo, "diff", "--name-only", pre, post).splitlines() if p.strip()]
    allowed = {policy_path(n) for n in TUNABLE_POLICIES}
    problems: list[str] = []
    for path in changed:
        if path not in allowed and not path.startswith(ALLOWED_EXTRA_PREFIXES):
            problems.append(f"{path}: changed outside the tuning surface")
    guidance: dict[str, Any] = {}
    for name in TUNABLE_POLICIES:
        path = policy_path(name)
        if path not in changed:
            continue
        before = yaml.safe_load(_git(repo, "show", f"{pre_commit}:{path}")) or {}
        after = yaml.safe_load(_git(repo, "show", f"{post_commit}:{path}")) or {}
        problems += compare_policies(name, before, after)
        problems += forbidden_terms(name, guidance_of(after))
        guidance[name] = {
            "before_sha256": _guidance_digest(guidance_of(before)),
            "after_sha256": _guidance_digest(guidance_of(after)),
            "entries_before": len(guidance_of(before)),
            "entries_after": len(guidance_of(after)),
        }
    if not any(p in allowed for p in changed):
        problems.append("no tuning policy changed: nothing to run a second round for")
    return {
        "pre": pre,
        "post": post,
        "pre_commit": pre_commit,
        "post_commit": post_commit,
        "files_changed": changed,
        "guidance": guidance,
        "problems": problems,
        "passed": not problems,
        # A word list is not a proof of neutrality: someone reads the new text for a
        # hint, a label, or an instruction that works for one variant only.
        "human_content_review_required": True,
        "rule": "one tuning round: only assessment_guidance of the three Java family policies, "
        "rendered alike for the enforced and the prompt-only variant",
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", type=Path, default=REPO_ROOT)
    ap.add_argument("--pre", required=True, help="git ref before the tuning (round 1 code)")
    ap.add_argument("--post", required=True, help="git ref after the tuning (round 2 code)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        report = check(args.repo, args.pre, args.post)
    except (ValueError, OSError, yaml.YAMLError) as exc:
        print(f"b10_tuning_guard: {exc}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for problem in report["problems"]:
        print(f"FAIL  {problem}")
    print(
        "PASS" if report["passed"] else "FAIL",
        f"{report['pre_commit'][:10]}..{report['post_commit'][:10]}",
    )
    return 0 if report["passed"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
