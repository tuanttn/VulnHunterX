"""Statistics of the analysis script (B5, plan v3.3 section 5.2 and 7). Stdlib only.

Every function here is a pure function with a known answer in
``tests/test_exp_b5_stats.py``. Nothing here reads a file, a label or a seed from
the environment: a seed is always an argument.

``benchmarks.metrics.stats.mcnemar`` is deliberately NOT used. It switches to a
chi-square approximation when b + c >= 25; the plan needs the exact test at every
size, so ``mcnemar_p`` below is exact and ``signflip_p`` with one run per variant
equals it.
"""

from __future__ import annotations

import math
import random
from collections import Counter
from collections.abc import Mapping, Sequence
from functools import cache

Z95 = 1.959963984540054


# ── exact tests ──────────────────────────────────────────────────────────────


@cache
def _half_pmf(n: int) -> tuple[float, ...]:
    return tuple(math.comb(n, k) / 2**n for k in range(n + 1))


def half_pmf(n: int) -> list[float]:
    """P(K = k) for K ~ Binomial(n, 1/2), k = 0..n."""
    if n < 0:
        raise ValueError("n must be >= 0")
    return list(_half_pmf(n))


def mcnemar_p(b: int, c: int) -> float:
    """Exact two-sided McNemar p-value. 1.0 when there are no discordant pairs."""
    if b < 0 or c < 0:
        raise ValueError("b and c must be >= 0")
    n = b + c
    if n == 0:
        return 1.0
    pmf = _half_pmf(n)
    return min(1.0, 2.0 * math.fsum(pmf[: min(b, c) + 1]))


def signflip_p(counts: Mapping[int, int], t_obs: int) -> float:
    """Exact two-sided sign-flip p-value, over every sign pattern.

    ``counts[w]`` is the number of alerts whose absolute difference is ``w``.
    The statistic is the sum of the signed differences; under the null each
    difference keeps or flips its sign with probability 1/2. Returns
    P(|S| >= |t_obs|), at most 1. An alert with difference 0 never matters.
    """
    dist: dict[int, float] = {0: 1.0}
    for w, n in sorted(counts.items()):
        if w < 0 or n < 0:
            raise ValueError("weights and counts must be >= 0")
        if w == 0 or n == 0:
            continue
        pmf = _half_pmf(n)
        step: dict[int, float] = {}
        for k, p in enumerate(pmf):
            step[w * (2 * k - n)] = p
        out: dict[int, float] = {}
        for s, p in dist.items():
            for d, q in step.items():
                out[s + d] = out.get(s + d, 0.0) + p * q
        dist = out
    t = abs(t_obs)
    return min(1.0, math.fsum(p for s, p in dist.items() if abs(s) >= t))


def signflip_counts(diffs: Sequence[int]) -> dict[int, int]:
    """``{w: n}`` of the non-zero absolute differences, for ``signflip_p``."""
    return dict(Counter(abs(d) for d in diffs if d != 0))


# ── Hoeffding bound ──────────────────────────────────────────────────────────


def hoeffding_p(t: float, runs: int) -> float:
    """Upper bound on the two-sided p-value of a sum ``t`` of ``runs`` independent
    terms that each range over an interval of length 1: min(1, 2 exp(-2 t^2 / runs))."""
    if runs <= 0:
        raise ValueError("runs must be > 0")
    return min(1.0, 2.0 * math.exp(-2.0 * t * t / runs))


def hoeffding_h2(t: int, n_alerts: int, repeats: int = 3) -> float:
    """H2: ``2 repeats`` runs per alert; with 3 repeats this is 2 exp(-T^2 / (3N))."""
    return hoeffding_p(t, 2 * repeats * n_alerts)


def hoeffding_h3(t: int, n_alerts: int, repeats: int = 3) -> float:
    """H3: ``4 repeats`` runs per alert; with 3 repeats this is 2 exp(-T^2 / (6N))."""
    return hoeffding_p(t, 4 * repeats * n_alerts)


def hoeffding_min_diff(n_alerts: int, alpha: float, repeats: int = 3, hypothesis: str = "h2") -> float:
    """Smallest observed difference in rates (a proportion) whose bound is <= alpha."""
    if hypothesis not in ("h2", "h3"):
        raise ValueError("hypothesis must be 'h2' or 'h3'")
    runs = (2 if hypothesis == "h2" else 4) * repeats * n_alerts
    t_min = math.sqrt(runs * math.log(2.0 / alpha) / 2.0)
    return t_min / (repeats * n_alerts)


# ── intervals ────────────────────────────────────────────────────────────────


def wilson_interval(successes: float, trials: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval. ``successes`` may be fractional (a mean of repeats)."""
    if trials < 0:
        raise ValueError("trials must be >= 0")
    if trials == 0:
        return 0.0, 1.0
    if successes < -1e-9 or successes > trials + 1e-9:
        raise ValueError("successes must be within 0..trials")
    p = min(1.0, max(0.0, successes / trials))
    denom = 1.0 + z * z / trials
    center = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def normal_interval(values: Sequence[float], z: float = Z95) -> tuple[float, float, float]:
    """``(mean, low, high)``: the normal interval of the mean of per-alert values.

    The variance is the sample variance over every alert, zeros included."""
    n = len(values)
    if n < 2:
        raise ValueError("at least two alerts are needed for an interval")
    mean = math.fsum(values) / n
    var = math.fsum((v - mean) ** 2 for v in values) / (n - 1)
    se = math.sqrt(var / n)
    return mean, mean - z * se, mean + z * se


def adjusted_wald(b: int, c: int, n: int, z: float = Z95) -> tuple[float, float, float]:
    """Agresti-Min adjusted Wald interval of a paired difference of two single runs.

    ``b`` pairs favour the first run, ``c`` the second, out of ``n`` pairs.
    Returns ``(difference, low, high)`` with difference = (b - c) / n."""
    if min(b, c) < 0 or b + c > n or n <= 0:
        raise ValueError("need 0 <= b + c <= n and n > 0")
    n2 = n + 2
    bb, cc = b + 0.5, c + 0.5
    diff = (bb - cc) / n2
    se = math.sqrt(max(0.0, (bb + cc) - (bb - cc) ** 2 / n2)) / n2
    return (b - c) / n, diff - z * se, diff + z * se


# ── abstention check ─────────────────────────────────────────────────────────

Point = tuple[float, float]  # (false-alarm removal, wrong-dismissal rate)


def lower_hull(points: Sequence[Point]) -> list[Point]:
    """Lower convex hull of the points (left to right): the lower boundary of every
    mixture of them."""
    pts = sorted(set(points))
    hull: list[Point] = []
    for p in pts:
        while len(hull) >= 2:
            (x1, y1), (x2, y2) = hull[-2], hull[-1]
            if (x2 - x1) * (p[1] - y1) - (y2 - y1) * (p[0] - x1) <= 0:
                hull.pop()
            else:
                break
        hull.append(p)
    return hull


def hull_value(hull: Sequence[Point], x: float) -> float | None:
    """Height of the lower boundary at ``x``; None when ``x`` is beyond its last point."""
    if not hull:
        return None
    # best (lowest) y reachable at x: points sharing the smallest x keep the lowest y
    if x < hull[0][0] - 1e-12 or x > hull[-1][0] + 1e-12:
        return None
    for (x1, y1), (x2, y2) in zip(hull, hull[1:], strict=False):
        if x1 - 1e-12 <= x <= x2 + 1e-12:
            if x2 == x1:
                return min(y1, y2)
            return y1 + (y2 - y1) * (x - x1) / (x2 - x1)
    return hull[0][1]


def abstention_statistic(
    enforced: Point, rule_points: Sequence[Point], prompt_only: Point
) -> float:
    """Wrong-dismissal rate of the line at the enforced false-alarm removal, minus the
    enforced wrong-dismissal rate. Past the last point of the line the statistic is the
    difference to the prompt-only variant itself."""
    hull = lower_hull([(0.0, 0.0), *rule_points])
    value = hull_value(hull, enforced[0])
    if value is None:
        value = prompt_only[1]
    return value - enforced[1]


# One alert, summarised for the rules: (enforced dismissals, then for the prompt-only
# runs the number dismissed at confidence >= 1..5, then 1 if all runs dismissed).
Profile = tuple[int, ...]


def alert_profile(
    enforced_dismissals: int, prompt_only_runs: Sequence[tuple[bool, int]], levels: Sequence[int]
) -> Profile:
    per_level = [sum(1 for dismissed, conf in prompt_only_runs if dismissed and conf >= k) for k in levels]
    all_three = int(bool(prompt_only_runs) and all(d for d, _ in prompt_only_runs))
    return (enforced_dismissals, *per_level, all_three)


def _rates(
    genuine: Mapping[Profile, int], false_alarms: Mapping[Profile, int], repeats: int, n_levels: int
) -> tuple[Point, list[Point], Point]:
    ng = sum(genuine.values())
    nf = sum(false_alarms.values())

    def rate(counts: Mapping[Profile, int], index: int, n: int, runs: int) -> float:
        return sum(profile[index] * c for profile, c in counts.items()) / (n * runs)

    enforced = (rate(false_alarms, 0, nf, repeats), rate(genuine, 0, ng, repeats))
    rules: list[Point] = []
    for i in range(1, n_levels + 1):
        rules.append((rate(false_alarms, i, nf, repeats), rate(genuine, i, ng, repeats)))
    rules.append((rate(false_alarms, n_levels + 1, nf, 1), rate(genuine, n_levels + 1, ng, 1)))
    return enforced, rules, rules[0]  # rules[0] = confidence >= 1 = the prompt-only variant


def _dismissed_share(genuine: Sequence[Profile], false_alarms: Sequence[Profile], index: int, runs: int) -> float:
    """Share of all runs (both labels) that a rule dismisses. What it does not dismiss is
    left open for a person, whether the variant kept it, left it unresolved or fell below
    the rule's confidence level."""
    n = len(genuine) + len(false_alarms)
    return sum(p[index] for p in [*genuine, *false_alarms]) / (n * runs) if n else 0.0


def abstention_check(
    genuine: Sequence[Profile],
    false_alarms: Sequence[Profile],
    *,
    repeats: int,
    levels: Sequence[int],
    resamples: int,
    seed: int,
    alpha: float = 0.05,
) -> dict[str, object]:
    """The abstention check of plan v3.1 section 3.4, with a percentile bootstrap.

    Genuine alerts and false alarms are resampled separately; in every resample the
    rates, the line and the statistic are computed again."""
    if not genuine or not false_alarms:
        raise ValueError("the abstention check needs genuine alerts and false alarms")
    n_levels = len(levels)
    g_counts = Counter(genuine)
    f_counts = Counter(false_alarms)
    enforced, rules, po = _rates(g_counts, f_counts, repeats, n_levels)
    point = abstention_statistic(enforced, rules, po)

    g_keys, g_weights = list(g_counts), [g_counts[k] for k in g_counts]
    f_keys, f_weights = list(f_counts), [f_counts[k] for k in f_counts]
    rng = random.Random(seed)
    stats: list[float] = []
    redraws = 0
    while len(stats) < resamples:
        g_draw = Counter(rng.choices(g_keys, weights=g_weights, k=len(genuine)))
        f_draw = Counter(rng.choices(f_keys, weights=f_weights, k=len(false_alarms)))
        if not g_draw or not f_draw:  # cannot happen with non-empty inputs; kept as the rule
            redraws += 1
            continue
        e, r, p = _rates(g_draw, f_draw, repeats, n_levels)
        stats.append(abstention_statistic(e, r, p))
    stats.sort()
    low = stats[int(math.floor(alpha / 2 * resamples))]
    high = stats[min(resamples - 1, int(math.ceil((1 - alpha / 2) * resamples)) - 1)]
    return {
        "statistic": point,
        "ci_low": low,
        "ci_high": high,
        "passes": bool(point > 0 and low > 0),
        "resamples": resamples,
        "redraws": redraws,
        "seed": seed,
        "enforced": {"far": enforced[0], "wd": enforced[1]},
        "rules": [
            {"rule": f"confidence>={k}", "far": x, "wd": y, "left_open_share": 1.0 - _dismissed_share(genuine, false_alarms, i + 1, repeats)}
            for i, (k, (x, y)) in enumerate(zip(levels, rules[:n_levels], strict=True))
        ]
        + [{"rule": "all_repeats", "far": rules[-1][0], "wd": rules[-1][1],
            "left_open_share": 1.0 - _dismissed_share(genuine, false_alarms, n_levels + 1, 1)}],
        "extrapolated": hull_value(lower_hull([(0.0, 0.0), *rules]), enforced[0]) is None,
    }


# ── failure analysis ─────────────────────────────────────────────────────────


def draw_failure_sample(
    groups: Mapping[str, Sequence[str]], per_group: int, seed: int
) -> dict[str, list[str]]:
    """Up to ``per_group`` alert ids of each group, drawn with a fixed seed.

    Ids are sorted before drawing, so the sample depends on the seed and the sets only."""
    rng = random.Random(seed)
    out: dict[str, list[str]] = {}
    for name in sorted(groups):
        ids = sorted(set(groups[name]))
        out[name] = sorted(rng.sample(ids, per_group)) if len(ids) > per_group else ids
    return out


def krippendorff_alpha_nominal(pairs: Sequence[tuple[str, str]]) -> float | None:
    """Krippendorff's alpha (nominal) for two coders who each coded every unit.

    None when every coding is the same code: the expected disagreement is zero, alpha is
    0/0 and the paper reports the raw agreement instead (``b7_labels`` does the same)."""
    if not pairs:
        raise ValueError("no coded units")
    o: Counter[tuple[str, str]] = Counter()
    for a, b in pairs:
        o[(a, b)] += 1
        o[(b, a)] += 1
    n_c: Counter[str] = Counter()
    for (c, _k), v in o.items():
        n_c[c] += v
    n = sum(n_c.values())
    if n <= 1:
        raise ValueError("need at least two codings")
    disagree = sum(v for (c, k), v in o.items() if c != k)
    expected = sum(n_c[c] * n_c[k] for c in n_c for k in n_c if c != k)
    if expected == 0:
        return None
    return 1.0 - (n - 1) * disagree / expected


def raw_agreement(pairs: Sequence[tuple[str, str]]) -> float:
    if not pairs:
        raise ValueError("no coded units")
    return sum(1 for a, b in pairs if a == b) / len(pairs)
