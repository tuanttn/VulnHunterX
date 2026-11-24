# SPDX-License-Identifier: LGPL-2.1-only
# Copyright (c) 2026 VinSOC Cyber
"""B5 known-answer tests (plan v3.2 section 3.2, B5 row), values worked out by hand.

Exact p-values of small inputs; one run per variant gives the exact McNemar test; the
Hoeffding bound against its formula; guard and equivalence intervals against
hand-computed values; the abstention line on a small example; a fixed bootstrap seed
gives the same interval twice.
"""

from __future__ import annotations

import math
import statistics

import pytest

from benchmarks.metrics import stats as repo_stats
from scripts.exp import b5_stats as st

# ── exact tests ──────────────────────────────────────────────────────────────


def test_half_pmf_is_the_binomial_half_distribution():
    assert st.half_pmf(0) == [1.0]
    assert st.half_pmf(3) == [0.125, 0.375, 0.375, 0.125]
    assert math.isclose(sum(st.half_pmf(40)), 1.0)
    with pytest.raises(ValueError):
        st.half_pmf(-1)


@pytest.mark.parametrize(
    "b, c, expected",
    [
        (0, 0, 1.0),
        (0, 5, 2 * 0.5**5),  # 0.0625
        (5, 0, 2 * 0.5**5),
        (3, 3, 1.0),
        (1, 2, 1.0),  # n = 3: 2 * (1/8 + 3/8)
        (2, 8, 112 / 1024),  # n = 10: 2 * (1 + 10 + 45) / 2^10
    ],
)
def test_mcnemar_exact_small_inputs(b, c, expected):
    assert st.mcnemar_p(b, c) == pytest.approx(expected)


def test_mcnemar_is_exact_where_the_repository_function_switches_to_chi_square():
    # b + c = 25: stats.mcnemar uses chi-square with continuity correction, the plan forbids it.
    exact = 2 * sum(math.comb(25, k) for k in range(6)) / 2**25
    assert st.mcnemar_p(20, 5) == pytest.approx(exact)
    assert repo_stats.mcnemar(20, 5).method != "exact"
    assert repo_stats.mcnemar(20, 5).p_value != pytest.approx(exact, rel=1e-3)
    # below 25 the two agree
    assert repo_stats.mcnemar(10, 2).p_value == pytest.approx(st.mcnemar_p(10, 2))


@pytest.mark.parametrize(
    "counts, t, expected",
    [
        ({3: 4}, 12, 2 * 0.5**4),
        ({1: 2}, 0, 1.0),
        ({1: 1, 2: 1}, 3, 0.5),  # sums +-1 +-2: 3, 1, -1, -3
        ({3: 1, 2: 1, 1: 1}, 4, 0.5),  # sums +-3 +-2 +-1: 6 4 2 0 0 -2 -4 -6
        ({6: 1, 1: 1}, 7, 0.5),  # H3-sized weights: 7 5 -5 -7
        ({2: 2, 1: 1}, 3, 0.5),
        ({}, 0, 1.0),
    ],
)
def test_signflip_exact_small_inputs(counts, t, expected):
    assert st.signflip_p(counts, t) == pytest.approx(expected)


def test_signflip_is_two_sided_and_symmetric():
    assert st.signflip_p({2: 3}, 6) == st.signflip_p({2: 3}, -6)


@pytest.mark.parametrize("b, c", [(0, 7), (3, 1), (5, 5), (12, 4), (30, 10), (25, 0), (40, 3)])
def test_one_run_per_variant_gives_exactly_the_mcnemar_test(b, c):
    """With one run per variant every difference is -1, 0 or +1: the sign-flip test on
    {1: b + c} with sum b - c is the exact McNemar test, also for b + c >= 25."""
    assert st.signflip_p({1: b + c}, b - c) == pytest.approx(st.mcnemar_p(b, c))


def test_signflip_counts_drops_zero_differences():
    assert st.signflip_counts([3, -3, 2, 0, 0, -1]) == {3: 2, 2: 1, 1: 1}


# ── Hoeffding ────────────────────────────────────────────────────────────────


def test_hoeffding_h2_and_h3_follow_their_formulas():
    n, t = 10, 12
    assert st.hoeffding_h2(t, n) == pytest.approx(2 * math.exp(-(t**2) / (3 * n)))
    assert st.hoeffding_h3(t, n) == pytest.approx(2 * math.exp(-(t**2) / (6 * n)))
    assert st.hoeffding_h2(0, n) == 1.0  # capped at 1
    assert st.hoeffding_h2(1, n) == 1.0  # 2 exp(-1/30) > 1


@pytest.mark.parametrize(
    "n, alpha, hypothesis, points",
    [
        (531, 0.05, "h2", 4.8),  # plan v3.2 / v3.3: 4.8 points at 531 genuine
        (400, 0.05, "h2", 5.5),  # plan v3.3 section 6
        (300, 0.05, "h2", 6.4),
        (531, 0.05 / 3, "h2", 5.5),  # plan v3.1: 5.5 at the Holm level 0.05/3
        (531, 0.05, "h3", 6.8),  # plan v3.2: 6.8 points for H3
        (531, 0.05 / 3, "h3", 7.8),
    ],
)
def test_hoeffding_minimum_difference_matches_the_plan(n, alpha, hypothesis, points):
    assert round(100 * st.hoeffding_min_diff(n, alpha, 3, hypothesis), 1) == points


def test_the_minimum_difference_is_where_the_bound_equals_alpha():
    n = 300
    m = st.hoeffding_min_diff(n, 0.05, 3, "h2")
    assert st.hoeffding_h2(round(m * 3 * n), n) == pytest.approx(0.05, rel=0.2)
    t = m * 3 * n
    assert 2 * math.exp(-(t**2) / (3 * n)) == pytest.approx(0.05)


# ── intervals ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("k, n", [(0, 10), (3, 10), (10, 10), (7, 52), (1, 4)])
def test_wilson_matches_the_repository_function_for_integers(k, n):
    assert st.wilson_interval(k, n) == pytest.approx(repo_stats.wilson_ci(k, n, 0.95))


def test_wilson_hand_values_and_edges():
    low, high = st.wilson_interval(0, 10)
    assert low == 0.0 and high == pytest.approx(3.841459 / 13.841459, rel=1e-5)
    assert st.wilson_interval(0, 0) == (0.0, 1.0)
    assert st.wilson_interval(2.5, 10)[0] < 0.25 < st.wilson_interval(2.5, 10)[1]  # fractional k
    with pytest.raises(ValueError):
        st.wilson_interval(11, 10)


def test_normal_interval_hand_values():
    # values 0, 0, 1/3, 1/3: mean 1/6, sample variance 1/27, se sqrt(1/108)
    mean, low, high = st.normal_interval([0, 0, 1 / 3, 1 / 3])
    se = math.sqrt(1 / 108)
    assert mean == pytest.approx(1 / 6)
    assert low == pytest.approx(1 / 6 - 1.959964 * se, abs=1e-5)
    assert high == pytest.approx(1 / 6 + 1.959964 * se, abs=1e-5)
    assert st.normal_interval([0.2, 0.2, 0.2])[1:] == (pytest.approx(0.2), pytest.approx(0.2))
    with pytest.raises(ValueError):
        st.normal_interval([0.5])


def test_guard_interval_by_hand():
    """Four false alarms; per alert (enforced share - prompt-only share): 0, 1, 0, 0."""
    mean, low, high = st.normal_interval([0, 1, 0, 0])
    assert mean == pytest.approx(0.25)
    assert low == pytest.approx(0.25 - 1.959964 * 0.25, abs=1e-5)  # -0.2400
    assert high == pytest.approx(0.25 + 1.959964 * 0.25, abs=1e-5)
    assert low < -0.10  # the guard (lower limit above -10 points) would fail here


def test_equivalence_interval_by_hand():
    values = [1, 2 / 3, 0, -1 / 3]
    mean, low, high = st.normal_interval(values)
    expected_se = math.sqrt(statistics.variance(values) / 4)
    assert mean == pytest.approx(statistics.mean(values))
    assert (high - low) / 2 == pytest.approx(1.959964 * expected_se, abs=1e-6)
    assert not (low > -0.03 and high < 0.03)


def test_adjusted_wald_by_hand():
    diff, low, high = st.adjusted_wald(3, 1, 10)
    assert diff == pytest.approx(0.2)
    # n2 = 12, b' = 3.5, c' = 1.5: centre 1/6, se = sqrt(5 - 4/12) / 12
    se = math.sqrt(5 - 4 / 12) / 12
    assert low == pytest.approx(2 / 12 - 1.959964 * se, abs=1e-5)
    assert high == pytest.approx(2 / 12 + 1.959964 * se, abs=1e-5)
    with pytest.raises(ValueError):
        st.adjusted_wald(6, 5, 10)


# ── abstention line ──────────────────────────────────────────────────────────


def test_lower_hull_and_line_value():
    # the middle point lies above the chord: it is not on the lower boundary
    assert st.lower_hull([(0, 0), (0.4, 0.3), (0.8, 0.4)]) == [(0, 0), (0.8, 0.4)]
    hull = st.lower_hull([(0, 0), (0.4, 0.1), (0.8, 0.4)])
    assert hull == [(0, 0), (0.4, 0.1), (0.8, 0.4)]
    assert st.hull_value(hull, 0.4) == pytest.approx(0.1)
    assert st.hull_value(hull, 0.6) == pytest.approx(0.25)
    assert st.hull_value(hull, 0.9) is None  # beyond the last point


def test_abstention_statistic_on_the_line_and_past_it():
    rules = [(0.4, 0.3), (0.8, 0.4)]
    # enforced removes 0.4 of the false alarms at WD 0.05; the line (0,0)-(0.8,0.4) is at 0.2 there
    assert st.abstention_statistic((0.4, 0.05), rules, (0.8, 0.4)) == pytest.approx(0.15)
    # enforced removes more than every rule: the difference to the prompt-only variant itself
    assert st.abstention_statistic((0.9, 0.05), rules, (0.8, 0.4)) == pytest.approx(0.35)


def test_alert_profile_counts_the_rules():
    levels = [1, 2, 3, 4, 5]
    a = st.alert_profile(0, [(True, 5), (True, 4), (True, 1)], levels)
    assert a == (0, 3, 2, 2, 2, 1, 1)
    b = st.alert_profile(1, [(False, 3), (True, 2), (False, 1)], levels)
    assert b == (1, 1, 1, 0, 0, 0, 0)


def _small_example():
    levels = [1, 2, 3, 4, 5]
    genuine = [
        st.alert_profile(0, [(True, 5), (True, 4), (True, 1)], levels),
        st.alert_profile(1, [(False, 3), (True, 2), (False, 1)], levels),
    ]
    false_alarms = [
        st.alert_profile(3, [(True, 1), (True, 1), (True, 1)], levels),
        st.alert_profile(2, [(True, 5), (True, 5), (False, 1)], levels),
    ]
    return genuine, false_alarms, levels


def test_abstention_check_small_example_by_hand():
    """Enforced: WD 1/6, FAR 5/6. Rules (FAR, WD): c>=1 (5/6, 4/6), c>=2 (1/3, 1/2),
    c>=3,4 (1/3, 1/3), c>=5 (1/3, 1/6), all three (1/2, 1/2). The lower boundary through
    the origin, (1/3, 1/6) and (5/6, 4/6) is at 4/6 where the enforced FAR is 5/6, so the
    statistic is 4/6 - 1/6 = 1/2."""
    genuine, false_alarms, levels = _small_example()
    out = st.abstention_check(genuine, false_alarms, repeats=3, levels=levels, resamples=200, seed=1)
    assert out["statistic"] == pytest.approx(0.5)
    assert out["enforced"] == {"far": pytest.approx(5 / 6), "wd": pytest.approx(1 / 6)}
    by_rule = {r["rule"]: r for r in out["rules"]}
    assert by_rule["confidence>=1"]["far"] == pytest.approx(5 / 6)
    assert by_rule["confidence>=1"]["wd"] == pytest.approx(4 / 6)
    assert by_rule["confidence>=5"]["wd"] == pytest.approx(1 / 6)
    assert by_rule["all_repeats"]["far"] == pytest.approx(1 / 2)
    assert by_rule["all_repeats"]["wd"] == pytest.approx(1 / 2)
    assert out["extrapolated"] is False and out["redraws"] == 0


def test_abstention_check_same_seed_same_interval_other_seed_other_interval():
    import random

    levels = [1, 2, 3, 4, 5]
    gen = random.Random(0)

    def alert(p_enf, p_po):
        return st.alert_profile(
            sum(gen.random() < p_enf for _ in range(3)),
            [(gen.random() < p_po, 1 + int(gen.random() * 5)) for _ in range(3)],
            levels,
        )

    genuine = [alert(0.1, 0.35) for _ in range(60)]
    false_alarms = [alert(0.5, 0.7) for _ in range(40)]

    def run(seed):
        o = st.abstention_check(genuine, false_alarms, repeats=3, levels=levels, resamples=2000, seed=seed)
        return o["ci_low"], o["ci_high"], o["statistic"]

    assert run(11) == run(11)
    assert run(11) != run(12)
    low, high, point = run(11)
    assert low <= point <= high


def test_abstention_check_passes_only_when_the_interval_excludes_zero():
    levels = [1, 2, 3, 4, 5]
    # prompt-only dismisses every genuine alert at confidence 5; enforced dismisses none and
    # removes as many false alarms: the enforced variant is clearly safer
    genuine = [st.alert_profile(0, [(True, 5)] * 3, levels)] * 30
    false_alarms = [st.alert_profile(3, [(True, 5)] * 3, levels)] * 30
    out = st.abstention_check(genuine, false_alarms, repeats=3, levels=levels, resamples=500, seed=3)
    assert out["statistic"] == pytest.approx(1.0) and out["passes"] is True
    # identical variants: statistic zero, never passes
    same = [st.alert_profile(3, [(True, 5)] * 3, levels)] * 30
    out = st.abstention_check(same, same, repeats=3, levels=levels, resamples=500, seed=3)
    assert out["passes"] is False


def test_abstention_check_needs_both_groups():
    with pytest.raises(ValueError):
        st.abstention_check([], [(0, 0, 0, 0, 0, 0, 0)], repeats=3, levels=[1, 2, 3, 4, 5], resamples=10, seed=1)


# ── failure analysis support ─────────────────────────────────────────────────


def test_failure_sample_is_fixed_by_the_seed_and_capped():
    groups = {"only_po": [f"a{i}" for i in range(50)], "both": ["x1", "x2"], "only_enf": []}
    first = st.draw_failure_sample(groups, 20, seed=5)
    assert first == st.draw_failure_sample(groups, 20, seed=5)
    assert first != st.draw_failure_sample(groups, 20, seed=6)
    assert len(first["only_po"]) == 20 and first["both"] == ["x1", "x2"] and first["only_enf"] == []
    shuffled = {k: list(reversed(v)) for k, v in groups.items()}
    assert st.draw_failure_sample(shuffled, 20, seed=5) == first  # independent of input order


def test_krippendorff_alpha_nominal():
    assert st.krippendorff_alpha_nominal([("a", "a"), ("b", "b"), ("a", "a")]) == pytest.approx(1.0)
    # two coders, four units: a/a, a/b, b/b, b/a  -> 3 agreements of 4? (2 of 4)
    pairs = [("a", "a"), ("a", "b"), ("b", "b"), ("b", "a")]
    # coincidences: n_a = 4, n_b = 4, n = 8; disagreeing coincidences = 4
    # alpha = 1 - (n - 1) * 4 / (n_a * n_b * 2) = 1 - 7 * 4 / 32 = 0.125
    assert st.krippendorff_alpha_nominal(pairs) == pytest.approx(0.125)
    assert st.raw_agreement(pairs) == 0.5
    # every coding is the same code: alpha is 0/0, not 1 (the paper reports the raw agreement)
    assert st.krippendorff_alpha_nominal([("a", "a"), ("a", "a")]) is None
    with pytest.raises(ValueError):
        st.krippendorff_alpha_nominal([])
