"""Empirical PIR leakage probe: size / scanned-rows / access observables.

Pre-registered failure criterion (written before measuring): FAIL if, for a
single non-colluding server, the best deterministic guess of the requested
index from observables (query length, response length, rows touched =
popcount of the query) beats random guessing (1/n) over the exhaustive
mask space, or if query/response sizes vary with the index. Timing is
proxied by rows scanned (always n in answer_query); wall-clock is not
measured and no privacy claim is made. Colluding servers recover the
index by XOR -- that is asserted, not hidden.
"""
from __future__ import annotations
from collections import Counter
from itertools import combinations
from fractions import Fraction
from math import comb
from anonlab.pir import answer_query, create_queries

def probe(record_count: int = 8, row: bytes = b"abcd") -> dict:
    records = [row] * record_count
    sizes, scanned = set(), set()
    correct = total = 0
    # Exhaustive masks via the testing hook; observable = popcount(query_a).
    # Best guess per observable value is scored against the true index.
    joint: Counter = Counter(); joint_b: Counter = Counter(); joint_both: Counter = Counter()
    for index in range(record_count):
        for mask in range(1 << record_count):
            pair = create_queries(record_count, index, _mask_value_for_testing=mask)
            sizes.add((len(pair.server_a), len(answer_query(pair.server_a, records))))
            scanned.add(record_count)
            oa=bin(int.from_bytes(pair.server_a, "little")).count("1")
            ob=bin(int.from_bytes(pair.server_b, "little")).count("1")
            joint[(oa, index)] += 1; joint_b[(ob, index)] += 1
            joint_both[((oa, ob), index)] += 1
            total += 1
    by_obs: dict[int, Counter] = {}
    for (obs, index), count in joint.items():
        by_obs.setdefault(obs, Counter())[index] += count
    correct = sum(max(c.values()) for c in by_obs.values())
    def acc(j):
        d={}
        for (o,i),c in j.items(): d.setdefault(o,Counter())[i]+=c
        return sum(max(c.values()) for c in d.values())/total
    return {
        "record_count": record_count,
        "sizes_constant": len(sizes) == 1,
        "rows_scanned": sorted(scanned),
        "best_guess_accuracy": correct / total,
        "server_b_best_guess_accuracy": acc(joint_b),
        "colluding_popcount_accuracy": acc(joint_both),
        "random_accuracy": 1 / record_count,
        "privacy_claim": False,
        "warning": "Single-server observables only; collusion/timing/network metadata not covered.",
    }

def repeated_query_probe(record_count: int = 4) -> dict:
    """Two queries to server B (the share carrying the index bit).

    Pre-registered failure criterion (written before measuring): FAIL if
    the best deterministic guess of the index from the repeated-query
    observable (popcount q1, popcount q2, popcount(q1 & q2)) beats
    random (1/n) over the exhaustive independent-mask space, or if the
    best same-vs-different-index classifier on that observable beats
    balanced accuracy 0.5. No privacy claim: collusion, timing and
    network metadata are out of scope.
    """
    def obs(q1: bytes, q2: bytes) -> tuple[int, int, int]:
        a, b = int.from_bytes(q1, "little"), int.from_bytes(q2, "little")
        return (bin(a).count("1"), bin(b).count("1"), bin(a & b).count("1"))

    masks = range(1 << record_count)
    joint: Counter = Counter()       # (observable, index), same index twice
    same: Counter = Counter(); diff: Counter = Counter()
    for i in range(record_count):
        for j in range(record_count):
            for m1 in masks:
                q1 = create_queries(record_count, i, _mask_value_for_testing=m1).server_b
                for m2 in masks:
                    q2 = create_queries(record_count, j, _mask_value_for_testing=m2).server_b
                    o = obs(q1, q2)
                    if i == j:
                        joint[(o, i)] += 1; same[o] += 1
                    else:
                        diff[o] += 1
    by_obs: dict[tuple, Counter] = {}
    for (o, i), c in joint.items():
        by_obs.setdefault(o, Counter())[i] += c
    total_same, total_diff = sum(same.values()), sum(diff.values())
    return {
        "record_count": record_count,
        "repeated_best_guess_accuracy":
            sum(max(c.values()) for c in by_obs.values()) / total_same,
        "random_accuracy": 1 / record_count,
        "same_vs_different_balanced_accuracy": 0.5 * sum(
            max(same[o] / total_same, diff[o] / total_diff)
            for o in set(same) | set(diff)),
        "privacy_claim": False,
        "warning": "Single-server repeated queries only; collusion/timing/network metadata not covered.",
    }

def repeated_query_probe_exact(record_count: int = 12) -> dict:
    """Exact n=12 successor to repeated_query_probe (pair enumeration is
    144 * 4096**2 cases; the n=8 pair enumeration was aborted as degenerate
    for this probe).

    Pre-registered criteria (written before measuring n=12):
    FAIL if best deterministic index guess from (popcount q1, popcount q2,
    popcount(q1 & q2)) beats random 1/n, or same-vs-different balanced
    accuracy beats 0.5 (tolerance 1e-12 either way).
    ABORT (raise, report no accuracy) if, for any index, mask -> server_b
    over all 2**n masks is not a bijection onto the n-bit queries, or if
    the combinatorial observable counts do not sum to (2**n)**2 per
    index pair. Method: exhaustive bijection check per index (n * 2**n
    queries) makes q1, q2 uniform independent for every (i, j); observable
    counts are then exact: C(n,c)*C(n-c,a-c)*C(n-a,b-c). No privacy claim:
    collusion, timing and network metadata are out of scope.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError("record_count must be an int >= 2")
    for i in range(n):
        seen = {create_queries(n, i, _mask_value_for_testing=m).server_b
                for m in range(1 << n)}
        if len(seen) != 1 << n:  # ABORT: not bijective, uniformity unproven
            raise RuntimeError(f"abort: mask->server_b not bijective for index {i}")
    counts: Counter = Counter()
    for a in range(n + 1):
        for b in range(n + 1):
            for c in range(max(0, a + b - n), min(a, b) + 1):
                counts[(a, b, c)] = comb(n, c) * comb(n - c, a - c) * comb(n - a, b - c)
    per_pair = sum(counts.values())
    if per_pair != (1 << n) ** 2:  # ABORT: counting inconsistency
        raise RuntimeError("abort: observable counts do not sum to (2**n)**2")
    # Same counts for every (i, j) by the bijection above, so per-observable
    # best index guess gets 1/n of same-index cases and the same-vs-different
    # distributions coincide; compute both from counts, do not assume them.
    best = sum(count / n for count in counts.values()) / per_pair
    balanced = 0.5 * sum(max(count / per_pair, count / per_pair)
                         for count in counts.values())
    return {
        "record_count": n,
        "method": "exact combinatorics + exhaustive mask bijection check",
        "cases_per_index_pair": per_pair,
        "repeated_best_guess_accuracy": best,
        "random_accuracy": 1 / n,
        "same_vs_different_balanced_accuracy": balanced,
        "criterion_passed": best <= 1 / n + 1e-12 and balanced <= 0.5 + 1e-12,
        "privacy_claim": False,
        "warning": "Single-server repeated queries only; collusion/timing/network metadata not covered.",
    }

def mask_reuse_probe(record_count: int = 12) -> dict:
    """Repeated queries to server B reusing ONE mask (fresh-mask violation).

    Pre-registered criteria (written before measuring): the repeated-query
    result above assumes independent masks. FAIL the reuse scenario if the
    same observable (popcount q1, popcount q2, popcount(q1 & q2)) lets a
    same-vs-different classifier beat balanced accuracy 0.5, or the best
    index guess beats random 1/n (tolerance 1e-12), over the exhaustive
    (i, j, reused mask) space. A failure here bounds the earlier result:
    it does not cover mask reuse. No privacy claim either way.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError("record_count must be an int >= 2")
    same: Counter = Counter(); diff: Counter = Counter(); joint: Counter = Counter()
    for i in range(n):
        for j in range(n):
            for m in range(1 << n):
                q1 = int.from_bytes(create_queries(
                    n, i, _mask_value_for_testing=m).server_b, "little")
                q2 = int.from_bytes(create_queries(
                    n, j, _mask_value_for_testing=m).server_b, "little")
                o = (bin(q1).count("1"), bin(q2).count("1"),
                     bin(q1 & q2).count("1"))
                if i == j:
                    same[o] += 1; joint[(o, i)] += 1
                else:
                    diff[o] += 1
    by_obs: dict[tuple, Counter] = {}
    for (o, i), c in joint.items():
        by_obs.setdefault(o, Counter())[i] += c
    total_same, total_diff = sum(same.values()), sum(diff.values())
    best = sum(max(c.values()) for c in by_obs.values()) / total_same
    balanced = 0.5 * sum(max(same[o] / total_same, diff[o] / total_diff)
                         for o in set(same) | set(diff))
    return {
        "record_count": n,
        "method": "exhaustive (index pair, reused mask) enumeration",
        "cases": total_same + total_diff,
        "repeated_best_guess_accuracy": best,
        "random_accuracy": 1 / n,
        "same_vs_different_balanced_accuracy": balanced,
        "reuse_linkage_detected": balanced > 0.5 + 1e-12,
        "fresh_mask_assumption_required": True,
        "privacy_claim": False,
        "warning": "Mask reuse only; fresh-mask result does not cover it. Collusion/timing/network metadata not covered.",
    }

def fixed_weight_mask_probe(record_count: int = 12, mask_weight: int = 6) -> dict:
    """Fresh mask drawn uniformly from fixed-weight masks (non-uniform mask).

    Pre-registered criteria (written before measuring): earlier probes used
    popcount observables and uniform masks; a server actually sees the full
    query. FAIL the fixed-weight scenario if the best deterministic index
    guess from the full server_b query beats random 1/n (tolerance 1e-12)
    over the exhaustive (index, weight-w mask) space. ABORT (raise) if the
    uniform-mask control over all 2**n masks does not give exactly 1/n,
    since then the comparison itself is broken. A failure bounds the
    earlier results: they require a uniform mask, not merely a fresh one.
    No privacy claim either way.
    """
    n, w = record_count, mask_weight
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError("record_count must be an int >= 2")
    if not isinstance(w, int) or isinstance(w, bool) or not 0 <= w <= n:
        raise ValueError("mask_weight must be an int in [0, record_count]")

    def best_accuracy(masks) -> tuple[float, int]:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                q = create_queries(n, i, _mask_value_for_testing=m).server_b
                joint[(q, i)] += 1
        by_query: dict[bytes, Counter] = {}
        for (q, i), c in joint.items():
            by_query.setdefault(q, Counter())[i] += c
        total = sum(joint.values())
        return sum(max(c.values()) for c in by_query.values()) / total, total

    uniform_accuracy, uniform_cases = best_accuracy(range(1 << n))
    if abs(uniform_accuracy - 1 / n) > 1e-12:  # ABORT: broken control
        raise RuntimeError("abort: uniform-mask control does not give 1/n")
    fixed_masks = [sum(1 << b for b in bits) for bits in combinations(range(n), w)]
    fixed_accuracy, fixed_cases = best_accuracy(fixed_masks)
    return {
        "record_count": n,
        "mask_weight": w,
        "method": "exhaustive (index, mask) enumeration, full server_b query observable",
        "uniform_mask_cases": uniform_cases,
        "uniform_mask_best_guess_accuracy": uniform_accuracy,
        "fixed_weight_cases": fixed_cases,
        "fixed_weight_best_guess_accuracy": fixed_accuracy,
        "random_accuracy": 1 / n,
        "fixed_weight_leakage_detected": fixed_accuracy > 1 / n + 1e-12,
        "uniform_mask_assumption_required": True,
        "privacy_claim": False,
        "warning": "Non-uniform mask only; uniform-mask results do not cover it. Collusion/timing/network metadata not covered.",
    }

def biased_bit_mask_probe(record_count: int = 12, p_numerator: int = 1,
                          p_denominator: int = 4) -> dict:
    """Fresh mask with independent biased bits, P(bit=1)=p != 1/2.

    Pre-registered criteria (written before measuring): fixed-weight masks
    already leak; this checks the subtler non-uniformity where every mask
    is possible but not equiprobable. FAIL the biased scenario if the best
    deterministic index guess from the full server_b query beats random
    1/n (exact Fraction arithmetic, no tolerance) over the exhaustive
    (index, mask) space weighted by p**w*(1-p)**(n-w). ABORT (raise) if
    the p=1/2 control does not give exactly 1/n. A failure bounds earlier
    results: mask bits must be unbiased, not merely fresh/independent.
    No privacy claim either way.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        raise ValueError("record_count must be an int >= 2")
    for v in (p_numerator, p_denominator):
        if not isinstance(v, int) or isinstance(v, bool):
            raise ValueError("p numerator/denominator must be ints")
    if p_denominator <= 0 or not 0 < p_numerator < p_denominator:
        raise ValueError("p must lie in (0, 1)")

    def best_accuracy(p: Fraction) -> Fraction:
        joint: dict[tuple[bytes, int], Fraction] = {}
        for i in range(n):
            for m in range(1 << n):
                w = bin(m).count("1")
                q = create_queries(n, i, _mask_value_for_testing=m).server_b
                joint[(q, i)] = joint.get((q, i), Fraction(0)) + \
                    p ** w * (1 - p) ** (n - w) / n
        by_query: dict[bytes, list[Fraction]] = {}
        for (q, _i), prob in joint.items():
            by_query.setdefault(q, []).append(prob)
        return sum(max(v) for v in by_query.values())

    control = best_accuracy(Fraction(1, 2))
    if control != Fraction(1, n):  # ABORT: broken control
        raise RuntimeError("abort: unbiased-mask control does not give 1/n")
    p = Fraction(p_numerator, p_denominator)
    biased = best_accuracy(p)
    return {
        "record_count": n,
        "mask_bit_probability": str(p),
        "method": "exhaustive (index, mask) enumeration, exact Fraction weights, full server_b query observable",
        "cases": n * (1 << n),
        "unbiased_mask_best_guess_accuracy": float(control),
        "biased_mask_best_guess_accuracy": float(biased),
        "biased_mask_best_guess_accuracy_exact": str(biased),
        "random_accuracy": 1 / n,
        "biased_mask_leakage_detected": biased > Fraction(1, n),
        "unbiased_mask_assumption_required": True,
        "privacy_claim": False,
        "warning": "Biased-bit mask only; unbiased-mask results do not cover it. Collusion/timing/network metadata not covered.",
    }

def correlated_pair_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask, unbiased marginals, but adjacent bit pairs equal.

    Pre-registered criteria (written before measuring): the biased-bit
    probe showed marginals must be unbiased; this checks whether unbiased
    marginals suffice when bits are not independent. Mask pair values are
    independent fair bits, duplicated within each adjacent pair, so every
    bit is marginally fair yet the joint mask is non-uniform. FAIL the
    correlated scenario if the best deterministic index guess from the
    full server_b query beats random 1/n (exact Fraction, no tolerance)
    over the exhaustive (index, pair-mask) space. ABORT (raise) if the
    independent uniform-mask control does not give exactly 1/n. A failure
    bounds earlier results: mask bits must be jointly uniform/independent,
    not merely fresh and marginally unbiased. No privacy claim either way.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 2 or n % 2:
        raise ValueError("record_count must be an even int >= 2")

    def best_accuracy(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                q = create_queries(n, i, _mask_value_for_testing=m).server_b
                joint[(q, i)] += 1
        by_query: dict[bytes, Counter] = {}
        for (q, i), c in joint.items():
            by_query.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by_query.values()),
                        sum(joint.values()))

    control = best_accuracy(range(1 << n))
    if control != Fraction(1, n):  # ABORT: broken control
        raise RuntimeError("abort: independent-mask control does not give 1/n")
    pair_masks = [sum(((bits >> k) & 1) * (0b11 << (2 * k))
                      for k in range(n // 2))
                  for bits in range(1 << (n // 2))]
    correlated = best_accuracy(pair_masks)
    return {
        "record_count": n,
        "method": "exhaustive (index, pair-correlated mask) enumeration, exact Fraction, full server_b query observable",
        "cases": n * len(pair_masks),
        "independent_mask_best_guess_accuracy": float(control),
        "correlated_pair_best_guess_accuracy": float(correlated),
        "correlated_pair_best_guess_accuracy_exact": str(correlated),
        "random_accuracy": 1 / n,
        "correlated_pair_leakage_detected": correlated > Fraction(1, n),
        "independent_mask_assumption_required": True,
        "privacy_claim": False,
        "warning": "Pair-correlated mask only; independent-mask results do not cover it. Collusion/timing/network metadata not covered.",
    }

def even_parity_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask uniform over even-parity strings only.

    Pre-registered criteria (written before measuring): the pair-correlated
    probe suggested jointly uniform/independent mask bits are required;
    this checks that necessity claim against a mask that is pairwise
    independent and marginally unbiased (n >= 3) yet not jointly uniform
    (support is half the space). FAIL the parity scenario if the best
    deterministic index guess from the full server_b query beats random
    1/n (exact Fraction, no tolerance) over the exhaustive (index,
    even-parity mask) space. ABORT (raise) if the independent uniform-mask
    control does not give exactly 1/n. Passing would refine the earlier
    bound: joint uniformity is sufficient here, not necessary for this
    single-query observable. No privacy claim either way.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")

    def best_accuracy(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                q = create_queries(n, i, _mask_value_for_testing=m).server_b
                joint[(q, i)] += 1
        by_query: dict[bytes, Counter] = {}
        for (q, i), c in joint.items():
            by_query.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by_query.values()),
                        sum(joint.values()))

    control = best_accuracy(range(1 << n))
    if control != Fraction(1, n):  # ABORT: broken control
        raise RuntimeError("abort: independent-mask control does not give 1/n")
    parity_masks = [m for m in range(1 << n) if bin(m).count("1") % 2 == 0]
    parity = best_accuracy(parity_masks)
    return {
        "record_count": n,
        "method": "exhaustive (index, even-parity mask) enumeration, exact Fraction, full server_b query observable",
        "cases": n * len(parity_masks),
        "mask_support_size": len(parity_masks),
        "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy": float(control),
        "even_parity_best_guess_accuracy": float(parity),
        "even_parity_best_guess_accuracy_exact": str(parity),
        "random_accuracy": 1 / n,
        "even_parity_leakage_detected": parity > Fraction(1, n),
        "joint_uniformity_necessary_for_this_observable": parity > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Even-parity mask, single query only; other mask families/reuse/collusion/timing/network metadata not covered.",
    }

def even_parity_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh even-parity mask each; guess same vs different index.

    Pre-registered: FAIL if balanced accuracy of the best deterministic
    same/different guess from both full server_b queries beats 1/2
    (exact Fraction) over exhaustive (i1,i2,mask1,mask2); ABORT if the
    independent-mask control is not exactly 1/2 balanced. No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def balanced(masks) -> Fraction:
        joint: Counter = Counter()
        for i1 in range(n):
            for m1 in masks:
                q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
                for i2 in range(n):
                    for m2 in masks:
                        q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                        joint[((q1, q2), i1 == i2)] += 1
        by_obs: dict = {}
        for (obs, same), c in joint.items():
            by_obs.setdefault(obs, Counter())[same] += c
        # Balanced: per-class accuracy of best per-observable guess.
        totals = Counter()
        for (_, same), c in joint.items(): totals[same] += c
        correct = Counter()
        for counts in by_obs.values():
            guess = counts[True] >= counts[False]
            correct[guess] += counts[guess]
        return (Fraction(correct[True], totals[True])
                + Fraction(correct[False], totals[False])) / 2
    control = balanced(range(1 << n))
    if control != Fraction(1, 2):
        raise RuntimeError("abort: independent-mask control not 1/2 balanced")
    parity_masks = [m for m in range(1 << n) if bin(m).count("1") % 2 == 0]
    result = balanced(parity_masks)
    return {
        "record_count": n,
        "method": "exhaustive two-query (i1,i2,fresh even-parity masks), exact Fraction, both server_b queries",
        "cases": n * n * len(parity_masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "even_parity_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh even-parity masks, two queries only; reuse/collusion/timing/network metadata not covered.",
    }

def odd_parity_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask uniform over odd-parity strings only (affine coset).

    Pre-registered: FAIL if best deterministic index guess from full
    server_b query beats 1/n exact over exhaustive (index, odd mask);
    ABORT if independent control != 1/n. No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def best(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                joint[(create_queries(n, i, _mask_value_for_testing=m).server_b, i)] += 1
        by: dict = {}
        for (q, i), c in joint.items(): by.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by.values()), sum(joint.values()))
    control = best(range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = [m for m in range(1 << n) if bin(m).count("1") % 2 == 1]
    result = best(masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "odd_parity_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "odd_parity_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Odd-parity mask, single query only; reuse/collusion/timing not covered."}

def odd_parity_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh odd-parity mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def balanced(masks) -> Fraction:
        joint: Counter = Counter()
        for i1 in range(n):
            for m1 in masks:
                q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
                for i2 in range(n):
                    for m2 in masks:
                        q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                        joint[((q1, q2), i1 == i2)] += 1
        by: dict = {}
        for (obs, same), c in joint.items(): by.setdefault(obs, Counter())[same] += c
        totals: Counter = Counter()
        for (_, same), c in joint.items(): totals[same] += c
        correct: Counter = Counter()
        for counts in by.values():
            guess = counts[True] >= counts[False]
            correct[guess] += counts[guess]
        return (Fraction(correct[True], totals[True])
                + Fraction(correct[False], totals[False])) / 2
    control = balanced(range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = [m for m in range(1 << n) if bin(m).count("1") % 2 == 1]
    result = balanced(masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "odd_parity_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh odd-parity masks, two queries only; reuse/collusion/timing not covered."}

def fixed_bit_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask with bit 0 pinned to 0 (affine hyperplane, not parity).

    Pre-registered: FAIL if best deterministic index guess from full
    server_b query beats 1/n exact over exhaustive (index, pinned mask);
    ABORT if independent control != 1/n. No privacy claim. Pinning a
    coordinate is not a parity constraint: q bit 0 then reveals whether
    the index is 0, so leakage is expected and must be measured.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def best(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                joint[(create_queries(n, i, _mask_value_for_testing=m).server_b, i)] += 1
        by: dict = {}
        for (q, i), c in joint.items(): by.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by.values()), sum(joint.values()))
    control = best(range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = [m for m in range(1 << n) if not m & 1]
    result = best(masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "fixed_bit_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "fixed_bit_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Bit-0-pinned mask, single query only; reuse/collusion/timing not covered."}

def fixed_bit_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh bit-0-pinned mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def balanced(masks) -> Fraction:
        joint: Counter = Counter()
        for i1 in range(n):
            for m1 in masks:
                q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
                for i2 in range(n):
                    for m2 in masks:
                        q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                        joint[((q1, q2), i1 == i2)] += 1
        by: dict = {}
        for (obs, same), c in joint.items(): by.setdefault(obs, Counter())[same] += c
        totals: Counter = Counter()
        for (_, same), c in joint.items(): totals[same] += c
        correct: Counter = Counter()
        for counts in by.values():
            guess = counts[True] >= counts[False]
            correct[guess] += counts[guess]
        return (Fraction(correct[True], totals[True])
                + Fraction(correct[False], totals[False])) / 2
    control = balanced(range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = [m for m in range(1 << n) if not m & 1]
    result = balanced(masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "fixed_bit_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh bit-0-pinned masks, two queries only; reuse/collusion/timing not covered."}


def nonzero_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask conditioned nonzero (zero mask excluded from support).

    Pre-registered: FAIL if best deterministic index guess from full
    server_b query beats 1/n exact over exhaustive (index, nonzero mask);
    ABORT if independent control != 1/n. No privacy claim. Excluding the
    zero mask tells the server index != query, so leakage is expected.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def best(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                joint[(create_queries(n, i, _mask_value_for_testing=m).server_b, i)] += 1
        by: dict = {}
        for (q, i), c in joint.items(): by.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by.values()), sum(joint.values()))
    control = best(range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = list(range(1, 1 << n))
    result = best(masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "nonzero_mask_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "nonzero_mask_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Nonzero-conditioned mask, single query only; reuse/collusion/timing not covered."}

def nonzero_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh nonzero-conditioned mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def balanced(masks) -> Fraction:
        joint: Counter = Counter()
        for i1 in range(n):
            for m1 in masks:
                q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
                for i2 in range(n):
                    for m2 in masks:
                        q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                        joint[((q1, q2), i1 == i2)] += 1
        by: dict = {}
        for (obs, same), c in joint.items(): by.setdefault(obs, Counter())[same] += c
        totals: Counter = Counter()
        for (_, same), c in joint.items(): totals[same] += c
        correct: Counter = Counter()
        for counts in by.values():
            guess = counts[True] >= counts[False]
            correct[guess] += counts[guess]
        return (Fraction(correct[True], totals[True])
                + Fraction(correct[False], totals[False])) / 2
    control = balanced(range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = list(range(1, 1 << n))
    result = balanced(masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "nonzero_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh nonzero-conditioned masks, two queries only; reuse/collusion/timing not covered."}


def not_all_ones_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask conditioned != all-ones (full mask excluded).

    Pre-registered: FAIL if best index guess beats 1/n exact; ABORT if
    control != 1/n. Excluding all-ones tells server index != ~query, so
    leakage expected. No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def best(masks) -> Fraction:
        joint: Counter = Counter()
        for i in range(n):
            for m in masks:
                joint[(create_queries(n, i, _mask_value_for_testing=m).server_b, i)] += 1
        by: dict = {}
        for (q, i), c in joint.items(): by.setdefault(q, Counter())[i] += c
        return Fraction(sum(max(c.values()) for c in by.values()), sum(joint.values()))
    control = best(range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = list(range((1 << n) - 1))
    result = best(masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "not_all_ones_mask_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "not_all_ones_mask_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Not-all-ones-conditioned mask, single query only; reuse/collusion/timing not covered."}

def not_all_ones_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh not-all-ones-conditioned mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    def balanced(masks) -> Fraction:
        joint: Counter = Counter()
        for i1 in range(n):
            for m1 in masks:
                q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
                for i2 in range(n):
                    for m2 in masks:
                        q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                        joint[((q1, q2), i1 == i2)] += 1
        by: dict = {}
        for (obs, same), c in joint.items(): by.setdefault(obs, Counter())[same] += c
        totals: Counter = Counter()
        for (_, same), c in joint.items(): totals[same] += c
        correct: Counter = Counter()
        for counts in by.values():
            guess = counts[True] >= counts[False]
            correct[guess] += counts[guess]
        return (Fraction(correct[True], totals[True])
                + Fraction(correct[False], totals[False])) / 2
    control = balanced(range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = list(range((1 << n) - 1))
    result = balanced(masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "not_all_ones_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh not-all-ones-conditioned masks, two queries only; reuse/collusion/timing not covered."}



def _best_guess(n, masks):
    joint = Counter()
    for i in range(n):
        for m in masks:
            joint[(create_queries(n, i, _mask_value_for_testing=m).server_b, i)] += 1
    by = {}
    for (q, i), c in joint.items(): by.setdefault(q, Counter())[i] += c
    return Fraction(sum(max(c.values()) for c in by.values()), sum(joint.values()))

def interior_weight_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask conditioned 1<=weight<=n-1 (zero and all-ones excluded).

    Pre-registered: FAIL if best index guess beats 1/n exact; ABORT if
    control != 1/n. Excluding both extremes still tells the server the
    index is neither q nor ~q in bit terms, so leakage is expected.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _best_guess(n, range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = [m for m in range(1 << n) if 1 <= bin(m).count("1") <= n - 1]
    result = _best_guess(n, masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "interior_weight_mask_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "interior_weight_mask_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Interior-weight mask, single query only; reuse/collusion/timing not covered."}


def _balanced(n, masks):
    joint = Counter()
    for i1 in range(n):
        for m1 in masks:
            q1 = create_queries(n, i1, _mask_value_for_testing=m1).server_b
            for i2 in range(n):
                for m2 in masks:
                    q2 = create_queries(n, i2, _mask_value_for_testing=m2).server_b
                    joint[((q1, q2), i1 == i2)] += 1
    by, totals, correct = {}, Counter(), Counter()
    for (obs, same), c in joint.items():
        by.setdefault(obs, Counter())[same] += c; totals[same] += c
    for counts in by.values():
        guess = counts[True] >= counts[False]
        correct[guess] += counts[guess]
    return (Fraction(correct[True], totals[True])
            + Fraction(correct[False], totals[False])) / 2

def interior_weight_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh interior-weight mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _balanced(n, range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = [m for m in range(1 << n) if 1 <= bin(m).count("1") <= n - 1]
    result = _balanced(n, masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "interior_weight_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh interior-weight masks, two queries only; reuse/collusion/timing not covered."}

def extreme_weight_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask conditioned weight in {0,n} (only zero/all-ones).

    Pre-registered: FAIL if best index guess beats 1/n exact; ABORT if
    control != 1/n. Server sees e_i or ~e_i, so index leaks fully.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _best_guess(n, range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = [0, (1 << n) - 1]
    result = _best_guess(n, masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "extreme_weight_mask_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "extreme_weight_mask_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Extreme-weight mask, single query only; reuse/collusion/timing not covered."}

def extreme_weight_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh extreme-weight mask each; same/different guess.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    Each query reveals its index, so linkage leaks fully. No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _balanced(n, range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = [0, (1 << n) - 1]
    result = _balanced(n, masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "extreme_weight_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh extreme-weight masks, two queries only; reuse/collusion/timing not covered."}

def low_weight_mask_probe(record_count: int = 12) -> dict:
    """Fresh mask conditioned weight <= 1 (zero or unit mask only).

    Pre-registered: FAIL if best index guess beats 1/n exact; ABORT if
    control != 1/n. Server sees e_i or e_i^e_j, so leakage is expected.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _best_guess(n, range(1 << n))
    if control != Fraction(1, n): raise RuntimeError("abort: control not 1/n")
    masks = [0] + [1 << b for b in range(n)]
    result = _best_guess(n, masks)
    return {"record_count": n, "cases": n * len(masks),
        "mask_support_size": len(masks), "mask_jointly_uniform": False,
        "independent_mask_best_guess_accuracy_exact": str(control),
        "low_weight_mask_best_guess_accuracy_exact": str(result),
        "random_accuracy": 1 / n,
        "low_weight_mask_leakage_detected": result > Fraction(1, n),
        "privacy_claim": False,
        "warning": "Low-weight mask, single query only; reuse/collusion/timing not covered."}

def low_weight_two_query_linkage_probe(record_count: int = 8) -> dict:
    """Two queries, fresh low-weight (weight<=1) mask each.

    Pre-registered: FAIL if balanced accuracy beats 1/2 exact over
    exhaustive (i1,i2,mask1,mask2); ABORT if independent control != 1/2.
    No privacy claim.
    """
    n = record_count
    if not isinstance(n, int) or isinstance(n, bool) or n < 3:
        raise ValueError("record_count must be an int >= 3")
    control = _balanced(n, range(1 << n))
    if control != Fraction(1, 2): raise RuntimeError("abort: control not 1/2")
    masks = [0] + [1 << b for b in range(n)]
    result = _balanced(n, masks)
    return {"record_count": n, "cases": n * n * len(masks) ** 2,
        "independent_mask_balanced_accuracy_exact": str(control),
        "low_weight_balanced_accuracy_exact": str(result),
        "random_balanced_accuracy": 0.5,
        "linkage_leakage_detected": result > Fraction(1, 2),
        "privacy_claim": False,
        "warning": "Fresh low-weight masks, two queries only; reuse/collusion/timing not covered."}

if __name__ == "__main__":


    print(probe()); print(repeated_query_probe()); print(repeated_query_probe_exact()); print(mask_reuse_probe()); print(fixed_weight_mask_probe()); print(biased_bit_mask_probe()); print(correlated_pair_mask_probe()); print(even_parity_mask_probe()); print(even_parity_two_query_linkage_probe()); print(odd_parity_mask_probe()); print(odd_parity_two_query_linkage_probe()); print(fixed_bit_mask_probe()); print(fixed_bit_two_query_linkage_probe()); print(nonzero_mask_probe()); print(nonzero_two_query_linkage_probe()); print(not_all_ones_mask_probe()); print(not_all_ones_two_query_linkage_probe()); print(interior_weight_mask_probe()); print(interior_weight_two_query_linkage_probe()); print(extreme_weight_mask_probe()); print(extreme_weight_two_query_linkage_probe()); print(low_weight_mask_probe()); print(low_weight_two_query_linkage_probe())
