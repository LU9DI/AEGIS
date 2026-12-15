"""mPPRS conditioned/greedy promotion bench. Pre-registered in
AEGIS-PIR-MPPRS-CONDITIONED-PROMOTION-2026-12-15.md (c7d7fb6):
greedy H=14200 PASS iff miss<=0.1%, state<=34MiB, fallback<=1%,
prev-target candidate median>=9000/server, estimator hit<=1%,
both seeds; comparators unconditional H=14200/H=19500 same run.
"""
from __future__ import annotations

import itertools
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted,
    mpprs_server_answers)

N, REC, Q = 10_000, 1024, 20_000


def _span_basis(gens):
    basis = {}
    for g in gens:
        v = g
        while v:
            piv = v.bit_length() - 1
            if piv in basis:
                v ^= basis[piv]
            else:
                basis[piv] = v
                break
    return basis


def _in_span(basis, v):
    while v:
        piv = v.bit_length() - 1
        if piv not in basis:
            return False
        v ^= basis[piv]
    return True


def candidate_fraction(c, p, s, xs):
    """Fraction of xs feasible as prev target given sk_s and
    current target in set (true ys combo fixed: lower bound on
    candidate count). Free entries: rows<s non-singleton, row s
    rerandomized entry; each free in lower offset bits."""
    sk = p.sks[s - 1]
    known, free = {}, {}
    for i in range(c.servers):
        for x in range(c.rlen[i]):
            if i < s and x != p.ys[i]:
                free[(i, x)] = c.offset[i]
            elif i == s and x == p.ys[i]:
                free[(i, x)] = c.offset[i]
            else:
                known[(i, x)] = sk[i][0] if i < s else sk[i][x]
    fixed = {(i, x): (x << c.offset[i]) for (i, x) in free}
    # eq1: combo ys -> target; constant part
    const1, vars1 = 0, []
    for i in range(c.servers):
        key = (i, p.ys[i])
        if key in known:
            const1 ^= known[key]
        else:
            const1 ^= fixed[key]
            vars1.append(key)
    rhs1 = p.target ^ const1
    feasible = [False] * len(xs)
    for combo in itertools.product(
            *(range(c.rlen[i]) for i in range(c.servers))):
        const2, vars2 = 0, []
        for i in range(c.servers):
            key = (i, combo[i])
            if key in known:
                const2 ^= known[key]
            else:
                const2 ^= fixed[key]
                vars2.append(key)
        gens = []
        for key in set(vars1) | set(vars2):
            in1, in2 = key in vars1, key in vars2
            for j in range(free[key]):
                gens.append((1 << j if in1 else 0)
                            | (1 << (14 + j) if in2 else 0))
        basis = _span_basis(gens)
        for k, x in enumerate(xs):
            if not feasible[k] and _in_span(
                    basis, rhs1 | ((x ^ const2) << 14)):
                feasible[k] = True
    return sum(feasible) / len(xs)


def run(seed, records, targets, hints, promotion):
    t0 = time.perf_counter()
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=hints,
                        backups=Q, rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True,
                        promotion=promotion)
    offline = time.perf_counter() - t0
    state = c.state_bytes()
    answered = misses = 0
    events = []
    est_hit = est_n = 0
    prev_answered = None
    prev_in_set = prev_n = 0
    rng = random.Random(seed + 7)
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = c.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        except EpochExhausted:
            break
        if prev_answered is not None:
            prev_n += 1
            prev_in_set += prev_answered in c.hints[p.hint_id][2]
            est_n += 1
            est = 0
            for row in p.sks[0]:
                est ^= row[0]
            est_hit += (est == prev_answered)
        ans = [mpprs_server_answers(c, s, p.sks[s - 1])
               for s in range(1, c.servers)]
        assert c.finish_query(p, ans) == records[x]
        answered += 1
        prev_answered = x
    online = time.perf_counter() - t0
    cand = {}
    return dict(promotion=promotion, hints=hints, seed=seed,
                answered=answered,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                down=c.download_records(),
                total_down=round(c.download_records() + N / Q, 3),
                state_mib=round(state / 2**20, 3),
                fallback_rate=round(
                    c.fallbacks / max(c.promotions, 1), 5),
                fallbacks=c.fallbacks,
                offline_ms_q=round(offline / Q * 1000, 4),
                online_ms_q=round(online / Q * 1000, 4),
                prev_est_hit=f"{est_hit}/{est_n}",
                prev_in_set_rate=round(
                    prev_in_set / max(prev_n, 1), 5),
                prev_in_set=f"{prev_in_set}/{prev_n}", **cand)


if __name__ == "__main__":
    for seed in (20261215, 777):
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        targets = [rng.randrange(N) for _ in range(Q)]
        for hints, pol in [(14_200, "unconditional"),
                           (19_500, "unconditional"),
                           (14_200, "conditioned"),
                           (14_200, "greedy"),
                           (14_200, "greedy_consume")]:
            print(run(seed, records, targets, hints, pol),
                  flush=True)
