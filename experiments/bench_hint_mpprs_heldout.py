"""mPPRS greedy_consume held-out robustness bench. Pre-registered
in AEGIS-PIR-MPPRS-HELDOUT-2026-12-15.md (589ba00): 8 unseen
seeds, greedy_consume H in {14200,15500,17000} vs unconditional
H in {14200,17000}, miss<=0.1% all seeds = robust point,
lag-k in-set audit vs unconditional. All 40 runs reported."""
from __future__ import annotations

import math
import random
import sys
import time
from collections import deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted,
    mpprs_server_answers)

N, REC, Q = 10_000, 1024, 20_000
SEEDS = (31415, 27182, 16180, 14142, 17320, 22360, 24494, 26457)
CONFIGS = [(14_200, "greedy_consume"), (15_500, "greedy_consume"),
           (17_000, "greedy_consume"), (14_200, "unconditional"),
           (17_000, "unconditional")]
LAGS = (1, 2, 4, 8, 16, 32)


def run(seed, records, targets, hints, promotion):
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=hints,
                        backups=Q, rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True,
                        promotion=promotion)
    state = c.state_bytes()
    answered = misses = 0
    hist = deque(maxlen=max(LAGS))  # answered targets, oldest..newest
    lag_hit = {k: 0 for k in LAGS}
    lag_n = {k: 0 for k in LAGS}
    est_hit = est_n = 0
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = c.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        except EpochExhausted:
            break
        if hints == 14_200:  # lag audit configs only
            s = c.hints[p.hint_id][2]
            for k in LAGS:
                if len(hist) >= k:
                    lag_n[k] += 1
                    lag_hit[k] += hist[-k] in s
            if hist:
                est = 0
                for row in p.sks[0]:
                    est ^= row[0]
                est_n += 1
                est_hit += (est == hist[-1])
        ans = [mpprs_server_answers(c, s, p.sks[s - 1])
               for s in range(1, c.servers)]
        assert c.finish_query(p, ans) == records[x]
        answered += 1
        hist.append(x)
    online = time.perf_counter() - t0
    return dict(promotion=promotion, hints=hints, seed=seed,
                answered=answered, misses=misses,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                down=c.download_records(),
                total_down=round(c.download_records() + N / Q, 3),
                state_mib=round(state / 2**20, 3),
                fallbacks=c.fallbacks,
                online_ms_q=round(online / Q * 1000, 4),
                lag_hit=lag_hit, lag_n=lag_n,
                est_hit=est_hit, est_n=est_n)


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, mid - half), 5), round(mid + half, 5))


if __name__ == "__main__":
    results = []
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        targets = [rng.randrange(N) for _ in range(Q)]
        for hints, pol in CONFIGS:
            r = run(seed, records, targets, hints, pol)
            results.append(r)
            print({k: v for k, v in r.items()
                   if k not in ("lag_hit", "lag_n")}, flush=True)
    print("=== pooled ===")
    for hints, pol in CONFIGS:
        rs = [r for r in results
              if r["hints"] == hints and r["promotion"] == pol]
        miss = sum(r["misses"] for r in rs)
        print(dict(promotion=pol, hints=hints,
                   miss_per_seed=[r["misses"] for r in rs],
                   pooled_miss_rate=round(miss / (Q * len(rs)), 5),
                   wilson95=wilson(miss, Q * len(rs)),
                   seeds_le_0p1pct=sum(r["misses"] <= Q // 1000
                                       for r in rs),
                   state_mib=rs[0]["state_mib"],
                   online_ms_q=round(
                       sum(r["online_ms_q"] for r in rs) / len(rs), 4)))
    print("=== lag audit H=14200 pooled ===")
    for pol in ("greedy_consume", "unconditional"):
        rs = [r for r in results if r["hints"] == 14_200
              and r["promotion"] == pol]
        print(pol, {k: f"{sum(r['lag_hit'][k] for r in rs)}/"
                        f"{sum(r['lag_n'][k] for r in rs)}="
                        f"{sum(r['lag_hit'][k] for r in rs) / max(sum(r['lag_n'][k] for r in rs), 1):.5f}"
                    for k in LAGS},
              "est", f"{sum(r['est_hit'] for r in rs)}/"
                     f"{sum(r['est_n'] for r in rs)}")
