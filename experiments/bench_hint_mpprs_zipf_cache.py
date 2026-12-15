"""mPPRS Zipf correction bench: answer cache2048 + uniform dummy.
Pre-registered in AEGIS-PIR-MPPRS-ZIPF-CACHE-2026-12-15.md
(2a503df): new seeds, alpha {0.8,1.2}, paired greedy baseline,
cache correction, unconditional lag baseline; miss<=0.1% all
seeds/alphas, lag/estimator/distinguisher audits. 24 runs."""
from __future__ import annotations
import bisect, math, random, sys, time
from collections import deque
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted, mpprs_server_answers)
from anonlab.pir_hint_mpprs_cache import CachedMpprsClient  # noqa: E402

N, REC, Q, H, CAP = 10_000, 1024, 20_000, 14_200, 2_048
SEEDS = (91001, 92003, 93007, 94009)
ALPHAS = (0.8, 1.2)
CONFIGS = [("greedy_consume", False), ("greedy_consume", True),
           ("unconditional", False)]
LAGS = (1, 2, 4, 8, 16, 32)


def zipf_targets(seed, alpha):
    cdf, acc = [], 0.0
    for r in range(N):
        acc += (r + 1) ** -alpha
        cdf.append(acc)
    rng = random.Random(seed + 777)
    return [bisect.bisect_left(cdf, rng.random() * acc)
            for _ in range(Q)]


def run(seed, alpha, records, targets, promotion, use_cache):
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=H,
                        backups=Q, rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True,
                        promotion=promotion)
    w = CachedMpprsClient(c, capacity=CAP,
                          rng=random.Random(seed + 31337),
                          allow_insecure_rng_for_testing=True) \
        if use_cache else None
    state = w.state_bytes() if w else c.state_bytes()
    answered = misses = miss_top100 = 0
    hist = deque(maxlen=max(LAGS))
    lag_hit = {k: 0 for k in LAGS}; lag_n = {k: 0 for k in LAGS}
    kind_hit = {"real": 0, "dummy": 0}; kind_n = {"real": 0, "dummy": 0}
    est_hit = est_n = 0
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = w.begin_request(x) if w else c.begin_query(x)
        except HintMiss:
            misses += 1; miss_top100 += x < 100; continue
        except EpochExhausted:
            break
        kind = w.last_kind if w else "real"
        s = c.hints[p.hint_id][2]
        for k in LAGS:
            if len(hist) >= k:
                lag_n[k] += 1; lag_hit[k] += hist[-k] in s
        if hist:
            kind_n[kind] += 1; kind_hit[kind] += hist[-1] in s
            est = 0
            for row in p.sks[0]:
                est ^= row[0]
            est_n += 1; est_hit += (est == hist[-1])
        ans = [mpprs_server_answers(c, sv, p.sks[sv - 1])
               for sv in range(1, c.servers)]
        got = w.finish_request(p, ans) if w \
            else c.finish_query(p, ans)
        assert got == records[x]
        answered += 1; hist.append(x)
    return dict(alpha=alpha, promotion=promotion, cache=use_cache,
                seed=seed, answered=answered, misses=misses,
                miss_top100=miss_top100,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                hits=w.hits if w else 0,
                hit_rate=round(w.hits / Q, 4) if w else 0,
                distinct=len(set(targets)),
                dummy_tries=w.dummy_tries if w else 0,
                down=c.download_records(),
                total_down=round(c.download_records() + N / Q, 3),
                state_mib=round(state / 2**20, 3),
                fallbacks=c.fallbacks,
                online_ms_q=round((time.perf_counter() - t0) / Q
                                  * 1000, 4),
                lag_hit=lag_hit, lag_n=lag_n, kind_hit=kind_hit,
                kind_n=kind_n, est_hit=est_hit, est_n=est_n)


def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(max(0.0, mid - half), 5), round(mid + half, 5))


if __name__ == "__main__":
    results = []
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        for alpha in ALPHAS:
            targets = zipf_targets(seed, alpha)
            for promotion, use_cache in CONFIGS:
                r = run(seed, alpha, records, targets,
                        promotion, use_cache)
                results.append(r)
                print({k: v for k, v in r.items()
                       if k not in ("lag_hit", "lag_n", "kind_hit",
                                    "kind_n")}, flush=True)
    print("=== pooled ===")
    for alpha in ALPHAS:
        for promotion, use_cache in CONFIGS:
            rs = [r for r in results if r["alpha"] == alpha
                  and r["promotion"] == promotion
                  and r["cache"] == use_cache]
            miss = sum(r["misses"] for r in rs)
            print(dict(alpha=alpha, promotion=promotion,
                       cache=use_cache,
                       miss_per_seed=[r["misses"] for r in rs],
                       pooled_miss_rate=round(miss / (Q * len(rs)), 5),
                       wilson95=wilson(miss, Q * len(rs)),
                       seeds_le_0p1pct=sum(r["misses"] <= Q // 1000
                                           for r in rs),
                       hit_rate=round(sum(r["hits"] for r in rs)
                                      / (Q * len(rs)), 4),
                       miss_top100=sum(r["miss_top100"] for r in rs),
                       state_mib=rs[0]["state_mib"],
                       est=f"{sum(r['est_hit'] for r in rs)}/"
                           f"{sum(r['est_n'] for r in rs)}",
                       online_ms_q=round(sum(r["online_ms_q"]
                                             for r in rs)
                                         / len(rs), 4)))
        print(f"=== lag audit alpha={alpha} pooled ===")
        for promotion, use_cache in CONFIGS:
            rs = [r for r in results if r["alpha"] == alpha
                  and r["promotion"] == promotion
                  and r["cache"] == use_cache]
            print(promotion, "cache" if use_cache else "nocache",
                  {k: f"{sum(r['lag_hit'][k] for r in rs)}/"
                      f"{sum(r['lag_n'][k] for r in rs)}="
                      f"{sum(r['lag_hit'][k] for r in rs) / max(sum(r['lag_n'][k] for r in rs), 1):.5f}"
                   for k in LAGS},
                  {kind: f"{sum(r['kind_hit'][kind] for r in rs)}/"
                         f"{sum(r['kind_n'][kind] for r in rs)}="
                         f"{sum(r['kind_hit'][kind] for r in rs) / max(sum(r['kind_n'][kind] for r in rs), 1):.5f}"
                   for kind in ("real", "dummy")})
