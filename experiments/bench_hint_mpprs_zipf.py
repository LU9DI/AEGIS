"""mPPRS greedy_consume Zipf-target bench. Pre-registered in
AEGIS-PIR-MPPRS-ZIPF-2026-12-15.md (7951648): alpha {0.8,1.2}
iid Zipf targets, 4 unseen seeds, greedy H {14200,15500,19500}
vs unconditional H14200, miss<=0.1% all seeds = robust point
per alpha, lag audit vs same-alpha unconditional. 32 runs."""
from __future__ import annotations
import bisect, math, random, sys, time
from collections import deque
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted, mpprs_server_answers)

N, REC, Q = 10_000, 1024, 20_000
SEEDS = (55501, 60613, 70717, 80821)
ALPHAS = (0.8, 1.2)
CONFIGS = [(14_200, "greedy_consume"), (15_500, "greedy_consume"),
           (19_500, "greedy_consume"), (14_200, "unconditional")]
LAGS = (1, 2, 4, 8, 16, 32)


def zipf_targets(seed, alpha):
    cdf, acc = [], 0.0
    for r in range(N):
        acc += (r + 1) ** -alpha
        cdf.append(acc)
    rng = random.Random(seed + 777)
    return [bisect.bisect_left(cdf, rng.random() * acc) for _ in range(Q)]


def run(seed, alpha, records, targets, hints, promotion):
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=hints, backups=Q,
                        rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True,
                        promotion=promotion)
    state, answered, misses, miss_top100 = c.state_bytes(), 0, 0, 0
    hist = deque(maxlen=max(LAGS))
    lag_hit = {k: 0 for k in LAGS}; lag_n = {k: 0 for k in LAGS}
    est_hit = est_n = 0
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = c.begin_query(x)
        except HintMiss:
            misses += 1; miss_top100 += x < 100; continue
        except EpochExhausted:
            break
        if hints == 14_200:
            s = c.hints[p.hint_id][2]
            for k in LAGS:
                if len(hist) >= k:
                    lag_n[k] += 1; lag_hit[k] += hist[-k] in s
            if hist:
                est = 0
                for row in p.sks[0]:
                    est ^= row[0]
                est_n += 1; est_hit += (est == hist[-1])
        ans = [mpprs_server_answers(c, s, p.sks[s - 1])
               for s in range(1, c.servers)]
        assert c.finish_query(p, ans) == records[x]
        answered += 1; hist.append(x)
    return dict(alpha=alpha, promotion=promotion, hints=hints, seed=seed,
                answered=answered, misses=misses, miss_top100=miss_top100,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                down=c.download_records(),
                total_down=round(c.download_records() + N / Q, 3),
                state_mib=round(state / 2**20, 3), fallbacks=c.fallbacks,
                online_ms_q=round((time.perf_counter() - t0) / Q * 1000, 4),
                lag_hit=lag_hit, lag_n=lag_n, est_hit=est_hit, est_n=est_n)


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
            print(dict(seed=seed, alpha=alpha,
                       top1_share=round(targets.count(0) / Q, 4),
                       top100_share=round(
                           sum(t < 100 for t in targets) / Q, 4)), flush=True)
            for hints, pol in CONFIGS:
                r = run(seed, alpha, records, targets, hints, pol)
                results.append(r)
                print({k: v for k, v in r.items()
                       if k not in ("lag_hit", "lag_n")}, flush=True)
    print("=== pooled ===")
    for alpha in ALPHAS:
        for hints, pol in CONFIGS:
            rs = [r for r in results if r["alpha"] == alpha
                  and r["hints"] == hints and r["promotion"] == pol]
            miss = sum(r["misses"] for r in rs)
            print(dict(alpha=alpha, promotion=pol, hints=hints,
                       miss_per_seed=[r["misses"] for r in rs],
                       pooled_miss_rate=round(miss / (Q * len(rs)), 5),
                       wilson95=wilson(miss, Q * len(rs)),
                       seeds_le_0p1pct=sum(r["misses"] <= Q // 1000 for r in rs),
                       miss_top100=sum(r["miss_top100"] for r in rs),
                       state_mib=rs[0]["state_mib"],
                       online_ms_q=round(sum(r["online_ms_q"] for r in rs)
                                         / len(rs), 4)))
        print(f"=== lag audit alpha={alpha} H=14200 pooled ===")
        for pol in ("greedy_consume", "unconditional"):
            rs = [r for r in results if r["alpha"] == alpha
                  and r["hints"] == 14_200 and r["promotion"] == pol]
            print(pol, {k: f"{sum(r['lag_hit'][k] for r in rs)}/"
                            f"{sum(r['lag_n'][k] for r in rs)}="
                            f"{sum(r['lag_hit'][k] for r in rs) / max(sum(r['lag_n'][k] for r in rs), 1):.5f}"
                        for k in LAGS},
                  f"est {sum(r['est_hit'] for r in rs)}/"
                  f"{sum(r['est_n'] for r in rs)}="
                  f"{sum(r['est_hit'] for r in rs) / max(sum(r['est_n'] for r in rs), 1):.5f}")
