"""Standing down-8 Zipf exposure + cache transfer bench.
Pre-registered in AEGIS-PIR-DOWN8-ZIPF-CACHE-2026-12-15.md
(2150c6a): single-sided H=2000 B=Q, uniform control, Zipf
alpha {0.8,1.2} no-cache (exposure) and +cache2048/dummy
(transfer, CachedMpprsClient duck-typed), 4 new seeds, 20 runs."""
from __future__ import annotations
import bisect, math, random, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedMpprsClient  # noqa: E402
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC, H, S, Q, CAP = 10_000, 100, 1024, 2_000, 4, 20_000, 2_048
M = N // C
SEEDS = (111001, 222003, 333007, 444009)
# (workload, alpha, use_cache)
CONFIGS = [("uniform", None, False), ("zipf", 0.8, False),
           ("zipf", 0.8, True), ("zipf", 1.2, False),
           ("zipf", 1.2, True)]


def targets_for(seed, alpha):
    rng = random.Random(seed + 777)
    if alpha is None:
        return [rng.randrange(N) for _ in range(Q)]
    cdf, acc = [], 0.0
    for r in range(N):
        acc += (r + 1) ** -alpha
        cdf.append(acc)
    return [bisect.bisect_left(cdf, rng.random() * acc)
            for _ in range(Q)]


def run(seed, records, targets, alpha, use_cache):
    t0 = time.perf_counter()
    c = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    offline = time.perf_counter() - t0
    w = CachedMpprsClient(c, capacity=CAP,
                          rng=random.Random(seed + 31337),
                          allow_insecure_rng_for_testing=True) \
        if use_cache else None
    state = w.state_bytes() if w else c.state_bytes()
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    answered = misses = miss_top100 = done = 0
    exact_all = exact_one = pred_all = 0
    exhausted_at = None
    t0 = time.perf_counter()
    for i, x in enumerate(targets):
        try:
            p = w.begin_request(x) if w else c.begin_query(x)
        except HintMiss:
            misses += 1; miss_top100 += x < 100; done += 1
            continue
        except EpochExhausted:
            exhausted_at = i
            break
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in c.server_buckets(p)]
        got = w.finish_request(p, answers) if w \
            else c.finish_query(p, answers)
        assert got == records[x], "inexact answer"
        pred = adv_all.observe(p.vector)
        pred_all += pred is not None
        exact_all += pred == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1; done += 1
    return dict(seed=seed, alpha=alpha, cache=use_cache,
                answered=answered, misses=misses,
                miss_rate=round(misses / Q, 5),
                miss_top100=miss_top100,
                completion=round(done / Q, 5),
                exhausted_at=exhausted_at,
                hits=w.hits if w else 0,
                hit_rate=round(w.hits / Q, 4) if w else 0,
                distinct=len(set(targets)),
                top1_share=round(targets.count(0) / Q, 4),
                dummy_tries=w.dummy_tries if w else 0,
                recovery_all=round(exact_all / max(answered, 1), 5),
                recovery_one=round(exact_one / max(answered, 1), 5),
                pred_rate=round(pred_all / max(answered, 1), 5),
                down=8, total_down=round(8 + N / Q, 3),
                state_mib=round(state / 2**20, 3),
                offline_s=round(offline, 3),
                online_ms_q=round((time.perf_counter() - t0) / Q
                                  * 1000, 4),
                backups_left=len(c.backups))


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
        cache_t = {}
        for workload, alpha, use_cache in CONFIGS:
            if alpha not in cache_t:
                cache_t[alpha] = targets_for(seed, alpha)
            r = run(seed, records, cache_t[alpha], alpha, use_cache)
            r["workload"] = workload
            results.append(r)
            print(r, flush=True)
    print("=== pooled ===")
    for workload, alpha, use_cache in CONFIGS:
        rs = [r for r in results if r["workload"] == workload
              and r["alpha"] == alpha and r["cache"] == use_cache]
        miss = sum(r["misses"] for r in rs)
        print(dict(workload=workload, alpha=alpha, cache=use_cache,
                   miss_per_seed=[r["misses"] for r in rs],
                   pooled_miss_rate=round(miss / (Q * len(rs)), 5),
                   wilson95=wilson(miss, Q * len(rs)),
                   seeds_le_0p1pct=sum(r["misses"] <= Q // 1000
                                       for r in rs),
                   hit_rate=round(sum(r["hits"] for r in rs)
                                  / (Q * len(rs)), 4),
                   miss_top100=sum(r["miss_top100"] for r in rs),
                   state_mib=rs[0]["state_mib"],
                   recovery_all_max=max(r["recovery_all"] for r in rs),
                   recovery_one_max=max(r["recovery_one"] for r in rs),
                   offline_s=round(sum(r["offline_s"] for r in rs)
                                   / len(rs), 3),
                   online_ms_q=round(sum(r["online_ms_q"] for r in rs)
                                     / len(rs), 4)))
