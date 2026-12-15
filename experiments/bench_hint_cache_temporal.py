"""Cache temporal locality / hot-set shift bench.
Pre-registered in AEGIS-PIR-CACHE-TEMPORAL-2026-12-15.md (874b129):
alpha1.2, workloads iid/locality/shift, cache {1024,2048}, 4 new seeds."""
from __future__ import annotations
import bisect, random, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedHintClient  # noqa: E402
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC, H, S, Q, ALPHA = 10_000, 100, 1024, 2_000, 4, 20_000, 1.2
M = N // C
SEEDS = (555011, 666013, 777017, 888019)
WORKLOADS = ("iid", "locality", "shift")
CAPS = (1024, 2048)
CDF, _acc = [], 0.0
for r in range(N):
    _acc += (r + 1) ** -ALPHA; CDF.append(_acc)

def draw(rng):
    return bisect.bisect_left(CDF, rng.random() * _acc)

def targets_for(seed, workload):
    rng = random.Random(seed + 777)
    out = []
    for i in range(Q):
        if workload == "locality" and out and rng.random() < 0.5:
            out.append(rng.choice(out[-32:]))
        elif workload == "shift":
            out.append((2500 * (i // 5000) + draw(rng)) % N)
        else:
            out.append(draw(rng))
    return out

def run(seed, records, targets, cap):
    c = BackupSwapHintClient(records, chunks=C, hints=H, backups=Q,
        servers=S, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    w = CachedHintClient(c, capacity=cap, rng=random.Random(seed + 31337),
                         allow_insecure_rng_for_testing=True)
    state = w.state_bytes()
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    answered = misses = done = exact_all = exact_one = 0
    exhausted_at = None
    t0 = time.perf_counter()
    for i, x in enumerate(targets):
        try:
            p = w.begin_request(x)
        except HintMiss:
            misses += 1; done += 1; continue
        except EpochExhausted:
            exhausted_at = i; break
        answers = [tuple(bucket_answer(records, chunk_size=M, bucket=b)
                         for b in pair) for pair in c.server_buckets(p)]
        got = w.finish_request(p, answers)
        assert got == records[x], "inexact answer"
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1; done += 1
    return dict(seed=seed, cap=cap, answered=answered, misses=misses,
        completion=round(done / Q, 5), exhausted_at=exhausted_at,
        hit_rate=round(w.hits / Q, 4), distinct=len(set(targets)),
        recovery_all=round(exact_all / max(answered, 1), 5),
        recovery_one=round(exact_one / max(answered, 1), 5),
        down=8, total_down=8.5, state_mib=round(state / 2**20, 3),
        online_ms_q=round((time.perf_counter() - t0) / Q * 1000, 4),
        backups_left=len(c.backups))

if __name__ == "__main__":
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        for wl in WORKLOADS:
            t = targets_for(seed, wl)
            for cap in CAPS:
                r = run(seed, records, t, cap); r["workload"] = wl
                print(r, flush=True)
