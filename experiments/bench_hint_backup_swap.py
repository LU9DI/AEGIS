"""Backup-swap hint PIR bench. Pre-registered in
AEGIS-PIR-HINT-BACKUP-SWAP-2026-12-15.md (4e81498): privacy PASS
iff link+diff exact recovery <=1% both views/seeds; correctness
100% exact, miss <=0.1%. Same fixture/seeds as leakage bench."""
from __future__ import annotations

import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
from bench_hint_leakage_zk import LinkAdversary  # noqa: E402

N, C, REC, H, S, Q = 10_000, 100, 1024, 2_000, 4, 20_000
M = N // C


def run(seed: int) -> dict:
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    t0 = time.perf_counter()
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True)
    offline = time.perf_counter() - t0
    state = client.state_bytes()
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    targets = [rng.randrange(N) for _ in range(Q)]
    exact_all = exact_one = answered = misses = 0
    times = []
    for x in targets:
        t0 = time.perf_counter()
        try:
            p = client.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in client.server_buckets(p)]
        got = client.finish_query(p, answers)
        times.append(time.perf_counter() - t0)
        assert got == records[x], "inexact answer"
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1
    return dict(seed=seed, answered=answered, misses=misses,
                miss_rate=misses / Q,
                recovery_all=exact_all / answered,
                recovery_one=exact_one / answered,
                offline_s=offline,
                amortized_offline_ms=offline / Q * 1000,
                state_mib=state / 2**20,
                online_p50_ms=statistics.median(times) * 1000,
                backups_left=len(client.backups))


if __name__ == "__main__":
    for seed in (20261215, 777):
        r = run(seed)
        print(r)
        ok = (r["recovery_all"] <= 0.01 and r["recovery_one"] <= 0.01
              and r["miss_rate"] <= 0.001)
        print("PASS" if ok else "FAIL", "seed", seed)
