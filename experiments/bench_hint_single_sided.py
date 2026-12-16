"""Single-sided backup bench. Pre-registered in
AEGIS-PIR-HINT-SINGLE-SIDED-2026-12-15.md (d2da264): same
fixture/seeds as backup-swap, B in {Q,1.05Q,1.10Q}; PASS iff some
B<=1.10Q both seeds: completion>=99.9%, exact, miss<=0.1%,
link+diff recovery<=1% both views, packed state>=35% below packed
baseline. Down 8 records/q unchanged."""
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


def run(seed: int, backups: int, single_sided: bool) -> dict:
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    t0 = time.perf_counter()
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=backups, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True,
        single_sided=single_sided)
    offline = time.perf_counter() - t0
    state = client.state_bytes()
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    targets = [rng.randrange(N) for _ in range(Q)]
    exact_all = exact_one = answered = misses = done = 0
    exhausted_at = None
    for i, x in enumerate(targets):
        try:
            p = client.begin_query(x)
        except HintMiss:
            misses += 1
            done += 1
            continue
        except EpochExhausted:
            exhausted_at = i
            break
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in client.server_buckets(p)]
        got = client.finish_query(p, answers)
        assert got == records[x], "inexact answer"
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1
        done += 1
    return dict(seed=seed, backups=backups, single=single_sided,
                completion=done / Q, answered=answered, misses=misses,
                miss_rate=misses / Q, exhausted_at=exhausted_at,
                recovery_all=exact_all / max(answered, 1),
                recovery_one=exact_one / max(answered, 1),
                offline_s=round(offline, 3),
                amortized_offline_ms=round(offline / Q * 1000, 4),
                state_mib=round(state / 2**20, 3),
                backups_left=len(client.backups))


if __name__ == "__main__":
    base = {seed: run(seed, Q, False) for seed in (20261215, 777)}
    for r in base.values():
        print("BASELINE", r)
    for frac in (1.0, 1.05, 1.10):
        for seed in (20261215, 777):
            r = run(seed, int(Q * frac), True)
            red = 1 - r["state_mib"] / base[seed]["state_mib"]
            ok = (r["completion"] >= 0.999 and r["miss_rate"] <= 0.001
                  and r["recovery_all"] <= 0.01
                  and r["recovery_one"] <= 0.01 and red >= 0.35)
            print("SINGLE", r, f"state_reduction={red:.3f}",
                  "PASS" if ok else "FAIL")
