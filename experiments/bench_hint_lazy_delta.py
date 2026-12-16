"""Lazy-delta bench. Pre-registered in
AEGIS-PIR-HINT-LAZY-DELTA-2026-12-15.md (f905c71): N=10000 C=100
REC=1024 H=2000 B=20000 single-sided, seeds 101/202, Q=20000,
U=5000 interleaved updates; PASS exact/miss/completion, update
p50 >=10x legacy O(B) scan replica same run, finish p50 <=1.5x
no-update control, link+diff recovery <=1% both views."""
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

N, C, REC, H, S, Q, U = 10_000, 100, 1024, 2_000, 4, 20_000, 5_000
M = N // C


def make(seed):
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    client = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    return rng, records, client


def legacy_scan(backups, index, delta):
    """Replica of pre-change apply_update backup scan."""
    cx, local = divmod(index, M)
    updated, touched = [], 0
    for a, coords, pa, pac in backups:
        if coords[cx] == local:
            if (a >> cx) & 1:  # packed bitmap
                pa ^= delta
            elif pac is not None:
                pac ^= delta
            touched += 1
        updated.append((a, coords, pa, pac))
    return touched


def run(seed, updates):
    rng, records, client = make(seed)
    snapshot = list(client.backups)
    adv_all, adv_one = LinkAdversary(C, 0), LinkAdversary(C // S, 0)
    targets = [rng.randrange(N) for _ in range(Q)]
    upd_idx = [rng.randrange(N) for _ in range(updates)]
    exact_all = exact_one = answered = misses = done = 0
    upd_t, fin_t, legacy_t = [], [], []
    ui = 0
    for i, x in enumerate(targets):
        while ui < updates and ui * Q // max(updates, 1) <= i:
            j = upd_idx[ui]
            new = bytes([records[j][0] ^ 1]) + records[j][1:]
            t0 = time.perf_counter()
            client.apply_update(j, records[j], new)
            upd_t.append(time.perf_counter() - t0)
            if ui < 200:  # legacy replica on same B, sample
                d = int.from_bytes(records[j], "little") ^ \
                    int.from_bytes(new, "little")
                t0 = time.perf_counter()
                legacy_scan(snapshot, j, d)
                legacy_t.append(time.perf_counter() - t0)
            records[j] = new
            ui += 1
        try:
            p = client.begin_query(x)
        except HintMiss:
            misses += 1
            done += 1
            continue
        except EpochExhausted:
            break
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in client.server_buckets(p)]
        t0 = time.perf_counter()
        got = client.finish_query(p, answers)
        fin_t.append(time.perf_counter() - t0)
        assert got == records[x], "inexact answer"
        exact_all += adv_all.observe(p.vector) == x
        exact_one += adv_one.observe(p.vector[:C // S]) == x
        answered += 1
        done += 1
    med = lambda v: round(statistics.median(v) * 1000, 4) if v else None
    return dict(seed=seed, updates=updates, completion=done / Q,
                answered=answered, miss_rate=misses / Q,
                recovery_all=exact_all / max(answered, 1),
                recovery_one=exact_one / max(answered, 1),
                update_p50_ms=med(upd_t), legacy_p50_ms=med(legacy_t),
                finish_p50_ms=med(fin_t),
                delta_entries=len(client._delta_by_record),
                state_mib=round(client.state_bytes() / 2**20, 3))


if __name__ == "__main__":
    for seed in (101, 202):
        ctrl = run(seed, 0)
        print("CONTROL", ctrl)
        r = run(seed, U)
        speedup = r["legacy_p50_ms"] / r["update_p50_ms"]
        fin_ratio = r["finish_p50_ms"] / ctrl["finish_p50_ms"]
        ok = (r["completion"] >= 0.999 and r["miss_rate"] <= 0.001
              and speedup >= 10 and fin_ratio <= 1.5
              and r["recovery_all"] <= 0.01
              and r["recovery_one"] <= 0.01)
        print("LAZY", r, f"speedup={speedup:.1f}x "
              f"finish_ratio={fin_ratio:.2f}",
              "PASS" if ok else "FAIL")
