"""Late-epoch eligible-scan tail pricing.
Pre-registered in AEGIS-PIR-LATE-EPOCH-SCAN-TAIL-2026-12-15.md
(54969e1): uniform / Zipf1.2 / Zipf1.2+cache2048, fast layout,
auth on, exact every slot. Measurement only. 95% FAILED."""
from __future__ import annotations
import bisect, os, random, sys, time
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, EpochExhausted, HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import CachedMpprsClient  # noqa: E402

N, C, REC, H, S, Q, CAP = 10_000, 100, 1024, 2_000, 4, 20_000, 2_048
M = N // C
SEEDS = (555013, 666017)
CONFIGS = [("uniform", None, False), ("zipf1.2", 1.2, False),
           ("zipf1.2+cache", 1.2, True)]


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


def pct(a, ps=(50, 95, 99)):
    a = np.asarray(a, dtype=float)
    return {p: round(float(np.percentile(a, p)), 1) for p in ps}


def run(seed, records, targets, use_cache):
    c = BackupSwapHintClient(
        records, chunks=C, hints=H, backups=Q, servers=S,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True,
        authenticate_answers=True, fast_client_layout=True)
    w = CachedMpprsClient(c, capacity=CAP,
                          rng=random.Random(seed + 31337),
                          allow_insecure_rng_for_testing=True) \
        if use_cache else None
    scans, finish_ns, slots = [], [], []
    misses = done = 0
    exhausted_at = None
    for i, x in enumerate(targets):
        try:
            p = w.begin_request(x) if w else c.begin_query(x)
        except HintMiss:
            misses += 1; done += 1
            continue
        except EpochExhausted:
            exhausted_at = i
            break
        # Scan length finish_query will walk (outside its timing).
        cx = p.target // M
        scan = next(j for j in range(len(c.backups))
                    if not (c.backups[-1 - j][0] >> cx) & 1)
        answers = [tuple(bucket_answer(records, chunk_size=M,
                                        bucket=b) for b in pair)
                   for pair in c.server_buckets(p)]
        t0 = time.perf_counter_ns()
        got = w.finish_request(p, answers) if w \
            else c.finish_query(p, answers)
        finish_ns.append(time.perf_counter_ns() - t0)
        assert got == records[x], "inexact answer"
        scans.append(scan); slots.append(i); done += 1
    scans_a = np.asarray(scans, dtype=float)
    fin_us = np.asarray(finish_ns, dtype=float) / 1e3
    dec = {}
    for d in range(10):
        m = (np.asarray(slots) >= d * Q // 10) & \
            (np.asarray(slots) < (d + 1) * Q // 10)
        if m.sum():
            dec[d] = {"n": int(m.sum()),
                      "scan": pct(scans_a[m]),
                      "scan_max": int(scans_a[m].max()),
                      "finish_us": pct(fin_us[m], (50, 95))}
    return {"completion": round(done / Q, 5), "misses": misses,
            "exhausted_at": exhausted_at,
            "hits": w.hits if w else 0,
            "scan_mean": round(float(scans_a.mean()), 2),
            "scan": pct(scans_a), "scan_max": int(scans_a.max()),
            "finish_us": pct(fin_us, (50, 95, 99)),
            "deciles": dec}


def main():
    for seed in SEEDS:
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        for name, alpha, use_cache in CONFIGS:
            out = run(seed, records, targets_for(seed, alpha),
                      use_cache)
            print(f"seed={seed} config={name} "
                  f"loadavg={tuple(round(v, 2) for v in os.getloadavg())}")
            for k, v in out.items():
                if k != "deciles":
                    print(f"  {k}={v}")
            for d in (0, 4, 7, 8, 9):
                if d in out["deciles"]:
                    print(f"  decile{d} {out['deciles'][d]}")


if __name__ == "__main__":
    main()
