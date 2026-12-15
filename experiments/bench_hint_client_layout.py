"""Client layout A/B: begin+finish only, answers in-process.
Pre-registered AEGIS-PIR-CLIENT-LAYOUT-2026-12-15.md (9734ecc).
Paired same targets, interleaved blocks, exact every query.
95% surface FAILED; opt-in only, no wire/download change."""
from __future__ import annotations
import os, random, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss, bucket_answer)

N, C, REC, H, S = 10_000, 100, 1024, 2_000, 4
M = N // C
WARM, NQ, BLOCK = 100, 2_000, 100


def q(a):
    a = np.asarray(a, dtype=float) / 1e3  # us
    return {p: round(float(np.percentile(a, p)), 1)
            for p in (50, 95)}, round(float(a.mean()), 1)


def run(seed, production_rng=False):
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    targets = [rng.randrange(N) for _ in range(WARM + NQ + 600)]

    def make(fast):
        kw = {} if production_rng else dict(
            rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True)
        return BackupSwapHintClient(
            records, chunks=C, hints=H, backups=WARM + NQ + 800,
            servers=S, single_sided=True, authenticate_answers=True,
            fast_client_layout=fast, **kw)

    clients = {False: make(False), True: make(True)}
    state0 = clients[False].state_bytes()
    assert clients[True].state_bytes() == state0
    times = {False: [], True: []}
    begin_t = {False: [], True: []}
    finish_t = {False: [], True: []}
    skipped = done = 0
    ti = 0
    while done < WARM + NQ:
        block = []
        while len(block) < BLOCK and ti < len(targets):
            block.append(targets[ti]); ti += 1
        order = [False, True] if (done // BLOCK) % 2 == 0 \
            else [True, False]
        for fast in order:
            c = clients[fast]
            for x in block:
                t0 = time.perf_counter_ns()
                try:
                    p = c.begin_query(x)
                except HintMiss:
                    if fast == order[0]:
                        skipped += 1
                    continue
                t1 = time.perf_counter_ns()
                ans = [tuple(bucket_answer(
                    records, chunk_size=M, bucket=b) for b in pair)
                    for pair in c.server_buckets(p)]
                t2 = time.perf_counter_ns()
                assert c.finish_query(p, ans) == records[x]
                t3 = time.perf_counter_ns()
                if done >= WARM or len(times[fast]) >= 0:
                    begin_t[fast].append(t1 - t0)
                    finish_t[fast].append(t3 - t2)
                    times[fast].append((t1 - t0) + (t3 - t2))
        done += BLOCK
    # Drop warmup pairs (first WARM per variant, approx by count).
    out = {}
    for fast in (False, True):
        tot = times[fast][WARM:WARM + NQ]
        out[fast] = {
            "begin_us": q(begin_t[fast][WARM:WARM + NQ]),
            "finish_us": q(finish_t[fast][WARM:WARM + NQ]),
            "total_us": q(tot), "n": len(tot)}
    base, fast = out[False]["total_us"], out[True]["total_us"]
    out["gain_pct"] = {
        "mean": round(100 * (1 - fast[1] / base[1]), 1),
        "p50": round(100 * (1 - fast[0][50] / base[0][50]), 1),
        "p95": round(100 * (1 - fast[0][95] / base[0][95]), 1)}
    out["state_bytes_at_build"] = state0
    out["skipped_miss_first_variant"] = skipped
    return out


if __name__ == "__main__":
    print("loadavg", [round(x, 2) for x in os.getloadavg()])
    for seed in (20261215, 777):
        print("seed", seed, run(seed))
    print("production SystemRandom (unseeded, disclosed)",
          run(4242, production_rng=True))
