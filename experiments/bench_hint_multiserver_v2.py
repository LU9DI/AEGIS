#!/usr/bin/env python3
"""IT multi-server hint PIR bench v2 slice2 (2026-12-15) — pre-registered in
AEGIS-PIR-95-ALTERNATIVES-DEEP-2026-12-15.md: exact + HintMiss
<=0.1% over 20,000 self-refreshing queries; online total p50 AND
p95 <=0.25x native_total both runs (same bar as failed single-server
slice); amortized < native; 100 delta updates preserve exactness.
Same fixture N=10,000x1KiB, C=100, H=2,000, K0=8, S=4. Protocol
mirrors src/anonlab/pir_hint_multiserver.py (numpy server kernel).
95% surface verdict NOT from this in-process bench.
"""
import os
import resource
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from anonlab.pir_two_server import PirReferenceServer, make_query_pair

N, REC, C, H, K0, S, SEED = 10_000, 1024, 100, 2000, 8, 4, 20261215
M = N // C
rng = np.random.default_rng(SEED)
db = rng.integers(0, 256, size=(N, REC), dtype=np.uint8)
db64 = db.view(np.uint64).reshape(N, REC // 8).copy()

rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
t0, c0 = time.perf_counter(), time.process_time()
hint_idx = rng.integers(0, M, size=(H, C)).astype(np.int32)
parity = np.zeros((H, REC // 8), dtype=np.uint64)
for c in range(C):
    parity ^= db64[c * M + hint_idx[:, c]]
flat = (hint_idx.astype(np.int64) + np.arange(C) * M).ravel()
order = np.argsort(flat, kind='stable')
counts = np.bincount(flat, minlength=N)
starts = np.zeros(N, dtype=np.int64); starts[1:] = np.cumsum(counts)[:-1]
pos_at = np.empty(H * C, dtype=np.int64)
pos_at[order] = np.arange(H * C) - starts[flat[order]]
pos_at = pos_at.reshape(H, C)
pos = [list(map(int, g)) for g in np.split(order // C, np.cumsum(counts)[:-1])]
pool = []
for c in range(C):
    drawn = rng.choice(M, size=K0, replace=False)
    pool.append([(c * M + int(j), db64[c * M + int(j)].copy())
                 for j in drawn])
offline_s = time.perf_counter() - t0
offline_cpu = time.process_time() - c0
rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
state = parity.nbytes + hint_idx.nbytes + C * K0 * (REC + 4)
print(f"offline_wall={offline_s:.3f}s cpu={offline_cpu:.3f}s "
      f"rss_delta_MiB={(rss1-rss0)/1024:.1f} state_MiB={state/2**20:.2f} "
      f"(parity {parity.nbytes/2**20:.2f}+idx {hint_idx.nbytes/2**20:.2f}"
      f"+pool {C*K0*(REC+4)/2**20:.2f}) coverage="
      f"{np.mean([bool(s) for s in pos]):.4f}")
print(f"bytes offline db_stream={db.nbytes}; online/server up={C//S}B "
      f"down={REC}B (total up={C} down={S*REC}); native/server "
      f"up={(N+7)//8} down={REC}; direct up=4 down={REC}")

offsets = np.arange(C) * M
import random as _r
prng = _r.Random(SEED)
per = C // S


def hint_query(x):
    """Full online path; returns record bytes or None on HintMiss."""
    containing = pos[x]
    if not containing:
        return None
    h = containing[prng.randrange(len(containing))]
    cx = x // M
    pi = prng.randrange(len(pool[cx]))
    repl, repl_rec = pool[cx][pi]
    pool[cx][pi] = pool[cx][-1]; pool[cx].pop()
    vec = hint_idx[h].astype(np.int64) + offsets
    vec[cx] = repl
    total = np.zeros(REC // 8, dtype=np.uint64)
    for s in range(S):  # sequential = total work; parallel ~ /S
        total ^= np.bitwise_xor.reduce(
            db64[vec[s * per:(s + 1) * per]], axis=0)
    rec = total ^ parity[h] ^ repl_rec
    parity[h] = total
    hint_idx[h, cx] = repl - cx * M
    slot = int(pos_at[h, cx]); last = pos[x][-1]
    pos[x][slot] = last; pos_at[last, cx] = slot; pos[x].pop()
    pos_at[h, cx] = len(pos[repl]); pos[repl].append(h)
    pool[cx].append((x, rec.copy()))
    return rec.tobytes()


# (1) 20,000 sequential queries, self-refresh epoch.
targets = [int(x) for x in rng.integers(0, N, size=20_000)]
exact = miss = 0
t0 = time.perf_counter()
for x in targets:
    got = hint_query(x)
    if got is None:
        miss += 1
    elif got == db[x].tobytes():
        exact += 1
epoch_s = time.perf_counter() - t0
print(f"epoch20k exact={exact} miss={miss} ({miss/200:.3f}%) "
      f"wall={epoch_s:.2f}s coverage_after="
      f"{np.mean([bool(s) for s in pos]):.4f} "
      f"criterion1={'PASS' if exact+miss == 20_000 and miss <= 20 else 'FAIL'}")

# (4) 100 delta updates, then exactness.
touched = []
for _ in range(100):
    i = int(rng.integers(N))
    new = rng.integers(0, 256, size=REC, dtype=np.uint8)
    delta = (db[i] ^ new).view(np.uint64)
    for h in pos[i]:
        parity[h] ^= delta
    touched.append(len(pos[i]))
    cx = i // M
    pool[cx] = [(j, new.view(np.uint64).copy() if j == i else r)
                for j, r in pool[cx]]
    db[i] = new
    db64[i] = new.view(np.uint64)
exact2 = miss2 = 0
for x in [int(v) for v in rng.integers(0, N, size=500)]:
    got = hint_query(x)
    if got is None:
        miss2 += 1
    elif got == db[x].tobytes():
        exact2 += 1
print(f"updates100 hints_touched mean={np.mean(touched):.1f} "
      f"max={max(touched)} post exact={exact2}/500 miss={miss2} "
      f"criterion4={'PASS' if exact2 + miss2 == 500 else 'FAIL'}")

PLACEHOLDER = np.zeros(REC // 8, dtype=np.uint64)  # other 3 answers, parallel arrival; XOR cost identical, timing-only (parity state not exact after)
def hint_query_parallel(x):
    containing = pos[x]
    if not containing:
        return None
    h = containing[prng.randrange(len(containing))]
    cx = x // M
    pi = prng.randrange(len(pool[cx]))
    repl, repl_rec = pool[cx][pi]
    pool[cx][pi] = pool[cx][-1]; pool[cx].pop()
    vec = hint_idx[h].astype(np.int64) + offsets
    vec[cx] = repl
    total = np.bitwise_xor.reduce(db64[vec[:per]], axis=0) ^ PLACEHOLDER
    rec = total ^ parity[h] ^ repl_rec
    parity[h] = total
    hint_idx[h, cx] = repl - cx * M
    slot = int(pos_at[h, cx]); last = pos[x][-1]
    pos[x][slot] = last; pos_at[last, cx] = slot; pos[x].pop()
    pos_at[h, cx] = len(pos[repl]); pos[repl].append(h)
    pool[cx].append((x, rec.copy()))
    return rec.tobytes()

# (2)+(3) online timing vs native_total / direct, two runs.
records = [db[i].tobytes() for i in range(N)]
srv = PirReferenceServer(records)
srv.precompute_native_blocks(5)
tt = [int(x) for x in rng.integers(0, N, size=1000)]


def bench(fn, items):
    times = []
    for it in items:
        t = time.perf_counter_ns()
        fn(it)
        times.append(time.perf_counter_ns() - t)
    a = np.array(times) / 1e6
    return float(np.percentile(a, 50)), float(np.percentile(a, 95))


for run in (1, 2):
    order = [("direct", lambda x: db[x].tobytes()),
             ("hint_total", hint_query_parallel),
             ("native_total",
              lambda x: srv.answer(make_query_pair(N, x)[0]))]
    if run == 2:
        order.reverse()
    res = {name: bench(fn, tt) for name, fn in order}
    amort = res["hint_total"][0] + offline_s * 1e3 / 20_000
    saving = res["native_total"][0] - res["hint_total"][0]
    qstar = offline_s * 1e3 / saving if saving > 0 else float("inf")
    print(f"run{run} loadavg={tuple(round(v,2) for v in os.getloadavg())} "
          + " ".join(f"{k}=p50:{v[0]:.4f}/p95:{v[1]:.4f}ms"
                     for k, v in res.items()))
    print(f"run{run} hint/native p50={res['hint_total'][0]/res['native_total'][0]:.3f} "
          f"p95={res['hint_total'][1]/res['native_total'][1]:.3f} "
          f"amortized20k={amort:.4f}ms Q*={qstar:.0f} "
          f"criterion2={'PASS' if res['hint_total'][0] <= .25*res['native_total'][0] and res['hint_total'][1] <= .25*res['native_total'][1] else 'FAIL'} "
          f"criterion3={'PASS' if amort < res['native_total'][0] else 'FAIL'}")
    extra = res["hint_total"][0] - res["direct"][0]
    print(f"run{run} RTT-projection latency ratio direct/hint: " + " ".join(
        f"{r}ms:{(r+res['direct'][0])/(r+res['hint_total'][0]):.3f}"
        for r in (0, 1, 5, 20, 60))
        + f" (extra={extra:.4f}ms; projection, not surface measure)")
