#!/usr/bin/env python3
"""Hint PIR total-cost refinement (2026-12-15) — measurement only.

Extends bench_hint_parity_prototype.py: counts ALL costs — offline
preprocessing (wall+CPU, RSS delta, storage incl. indices), client
query generation on BOTH sides (hint lookup vs native mask gen),
online p50/p95, bytes, and amortized cost assuming one hint burned
per query (epoch = H queries; refresh/reuse leakage out of scope).
Same fixture/sketch caveats as v1: not secure, no privacy claim,
single-server sketch of an IT multi-server direction; adoption is
Lucas's decision, nothing here is on by default.
Pre-registered criterion: exact 400/400 AND hint_total p95 <=
0.25x native_total p95 in both runs (see alternatives doc).
"""
import os
import resource
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from anonlab.pir_two_server import PirReferenceServer, make_query_pair

N, REC, CHUNKS, HINTS, SEED = 10_000, 1024, 100, 2000, 20261215
CHUNK = N // CHUNKS
rng = np.random.default_rng(SEED)
db = rng.integers(0, 256, size=(N, REC), dtype=np.uint8)
db64 = db.view(np.uint64).reshape(N, REC // 8)

rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
t0, c0 = time.perf_counter(), time.process_time()
hint_idx = (rng.integers(0, CHUNK, size=(HINTS, CHUNKS))
            + np.arange(CHUNKS) * CHUNK).astype(np.int32)
# Chunked accumulate: v1 gather materialized HxCx128 u64 (~195 MiB temp,
# 0.318 s); per-chunk XOR is identical output, ~12x faster, ~2 MiB RSS.
hint_parity = np.zeros((HINTS, REC // 8), dtype=np.uint64)
for _c in range(CHUNKS):
    hint_parity ^= db64[hint_idx[:, _c]]
offline_s = time.perf_counter() - t0
offline_cpu = time.process_time() - c0
rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
covered = np.zeros(N, dtype=bool)
covered[hint_idx.ravel()] = True
# position lookup: first hint containing each record (client index)
pos = {}
for h in range(HINTS):
    for c in range(CHUNKS):
        pos.setdefault(int(hint_idx[h, c]), (h, c))
print(f"offline_wall={offline_s:.3f}s offline_cpu={offline_cpu:.3f}s "
      f"rss_delta_MiB={(rss1-rss0)/1024:.1f} coverage={covered.mean():.4f}")
print(f"storage parity_MiB={hint_parity.nbytes/2**20:.2f} "
      f"indices_MiB={hint_idx.nbytes/2**20:.2f} "
      f"total_MiB={(hint_parity.nbytes+hint_idx.nbytes)/2**20:.2f} "
      f"db_MiB={db.nbytes/2**20:.2f}")
print(f"bytes offline: db_download={db.nbytes} (or parity-only="
      f"{hint_parity.nbytes} if server-computed, trust differs); "
      f"online hint up={CHUNKS*4} down={REC}; native up={(N+7)//8} "
      f"down={REC} per server; direct up=4 down={REC}")

targets = [int(x) for x in rng.integers(0, N, size=400)]


def hint_total(x):
    h, c = pos[x]
    repl = c * CHUNK + (x - c * CHUNK + 1) % CHUNK
    idx = hint_idx[h].copy()
    idx[c] = repl
    server = np.bitwise_xor.reduce(db64[idx], axis=0)
    return (server ^ hint_parity[h] ^ db64[repl]).tobytes()


def hint_server(x):
    h, c = pos[x]
    idx = hint_idx[h].copy()
    idx[c] = c * CHUNK + (x - c * CHUNK + 1) % CHUNK
    return np.bitwise_xor.reduce(db64[idx], axis=0).tobytes()


exact = sum(hint_total(x) == db[x].tobytes() for x in targets)
print(f"exactness {exact}/400")
assert exact == 400

records = [db[i].tobytes() for i in range(N)]
srv = PirReferenceServer(records)
srv.precompute_native_blocks(5)


def native_total(x):
    mask = make_query_pair(N, x)[0]
    return srv.answer(mask)


def bench(fn, items, reps=5):
    times = []
    for _ in range(reps):
        for it in items:
            t = time.perf_counter_ns()
            fn(it)
            times.append(time.perf_counter_ns() - t)
    a = np.array(times) / 1e6
    return float(np.percentile(a, 50)), float(np.percentile(a, 95))


masks = {x: make_query_pair(N, x)[0] for x in set(targets)}
for run in (1, 2):
    order = [("direct", lambda x: db[x].tobytes()),
             ("hint_server", hint_server),
             ("hint_total", hint_total),
             ("native_answer", lambda x: srv.answer(masks[x])),
             ("native_total", native_total)]
    if run == 2:
        order.reverse()
    res = {name: bench(fn, targets) for name, fn in order}
    amort = res["hint_total"][0] + offline_s * 1e3 / HINTS
    saving = res["native_total"][0] - res["hint_total"][0]
    qstar = offline_s * 1e3 / saving if saving > 0 else float("inf")
    print(f"run{run} loadavg={tuple(round(v,2) for v in os.getloadavg())} " +
          " ".join(f"{k}=p50:{v[0]:.4f}/p95:{v[1]:.4f}ms"
                   for k, v in res.items()))
    print(f"run{run} hint_total/native_total p95="
          f"{res['hint_total'][1]/res['native_total'][1]:.3f} "
          f"p50={res['hint_total'][0]/res['native_total'][0]:.3f} "
          f"amortized_p50={amort:.4f}ms vs native_total_p50="
          f"{res['native_total'][0]:.4f}ms Q*={qstar:.0f} epoch_H={HINTS} "
          f"self_pays_within_epoch={qstar <= HINTS}")
