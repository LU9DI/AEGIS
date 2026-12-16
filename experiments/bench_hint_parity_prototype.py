#!/usr/bin/env python3
"""Piano-style parity-hint PIR prototype (2026-12-15) — measurement only.

Simplified construction sketch, NOT a secure implementation and no
privacy claim: DB split into C chunks; client offline stores H hint
parities, each XOR of one seeded-random record per chunk. Online the
server XORs C records (hint set with target slot replaced by another
record in its chunk); client recovers target = hint ^ server ^
replacement. Exactness asserted. Real Piano uses PRF-compressed hint
sets, replacement entries and hint refresh after use; refresh/reuse
leakage, update handling and ZK parity are out of scope here.

Fixture: N=10,000 x 1 KiB seeded synthetic records (same as native
answer benches). Baselines in-process, same fixture: direct record
copy, and current native subset answer (width 5) via
PirReferenceServer. Interleaved alternating order, two runs.
"""
import os
import statistics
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

# Offline: hint sets (one index per chunk) + parities.
t0 = time.perf_counter()
hint_idx = (rng.integers(0, CHUNK, size=(HINTS, CHUNKS))
            + np.arange(CHUNKS) * CHUNK)
hint_parity = np.bitwise_xor.reduce(db64[hint_idx], axis=1)
offline_s = time.perf_counter() - t0
covered = np.zeros(N, dtype=bool)
covered[hint_idx.ravel()] = True
print(f"offline_s={offline_s:.3f} hint_storage_MiB="
      f"{hint_parity.nbytes/2**20:.2f} coverage={covered.mean():.4f} "
      f"db_MiB={db.nbytes/2**20:.2f}")

# Queries: random targets, first hint containing target, replacement
# = another record in target chunk.
targets = rng.integers(0, N, size=400)
queries = []
for x in targets:
    c, within = divmod(int(x), CHUNK)
    hits = np.nonzero(hint_idx[:, c] == x)[0]
    assert len(hits), f"target {x} uncovered"
    h = int(hits[0])
    repl = c * CHUNK + (within + 1) % CHUNK
    idx = hint_idx[h].copy()
    idx[c] = repl
    queries.append((int(x), h, repl, idx))


def hint_online(q):
    x, h, repl, idx = q
    server = np.bitwise_xor.reduce(db64[idx], axis=0)
    rec = server ^ hint_parity[h] ^ db64[repl]
    return rec.tobytes()


def hint_server_only(q):
    return np.bitwise_xor.reduce(db64[q[3]], axis=0).tobytes()


for q in queries[:50]:
    assert hint_online(q) == db[q[0]].tobytes(), "exactness FAIL"
print("exactness OK (50 queries)")

records = [db[i].tobytes() for i in range(N)]
srv = PirReferenceServer(records)
srv.precompute_native_blocks(5)
masks = [make_query_pair(N, q[0])[0] for q in queries]


def bench(fn, items, reps=5):
    times = []
    for _ in range(reps):
        for it in items:
            t = time.perf_counter_ns()
            fn(it)
            times.append(time.perf_counter_ns() - t)
    return statistics.median(times) / 1e6  # ms


for run in (1, 2):
    order = [("direct", lambda q: db[q[0]].tobytes(), queries),
             ("hint_server", hint_server_only, queries),
             ("hint_online_total", hint_online, queries),
             ("native_answer", srv.answer, masks)]
    if run == 2:
        order.reverse()
    res = {}
    for name, fn, items in order:
        res[name] = bench(fn, items)
    print(f"run{run} loadavg={os.getloadavg()} " +
          " ".join(f"{k}={v:.4f}ms" for k, v in res.items()) +
          f" hint_server/native={res['hint_server']/res['native_answer']:.3f}"
          f" hint_total/direct_speed={res['direct']/res['hint_online_total']:.3f}x"
          f" native/direct_speed={res['direct']/res['native_answer']:.3f}x")
