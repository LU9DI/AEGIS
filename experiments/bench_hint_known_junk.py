"""Known-parity junk download-4 distinguisher bench.
Pre-registered AEGIS-PIR-KNOWN-JUNK-2026-12-15.md (e6c53a4)."""
from __future__ import annotations
import random
from collections import Counter

N, C, M, H, Q = 10_000, 100, 100, 2_000, 20_000

def run(seed, pool_r):
    rng = random.Random(seed)
    pool = [[] for _ in range(C)]
    if pool_r:
        for v in rng.sample(range(N), pool_r):
            pool[v // M].append(v % M)
    # hints: [subset list, coord dict]; pos record -> hint ids
    hints, pos = [], [set() for _ in range(N)]
    for h in range(H):
        subset = sorted(rng.sample(range(C), C // 2 + 1))
        coord = {ch: rng.randrange(M) for ch in subset}
        hints.append([subset, coord])
        for ch in subset:
            pos[ch * M + coord[ch]].add(h)
    counts = [Counter() for _ in range(C)]
    cand = guess = in_cand = scored = failures = 0
    for i in range(Q):
        x = rng.randrange(N)
        cx = x // M
        containing = pos[x]
        if not containing:
            continue
        hid = rng.choice(sorted(containing))
        subset, coord = hints[hid]
        real = [ch for ch in subset if ch != cx]
        vector = [None] * C
        for ch in real:
            vector[ch] = coord[ch]
        for ch in range(C):
            if vector[ch] is None:
                if pool_r and pool[ch]:
                    vector[ch] = rng.choice(pool[ch])
                elif pool_r:
                    failures += 1
                    vector[ch] = rng.randrange(M)
                else:
                    vector[ch] = rng.randrange(M)
        if i >= 1000:
            rate = 0.0075 if pool_r == 8192 else 0.012
            junk = [ch for ch in range(C)
                    if counts[ch][vector[ch]] > rate * i]
            cand += len(junk)
            in_cand += cx in junk
            if junk:
                g = max(junk, key=lambda ch: (
                    counts[ch][vector[ch]], -ch))
                guess += g == cx
            scored += 1
        for ch in range(C):
            counts[ch][vector[ch]] += 1
        # burn + promote backup side (fresh coords, contains x)
        for ch in subset:
            pos[ch * M + coord[ch]].discard(hid)
        side = [ch for ch in rng.sample(range(C), C // 2)
                if ch != cx]
        new_subset = sorted(side + [cx])
        new_coord = {ch: rng.randrange(M) for ch in side}
        new_coord[cx] = x % M
        hints[hid] = [new_subset, new_coord]
        for ch in new_subset:
            pos[ch * M + new_coord[ch]].add(hid)
    return dict(seed=seed, pool_r=pool_r, scored=scored,
        mean_candidate=round(cand / scored, 2),
        cx_in_candidate=round(in_cand / scored, 4),
        exact_chunk_guess=round(guess / scored, 4),
        junk_failures=failures)

if __name__ == "__main__":
    for seed in (333019, 444023):
        for pool_r in (2048, 8192, 0):
            print(run(seed, pool_r), flush=True)
