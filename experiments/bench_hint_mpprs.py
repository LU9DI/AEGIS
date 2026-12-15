"""mPPRS puncture bench. Pre-registered in
AEGIS-PIR-MPPRS-PUNCTURE-2026-12-15.md (d3a3a0d): S4 ell=
(0,1,1,1) down6 / S5 ell=(0,0,1,1,1) down7, H=14200, B=Q,
fixture/seeds identical to single-sided, baseline re-measured
same run. PASS experiment-only; threshold-1 collusion priced.
"""
from __future__ import annotations

import itertools
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted,
    mpprs_server_answers)
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss as BaseMiss,
    EpochExhausted as BaseExhausted, bucket_answer)

N, REC, Q, H = 10_000, 1024, 20_000, 19_500


def collusion_candidates(c, p, s, t):
    """Servers s<t collude. sk_t row t rerandomized at y_t vs
    sk_s full original row t identifies e_t by comparison;
    singletons i<t from sk_t; rows i>t from sk_s (ambiguous)."""
    sk_s, sk_t = p.sks[s - 1], p.sks[t - 1]
    fixed = 0
    for i in range(t):
        fixed ^= sk_t[i][0]
    diff = [x for x in range(len(sk_t[t]))
            if sk_t[t][x] != sk_s[t][x]]
    e_t_options = [sk_s[t][diff[0]]] if len(diff) == 1 \
        else list(sk_s[t])
    cands = set()
    for e_t in e_t_options:
        for combo in itertools.product(
                *(range(len(sk_s[i]))
                  for i in range(t + 1, c.servers))):
            cand = fixed ^ e_t
            for j, i in enumerate(range(t + 1, c.servers)):
                cand ^= sk_s[i][combo[j]]
            cands.add(cand)
    return cands


def single_consistent(c, p, s, cand):
    """Construct msk' containing cand puncturing to sk_s
    (except rerandomized entry): every candidate consistent."""
    sk = p.sks[s - 1]
    cur = cand
    ys = {}
    for i in range(c.servers - 1, s, -1):
        ys[i] = (cur >> c.offset[i]) & (c.rlen[i] - 1) \
            if c.ell[i] else 0
        cur ^= sk[i][ys[i]]
    ys[s] = (cur >> c.offset[s]) & (c.rlen[s] - 1) \
        if c.ell[s] else 0
    # free lower bits of original msk'[s][ys[s]] chosen so that
    # after xor, lower singletons cancel cur exactly
    need = cur
    for i in range(s):
        need ^= sk[i][0]
    entry_s = (ys[s] << c.offset[s]) | (need & ((1 << c.offset[s]) - 1))
    msk = []
    for i in range(c.servers):
        if i < s:
            e = sk[i][0]
            yi = (e >> c.offset[i]) & (c.rlen[i] - 1) \
                if c.ell[i] else 0
            row = [ (x << c.offset[i]) for x in range(c.rlen[i])]
            row[yi] = e
            msk.append(tuple(row))
        elif i == s:
            row = list(sk[i]); row[ys[s]] = entry_s
            msk.append(tuple(row))
        else:
            msk.append(tuple(sk[i]))
    ys2, residual = c.get_index(tuple(msk), cand)
    return residual == 0


def run_mpprs(seed, ell, records, targets):
    t0 = time.perf_counter()
    c = MpprsHintClient(records, ell=ell, hints=H, backups=Q,
                        rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True)
    offline = time.perf_counter() - t0
    state = c.state_bytes()
    answered = misses = guess = coll_exact = coll_n = 0
    consist_ok = consist_n = 0
    rng = random.Random(seed + 5)
    t0 = time.perf_counter()
    for qi, x in enumerate(targets):
        try:
            p = c.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        except EpochExhausted:
            break
        ans = [mpprs_server_answers(c, s, p.sks[s - 1])
               for s in range(1, c.servers)]
        assert c.finish_query(p, ans) == records[x]
        answered += 1
        est = 0
        for row in p.sks[0]:
            est ^= row[0]
        guess += (est == x)
        if qi % 200 == 0:
            for (s, t) in [(1, c.servers - 1)]:
                cands = collusion_candidates(c, p, s, t)
                coll_n += 1
                coll_exact += (cands == {x})
            for s in range(1, c.servers):
                consist_n += 1
                consist_ok += single_consistent(
                    c, p, s, rng.randrange(N))
    online = time.perf_counter() - t0
    return dict(ell=ell, seed=seed, answered=answered,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                down=c.download_records(),
                total_down=round(c.download_records() + N / Q, 3),
                eff_down_fallback=round(c.download_records()
                    + N / Q + 8 * misses / Q, 4),
                state_mib=round(state / 2**20, 3),
                server_xors=c.server_xors(),
                upload_b=c.upload_bytes(),
                offline_s=round(offline, 3),
                offline_ms_q=round(offline / Q * 1000, 4),
                online_ms_q=round(online / Q * 1000, 4),
                guess_rate=round(guess / max(answered, 1), 6),
                collusion_exact=f"{coll_exact}/{coll_n}",
                single_consistent=f"{consist_ok}/{consist_n}",
                padded_server_mib=round(c.n_pad * REC / 2**20, 2))


def run_baseline(seed, records, targets):
    t0 = time.perf_counter()
    c = BackupSwapHintClient(
        records, chunks=100, hints=2_000, backups=Q, servers=4,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    offline = time.perf_counter() - t0
    state = c.state_bytes()
    answered = misses = 0
    t0 = time.perf_counter()
    for x in targets:
        try:
            p = c.begin_query(x)
        except BaseMiss:
            misses += 1
            continue
        except BaseExhausted:
            break
        ans = [tuple(bucket_answer(records, chunk_size=100,
                                   bucket=b) for b in pair)
               for pair in c.server_buckets(p)]
        assert c.finish_query(p, ans) == records[x]
        answered += 1
    online = time.perf_counter() - t0
    return dict(baseline="single-sided", seed=seed,
                answered=answered, miss_rate=round(misses / Q, 5),
                down=8, total_down=round(8 + N / Q, 3),
                state_mib=round(state / 2**20, 3),
                server_xors=100, upload_b=88,
                offline_s=round(offline, 3),
                offline_ms_q=round(offline / Q * 1000, 4),
                online_ms_q=round(online / Q * 1000, 4))


if __name__ == "__main__":
    for seed in (20261215, 777):
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        targets = [rng.randrange(N) for _ in range(Q)]
        print(run_baseline(seed, records, targets), flush=True)
        print(run_mpprs(seed, (0, 1, 1, 1), records, targets),
              flush=True)
        print(run_mpprs(seed, (0, 0, 1, 1, 1), records, targets),
              flush=True)
