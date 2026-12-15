"""Pair-shared puncture bench. Pre-registered in
AEGIS-PIR-MPPRS-THRESHOLD2-2026-12-15.md (b80f166): real lists
additive-shared dense over n_pad, pairs (0,1)/(2,3)/(0,2),
down6, pair leaks 1 bit, adoption predicted FAIL on
server XORs/upload. Baseline re-measured same run.
"""
from __future__ import annotations

import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (  # noqa: E402
    MpprsHintClient, HintMiss, EpochExhausted)
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss as BaseMiss,
    EpochExhausted as BaseExhausted, bucket_answer)

N, REC, Q, H, SUB = 10_000, 1024, 20_000, 19_500, 200
PAIRS = ((0, 1), (2, 3), (0, 2))  # L_1, L_2, L_3


def share_list(lst, n_pad, rng):
    mask = 0
    for idx in lst:
        mask |= 1 << idx
    a = rng.getrandbits(n_pad)
    return a, a ^ mask


def parity_mask(ints, mask):
    acc = 0
    while mask:
        lsb = mask & -mask
        acc ^= ints[lsb.bit_length() - 1]
        mask ^= lsb
    return acc


def real_lists(client, pending):
    return [client.subsets(s, pending.sks[s - 1])[pending.ys[s]]
            for s in range(1, client.servers)]


def in_support(s, lst, x, offset=(11, 11, 12, 13)):
    """Posterior support of x given real list L_s (uniform over
    n_pad/2 candidates; derivation in results doc): the list
    element matching x above block s has block-s bit opposite
    x. Default offsets are the bench fixture ell=(0,1,1,1)."""
    bit = offset[s]
    t = [e for e in lst if (e >> (bit + 1)) == (x >> (bit + 1))]
    return len(t) == 1 and ((t[0] >> bit) & 1) != ((x >> bit) & 1)

def run_pairshared(seed, records, targets):
    t0 = time.perf_counter()
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=H,
                        backups=Q, rng=random.Random(seed + 1),
                        allow_insecure_rng_for_testing=True)
    offline = time.perf_counter() - t0
    state = c.state_bytes()
    rng = random.Random(seed + 9)
    answered = misses = bit_ok = bit_n = 0
    dense_exact = dense_n = 0
    server_xors = []
    dense_time = 0.0
    for x in targets:
        try:
            p = c.begin_query(x)
        except HintMiss:
            misses += 1
            continue
        except EpochExhausted:
            break
        lists = real_lists(c, p)
        for s, lst in enumerate(lists, start=1):
            bit_n += 1
            bit_ok += in_support(s, lst, x, c.offset)
        parities = []
        if dense_n < SUB:
            t0 = time.perf_counter()
            xors = 0
            for lst in lists:
                a, b = share_list(lst, c.n_pad, rng)
                xors += bin(a).count("1") + bin(b).count("1")
                parities.append(parity_mask(c.ints, a)
                                ^ parity_mask(c.ints, b))
            dense_time += time.perf_counter() - t0
            server_xors.append(xors)
            dense_n += 1
        else:
            for lst in lists:
                acc = 0
                for idx in lst:
                    acc ^= c.ints[idx]
                parities.append(acc)
        ans = []
        for s in range(1, c.servers):
            row = [bytes(REC)] * c.rlen[s]
            row[p.ys[s]] = parities[s - 1].to_bytes(REC, "little")
            ans.append(tuple(row))
        ok = c.finish_query(p, ans) == records[x]
        assert ok
        answered += 1
        if dense_n <= SUB and answered <= SUB:
            dense_exact += ok
    return dict(variant="pair-shared", seed=seed,
                answered=answered,
                miss_rate=round(misses / Q, 5),
                completion=round((answered + misses) / Q, 5),
                down=6, total_down=6.5,
                state_mib=round(state / 2**20, 3),
                upload_b=6 * c.n_pad // 8,
                server_xors_mean=round(
                    sum(server_xors) / len(server_xors), 1),
                offline_ms_q=round(offline / Q * 1000, 4),
                dense_online_ms_q=round(
                    dense_time / dense_n * 1000, 3),
                dense_exact=f"{dense_exact}/{dense_n}",
                list_support_check=f"{bit_ok}/{bit_n}",
                pair_candidates=c.n_pad // 2,
                pair_exact_guess_bound=f"1/{c.n_pad // 2}")


def run_baseline(seed, records, targets):
    c = BackupSwapHintClient(
        records, chunks=100, hints=2_000, backups=Q, servers=4,
        rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    state = c.state_bytes()
    answered = misses = 0
    sub_time = 0.0
    for x in targets:
        try:
            p = c.begin_query(x)
        except BaseMiss:
            misses += 1
            continue
        except BaseExhausted:
            break
        t0 = time.perf_counter() if answered < SUB else None
        ans = [tuple(bucket_answer(records, chunk_size=100,
                                   bucket=b) for b in pair)
               for pair in c.server_buckets(p)]
        assert c.finish_query(p, ans) == records[x]
        if t0 is not None:
            sub_time += time.perf_counter() - t0
        answered += 1
    return dict(baseline="single-sided", seed=seed,
                answered=answered, miss_rate=round(misses / Q, 5),
                down=8, total_down=8.5,
                state_mib=round(state / 2**20, 3),
                server_xors=100, upload_b=88,
                sub_online_ms_q=round(sub_time / SUB * 1000, 3))


if __name__ == "__main__":
    for seed in (20261215, 777):
        rng = random.Random(seed)
        records = [rng.randbytes(REC) for _ in range(N)]
        targets = [rng.randrange(N) for _ in range(Q)]
        print(run_baseline(seed, records, targets), flush=True)
        print(run_pairshared(seed, records, targets), flush=True)
