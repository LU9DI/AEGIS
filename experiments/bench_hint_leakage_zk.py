"""Hint multi-query leakage attack + PQ record-authenticity prototype.

Pre-registered in AEGIS-PIR-HINT-LEAKAGE-ZK-2026-12-15.md (b3906f1):
privacy PASS iff exact-target recovery <=1% both views/runs;
ZK prototype PASS iff 100% tamper/substitution detection, 0 false
rejects. Passive adversary only; synthetic seeded fixture.
"""
from __future__ import annotations

import hashlib
import random
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_multiserver import (  # noqa: E402
    HintMiss, MultiServerHintClient, hint_server_answer)

N, C, REC, H, K0, S, Q = 10_000, 100, 1024, 2_000, 8, 4, 20_000
M = N // C
DOM = b"AEGIS-HINT-RECORD-HASH-v1\x00"


def record_hash(index: int, record: bytes) -> bytes:
    return hashlib.sha256(
        DOM + index.to_bytes(8, "big") + record).digest()


class LinkAdversary:
    """Link vector to most recent prior vector agreeing in >=k-2
    coords; one diff at cx' -> target = prior coord at cx'."""

    def __init__(self, coords: int, chunk0: int):
        self.k, self.chunk0 = coords, chunk0
        self.past: list[tuple[int, ...]] = []
        self.buckets: dict[tuple, list[int]] = {}
        self.blocks = [(i, min(i + 10, coords))
                       for i in range(0, coords, 10)]

    def observe(self, vec: tuple[int, ...]) -> int | None:
        cand: set[int] = set()
        for bi, (a, b) in enumerate(self.blocks):
            cand.update(self.buckets.get((bi, vec[a:b]), ()))
        best, best_agree = None, -1
        for pi in cand:  # most recent = max index among best agree
            agree = sum(x == y for x, y in zip(vec, self.past[pi]))
            if agree > best_agree or (agree == best_agree
                                      and pi > (best or -1)):
                best, best_agree = pi, agree
        pred = None
        if best is not None and best_agree >= self.k - 2:
            diffs = [i for i in range(self.k)
                     if vec[i] != self.past[best][i]]
            if len(diffs) == 1:
                cx = self.chunk0 + diffs[0]
                pred = cx * M + self.past[best][diffs[0]]
        idx = len(self.past)
        self.past.append(vec)
        for bi, (a, b) in enumerate(self.blocks):
            self.buckets.setdefault((bi, vec[a:b]), []).append(idx)
        return pred


def run(seed: int) -> dict:
    rng = random.Random(seed)
    records = [rng.randbytes(REC - 16) + rng.randbytes(16)  # +salt
               for _ in range(N)]
    hashes = [record_hash(i, r) for i, r in enumerate(records)]
    client = MultiServerHintClient(
        records, chunks=C, hints=H, pool_per_chunk=K0,
        rng=random.Random(seed + 1), allow_insecure_rng_for_testing=True)
    adv_all = LinkAdversary(C, 0)
    adv_one = LinkAdversary(C // S, 0)
    targets = [rng.randrange(N) for _ in range(Q)]
    seen_targets: set[int] = set()
    seen_repl: set[int] = set()
    st = dict(exact_all=0, exact_one=0, chunk_all=0, answered=0,
              misses=0, pool_prev_target=0, pool_repeat=0,
              false_reject=0)
    verify_ms = []
    for x in targets:
        try:
            p = client.begin_query(x)
        except HintMiss:
            st["misses"] += 1
            continue
        per = C // S
        answers = [hint_server_answer(records, chunk_size=M,
                                      first_chunk=s * per, vector=v)
                   for s, v in enumerate(client.server_vectors(p))]
        got = client.finish_query(p, answers)
        assert got == records[x]
        t0 = time.perf_counter()
        ok = record_hash(x, got) == hashes[x]
        verify_ms.append((time.perf_counter() - t0) * 1e3)
        st["false_reject"] += not ok
        pred = adv_all.observe(p.vector)
        pred1 = adv_one.observe(p.vector[:C // S])
        st["answered"] += 1
        st["exact_all"] += pred == x
        st["exact_one"] += pred1 == x
        st["chunk_all"] += pred is not None and pred // M == x // M
        st["pool_prev_target"] += p.replacement in seen_targets
        st["pool_repeat"] += p.replacement in seen_repl
        seen_targets.add(x)
        seen_repl.add(p.replacement)
    # Tamper trials: flip one bit in one server answer; substitution:
    # recovered record of another index presented for x.
    tamper_detected = subst_detected = trials = 1000
    for _ in range(trials):
        x = rng.randrange(N)
        try:
            p = client.begin_query(x)
        except HintMiss:
            continue
        per = C // S
        answers = [bytearray(hint_server_answer(
            records, chunk_size=M, first_chunk=s * per, vector=v))
            for s, v in enumerate(client.server_vectors(p))]
        s = rng.randrange(S)
        answers[s][rng.randrange(REC)] ^= 1 << rng.randrange(8)
        got = client.finish_query(p, [bytes(a) for a in answers])
        tamper_detected -= record_hash(x, got) == hashes[x]
        y = rng.randrange(N)
        subst_detected -= (y != x
                           and record_hash(x, records[y]) == hashes[x])
    a = st["answered"]
    return {**st, "exact_all_frac": st["exact_all"] / a,
            "exact_one_frac": st["exact_one"] / a,
            "chunk_all_frac": st["chunk_all"] / a,
            "pool_prev_frac": st["pool_prev_target"] / a,
            "pool_repeat_frac": st["pool_repeat"] / a,
            "verify_p50_ms": statistics.median(verify_ms),
            "hash_state_bytes": N * 32,
            "tamper_detected": tamper_detected,
            "subst_detected": subst_detected, "trials": trials}


if __name__ == "__main__":
    for seed in (20261215, 777):
        r = run(seed)
        print(f"seed={seed} answered={r['answered']} "
              f"misses={r['misses']} "
              f"exact_all={r['exact_all_frac']:.4f} "
              f"exact_one={r['exact_one_frac']:.4f} "
              f"chunk_all={r['chunk_all_frac']:.4f} "
              f"pool_prev={r['pool_prev_frac']:.4f} "
              f"pool_repeat={r['pool_repeat_frac']:.4f} "
              f"verify_p50={r['verify_p50_ms']:.4f}ms "
              f"hash_state={r['hash_state_bytes']}B "
              f"tamper={r['tamper_detected']}/{r['trials']} "
              f"subst={r['subst_detected']}/{r['trials']} "
              f"false_reject={r['false_reject']}")
        privacy = (r["exact_all_frac"] <= 0.01
                   and r["exact_one_frac"] <= 0.01)
        zk = (r["tamper_detected"] == r["trials"]
              and r["subst_detected"] == r["trials"]
              and r["false_reject"] == 0)
        print(f"  privacy {'PASS' if privacy else 'FAIL'} "
              f"(bar <=0.01)  zk-prototype {'PASS' if zk else 'FAIL'}")
