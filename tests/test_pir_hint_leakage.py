"""Regression guard for KNOWN multi-query hint leakage (2026-12-15).

Asserts the documented flaw exists in the self-refresh construction
so a future fix must update the analysis doc
(experiments/AEGIS-PIR-HINT-LEAKAGE-ZK-2026-12-15.md) deliberately.
Also covers salted-hash record authenticity (PQ prototype).
"""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "experiments"))
from bench_hint_leakage_zk import LinkAdversary, record_hash  # noqa
from anonlab.pir_hint_multiserver import (  # noqa: E402
    HintMiss, MultiServerHintClient, hint_server_answer)

N, C, REC = 400, 20, 32
M = N // C


class TestHintLeakage(unittest.TestCase):
    def test_reuse_diff_recovers_target(self):
        rng = random.Random(7)
        records = [rng.randbytes(REC) for _ in range(N)]
        client = MultiServerHintClient(
            records, chunks=C, hints=300, pool_per_chunk=3,
            rng=random.Random(8), allow_insecure_rng_for_testing=True)
        adv = LinkAdversary(C, 0)
        # bench adversary uses global M; patch via chunk size 20 here
        import bench_hint_leakage_zk as bench
        old = bench.M
        bench.M = M
        try:
            exact = answered = 0
            for _ in range(3000):
                x = rng.randrange(N)
                try:
                    p = client.begin_query(x)
                except HintMiss:
                    continue
                per = C // 4
                answers = [hint_server_answer(
                    records, chunk_size=M, first_chunk=s * per,
                    vector=v)
                    for s, v in enumerate(client.server_vectors(p))]
                self.assertEqual(client.finish_query(p, answers),
                                 records[x])
                exact += adv.observe(p.vector) == x
                answered += 1
        finally:
            bench.M = old
        # Known flaw: far above 1% privacy bar / 1/N baseline.
        self.assertGreater(exact / answered, 0.5)

    def test_hash_authenticity_detects_tamper_and_substitution(self):
        rec = b"a" * 16 + b"salt-salt-salt-1"
        h = record_hash(5, rec)
        self.assertEqual(record_hash(5, rec), h)
        flipped = bytes([rec[0] ^ 1]) + rec[1:]
        self.assertNotEqual(record_hash(5, flipped), h)
        self.assertNotEqual(record_hash(6, rec), h)  # index-bound


if __name__ == "__main__":
    unittest.main()
