"""Pair-shared puncture: share reconstruction + 1-bit list leak.
Pre-registered AEGIS-PIR-MPPRS-THRESHOLD2-2026-12-15.md."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "experiments"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bench_hint_mpprs_threshold2 import (  # noqa: E402
    PAIRS, in_support, parity_mask, real_lists, share_list)
from anonlab.pir_hint_mpprs import MpprsHintClient  # noqa: E402


class TestPairShared(unittest.TestCase):
    def setUp(self):
        rng = random.Random(42)
        self.records = [rng.randbytes(64) for _ in range(1000)]
        self.client = MpprsHintClient(
            self.records, ell=(0, 1, 1, 1), hints=500, backups=50,
            rng=random.Random(7),
            allow_insecure_rng_for_testing=True)

    def test_pairs_at_most_one_list_per_pair(self):
        from itertools import combinations
        for pair in combinations(range(4), 2):
            got = [i for i, pr in enumerate(PAIRS)
                   if set(pr) == set(pair)]
            self.assertLessEqual(len(got), 1)

    def test_dense_share_reconstructs_and_bit_leak(self):
        c = self.client
        rng = random.Random(1)
        done = 0
        for x in range(0, 1000, 37):
            try:
                p = c.begin_query(x)
            except Exception:
                continue
            parities = []
            for s, lst in enumerate(real_lists(c, p), start=1):
                self.assertTrue(in_support(s, lst, x, c.offset))
                self.assertEqual(
                    sum(in_support(s, lst, cand, c.offset)
                        for cand in range(c.n_pad)),
                    c.n_pad // 2)
                a, b = share_list(lst, c.n_pad, rng)
                self.assertEqual(bin(a ^ b).count("1"), len(lst))
                parities.append(parity_mask(c.ints, a)
                                ^ parity_mask(c.ints, b))
            ans = []
            for s in range(1, c.servers):
                row = [bytes(64)] * c.rlen[s]
                row[p.ys[s]] = parities[s - 1].to_bytes(
                    64, "little")
                ans.append(tuple(row))
            self.assertEqual(c.finish_query(p, ans),
                             self.records[x])
            done += 1
        self.assertGreater(done, 10)


if __name__ == "__main__":
    unittest.main()
