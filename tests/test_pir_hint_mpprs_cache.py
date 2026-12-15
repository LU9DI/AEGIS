import random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_mpprs import (MpprsHintClient, HintMiss,
    mpprs_server_answers)
from anonlab.pir_hint_mpprs_cache import CachedMpprsClient

def make(capacity=8, hints=3000, backups=500, n=1000, seed=1):
    rng = random.Random(seed)
    records = [rng.randbytes(32) for _ in range(n)]
    c = MpprsHintClient(records, ell=(0, 1, 1, 1), hints=hints,
        backups=backups, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True,
        promotion="greedy_consume")
    w = CachedMpprsClient(c, capacity=capacity,
        rng=random.Random(seed + 2),
        allow_insecure_rng_for_testing=True)
    return records, c, w

def request(records, c, w, x):
    p = w.begin_request(x)
    ans = [mpprs_server_answers(c, s, p.sks[s - 1])
           for s in range(1, c.servers)]
    return w.finish_request(p, ans)

class TestCache(unittest.TestCase):
    def test_repeat_hit_dummy_exact_one_query_per_slot(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        self.assertEqual(request(records, c, w, x), records[x])
        self.assertEqual(w.last_kind, "real")
        for _ in range(20):
            self.assertEqual(request(records, c, w, x), records[x])
            self.assertEqual(w.last_kind, "dummy")
        self.assertEqual(w.hits, 20)
        self.assertEqual(w.dummy_queries, 20)
        self.assertEqual(c.queries, 21)  # dummy spends the slot
        self.assertEqual(list(w.cache), [x])  # dummy not cached

    def test_lru_eviction_and_invalidate(self):
        records, c, w = make(capacity=2)
        xs = [i for i in range(len(records)) if c.pos[i]][:3]
        for x in xs:
            self.assertEqual(request(records, c, w, x), records[x])
        self.assertEqual(len(w.cache), 2)
        self.assertNotIn(xs[0], w.cache)
        w.invalidate(xs[2])
        self.assertNotIn(xs[2], w.cache)
        self.assertEqual(request(records, c, w, xs[2]), records[xs[2]])
        self.assertEqual(w.last_kind, "real")

    def test_miss_propagates_and_state_priced_at_capacity(self):
        records, c, w = make(capacity=8, hints=1, backups=50)
        uncovered = next(i for i in range(len(records))
                         if not c.pos[i])
        with self.assertRaises(HintMiss):
            w.begin_request(uncovered)
        self.assertEqual(w.state_bytes(),
                         c.state_bytes() + 8 * c.rec_len)

    def test_rng_guard(self):
        records, c, w = make()
        with self.assertRaises(ValueError):
            CachedMpprsClient(c, rng=random.Random(1))

if __name__ == "__main__":
    unittest.main()
