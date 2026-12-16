"""Cache+dummy transfer to standing down-8 backup-swap client.
Pre-registered in experiments/AEGIS-PIR-DOWN8-ZIPF-CACHE-2026-12-15.md:
CachedMpprsClient reused duck-typed (pos/n/rec_len/begin/finish);
no src change, nothing adopted."""
import random, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (
    BackupSwapHintClient, HintMiss, bucket_answer)
from anonlab.pir_hint_mpprs_cache import (
    CacheStale, CachedHintClient, CachedMpprsClient)

def make(capacity=8, hints=2000, backups=500, n=1000, seed=1):
    rng = random.Random(seed)
    records = [rng.randbytes(32) for _ in range(n)]
    c = BackupSwapHintClient(records, chunks=20, hints=hints,
        backups=backups, servers=4, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True, single_sided=True)
    w = CachedMpprsClient(c, capacity=capacity,
        rng=random.Random(seed + 2),
        allow_insecure_rng_for_testing=True)
    return records, c, w

def request(records, c, w, x):
    p = w.begin_request(x)
    ans = [tuple(bucket_answer(records, chunk_size=c.chunk_size,
                                bucket=b) for b in pair)
           for pair in c.server_buckets(p)]
    return w.finish_request(p, ans)

class TestCacheBackupSwap(unittest.TestCase):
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

    def test_miss_propagates_and_state_priced_at_capacity(self):
        records, c, w = make(capacity=8, hints=1, backups=50)
        uncovered = next(i for i in range(len(records))
                         if not c.pos[i])
        with self.assertRaises(HintMiss):
            w.begin_request(uncovered)
        self.assertEqual(w.state_bytes(),
                         c.state_bytes() + 8 * c.rec_len)

    def test_skewed_repeats_exact(self):
        records, c, w = make(capacity=64, hints=3000, backups=2000)
        hot = [i for i in range(len(records)) if c.pos[i]][:5]
        rng = random.Random(9)
        for _ in range(300):
            x = hot[min(4, int(rng.expovariate(1.0)))]
            self.assertEqual(request(records, c, w, x), records[x])
        self.assertGreater(w.hits, 200)

def answers_for(records, c, p):
    return [tuple(bucket_answer(records, chunk_size=c.chunk_size,
                                bucket=b) for b in pair)
            for pair in c.server_buckets(p)]

class TestCacheStandingIntegration(unittest.TestCase):
    """Pre-registered AEGIS-PIR-CACHE-STANDING-INTEGRATION."""

    def test_alias_and_update_then_hit_returns_new(self):
        self.assertIs(CachedMpprsClient, CachedHintClient)
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        self.assertEqual(request(records, c, w, x), records[x])
        self.assertEqual(request(records, c, w, x), records[x])
        self.assertEqual(w.last_kind, "dummy")
        new = bytes(b ^ 0xFF for b in records[x])
        w.apply_update(x, records[x], new)
        records[x] = new
        self.assertNotIn(x, w.cache)
        self.assertEqual(request(records, c, w, x), new)
        self.assertEqual(w.last_kind, "real")
        self.assertEqual(request(records, c, w, x), new)
        self.assertEqual(w.last_kind, "dummy")

    def test_invalidate_during_dummy_raises_stale(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        request(records, c, w, x)
        p = w.begin_request(x)
        self.assertEqual(w.last_kind, "dummy")
        w.invalidate(x)
        q0 = c.queries
        with self.assertRaises(CacheStale):
            w.finish_request(p, answers_for(records, c, p))
        self.assertEqual(c.queries, q0 + 1)  # slot still spent
        self.assertEqual(request(records, c, w, x), records[x])
        self.assertEqual(w.last_kind, "real")

    def test_invalidate_during_real_not_recached(self):
        records, c, w = make()
        x = next(i for i in range(len(records)) if c.pos[i])
        p = w.begin_request(x)
        w.clear()
        self.assertEqual(
            w.finish_request(p, answers_for(records, c, p)),
            records[x])
        self.assertNotIn(x, w.cache)
        request(records, c, w, x)
        self.assertEqual(w.last_kind, "real")

    def test_interleave_and_double_finish_fail_closed(self):
        records, c, w = make()
        xs = [i for i in range(len(records)) if c.pos[i]][:2]
        p = w.begin_request(xs[0])
        with self.assertRaises(RuntimeError):
            w.begin_request(xs[1])
        with self.assertRaises(RuntimeError):
            w.finish_request(object(), [])
        ans = answers_for(records, c, p)
        self.assertEqual(w.finish_request(p, ans), records[xs[0]])
        with self.assertRaises(RuntimeError):
            w.finish_request(p, ans)

    def test_failed_begin_leaves_no_pending(self):
        records, c, w = make(hints=1, backups=50)
        uncovered = next(i for i in range(len(records))
                         if not c.pos[i])
        with self.assertRaises(HintMiss):
            w.begin_request(uncovered)
        x = next(i for i in range(len(records)) if c.pos[i])
        self.assertEqual(request(records, c, w, x), records[x])

if __name__ == "__main__":
    unittest.main()
