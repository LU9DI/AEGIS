"""Tests for directory_cache_guard (standalone unittest, no pytest needed)."""

import unittest

from directory_cache_guard import DirectoryCacheGuard, run_paired_model


def enabled(**kw):
    kw.setdefault("authenticated_directory", True)
    return DirectoryCacheGuard(enabled=True, **kw)


class LegacyTest(unittest.TestCase):
    def test_default_off_is_exact_legacy(self):
        g = DirectoryCacheGuard()
        self.assertEqual(g.lookup("pos-1", 0.0), "miss_legacy")
        d = g.store("pos-1", True, True, 0.0)
        self.assertFalse(d.stored)
        self.assertEqual(d.reason, "legacy_no_cache")
        # Nothing was cached: still a miss, no counters kept.
        self.assertEqual(g.lookup("pos-1", 1.0), "miss_legacy")
        self.assertEqual(dict(g.counters), {})

    def test_off_ignores_malformed_input_and_bad_config(self):
        g = DirectoryCacheGuard(enabled=False, base_ttl_s=-1, jitter_fraction=9)
        self.assertEqual(g.lookup(None, "x"), "miss_legacy")
        self.assertFalse(g.store(None, "y", "z", None).stored)


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_directory(self):
        with self.assertRaises(ValueError):
            DirectoryCacheGuard(enabled=True)
        with self.assertRaises(ValueError):
            DirectoryCacheGuard(enabled=True, authenticated_directory="yes")

    def test_invalid_config_rejected(self):
        for kw in ({"base_ttl_s": 9}, {"base_ttl_s": 86_401},
                   {"jitter_fraction": 0}, {"jitter_fraction": 0.51},
                   {"negative_ttl_s": 0}, {"negative_ttl_s": 61},
                   {"base_ttl_s": 30, "negative_ttl_s": 30},
                   {"max_entries": 15}, {"max_entries": True},
                   {"base_ttl_s": True}):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_unauthenticated_answer_never_stored(self):
        g = enabled()
        d = g.store("pos-1", False, False, 0.0)  # poison: hide a real replica
        self.assertFalse(d.stored)
        self.assertEqual(d.reason, "deny_unauthenticated")
        self.assertEqual(g.lookup("pos-1", 1.0), "miss_absent")
        d = g.store("pos-2", True, False, 1.0)  # forged positive also refused
        self.assertFalse(d.stored)
        self.assertEqual(g.counters["deny_unauthenticated"], 2)

    def test_malformed_api_input_raises(self):
        g = enabled()
        for call in (lambda: g.store("", True, True, 0.0),
                     lambda: g.store("k", "yes", True, 0.0),
                     lambda: g.store("k", True, 1, 0.0),
                     lambda: g.lookup(None, 0.0),
                     lambda: g.lookup("k", "now")):
            with self.assertRaises(ValueError):
                call()

    def test_clock_regression_raises(self):
        g = enabled()
        g.store("k", True, True, 10.0)
        with self.assertRaises(ValueError):
            g.lookup("k", 9.0)


class PolicyTest(unittest.TestCase):
    def test_positive_hit_then_expiry_never_past_authoritative_ttl(self):
        g = enabled(base_ttl_s=300.0, jitter_fraction=0.25)
        d = g.store("pos-1", True, True, 0.0)
        self.assertTrue(d.stored)
        self.assertGreaterEqual(d.expires_at, 225.0)
        self.assertLessEqual(d.expires_at, 300.0)  # jitter only shortens
        self.assertEqual(g.lookup("pos-1", d.expires_at - 0.001), "hit_positive")
        self.assertEqual(g.lookup("pos-1", d.expires_at), "miss_expired")
        self.assertEqual(g.lookup("pos-1", d.expires_at + 1), "miss_absent")

    def test_negative_cached_with_short_capped_ttl(self):
        g = enabled(base_ttl_s=300.0, negative_ttl_s=30.0, jitter_fraction=0.25)
        d = g.store("neg-1", False, True, 0.0)
        self.assertGreaterEqual(d.expires_at, 22.5)
        self.assertLessEqual(d.expires_at, 30.0)
        self.assertEqual(g.lookup("neg-1", 1.0), "hit_negative")
        self.assertEqual(g.lookup("neg-1", 30.0), "miss_expired")

    def test_synchronized_stores_expire_spread_not_in_one_tick(self):
        g = enabled(base_ttl_s=300.0, jitter_fraction=0.25)
        expiries = [g.store(f"pos-{i}", True, True, 0.0).expires_at
                    for i in range(500)]
        self.assertLess(min(expiries), 240.0)
        self.assertGreater(max(expiries), 285.0)
        # No single 1 s bucket holds even 5% of the synchronized cohort.
        from collections import Counter
        worst = max(Counter(int(e) for e in expiries).values())
        self.assertLess(worst, 25)

    def test_restore_rejitters(self):
        g = enabled()
        first = g.store("k", True, True, 0.0).expires_at
        second = g.store("k", True, True, 0.0).expires_at
        self.assertNotEqual(first, second)

    def test_capacity_refuses_new_key_but_allows_replacement(self):
        g = enabled(max_entries=16)
        for i in range(16):
            self.assertTrue(g.store(f"k{i}", True, True, 0.0).stored)
        d = g.store("new", True, True, 1.0)
        self.assertFalse(d.stored)
        self.assertEqual(d.reason, "deny_capacity")
        self.assertTrue(g.store("k0", False, True, 1.0).stored)  # replacement

    def test_capacity_purges_expired_first(self):
        g = enabled(max_entries=16, negative_ttl_s=30.0)
        for i in range(16):
            g.store(f"ghost{i}", False, True, 0.0)
        self.assertFalse(g.store("real", True, True, 1.0).stored)
        # After the negative entries expire, the slot is reusable.
        self.assertTrue(g.store("real", True, True, 31.0).stored)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_guard_cuts_peak_and_negative_queries(self):
        naive, guard = self.r["arms"]["naive"], self.r["arms"]["guard"]
        self.assertLess(guard["peak_queries_10s"], naive["peak_queries_10s"])
        self.assertLess(guard["peak_queries_1s"], naive["peak_queries_1s"])
        self.assertLess(guard["queries_negative_keys"],
                        naive["queries_negative_keys"])
        self.assertLess(guard["directory_queries"], naive["directory_queries"])

    def test_legacy_queries_every_lookup(self):
        legacy = self.r["arms"]["legacy"]
        self.assertEqual(legacy["directory_queries"], legacy["lookups"])

    def test_negatives_are_quantified_not_hidden(self):
        naive, guard = self.r["arms"]["naive"], self.r["arms"]["guard"]
        # Jitter shortening costs extra positive refresh volume.
        self.assertGreater(guard["queries_positive_keys"],
                           naive["queries_positive_keys"])
        # Negative caching delays discovery of created replicas.
        self.assertGreater(guard["stale_negative_lookups_after_creation"], 0)
        self.assertEqual(guard["created_keys_discovered"], 20)
        # Poisoning stored nothing; capacity fill refuses legit stores.
        self.assertEqual(self.r["poisoning"]["stored"], 0)
        self.assertEqual(self.r["capacity_fill"]["stored"], 4096)
        self.assertEqual(self.r["capacity_fill"]["legit_stores_refused"], 100)

    def test_deterministic_same_seed(self):
        self.assertEqual(run_paired_model(), self.r)


if __name__ == "__main__":
    unittest.main()
