import math
import unittest

from cohort_release_guard import CohortReleaseGuard


def guard(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return CohortReleaseGuard(**kw)


class LegacyTests(unittest.TestCase):
    def test_default_releases_immediately_unvalidated(self):
        g = CohortReleaseGuard()
        d = g.offer("", None, float("nan"))
        self.assertEqual(d.action, "legacy_release")
        self.assertEqual(g.pending_count, 0)

    def test_legacy_tick_noop(self):
        self.assertEqual(CohortReleaseGuard().tick("junk").action, "noop")


class ConstructionTests(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            CohortReleaseGuard(enabled=True)

    def test_bad_params_rejected(self):
        for kw in (dict(min_distinct_sources=1),
                   dict(min_distinct_sources=8, min_batch_items=4),
                   dict(max_per_source=0), dict(max_wait_s=0),
                   dict(max_wait_s=float("inf")), dict(max_pending=4)):
            with self.assertRaises(ValueError, msg=str(kw)):
                guard(**kw)


class ReleaseRuleTests(unittest.TestCase):
    def test_holds_until_distinct_threshold_then_releases_all(self):
        g = guard(min_distinct_sources=4)
        for i in range(3):
            self.assertEqual(g.offer(f"i{i}", f"s{i}", float(i)).action, "held")
        d = g.offer("i3", "s3", 3.0)
        self.assertEqual(d.action, "release")
        self.assertEqual(d.batch, ("i0", "i1", "i2", "i3"))
        self.assertEqual(d.distinct_sources, 4)
        self.assertAlmostEqual(d.effective_set_size, 4.0)
        self.assertEqual(g.pending_count, 0)

    def test_repeats_do_not_count_as_distinct(self):
        g = guard(min_distinct_sources=3, max_per_source=5, min_batch_items=3)
        g.offer("a", "s1", 0.0); g.offer("b", "s1", 1.0)
        self.assertEqual(g.offer("c", "s2", 2.0).action, "held")
        self.assertEqual(g.offer("d", "s3", 3.0).action, "release")

    def test_min_batch_items_gate(self):
        g = guard(min_distinct_sources=2, min_batch_items=5, max_per_source=3)
        g.offer("a", "s1", 0.0)
        self.assertEqual(g.offer("b", "s2", 1.0).action, "held")
        g.offer("c", "s1", 2.0); g.offer("d", "s2", 3.0)
        self.assertEqual(g.offer("e", "s1", 4.0).action, "release")

    def test_source_cap_refuses_flooder(self):
        g = guard(min_distinct_sources=8, max_per_source=2)
        g.offer("a", "flood", 0.0); g.offer("b", "flood", 1.0)
        d = g.offer("c", "flood", 2.0)
        self.assertEqual((d.action, d.reason), ("refused", "source_cap"))
        self.assertEqual(g.pending_count, 2)

    def test_duplicate_item_refused_not_double_held(self):
        g = guard()
        g.offer("a", "s1", 0.0)
        d = g.offer("a", "s2", 1.0)
        self.assertEqual((d.action, d.reason), ("refused", "duplicate"))
        self.assertEqual(g.pending_count, 1)

    def test_effective_set_size_below_distinct_when_dominated(self):
        g = guard(min_distinct_sources=3, max_per_source=10, min_batch_items=12)
        for i in range(10):
            g.offer(f"f{i}", "flood", float(i))
        g.offer("x", "s2", 10.0)
        d = g.offer("y", "s3", 11.0)
        self.assertEqual(d.action, "release")
        self.assertEqual(d.distinct_sources, 3)
        self.assertLess(d.effective_set_size, 2.0)


class ExpiryAndCapTests(unittest.TestCase):
    def test_small_cohort_expires_never_released_degraded(self):
        g = guard(min_distinct_sources=8, max_wait_s=30.0)
        g.offer("a", "s1", 0.0); g.offer("b", "s2", 5.0)
        self.assertEqual(g.tick(29.9).action, "noop")
        d = g.tick(30.0)
        self.assertEqual(d.action, "expired")
        self.assertEqual(d.batch, ("a", "b"))
        self.assertEqual(g.pending_count, 0)
        self.assertEqual(g.stats["expired_items"], 2)

    def test_expiry_uses_oldest_item(self):
        g = guard(max_wait_s=10.0)
        g.offer("a", "s1", 100.0); g.offer("b", "s2", 109.0)
        self.assertEqual(g.tick(110.0).action, "expired")

    def test_storage_full_refuses_without_eviction(self):
        g2 = guard(min_distinct_sources=8, max_pending=8, max_per_source=8,
                   min_batch_items=8)
        for i in range(8):
            g2.offer(f"j{i}", "same", float(i))
        # same-source cohort of 8 held (distinct=1); next is full
        d = g2.offer("extra", "other", 9.0)
        self.assertEqual((d.action, d.reason), ("refused", "storage_full"))
        self.assertEqual(g2.pending_count, 8)


class ValidationTests(unittest.TestCase):
    def test_malformed_raises_state_intact(self):
        g = guard()
        g.offer("a", "s1", 0.0)
        for args in (("", "s2", 1.0), ("b", "", 1.0), ("b", "s2", float("nan")),
                     ("b", "s2", -1.0), ("x" * 129, "s2", 1.0), ("b", "s2", True)):
            with self.assertRaises(ValueError, msg=str(args)):
                g.offer(*args)
        self.assertEqual(g.pending_count, 1)

    def test_decreasing_tick_raises(self):
        g = guard()
        g.offer("a", "s1", 5.0)
        with self.assertRaises(ValueError):
            g.tick(4.0)


if __name__ == "__main__":
    unittest.main()
