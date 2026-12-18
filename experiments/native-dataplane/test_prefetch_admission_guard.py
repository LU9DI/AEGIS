"""Tests for the opt-in speculative-prefetch admission guard (night62)."""

import unittest

from prefetch_admission_guard import PrefetchAdmissionGuard, run_paired_model


def make_guard(**overrides):
    kwargs = {"enabled": True, "authenticated_control": True}
    kwargs.update(overrides)
    return PrefetchAdmissionGuard(**kwargs)


def decide(guard, **overrides):
    kwargs = {
        "now": 100.0,
        "authenticated_hint": True,
        "confidence": 0.9,
        "object_id": "obj-1",
        "object_bytes": 64 * 1024,
        "object_class": "bulk",
        "hint_age_s": 1.0,
        "demand_in_flight": 0,
        "already_cached": False,
        "session_scope_match": True,
    }
    kwargs.update(overrides)
    return guard.decide(**kwargs)


class LegacyExactTests(unittest.TestCase):
    def test_default_off_never_admits_and_keeps_no_state(self):
        guard = PrefetchAdmissionGuard()
        for i in range(5):
            d = decide(guard, now=float(i), object_id=f"o{i}")
            self.assertFalse(d.admit)
            self.assertEqual(d.reason, "disabled_legacy")
        self.assertEqual(guard.counters, {})

    def test_off_ignores_malformed_input_and_bad_config(self):
        guard = PrefetchAdmissionGuard(
            enabled=False, min_confidence=99.0, allowed_classes=frozenset()
        )
        d = guard.decide(
            now="junk", authenticated_hint=None, confidence=None,
            object_id=None, object_bytes=-1, object_class=None,
            hint_age_s=-5, demand_in_flight=-1, already_cached=None,
            session_scope_match=None,
        )
        self.assertFalse(d.admit)
        guard.note_demand(now="junk", authenticated=None)  # no-op, no raise
        self.assertEqual(guard.counters, {})


class FailClosedTests(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            PrefetchAdmissionGuard(enabled=True)
        with self.assertRaises(ValueError):
            PrefetchAdmissionGuard(enabled=True, authenticated_control=False)

    def test_invalid_config_rejected(self):
        for overrides in (
            {"min_confidence": 0.0},
            {"min_confidence": 1.5},
            {"min_confidence": True},
            {"max_prefetch_bytes_per_window": 0},
            {"window_s": 0},
            {"max_prefetch_per_demand": -1.0},
            {"burst_allowance": -1},
            {"allowed_classes": frozenset()},
            {"allowed_classes": frozenset({""})},
            {"max_hint_age_s": -1.0},
            {"dedupe_ttl_s": -1.0},
            {"max_tracked": 0},
        ):
            with self.assertRaises(ValueError, msg=str(overrides)):
                make_guard(**overrides)

    def test_unauthenticated_hint_denied_before_policy(self):
        guard = make_guard()
        # Even a perfect-looking hint is denied; reason reveals nothing else.
        d = decide(guard, authenticated_hint=False, object_class="identity")
        self.assertEqual((d.admit, d.reason), (False, "unauthenticated_hint"))
        self.assertEqual(guard.counters["unauthenticated_hint"], 1)

    def test_malformed_decision_input_raises(self):
        guard = make_guard()
        for overrides in (
            {"confidence": 1.5},
            {"confidence": True},
            {"object_id": ""},
            {"object_bytes": 0},
            {"object_bytes": True},
            {"object_class": ""},
            {"hint_age_s": -1.0},
            {"demand_in_flight": -1},
            {"now": float("nan")},
        ):
            with self.assertRaises(ValueError, msg=str(overrides)):
                decide(guard, **overrides)

    def test_clock_regression_raises(self):
        guard = make_guard()
        decide(guard, now=100.0)
        with self.assertRaises(ValueError):
            decide(guard, now=99.0, object_id="obj-2")


class PolicyTests(unittest.TestCase):
    def test_happy_path_admits_and_counts(self):
        guard = make_guard()
        d = decide(guard)
        self.assertEqual((d.admit, d.reason), (True, "admitted"))
        self.assertEqual(guard.counters, {"admitted": 1})

    def test_confidence_floor(self):
        guard = make_guard(min_confidence=0.65)
        self.assertEqual(decide(guard, confidence=0.64).reason, "low_confidence")
        self.assertTrue(decide(guard, confidence=0.65, object_id="o2").admit)

    def test_sensitive_class_never_prefetched(self):
        guard = make_guard()
        d = decide(guard, object_class="identity", confidence=1.0)
        self.assertEqual((d.admit, d.reason), (False, "class_not_allowed"))

    def test_scope_mismatch_and_stale_hint(self):
        guard = make_guard()
        self.assertEqual(
            decide(guard, session_scope_match=False).reason, "scope_mismatch"
        )
        self.assertEqual(
            decide(guard, hint_age_s=31.0, object_id="o2").reason, "stale_hint"
        )

    def test_idle_only_and_already_cached(self):
        guard = make_guard()
        self.assertEqual(
            decide(guard, demand_in_flight=1).reason, "demand_in_flight"
        )
        self.assertEqual(
            decide(guard, already_cached=True, object_id="o2").reason,
            "already_cached",
        )

    def test_dedupe_within_ttl_then_expires(self):
        guard = make_guard(dedupe_ttl_s=300.0)
        self.assertTrue(decide(guard, now=0.0).admit)
        self.assertEqual(
            decide(guard, now=10.0).reason, "duplicate_recent"
        )
        guard.note_demand(now=400.0, authenticated=True)
        self.assertTrue(decide(guard, now=400.0).admit)

    def test_ratio_cap_and_authenticated_demand_earns_allowance(self):
        guard = make_guard(burst_allowance=1, max_prefetch_per_demand=1.0)
        self.assertTrue(decide(guard, now=0.0, object_id="a").admit)
        self.assertEqual(
            decide(guard, now=1.0, object_id="b").reason, "ratio_cap"
        )
        # Unauthenticated demand notes mint no allowance.
        guard.note_demand(now=2.0, authenticated=False)
        self.assertEqual(
            decide(guard, now=3.0, object_id="b").reason, "ratio_cap"
        )
        guard.note_demand(now=4.0, authenticated=True)
        self.assertTrue(decide(guard, now=5.0, object_id="b").admit)

    def test_byte_budget_and_refill(self):
        guard = make_guard(
            max_prefetch_bytes_per_window=100_000, window_s=10.0,
            burst_allowance=100,
        )
        self.assertTrue(
            decide(guard, now=0.0, object_id="a", object_bytes=90_000).admit
        )
        self.assertEqual(
            decide(guard, now=0.0, object_id="b", object_bytes=90_000).reason,
            "budget_exhausted",
        )
        # 10 s at 10_000 B/s refills the bucket.
        self.assertTrue(
            decide(guard, now=10.0, object_id="b", object_bytes=90_000).admit
        )

    def test_object_larger_than_bucket_never_admits(self):
        guard = make_guard(max_prefetch_bytes_per_window=1000)
        d = decide(guard, object_bytes=1001)
        self.assertEqual((d.admit, d.reason), (False, "object_too_large"))

    def test_dedupe_capacity_fails_closed(self):
        guard = make_guard(max_tracked=2, burst_allowance=100)
        self.assertTrue(decide(guard, now=0.0, object_id="a").admit)
        self.assertTrue(decide(guard, now=1.0, object_id="b").admit)
        d = decide(guard, now=2.0, object_id="c")
        self.assertEqual((d.admit, d.reason), (False, "dedupe_capacity"))


class PairedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model(seed=20261218, trials=20000)
        cls.arms = cls.results["arms"]

    def test_shape_and_emulation_label(self):
        self.assertTrue(self.results["emulation_not_wan"])
        self.assertEqual(self.results["trials"], 20000)
        self.assertEqual(len(self.arms), 7)

    def test_legacy_is_exact_baseline(self):
        legacy = self.arms["legacy_no_prefetch"]
        self.assertEqual(legacy["admitted_per_demand"], 0.0)
        self.assertEqual(legacy["wasted_kib_per_demand"], 0.0)
        self.assertEqual(legacy["hit_rate"], 0.0)

    def test_guard_trades_latency_for_waste_and_leak(self):
        legacy = self.arms["legacy_no_prefetch"]
        naive = self.arms["naive_always_prefetch"]
        guard = self.arms["guard_0.65"]
        # Naive is fastest on mean but wastes and leaks the most.
        self.assertLess(naive["mean_latency_ms"], guard["mean_latency_ms"])
        self.assertLess(guard["mean_latency_ms"], legacy["mean_latency_ms"])
        self.assertLess(
            guard["wasted_kib_per_demand"], naive["wasted_kib_per_demand"]
        )
        self.assertLess(
            guard["unused_prefetch_rate"], naive["unused_prefetch_rate"]
        )
        # Sensitive classes are never speculated on by the guard.
        self.assertEqual(guard["sensitive_prefetched_per_demand"], 0.0)
        self.assertGreater(naive["sensitive_prefetched_per_demand"], 0.0)

    def test_higher_threshold_less_gain_less_waste(self):
        low = self.arms["guard_0.50"]
        high = self.arms["guard_0.80"]
        self.assertLess(high["hit_rate"], low["hit_rate"])
        self.assertLess(
            high["wasted_kib_per_demand"], low["wasted_kib_per_demand"]
        )
        self.assertGreater(high["mean_latency_ms"], low["mean_latency_ms"])

    def test_hint_injection_blocked_by_guard_not_naive(self):
        naive = self.arms["naive_under_hint_injection"]
        guard = self.arms["guard_0.65_under_hint_injection"]
        self.assertGreater(naive["attack_wasted_kib_per_demand"], 0.0)
        self.assertEqual(guard["attack_wasted_kib_per_demand"], 0.0)

    def test_deterministic(self):
        again = run_paired_model(seed=20261218, trials=2000)
        once_more = run_paired_model(seed=20261218, trials=2000)
        self.assertEqual(again, once_more)


if __name__ == "__main__":
    unittest.main()
