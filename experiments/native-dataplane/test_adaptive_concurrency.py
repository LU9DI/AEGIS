"""Tests for the opt-in adaptive concurrency limiter (unittest; no pytest)."""

import math
import unittest

from adaptive_concurrency import AdaptiveConcurrencyLimiter, run_paired_model


def enabled(**kw):
    kw.setdefault("authenticated_feedback", True)
    return AdaptiveConcurrencyLimiter(enabled=True, **kw)


class TestLegacyDefault(unittest.TestCase):
    def test_off_is_unbounded_passthrough(self):
        lim = AdaptiveConcurrencyLimiter()
        for i in range(1000):
            self.assertTrue(lim.try_acquire(float(i)))
        self.assertEqual(lim.inflight, 0)  # no state kept
        verdict = lim.release(1000.0, 0.05)
        self.assertFalse(verdict.adapted)
        self.assertEqual(lim.limit, 20.0)

    def test_off_needs_no_authentication(self):
        AdaptiveConcurrencyLimiter(enabled=False, authenticated_feedback=False)


class TestFailClosed(unittest.TestCase):
    def test_enabling_without_authenticated_feedback_refused(self):
        with self.assertRaises(ValueError):
            AdaptiveConcurrencyLimiter(enabled=True)
        with self.assertRaises(ValueError):
            AdaptiveConcurrencyLimiter(
                enabled=True, authenticated_feedback=False)

    def test_invalid_config_refused(self):
        for kw in (
            {"initial_limit": 0},
            {"initial_limit": float("inf")},
            {"min_limit": 30.0},          # min > initial
            {"max_limit": 10.0},          # max < initial
            {"drop_backoff": 1.0},
            {"drop_backoff": 0.0},
            {"rtt_min_up_alpha": 0.0},
            {"rtt_min_down_alpha": 1.0},
            {"initial_limit": True},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_unauthenticated_release_frees_slot_but_never_adapts(self):
        lim = enabled(initial_limit=2.0)
        self.assertTrue(lim.try_acquire(0.0))
        self.assertTrue(lim.try_acquire(0.0))
        self.assertFalse(lim.try_acquire(0.0))
        verdict = lim.release(0.1, 0.001, authenticated=False)  # forged fast
        self.assertFalse(verdict.adapted)
        self.assertEqual(lim.limit, 2.0)
        self.assertIsNone(lim.rtt_min)
        self.assertEqual(lim.unauthenticated_releases, 1)
        self.assertTrue(lim.try_acquire(0.1))  # slot really freed

    def test_release_without_acquire_refused(self):
        lim = enabled()
        with self.assertRaises(ValueError):
            lim.release(0.0, 0.05)

    def test_invalid_release_inputs_refused(self):
        lim = enabled()
        lim.try_acquire(0.0)
        for args, kw in (
            ((0.1, None), {}),
            ((0.1, 0.0), {}),
            ((0.1, -1.0), {}),
            ((0.1, float("nan")), {}),
            ((0.1, 0.05), {"dropped": True}),
        ):
            with self.assertRaises(ValueError, msg=f"{args} {kw}"):
                lim.release(*args, **kw)
        self.assertEqual(lim.inflight, 1)  # nothing consumed by failures

    def test_clock_regression_refused(self):
        lim = enabled()
        lim.try_acquire(10.0)
        with self.assertRaises(ValueError):
            lim.try_acquire(9.0)
        with self.assertRaises(ValueError):
            lim.release(9.5, 0.05)


class TestAdaptation(unittest.TestCase):
    def test_limit_bounds_inflight(self):
        lim = enabled(initial_limit=3.0)
        self.assertEqual([lim.try_acquire(0.0) for _ in range(5)],
                         [True, True, True, False, False])
        self.assertEqual(lim.rejected_acquires, 2)

    def test_fast_rtt_grows_limit_slow_rtt_shrinks_it(self):
        fast = enabled(initial_limit=10.0)
        slow = enabled(initial_limit=10.0)
        for i in range(200):
            fast.try_acquire(i * 0.01)
            fast.release(i * 0.01, 0.040)
            slow.try_acquire(i * 0.01)
            # base RTT established fast, then 10x queueing
            slow.release(i * 0.01, 0.040 if i < 20 else 0.400)
        self.assertGreater(fast.limit, 10.0)
        self.assertLess(slow.limit, 10.0)

    def test_drop_backoff_and_floor(self):
        lim = enabled(initial_limit=10.0, min_limit=2.0)
        lim.try_acquire(0.0)
        lim.release(0.1, dropped=True)
        self.assertAlmostEqual(lim.limit, 9.0)
        for i in range(100):
            lim.try_acquire(1.0 + i)
            lim.release(1.0 + i, dropped=True)
        self.assertEqual(lim.limit, 2.0)  # floor, never zero/deadlock
        self.assertTrue(lim.try_acquire(200.0))

    def test_limit_never_exceeds_max(self):
        lim = enabled(initial_limit=10.0, max_limit=12.0)
        for i in range(5000):
            lim.try_acquire(i * 0.001)
            lim.release(i * 0.001, 0.010)
        self.assertLessEqual(lim.limit, 12.0)

    def test_rtt_min_ages_up_after_permanent_shift(self):
        lim = enabled(initial_limit=10.0)
        for i in range(50):
            lim.try_acquire(i * 0.01)
            lim.release(i * 0.01, 0.040)
        base = lim.rtt_min
        for i in range(50, 5000):
            lim.try_acquire(i * 0.01)
            lim.release(i * 0.01, 0.160)  # permanent 4x base shift
        self.assertGreater(lim.rtt_min, base * 2)  # not pinned forever
        self.assertGreater(lim.limit, 1.0)


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model(trials=20)

    def test_healthy_is_identical_to_legacy(self):
        r = self.results["healthy"]
        self.assertEqual(r["adaptive"]["success_rate"], 1.0)
        self.assertEqual(r["legacy"]["success_rate"], 1.0)
        self.assertAlmostEqual(r["adaptive"]["mean_latency_ms"],
                               r["legacy"]["mean_latency_ms"], places=3)

    def test_degrade_success_up_waste_down(self):
        r = self.results["degrade_x4"]
        self.assertGreater(r["adaptive"]["success_rate"],
                           r["legacy"]["success_rate"] + 0.2)
        self.assertLess(r["adaptive"]["wasted_service_s"],
                        r["legacy"]["wasted_service_s"] * 0.1)
        self.assertGreater(r["adaptive"]["shed_rate"], 0.1)

    def test_negative_high_variance_loses_success(self):
        # Honest negative: variable service pins rtt_min far below the
        # typical RTT, the gradient stays at its floor and the limiter
        # sheds requests the legacy arm completes.
        r = self.results["high_variance"]
        self.assertLess(r["adaptive"]["success_rate"],
                        r["legacy"]["success_rate"] - 0.02)

    def test_negative_many_clients_dilute_the_benefit(self):
        one = self.results["degrade_x4"]["adaptive"]["success_rate"]
        ten = self.results["degrade_10_clients"]["adaptive"]["success_rate"]
        legacy = self.results["degrade_10_clients"]["legacy"]["success_rate"]
        self.assertLess(ten, one)          # no coordination across clients
        self.assertGreater(ten, legacy)    # but still better than unbounded

    def test_model_is_deterministic(self):
        again = run_paired_model(trials=3)
        first = run_paired_model(trials=3)
        self.assertEqual(again, first)


if __name__ == "__main__":
    unittest.main()
