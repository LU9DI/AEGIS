"""Tests for the opt-in per-replica circuit breaker (night47 slice)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from replica_circuit_breaker import (  # noqa: E402
    CLOSED,
    HALF_OPEN,
    OPEN,
    ReplicaBreakerPool,
    ReplicaCircuitBreaker,
    run_paired_model,
)


def make(**kwargs):
    kwargs.setdefault("enabled", True)
    kwargs.setdefault("authenticated_feedback", True)
    return ReplicaCircuitBreaker(**kwargs)


def fail(breaker, now, count=1):
    for i in range(count):
        breaker.record_outcome(now + i * 0.01, success=False, authenticated=True)


class LegacyOffTest(unittest.TestCase):
    def test_off_is_legacy_exact(self):
        b = ReplicaCircuitBreaker()  # default off
        for i in range(50):
            self.assertTrue(b.admit(float(i)).allowed)
            # Outcomes ignored, no authentication demanded.
            self.assertEqual(b.record_outcome(float(i), success=False), CLOSED)
        self.assertEqual(b.state, CLOSED)
        self.assertTrue(b.admit(100.0).allowed)

    def test_enabling_without_authenticated_feedback_refused(self):
        with self.assertRaises(ValueError):
            ReplicaCircuitBreaker(enabled=True)
        with self.assertRaises(ValueError):
            ReplicaBreakerPool(enabled=True)

    def test_invalid_config_refused(self):
        for kwargs in (
            {"failure_threshold": 0},
            {"failure_threshold": True},
            {"min_samples": 21},  # > default window 20
            {"failure_rate": 0.0},
            {"failure_rate": 1.5},
            {"cooldown_s": 0.0},
            {"cooldown_s": 10.0, "max_cooldown_s": 5.0},
            {"cooldown_multiplier": 0.5},
            {"probe_budget": 0},
            {"probe_lease_s": -1.0},
        ):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                make(**kwargs)


class OpeningTest(unittest.TestCase):
    def test_consecutive_threshold_opens_and_denies(self):
        b = make(failure_threshold=3, cooldown_s=5.0)
        fail(b, 0.0, 2)
        self.assertEqual(b.state, CLOSED)
        fail(b, 1.0)
        self.assertEqual(b.state, OPEN)
        decision = b.admit(2.0)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.state, OPEN)
        self.assertEqual(b.stats()["denied_open"], 1)

    def test_success_resets_consecutive_counter(self):
        b = make(failure_threshold=3, min_samples=20)
        fail(b, 0.0, 2)
        b.record_outcome(1.0, success=True, authenticated=True)
        fail(b, 2.0, 2)
        self.assertEqual(b.state, CLOSED)

    def test_window_ratio_opens_on_partial_failure(self):
        # Alternating fail/success never reaches 5 consecutive, but the
        # 50% window ratio trips once min_samples exist.
        b = make(failure_threshold=5, window_size=20, min_samples=10,
                 failure_rate=0.5)
        t = 0.0
        for i in range(9):
            b.record_outcome(t, success=(i % 2 == 1), authenticated=True)
            t += 0.1
        self.assertEqual(b.state, CLOSED)  # only 9 samples
        # Ratio is evaluated on failure (a success never ejects): the
        # 10th outcome is the 6th failure in 10, consecutive run is 2.
        b.record_outcome(t, success=False, authenticated=True)
        self.assertEqual(b.state, OPEN)

    def test_unauthenticated_feedback_refused_state_intact(self):
        b = make(failure_threshold=2)
        fail(b, 0.0)
        with self.assertRaises(PermissionError):
            b.record_outcome(1.0, success=False, authenticated=False)
        self.assertEqual(b.state, CLOSED)  # would have opened if counted
        self.assertEqual(b.stats()["unauthenticated_refused"], 1)
        fail(b, 2.0)
        self.assertEqual(b.state, OPEN)

    def test_time_regression_refused(self):
        b = make()
        b.admit(10.0)
        with self.assertRaises(ValueError):
            b.admit(9.0)
        self.assertEqual(b.stats()["time_regressions"], 1)


class HalfOpenTest(unittest.TestCase):
    def opened(self, **kwargs):
        kwargs.setdefault("failure_threshold", 2)
        kwargs.setdefault("cooldown_s", 5.0)
        b = make(**kwargs)
        fail(b, 0.0, 2)  # opens at t=0.01
        self.assertEqual(b.state, OPEN)
        return b

    def test_single_probe_then_close_on_success(self):
        b = self.opened()
        self.assertFalse(b.admit(5.0).allowed)  # cooldown not yet elapsed
        probe = b.admit(5.02)
        self.assertTrue(probe.allowed)
        self.assertEqual(probe.state, HALF_OPEN)
        self.assertIsNotNone(probe.probe_id)
        # Probe budget exhausted for everyone else.
        self.assertFalse(b.admit(5.03).allowed)
        self.assertEqual(b.stats()["denied_half_open"], 1)
        state = b.record_outcome(
            5.1, success=True, authenticated=True, probe_id=probe.probe_id
        )
        self.assertEqual(state, CLOSED)
        self.assertTrue(b.admit(5.2).allowed)

    def test_probe_failure_reopens_with_escalated_cooldown(self):
        b = self.opened(cooldown_multiplier=2.0, max_cooldown_s=12.0)
        probe = b.admit(5.02)
        b.record_outcome(5.1, success=False, authenticated=True,
                         probe_id=probe.probe_id)
        self.assertEqual(b.state, OPEN)
        # New cooldown is 10 s: still denied at +9 s, probe at +10 s.
        self.assertFalse(b.admit(14.0).allowed)
        probe2 = b.admit(15.2)
        self.assertTrue(probe2.allowed)
        b.record_outcome(15.3, success=False, authenticated=True,
                         probe_id=probe2.probe_id)
        # Escalation caps at max_cooldown_s=12 (not 20).
        self.assertFalse(b.admit(26.0).allowed)
        self.assertTrue(b.admit(27.4).allowed)

    def test_stale_outcomes_neither_close_nor_extend(self):
        b = self.opened()
        # Late success from a pre-ejection attempt must not resurrect.
        self.assertEqual(
            b.record_outcome(1.0, success=True, authenticated=True), OPEN
        )
        # Late failure must not push the cooldown out.
        self.assertEqual(
            b.record_outcome(4.0, success=False, authenticated=True), OPEN
        )
        self.assertEqual(b.stats()["stale_outcomes"], 2)
        self.assertTrue(b.admit(5.02).allowed)  # original cooldown stands

    def test_probe_lease_expiry_frees_slot(self):
        b = self.opened(probe_lease_s=2.0)
        first = b.admit(5.02)
        self.assertTrue(first.allowed)
        self.assertFalse(b.admit(6.0).allowed)
        second = b.admit(7.1)  # first probe never reported; lease expired
        self.assertTrue(second.allowed)
        self.assertNotEqual(first.probe_id, second.probe_id)
        self.assertEqual(b.stats()["probe_lease_expired"], 1)
        # The expired probe reporting late is stale, not a close.
        self.assertEqual(
            b.record_outcome(7.2, success=True, authenticated=True,
                             probe_id=first.probe_id),
            HALF_OPEN,
        )


class PoolPanicGuardTest(unittest.TestCase):
    def pool(self, n=2, **kwargs):
        kwargs.setdefault("enabled", True)
        kwargs.setdefault("authenticated_feedback", True)
        kwargs.setdefault("failure_threshold", 2)
        p = ReplicaBreakerPool(**kwargs)
        for i in range(n):
            p.register(f"r{i}")
        return p

    def test_max_open_fraction_suppresses_second_ejection(self):
        p = self.pool(2, max_open_fraction=0.5)
        for rid in ("r0", "r1"):
            for i in range(2):
                p.record_outcome(rid, float(i), success=False, authenticated=True)
        self.assertEqual(p.state("r0"), OPEN)
        # Panic guard: r1 stays closed (still tried) and must re-earn it.
        self.assertEqual(p.state("r1"), CLOSED)
        self.assertTrue(p.admit("r1", 3.0).allowed)
        stats = p.stats()["replicas"]
        self.assertEqual(stats["r1"]["open_suppressed"], 1)

    def test_single_replica_pool_may_open(self):
        p = self.pool(1, max_open_fraction=0.5)
        for i in range(2):
            p.record_outcome("r0", float(i), success=False, authenticated=True)
        self.assertEqual(p.state("r0"), OPEN)

    def test_unknown_and_duplicate_replica_refused(self):
        p = self.pool(1)
        with self.assertRaises(ValueError):
            p.register("r0")
        with self.assertRaises(KeyError):
            p.admit("nope", 0.0)
        self.assertEqual(p.stats()["unknown_refused"], 1)

    def test_pool_off_is_legacy(self):
        p = ReplicaBreakerPool()
        p.register("r0")
        for i in range(20):
            self.assertTrue(p.admit("r0", float(i)).allowed)
            p.record_outcome("r0", float(i), success=False)
        self.assertEqual(p.state("r0"), CLOSED)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model(seed=20261218, trials=40)
        cls.sc = cls.results["scenarios"]

    def test_sustained_outage_breaker_beats_legacy_not_oracle(self):
        s = self.sc["sustained_outage"]
        self.assertLess(s["breaker"]["mean_ms"], 0.4 * s["legacy"]["mean_ms"])
        self.assertLess(s["breaker"]["attempts_a_while_down"],
                        0.2 * s["legacy"]["attempts_a_while_down"])
        # Detection lag is real: oracle is still far ahead, p95 barely moves.
        self.assertLess(s["oracle"]["mean_ms"], 0.5 * s["breaker"]["mean_ms"])
        self.assertGreater(s["breaker"]["p95_ms"], 0.9 * s["legacy"]["p95_ms"])

    def test_partial_failure_window_ratio_helps(self):
        s = self.sc["partial_failure_50pct"]
        self.assertLess(s["breaker"]["mean_ms"], 0.5 * s["legacy"]["mean_ms"])
        self.assertEqual(s["breaker"]["success_rate"], 1.0)

    def test_transient_blip_breaker_is_worse_than_legacy(self):
        # Honest negative: cooldown skips the recovered primary.
        s = self.sc["transient_blip"]
        self.assertGreater(s["breaker"]["mean_ms"], 1.1 * s["legacy"]["mean_ms"])
        self.assertGreater(s["breaker"]["attempts_b"], 3 * s["legacy"]["attempts_b"])

    def test_low_traffic_no_benefit(self):
        # Honest negative: threshold reached only as the outage ends.
        s = self.sc["low_traffic_outage"]
        self.assertGreaterEqual(s["breaker"]["mean_ms"], s["legacy"]["mean_ms"])
        self.assertEqual(s["breaker"]["attempts_a_while_down"],
                         s["legacy"]["attempts_a_while_down"])

    def test_slow_but_succeeding_never_opens(self):
        # Honest negative: failure-based ejection ignores slow success.
        s = self.sc["slow_but_succeeding"]
        self.assertEqual(s["breaker"]["mean_ms"], s["legacy"]["mean_ms"])
        self.assertEqual(s["breaker"]["attempts_b"], 0)

    def test_healthy_is_noop_and_all_down_fast_fails_partially(self):
        h = self.sc["healthy"]
        self.assertEqual(h["breaker"]["mean_ms"], h["legacy"]["mean_ms"])
        a = self.sc["all_down"]
        self.assertLess(a["breaker"]["mean_ms"], 0.6 * a["legacy"]["mean_ms"])
        self.assertEqual(a["breaker"]["success_rate"], a["legacy"]["success_rate"])
        # Panic guard: the fallback is still attempted for every request.
        self.assertEqual(a["breaker"]["attempts_b"], a["legacy"]["attempts_b"])

    def test_deterministic(self):
        again = run_paired_model(seed=20261218, trials=40)
        self.assertEqual(again, self.results)


if __name__ == "__main__":
    unittest.main()
