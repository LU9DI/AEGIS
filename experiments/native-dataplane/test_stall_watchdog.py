"""Tests for stall_watchdog (opt-in, default off = legacy)."""

import unittest

from stall_watchdog import (StallWatchdog, StallWatchdogConfig,
                            paired_model)


def enabled(**kw):
    return StallWatchdog(StallWatchdogConfig(
        enabled=True, authenticated_ack=True, **kw))


def armed(**kw):
    kw.setdefault("floor_s", 5.0)  # short floor for deadline arithmetic
    wd = enabled(**kw)
    wd.arm(0.0, 300.0, inflight_bytes=100_000, unsent_bytes=0)
    return wd


class TestLegacyAndFailClosed(unittest.TestCase):
    def test_default_off_is_legacy_everywhere(self):
        wd = StallWatchdog()
        self.assertEqual(
            wd.arm(0.0, 300.0, inflight_bytes=1, unsent_bytes=0).mode,
            "legacy")
        self.assertEqual(wd.on_attempt(10_000.0).mode, "legacy")
        self.assertEqual(wd.check(20_000.0).mode, "legacy")
        self.assertEqual(wd.aborts, 0)

    def test_enabling_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            StallWatchdog(StallWatchdogConfig(enabled=True))

    def test_unauthenticated_progress_refused(self):
        wd = armed()
        with self.assertRaises(ValueError):
            wd.on_cumulative_progress(1.0, 1000, 300.0,
                                      authenticated=False)
        with self.assertRaises(ValueError):
            wd.on_sack_progress(1.0, 1000, authenticated=False)

    def test_invalid_config_and_inputs(self):
        for kw in (dict(floor_s=0), dict(floor_s=10, cap_s=5),
                   dict(warn_fraction=1.0), dict(min_attempts=0),
                   dict(multiplier=-1), dict(max_suspend_s=0)):
            with self.assertRaises(ValueError):
                enabled(**kw)
        wd = armed()
        with self.assertRaises(ValueError):
            wd.on_cumulative_progress(1.0, 0, 300.0)
        with self.assertRaises(ValueError):
            wd.on_attempt(1.0, kind="ping")
        with self.assertRaises(ValueError):
            wd.disarm(1.0, "bored")
        with self.assertRaises(ValueError):
            wd.check(0.5)  # clock regression after t=1 calls above


class TestDeadline(unittest.TestCase):
    def test_deadline_clamped_floor_and_cap(self):
        wd = enabled()
        self.assertEqual(wd.deadline_duration_s(100.0), 15.0)   # floor
        self.assertEqual(wd.deadline_duration_s(1000.0), 20.0)  # 20xRTO
        self.assertEqual(wd.deadline_duration_s(10_000.0), 60.0)  # cap

    def test_warn_then_abort_with_attempts(self):
        wd = armed()  # deadline 6 s (20*0.3), warn at 3 s
        self.assertEqual(wd.check(2.9).mode, "armed")
        self.assertEqual(wd.check(3.0).mode, "warn")
        self.assertEqual(wd.check(3.5).mode, "warn")
        self.assertEqual(wd.warns, 1)  # counted once
        for t in (4.0, 5.0, 5.5):
            wd.on_attempt(t)
        self.assertEqual(wd.check(6.0).mode, "abort")
        self.assertEqual(wd.aborts, 1)

    def test_starved_sender_never_aborts_without_attempts(self):
        wd = armed()
        self.assertEqual(wd.check(100.0).mode, "starved_sender")
        wd.on_attempt(101.0)
        wd.on_attempt(102.0)
        self.assertEqual(wd.check(103.0).mode, "starved_sender")
        self.assertEqual(wd.on_attempt(104.0).mode, "abort")

    def test_cumulative_progress_resets_deadline_and_attempts(self):
        wd = armed()
        for t in (1.0, 2.0, 3.0):
            wd.on_attempt(t)
        d = wd.on_cumulative_progress(5.0, 5000, 300.0)
        self.assertEqual(d.mode, "armed")
        self.assertEqual(d.attempts_since_progress, 0)
        self.assertAlmostEqual(d.deadline_s, 11.0)
        self.assertEqual(wd.check(10.9).mode, "warn")

    def test_growing_rto_does_not_extend_fixed_deadline(self):
        # No API path re-arms on RTO change alone: deadline from arm
        # time stands even though the path RTO would have backed off.
        wd = armed()
        self.assertAlmostEqual(wd.check(1.0).deadline_s, 6.0)
        for t in (2.0, 3.0, 4.0):
            wd.on_attempt(t)
        self.assertEqual(wd.check(6.0).mode, "abort")

    def test_abort_latched_late_progress_counted_ignored(self):
        wd = armed()
        for t in (1.0, 2.0, 3.0):
            wd.on_attempt(t)
        self.assertEqual(wd.check(6.0).mode, "abort")
        d = wd.on_cumulative_progress(7.0, 5000, 300.0)
        self.assertEqual(d.mode, "abort")
        self.assertEqual(wd.late_progress_events, 1)
        self.assertEqual(wd.aborts, 1)


class TestSackWeakProgress(unittest.TestCase):
    def test_sack_extends_but_capped_at_one_base_deadline(self):
        wd = armed()  # base 6 s, cap extension 6 s, grant 3 s each
        for t in (1.0, 2.0, 3.0):
            wd.on_attempt(t)
        d = wd.on_sack_progress(5.0, 1000)
        self.assertEqual(d.mode, "armed")
        self.assertGreater(d.deadline_s, 6.0)
        # Trickle forever: still aborts, bounded by deadline+cap.
        abort_at = None
        t = 5.0
        while t < 60.0:
            t += 1.0
            wd.on_attempt(t)
            wd.on_sack_progress(t, 1000)
            if wd.check(t).mode == "abort":
                abort_at = t
                break
        self.assertIsNotNone(abort_at)
        self.assertLessEqual(abort_at, 13.0)
        self.assertGreater(wd.sack_extensions_refused, 0)

    def test_sack_extension_budget_resets_on_cumulative(self):
        wd = armed()
        wd.on_sack_progress(5.0, 1000)
        wd.on_cumulative_progress(5.5, 1000, 300.0)
        d = wd.on_sack_progress(11.0, 1000)
        self.assertEqual(d.reason, "sack_extension")


class TestDisarmAndZeroWindow(unittest.TestCase):
    def test_idle_arm_disarms_and_never_aborts(self):
        wd = enabled()
        d = wd.arm(0.0, 300.0, inflight_bytes=0, unsent_bytes=0)
        self.assertEqual(d.mode, "disarmed")
        self.assertEqual(wd.check(3600.0).mode, "disarmed")

    def test_disarm_reasons(self):
        for reason in ("idle", "app_limited", "closed"):
            wd = armed()
            self.assertEqual(wd.disarm(1.0, reason).mode, "disarmed")
            self.assertEqual(wd.check(3600.0).mode, "disarmed")

    def test_zero_window_suspends_and_resume_preserves_remaining(self):
        wd = armed()  # deadline 6 s
        self.assertEqual(wd.set_zero_window(2.0, True).mode, "suspended")
        self.assertEqual(wd.check(3600.0).mode, "suspended")
        d = wd.set_zero_window(3600.0, False)
        self.assertEqual(d.mode, "armed")
        self.assertAlmostEqual(d.remaining_s, 4.0)
        for t in (3601.0, 3602.0, 3603.0):
            wd.on_attempt(t)
        self.assertEqual(wd.check(3604.0).mode, "abort")

    def test_zero_window_cap_opt_in_aborts(self):
        wd = armed(max_suspend_s=30.0)
        wd.set_zero_window(1.0, True)
        self.assertEqual(wd.check(30.0).mode, "suspended")
        d = wd.check(31.1)
        self.assertEqual(d.mode, "abort")
        self.assertEqual(d.reason, "zero_window_timeout")

    def test_arm_with_zero_window_starts_suspended(self):
        wd = enabled()
        d = wd.arm(0.0, 300.0, inflight_bytes=1000, unsent_bytes=0,
                   rwnd_bytes=0)
        self.assertEqual(d.mode, "suspended")


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = paired_model(trials=1000)

    def test_legacy_detection_is_minutes(self):
        leg = self.res["legacy_detect_permanent"]
        self.assertGreater(leg["retries15"]["mean_s"], 300.0)
        self.assertLess(leg["retries6_sensitivity"]["mean_s"],
                        leg["retries15"]["mean_s"] / 5.0)

    def test_watchdog_detects_faster_with_false_abort_cost(self):
        sweep = {(a["multiplier"], a["floor_s"]): a
                 for a in self.res["watchdog_sweep"]}
        default = sweep[(20.0, 5.0)]
        self.assertLess(default["detect_permanent_mean_s"], 20.0)
        # Aggressive: faster detection, more false aborts.
        self.assertLess(sweep[(5.0, 2.0)]["detect_permanent_mean_s"],
                        sweep[(20.0, 30.0)]["detect_permanent_mean_s"])
        self.assertGreater(
            sweep[(5.0, 2.0)]["outage_median8s"]["false_abort_fraction"],
            sweep[(20.0, 30.0)]["outage_median8s"]
            ["false_abort_fraction"])
        # Even the 30 s floor false-aborts some hard outages.
        self.assertGreater(
            sweep[(20.0, 30.0)]["outage_median8s"]
            ["false_abort_fraction"], 0.0)

    def test_guards_and_sack_trickle_bounded(self):
        self.assertEqual(self.res["guards"]["idle_after_1h"], "disarmed")
        self.assertEqual(self.res["guards"]["zero_window_after_1h"],
                         "suspended")
        self.assertIsNotNone(self.res["sack_trickle_abort_at_s"])
        self.assertLessEqual(self.res["sack_trickle_abort_at_s"], 31.0)

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=200),
                         paired_model(trials=200))


if __name__ == "__main__":
    unittest.main()
