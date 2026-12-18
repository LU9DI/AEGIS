"""Standalone unittest suite for the fork/snapshot reseed guard."""

import unittest

from fork_snapshot_reseed_guard import (
    ALLOW,
    REFUSE,
    RESEED_REQUIRED,
    ForkSnapshotReseedGuard,
    run_paired_model,
)


def guard(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return ForkSnapshotReseedGuard(**kw)


class LegacyOffTest(unittest.TestCase):
    def test_off_allows_everything_including_malformed(self):
        g = ForkSnapshotReseedGuard()  # default off
        for pid, gen in [(1000, "g0"), (1001, "g1"), (None, None), ("x", object())]:
            d = g.authorize_sensitive_op(pid, gen)
            self.assertEqual((d.action, d.reason), (ALLOW, "legacy_off"))
            self.assertFalse(d.snapshot_protected)
        d = g.confirm_reseed(None, None, authenticated=False)
        self.assertEqual(d.action, ALLOW)

    def test_off_ignores_config_and_keeps_no_state(self):
        g = ForkSnapshotReseedGuard(
            enabled=False,
            authenticated_control="garbage",
            generation_signal_required="garbage",
        )
        g.authorize_sensitive_op(1, "a")
        g.authorize_sensitive_op(2, "b")
        self.assertEqual(g.epoch, 0)
        self.assertFalse(g.reseed_pending)
        self.assertTrue(all(v == 0 for v in g.counters.values()))


class FailClosedTest(unittest.TestCase):
    def test_enable_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            ForkSnapshotReseedGuard(enabled=True)
        with self.assertRaises(ValueError):
            ForkSnapshotReseedGuard(enabled=True, authenticated_control=1)

    def test_invalid_config_refused_when_enabled(self):
        with self.assertRaises(ValueError):
            guard(generation_signal_required="yes")

    def test_invalid_signals_raise_and_leave_state_intact(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        for pid, gen in [(0, "g0"), (-1, "g0"), (True, "g0"), (1000, ""), (1000, b""), (1000, -1), (1000, True), (1000, 1.5)]:
            with self.assertRaises(ValueError):
                g.authorize_sensitive_op(pid, gen)
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual((d.action, d.reason), (ALLOW, "ok"))

    def test_unauthenticated_confirm_refused_and_latch_stays(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        self.assertEqual(
            g.authorize_sensitive_op(1001, "g0").action, RESEED_REQUIRED
        )
        d = g.confirm_reseed(1001, "g0", authenticated=False)
        self.assertEqual((d.action, d.reason), (REFUSE, "unauthenticated_confirm_refused"))
        self.assertTrue(g.reseed_pending)
        self.assertEqual(g.authorize_sensitive_op(1001, "g0").action, REFUSE)
        self.assertEqual(g.counters["unauthenticated_confirms_refused"], 1)

    def test_generation_required_refuses_without_signal(self):
        g = guard(generation_signal_required=True)
        d = g.authorize_sensitive_op(1000, None)
        self.assertEqual((d.action, d.reason), (REFUSE, "generation_signal_required"))
        # No baseline was installed: presenting the signal later works.
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual((d.action, d.reason), (ALLOW, "baseline"))
        self.assertTrue(d.snapshot_protected)


class PolicyTest(unittest.TestCase):
    def test_baseline_then_ok_and_ops_counted(self):
        g = guard()
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual((d.action, d.reason, d.ops_in_epoch), (ALLOW, "baseline", 1))
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual((d.action, d.reason, d.ops_in_epoch), (ALLOW, "ok", 2))
        self.assertTrue(d.snapshot_protected)

    def test_pid_only_baseline_reports_not_snapshot_protected(self):
        g = guard()
        d = g.authorize_sensitive_op(1000, None)
        self.assertEqual(d.action, ALLOW)
        self.assertFalse(d.snapshot_protected)
        d = g.authorize_sensitive_op(1000, None)
        self.assertFalse(d.snapshot_protected)

    def test_fork_pid_change_latches_until_confirmed_reseed(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        d = g.authorize_sensitive_op(1001, "g0")
        self.assertEqual((d.action, d.reason), (RESEED_REQUIRED, "fork_pid_change"))
        # Latch: even the original pid is refused while pending.
        self.assertEqual(g.authorize_sensitive_op(1000, "g0").action, REFUSE)
        self.assertEqual(g.authorize_sensitive_op(1001, "g0").reason, "reseed_pending")
        d = g.confirm_reseed(1001, "g0", authenticated=True)
        self.assertEqual((d.action, d.reason, d.epoch), (ALLOW, "reseed_confirmed", 1))
        self.assertEqual(g.authorize_sensitive_op(1001, "g0").action, ALLOW)
        self.assertEqual(g.counters["fork_detections"], 1)
        self.assertEqual(g.counters["confirmed_reseeds"], 1)

    def test_snapshot_generation_change_detected_same_pid(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        d = g.authorize_sensitive_op(1000, "g1")
        self.assertEqual(
            (d.action, d.reason), (RESEED_REQUIRED, "snapshot_generation_change")
        )
        self.assertEqual(g.counters["snapshot_detections"], 1)

    def test_snapshot_without_signal_is_undetectable_by_design(self):
        # The guard's memory rolls back with the snapshot; pid is kept.
        # This is the documented blind spot, asserted so it cannot be
        # silently "fixed" into a false claim.
        g = guard()
        g.authorize_sensitive_op(1000, None)
        d = g.authorize_sensitive_op(1000, None)  # post-restore clone
        self.assertEqual(d.action, ALLOW)
        self.assertFalse(d.snapshot_protected)

    def test_generation_signal_lost_forces_reseed(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        d = g.authorize_sensitive_op(1000, None)
        self.assertEqual((d.action, d.reason), (RESEED_REQUIRED, "generation_signal_lost"))

    def test_generation_signal_appeared_forces_one_reseed(self):
        g = guard()
        g.authorize_sensitive_op(1000, None)
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual(
            (d.action, d.reason), (RESEED_REQUIRED, "generation_signal_appeared")
        )
        g.confirm_reseed(1000, "g0", authenticated=True)
        d = g.authorize_sensitive_op(1000, "g0")
        self.assertEqual(d.action, ALLOW)
        self.assertTrue(d.snapshot_protected)

    def test_generation_encoding_change_is_fail_closed(self):
        g = guard()
        g.authorize_sensitive_op(1000, 5)
        d = g.authorize_sensitive_op(1000, "5")
        self.assertEqual(d.action, RESEED_REQUIRED)

    def test_proactive_confirm_without_pending(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        d = g.confirm_reseed(1000, "g0", authenticated=True)
        self.assertEqual((d.action, d.epoch, d.ops_in_epoch), (ALLOW, 1, 0))

    def test_confirm_required_mode_without_signal_refused(self):
        g = guard(generation_signal_required=True)
        g.authorize_sensitive_op(1000, "g0")
        g.authorize_sensitive_op(1000, "g1")  # latch
        d = g.confirm_reseed(1000, None, authenticated=True)
        self.assertEqual((d.action, d.reason), (REFUSE, "generation_signal_required"))
        self.assertTrue(g.reseed_pending)

    def test_counters_are_a_copy(self):
        g = guard()
        g.authorize_sensitive_op(1000, "g0")
        snapshot = g.counters
        snapshot["allowed"] = 999
        self.assertEqual(g.counters["allowed"], 1)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model()

    def test_fork_and_snapshot_with_signal_eliminate_collisions(self):
        for name in ("fork_pid_signal", "snapshot_generation_signal"):
            r = self.results[name]
            self.assertEqual(r["legacy_colliding_pairs"], 2016)
            self.assertEqual(r["guard_colliding_pairs_mean"], 0.0)
            self.assertEqual(r["guard_availability_pct_mean"], 100.0)
            self.assertEqual(r["guard_reseeds_per_clone_mean"], 1.0)

    def test_no_signal_negative_is_exact_legacy(self):
        r = self.results["snapshot_no_signal_not_required"]
        self.assertEqual(r["guard_colliding_pairs_mean"], 2016.0)
        self.assertEqual(r["guard_reseeds_per_clone_mean"], 0.0)

    def test_required_without_signal_trades_all_availability(self):
        r = self.results["snapshot_no_signal_required"]
        self.assertEqual(r["guard_colliding_pairs_mean"], 0.0)
        self.assertEqual(r["guard_availability_pct_mean"], 0.0)

    def test_mixed_fleet_residual_collisions(self):
        r = self.results["snapshot_mixed_fleet_signal_p90"]
        # ~10% of 64 clones undetected share one stream: C(6.4,2) ~ 17-20.
        self.assertGreater(r["guard_colliding_pairs_mean"], 5.0)
        self.assertLess(r["guard_colliding_pairs_mean"], 60.0)
        self.assertEqual(r["guard_availability_pct_mean"], 100.0)

    def test_reseed_source_failure_costs_availability_not_safety(self):
        r = self.results["snapshot_reseed_source_fails_p05"]
        self.assertEqual(r["guard_colliding_pairs_mean"], 0.0)
        self.assertGreater(r["guard_availability_pct_mean"], 90.0)
        self.assertLess(r["guard_availability_pct_mean"], 99.0)

    def test_benign_signal_flap_false_positive_cost(self):
        r = self.results["benign_signal_flap_p01_per_op"]
        self.assertEqual(r["legacy_colliding_pairs"], 0)
        self.assertGreater(r["guard_reseeds_per_clone_mean"], 0.2)
        self.assertLess(r["guard_availability_pct_mean"], 100.0)
        self.assertGreater(r["guard_availability_pct_mean"], 98.0)

    def test_determinism(self):
        self.assertEqual(run_paired_model(), self.results)
        self.assertNotEqual(run_paired_model(seed=1), self.results)


if __name__ == "__main__":
    unittest.main()
