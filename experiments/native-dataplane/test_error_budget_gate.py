import unittest

from error_budget_gate import CRITICAL, OPTIONAL, ErrorBudgetGate, run_paired_model


def gate(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    kw.setdefault("slo_target", 0.99)          # budget ratio 1%
    kw.setdefault("short_window_s", 30.0)
    kw.setdefault("long_window_s", 120.0)
    kw.setdefault("burn_threshold", 2.0)       # >=2% errors in both windows
    kw.setdefault("recovery_burn", 1.0)
    kw.setdefault("min_samples", 100)
    return ErrorBudgetGate(**kw)


def feed(g, t0, n, errors, cls=CRITICAL, step=0.01):
    for i in range(n):
        g.record(t0 + i * step, cls, success=(i >= errors), authenticated=True)
    return t0 + n * step


class LegacyTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        g = ErrorBudgetGate(enabled=False, slo_target="junk", min_samples=-1)
        self.assertTrue(g.admit(0, OPTIONAL).admit)
        self.assertTrue(g.admit(0, "nonsense").admit)   # inputs ignored
        g.record(0, CRITICAL, False)                    # unauthenticated, ignored
        g.record(-5, "nonsense", "junk")                # ignored, no clock check
        self.assertTrue(g.admit(1, OPTIONAL).admit)
        self.assertEqual(sum(g.counters.values()), 0)


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            ErrorBudgetGate(enabled=True)
        with self.assertRaises(ValueError):
            ErrorBudgetGate(enabled=True, authenticated_control=1)

    def test_unauthenticated_outcome_refused_state_intact(self):
        g = gate()
        feed(g, 0, 100, errors=0)
        with self.assertRaises(ValueError):
            g.record(2, CRITICAL, False)                # forged error
        with self.assertRaises(ValueError):
            g.record(2, CRITICAL, True, authenticated="yes")
        self.assertEqual(g.counters["refused_unauthenticated"], 2)
        self.assertTrue(g.admit(2, OPTIONAL).admit)     # no burn fabricated

    def test_invalid_config(self):
        for kw in (dict(slo_target=1.0), dict(slo_target=0), dict(slo_target=True),
                   dict(short_window_s=0), dict(long_window_s=30.0),
                   dict(burn_threshold=0), dict(recovery_burn=2.0),
                   dict(recovery_burn=-0.1), dict(min_samples=0),
                   dict(min_samples=10.5), dict(max_events=50)):
            with self.assertRaises(ValueError, msg=str(kw)):
                gate(**kw)

    def test_unknown_class_and_bad_types_raise(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.admit(0, "bulk")
        with self.assertRaises(ValueError):
            g.record(0, CRITICAL, "yes", authenticated=True)
        with self.assertRaises(ValueError):
            g.admit(float("nan"), OPTIONAL)

    def test_clock_regression_raises(self):
        g = gate()
        g.admit(10, OPTIONAL)
        with self.assertRaises(ValueError):
            g.admit(9, OPTIONAL)


class PolicyTest(unittest.TestCase):
    def test_burn_in_both_windows_sheds_optional_never_critical(self):
        g = gate()
        t = feed(g, 0, 200, errors=20)                  # 10% errors, burn 10
        d = g.admit(t, OPTIONAL)
        self.assertFalse(d.admit)
        self.assertEqual(d.reason, "shedding")
        self.assertTrue(g.admit(t, CRITICAL).admit)
        self.assertEqual(g.counters["enter_shedding"], 1)

    def test_healthy_budget_admits_optional(self):
        g = gate()
        t = feed(g, 0, 1000, errors=5)                  # 0.5% < 1% budget
        self.assertTrue(g.admit(t, OPTIONAL).admit)

    def test_sample_floor_blocks_shedding(self):
        g = gate()
        t = feed(g, 0, 50, errors=50)                   # 100% errors, too few
        self.assertTrue(g.admit(t, OPTIONAL).admit)

    def test_long_window_must_also_burn(self):
        g = gate()
        feed(g, 0, 5000, errors=0, step=0.01)           # long healthy history
        # Short window: last 30 s hold ~3000 of those + new errors; make
        # short burn >=2 while long stays <2 via a fresh gate instead:
        g2 = gate(short_window_s=10.0, long_window_s=1000.0)
        feed(g2, 0, 2000, errors=0, step=0.1)           # 200 s healthy
        t = feed(g2, 200.0, 100, errors=10, step=0.01)  # short 10% err
        d = g2.admit(t, OPTIONAL)
        self.assertGreaterEqual(d.short_burn, 2.0)
        self.assertLess(d.long_burn, 2.0)
        self.assertTrue(d.admit)                        # AND, not OR

    def test_optional_outcomes_never_move_burn(self):
        g = gate()
        t = feed(g, 0, 500, errors=500, cls=OPTIONAL)
        self.assertTrue(g.admit(t, OPTIONAL).admit)
        self.assertEqual(g.counters["recorded_optional_ignored"], 500)

    def test_hysteresis_holds_until_recovery_burn(self):
        g = gate()
        t = feed(g, 0, 200, errors=20)                  # enter shedding
        self.assertFalse(g.admit(t, OPTIONAL).admit)
        # Dilute short window to 1.5% errors (burn 1.5: below threshold 2,
        # above recovery 1) -- must keep shedding, no flap.
        t = feed(g, t, 1134, errors=0, step=0.001)
        d = g.admit(t, OPTIONAL)
        self.assertTrue(1.0 < d.short_burn < 2.0, d)
        self.assertFalse(d.admit)
        # Dilute below 1% (burn <1): exit.
        t = feed(g, t, 1000, errors=0, step=0.001)
        self.assertTrue(g.admit(t, OPTIONAL).admit)
        self.assertEqual(g.counters["exit_shedding"], 1)

    def test_window_expiry_recovers_after_silence(self):
        g = gate()
        t = feed(g, 0, 200, errors=20)
        self.assertFalse(g.admit(t, OPTIONAL).admit)
        self.assertTrue(g.admit(t + 200, OPTIONAL).admit)  # windows drained

    def test_event_overflow_sheds_optional_fail_closed(self):
        g = gate(min_samples=10, max_events=100)
        t = feed(g, 0, 150, errors=0, step=0.001)       # healthy but > cap
        d = g.admit(t, OPTIONAL)
        self.assertFalse(d.admit)
        self.assertEqual(d.reason, "event_overflow")
        self.assertTrue(g.admit(t, CRITICAL).admit)


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_incident_gate_protects_critical(self):
        leg, gt = self.r["incident"]["legacy"], self.r["incident"]["gate"]
        self.assertGreater(gt["critical_success"], leg["critical_success"] + 0.3)
        self.assertGreater(gt["optional_shed"], 0)
        self.assertIsNotNone(gt["first_shed_t"])
        # Detection is not instant: incident starts at 60 s.
        self.assertGreater(gt["first_shed_t"], 60.0)

    def test_incident_recovery_hysteresis_costs_optional(self):
        gt = self.r["incident"]["gate"]
        self.assertLess(gt["optional_ok_after_180"],
                        gt["optional_arrived_after_180"])

    def test_transient_burst_sheds_optional_for_nothing(self):
        leg, gt = self.r["transient"]["legacy"], self.r["transient"]["gate"]
        self.assertEqual(gt["critical_success"], leg["critical_success"])
        self.assertGreater(gt["optional_shed"], 0)
        self.assertLess(gt["optional_success_of_arrived"],
                        leg["optional_success_of_arrived"])

    def test_low_traffic_sample_floor_never_fires(self):
        leg, gt = self.r["low_traffic"]["legacy"], self.r["low_traffic"]["gate"]
        self.assertEqual(gt["optional_shed"], 0)
        self.assertEqual(gt["critical_success"], leg["critical_success"])
        self.assertLess(gt["critical_success"], 0.9)    # real burn, no shed

    def test_deterministic(self):
        self.assertEqual(run_paired_model(), self.r)


if __name__ == "__main__":
    unittest.main()
