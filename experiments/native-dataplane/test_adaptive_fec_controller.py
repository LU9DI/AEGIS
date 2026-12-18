"""Tests for the opt-in adaptive FEC parity controller (seeded, not WAN)."""
import unittest

from adaptive_fec_controller import (AdaptiveFecController, FecConfig,
                                     run_paired_model)


def enabled(**kw):
    return AdaptiveFecController(FecConfig(
        enabled=True, authenticated_feedback=True, **kw))


def feed(ctrl, sent, lost, rtt, epochs=1, authenticated=True):
    d = None
    for _ in range(epochs):
        d = ctrl.observe_epoch(sent, lost, rtt, authenticated=authenticated)
    return d


class TestLegacyAndGates(unittest.TestCase):
    def test_off_is_exact_legacy_no_state(self):
        c = AdaptiveFecController()  # default off
        for _ in range(5):
            d = c.observe_epoch(10000, 5000, 500.0, authenticated=True)
            self.assertEqual((d.r, d.reason), (0, "off_legacy"))
            self.assertIsNone(d.ewma_loss)
        self.assertEqual(c.tick_no_feedback().r, 0)
        self.assertEqual(c.r, 0)

    def test_enabling_without_authenticated_feedback_refused(self):
        with self.assertRaises(ValueError):
            FecConfig(enabled=True)  # authenticated_feedback defaults False

    def test_unauthenticated_feedback_never_moves_r(self):
        c = enabled()
        d = feed(c, 10000, 9000, 500.0, epochs=10, authenticated=False)
        self.assertEqual(d.r, 0)
        self.assertEqual(c.unauthenticated_ignored, 10)
        feed(c, 10000, 300, 120.0, epochs=6)          # legit: r rises
        self.assertGreaterEqual(c.r, 1)
        r_before = c.r
        feed(c, 10000, 0, 5.0, epochs=10, authenticated=False)
        self.assertEqual(c.r, r_before)                # forged clean: no strip

    def test_invalid_inputs_fail_closed(self):
        c = enabled()
        for sent, lost, rtt in [(-1, 0, 10), (10, 11, 10), (10, -1, 10),
                                (10, 1, -1), (10, 1, float("nan")),
                                (True, 0, 10)]:
            with self.assertRaises(ValueError):
                c.observe_epoch(sent, lost, rtt, authenticated=True)
        for kw in [dict(k=1), dict(max_r=99), dict(loss_on=0.001),
                   dict(loss_r2_off=0.001), dict(rtt_on_ms=10, rtt_off_ms=10),
                   dict(ewma_alpha=0), dict(max_overhead_fraction=0)]:
            with self.assertRaises(ValueError):
                FecConfig(enabled=True, authenticated_feedback=True, **kw)


class TestControlLaw(unittest.TestCase):
    def test_high_loss_high_rtt_steps_to_1_then_2(self):
        c = enabled()
        d = feed(c, 10000, 300, 120.0, epochs=1)   # 3% loss
        self.assertEqual(d.r, 1)
        d = feed(c, 10000, 800, 120.0, epochs=8)   # EWMA climbs past 4%
        self.assertEqual(d.r, 2)

    def test_low_rtt_never_enables_parity(self):
        c = enabled()
        d = feed(c, 10000, 800, 20.0, epochs=10)   # 8% loss, cheap retx
        self.assertEqual(d.r, 0)

    def test_low_loss_never_enables_parity(self):
        c = enabled()
        d = feed(c, 10000, 10, 120.0, epochs=10)   # 0.1% loss
        self.assertEqual(d.r, 0)

    def test_hysteresis_and_step_down(self):
        c = enabled()
        feed(c, 10000, 300, 120.0, epochs=3)
        self.assertEqual(c.r, 1)
        # 0.6% loss: below loss_on (1%) but above loss_off (0.3%) -> hold
        d = feed(c, 10000, 60, 120.0, epochs=6)
        self.assertEqual(d.r, 1)
        # clean epochs pull EWMA below loss_off -> step down to legacy
        d = feed(c, 10000, 0, 120.0, epochs=10)
        self.assertEqual(d.r, 0)

    def test_cooldown_limits_step_rate(self):
        c = enabled(cooldown_epochs=3)
        feed(c, 10000, 900, 120.0, epochs=1)       # step to 1 immediately
        self.assertEqual(c.r, 1)
        feed(c, 10000, 900, 120.0, epochs=2)       # cooldown: no step to 2
        self.assertEqual(c.r, 1)
        feed(c, 10000, 900, 120.0, epochs=2)
        self.assertEqual(c.r, 2)

    def test_overhead_cap_binds(self):
        # k=32, max_overhead 4% -> r_cap = 1 even if max_r=2 and loss huge
        c = enabled(max_overhead_fraction=0.04)
        self.assertEqual(c.config.r_cap, 1)
        d = feed(c, 10000, 2000, 200.0, epochs=10)
        self.assertEqual(d.r, 1)

    def test_insufficient_samples_do_not_move_ewma(self):
        c = enabled(min_samples=200)
        d = feed(c, 100, 100, 500.0, epochs=10)    # 100% loss, tiny epochs
        self.assertEqual(d.r, 0)
        self.assertIsNone(d.ewma_loss)
        self.assertEqual(c.insufficient_ignored, 10)

    def test_stale_feedback_decays_to_legacy(self):
        c = enabled(stale_epochs=4)
        feed(c, 10000, 300, 120.0, epochs=3)
        self.assertEqual(c.r, 1)
        for _ in range(4):
            self.assertEqual(c.tick_no_feedback().r, 1)
        d = c.tick_no_feedback()
        self.assertEqual((d.r, d.reason), (0, "stale_decay_to_legacy"))


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = run_paired_model(trials=6)["scenarios"]

    def test_adaptive_near_legacy_when_parity_does_not_pay(self):
        for name in ("low_loss_low_rtt", "low_loss_high_rtt",
                     "high_loss_low_rtt"):
            s = self.res[name]
            self.assertLess(s["adaptive"]["mean_r"], 0.05, name)
            self.assertLess(
                abs(s["adaptive"]["wire_overhead_pct"]
                    - s["legacy"]["wire_overhead_pct"]), 0.2, name)

    def test_adaptive_recovers_most_of_always_on_gain_at_high_loss(self):
        s = self.res["high_loss_high_rtt"]
        self.assertGreater(s["adaptive"]["mean_r"], 0.8)
        self.assertLess(s["adaptive"]["mean_latency_rtt"],
                        s["legacy"]["mean_latency_rtt"])
        self.assertLess(s["adaptive"]["retx_block_pct"],
                        s["legacy"]["retx_block_pct"])

    def test_always_on_wastes_overhead_at_low_loss(self):
        s = self.res["low_loss_high_rtt"]
        self.assertGreater(s["always2"]["wire_overhead_pct"],
                           s["adaptive"]["wire_overhead_pct"] + 4.0)

    def test_deterministic(self):
        a = run_paired_model(trials=2)
        b = run_paired_model(trials=2)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
