"""Tests for the opt-in CUBIC-style controller gate (night26)."""

import math
import unittest

from cubic_controller import CubicConfig, CubicController, paired_model


def enabled(**kw):
    kw.setdefault("authenticated_ack", True)
    return CubicController(CubicConfig(enabled=True, **kw))


class TestGate(unittest.TestCase):
    def test_default_off_is_exact_legacy_passthrough(self):
        ctl = CubicController(CubicConfig(initial_cwnd_segments=42.0))
        self.assertEqual(ctl.on_ack(1.0, 10.0, 50.0).mode, "legacy")
        self.assertEqual(ctl.on_loss(2.0).cwnd_segments, 42.0)
        self.assertEqual(ctl.on_timeout(3.0).cwnd_segments, 42.0)
        self.assertEqual(ctl.loss_epochs, 0)

    def test_enabling_without_authenticated_ack_refused(self):
        with self.assertRaises(ValueError):
            CubicController(CubicConfig(enabled=True))

    def test_invalid_config_refused(self):
        for kw in (dict(c=0.0), dict(c=math.inf), dict(beta=1.0),
                   dict(beta=0.0), dict(max_cwnd_segments=0.5),
                   dict(initial_cwnd_segments=0.5),
                   dict(initial_ssthresh_segments=0.0)):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_invalid_inputs_and_clock_regression_refused(self):
        ctl = enabled()
        with self.assertRaises(ValueError):
            ctl.on_ack(1.0, 0.0, 50.0)
        with self.assertRaises(ValueError):
            ctl.on_ack(1.0, 1.0, 0.0)
        with self.assertRaises(ValueError):
            ctl.on_ack(1.0, 5.0, 50.0, inflight_segments=4.0)
        ctl.on_ack(2.0, 1.0, 50.0)
        with self.assertRaises(ValueError):
            ctl.on_loss(1.0)


class TestWindowRule(unittest.TestCase):
    def test_slow_start_exponential_until_ssthresh(self):
        ctl = enabled(initial_cwnd_segments=10.0,
                      initial_ssthresh_segments=100.0)
        d = ctl.on_ack(0.05, 10.0, 50.0)
        self.assertEqual((d.mode, d.cwnd_segments), ("slow_start", 20.0))

    def test_loss_beta_decrease_and_plateau(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0)
        ctl.on_ack(0.0, 1.0, 100.0)
        d = ctl.on_loss(0.1)
        self.assertAlmostEqual(d.cwnd_segments, 280.0)
        self.assertAlmostEqual(d.ssthresh_segments, 280.0)
        self.assertAlmostEqual(d.w_max_segments, 400.0)
        # Cubic target returns to W_max exactly at t=K.
        k = (400.0 * 0.3 / 0.4) ** (1.0 / 3.0)
        self.assertAlmostEqual(ctl.w_cubic(k), 400.0, places=6)
        self.assertAlmostEqual(ctl.w_cubic(0.0), 280.0, places=6)

    def test_one_decrease_per_rtt_epoch(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0)
        ctl.on_ack(0.0, 1.0, 100.0)
        ctl.on_loss(0.1)
        d = ctl.on_loss(0.15, ecn=True)   # same RTT: ignored, not stacked
        self.assertAlmostEqual(d.cwnd_segments, 280.0)
        self.assertEqual(d.ignored_loss_signals, 1)
        d = ctl.on_loss(0.25)              # next epoch: applies
        self.assertAlmostEqual(d.cwnd_segments, 196.0)

    def test_fast_convergence_shrinks_plateau(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0)
        ctl.on_ack(0.0, 1.0, 100.0)
        ctl.on_loss(0.1)                   # W_max=400, cwnd=280
        d = ctl.on_loss(0.3)               # loss below W_last_max=400
        self.assertAlmostEqual(d.w_max_segments, 280.0 * 1.3 / 2.0)
        self.assertLess(d.w_max_segments, 280.0)

    def test_fast_convergence_can_be_disabled(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0,
                      fast_convergence=False)
        ctl.on_ack(0.0, 1.0, 100.0)
        ctl.on_loss(0.1)
        d = ctl.on_loss(0.3)
        self.assertAlmostEqual(d.w_max_segments, 280.0)

    def test_tcp_friendly_floor_at_small_window(self):
        # At small cwnd the cubic target barely moves; the Reno-friendly
        # estimate must keep growth at least AIMD-like.
        ctl = enabled(initial_cwnd_segments=20.0,
                      initial_ssthresh_segments=20.0)
        ctl.on_ack(0.0, 1.0, 20.0)
        ctl.on_loss(0.02)                  # cwnd=14, W_max=20
        before = ctl.cwnd_segments
        d = ctl.on_ack(0.04, 14.0, 20.0)   # one full window ACKed
        self.assertEqual(d.mode, "friendly")
        self.assertGreater(d.cwnd_segments, before + 0.4)

    def test_app_limited_freezes_growth_and_epoch(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0)
        ctl.on_ack(0.0, 1.0, 100.0)
        ctl.on_loss(0.1)
        d = ctl.on_ack(10.1, 280.0, 100.0, app_limited=True)
        self.assertEqual(d.mode, "app_limited")
        self.assertAlmostEqual(d.cwnd_segments, 280.0)
        # Resume: 10 idle seconds must not count as probing time, so the
        # first real ACK grows from the concave start, not past W_max.
        d = ctl.on_ack(10.2, 280.0, 100.0)
        self.assertLess(d.cwnd_segments, 400.0)

    def test_timeout_collapses_and_resets(self):
        ctl = enabled(initial_cwnd_segments=400.0,
                      initial_ssthresh_segments=400.0)
        ctl.on_ack(0.0, 1.0, 100.0)
        d = ctl.on_timeout(1.0)
        self.assertEqual(d.cwnd_segments, 1.0)
        self.assertAlmostEqual(d.ssthresh_segments, 280.0)
        self.assertEqual(ctl.timeouts, 1)
        with self.assertRaises(ValueError):
            ctl.on_ack(0.5, 1.0, 100.0)  # clock regression

    def test_max_cwnd_ceiling(self):
        ctl = enabled(initial_cwnd_segments=90.0,
                      initial_ssthresh_segments=1e9,
                      max_cwnd_segments=100.0)
        d = ctl.on_ack(0.05, 90.0, 50.0)
        self.assertEqual(d.cwnd_segments, 100.0)


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = paired_model(trials=10)

    def test_high_bdp_cubic_beats_aimd_but_queues_and_drops_more(self):
        s = self.res["scenarios"]["high_bdp_deep"]
        self.assertGreater(s["cubic"]["utilisation"],
                           s["legacy_aimd"]["utilisation"] + 0.05)
        self.assertGreater(s["cubic"]["mean_queue_segments"],
                           s["legacy_aimd"]["mean_queue_segments"])
        self.assertGreater(s["cubic"]["loss_rate"],
                           s["legacy_aimd"]["loss_rate"])

    def test_random_loss_collapses_both_arms(self):
        # Honest negative: CUBIC is loss-based; 0.1%/segment random loss
        # pins both arms near the Mathis bound, far below capacity.
        s = self.res["scenarios"]["high_bdp_random_loss_0.1pct"]
        self.assertLess(s["cubic"]["utilisation"], 0.25)
        self.assertLess(s["legacy_aimd"]["utilisation"], 0.25)

    def test_rtt_fairness_still_poor_in_absolute_terms(self):
        f = self.res["fairness_rtt_4to1"]
        self.assertLess(f["cubic"]["jain"], 0.75)
        self.assertGreater(f["cubic"]["share_ratio_short_over_long"], 4.0)

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=2), paired_model(trials=2))


if __name__ == "__main__":
    unittest.main()
