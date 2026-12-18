"""Tests for loss_differentiation (opt-in, default off = legacy)."""
import unittest

from loss_differentiation import (EpochFeedback, LossDiffConfig,
                                  LossDifferentiator, run_paired_model)


def fb(tick=0, sent=100, lost=1, ecn=0, rtt=80.0, min_rtt=80.0,
       bdp=100.0, auth=True):
    return EpochFeedback(tick=tick, sent=sent, lost=lost, ecn_marked=ecn,
                         rtt_ms=rtt, min_rtt_ms=min_rtt, bdp_packets=bdp,
                         authenticated=auth)


def enabled(**kw):
    return LossDifferentiator(LossDiffConfig(
        enabled=True, authenticated_feedback=True, **kw))


class TestLegacyOff(unittest.TestCase):
    def test_default_off_is_exact_legacy_and_stateless(self):
        d = LossDifferentiator()
        self.assertEqual(d.observe(fb(lost=1)).beta, 0.5)
        self.assertEqual(d.observe(fb(tick=1, lost=0)).beta, 1.0)
        # Even a textbook non-congestion epoch halves when off.
        self.assertEqual(d.observe(fb(tick=2, lost=1)).classification,
                         "legacy")
        self.assertEqual(d.stats.epochs, 0)
        self.assertEqual(d.consecutive_mild, 0)

    def test_enabling_without_authenticated_feedback_refused(self):
        with self.assertRaises(ValueError):
            LossDiffConfig(enabled=True, authenticated_feedback=False)


class TestClassification(unittest.TestCase):
    def test_all_signals_clear_is_mild(self):
        dec = enabled().observe(fb())
        self.assertEqual((dec.beta, dec.classification),
                         (0.85, "non_congestion"))

    def test_clean_epoch_no_cut(self):
        dec = enabled().observe(fb(lost=0))
        self.assertEqual((dec.beta, dec.classification), (1.0, "none"))

    def test_ecn_signal_forces_full(self):
        dec = enabled().observe(fb(ecn=5))
        self.assertEqual((dec.beta, dec.reason), (0.5, "ecn_marked"))

    def test_single_ecn_mark_is_noise_not_congestion(self):
        self.assertEqual(enabled().observe(fb(ecn=1)).beta, 0.85)

    def test_queue_delay_signal_forces_full(self):
        dec = enabled().observe(fb(rtt=110.0))  # 30 ms >= max(10, 20)
        self.assertEqual((dec.beta, dec.reason), (0.5, "queue_delay"))

    def test_mass_loss_forces_full(self):
        dec = enabled().observe(fb(lost=12))
        self.assertEqual((dec.beta, dec.reason), (0.5, "mass_loss"))

    def test_inflight_above_bdp_forces_full_even_if_signals_hidden(self):
        # ECN bleached + RTT flattened, but sent >> delivered BDP.
        dec = enabled().observe(fb(sent=100, bdp=40.0))
        self.assertEqual((dec.beta, dec.reason),
                         (0.5, "inflight_above_bdp"))


class TestFailClosed(unittest.TestCase):
    def test_unauthenticated_epoch_never_mild(self):
        d = enabled()
        dec = d.observe(fb(auth=False))
        self.assertEqual((dec.beta, dec.classification),
                         (0.5, "fail_closed"))
        self.assertEqual(d.stats.unauthenticated, 1)

    def test_missing_bdp_estimate_fails_closed_by_default(self):
        dec = enabled().observe(fb(bdp=None))
        self.assertEqual((dec.beta, dec.reason),
                         (0.5, "missing_bdp_estimate"))

    def test_missing_bdp_allowed_only_when_explicitly_not_required(self):
        d = enabled(require_bdp_estimate=False)
        self.assertEqual(d.observe(fb(bdp=None)).beta, 0.85)

    def test_insufficient_packets_fails_closed(self):
        dec = enabled().observe(fb(sent=4, bdp=4.0))
        self.assertEqual((dec.beta, dec.reason),
                         (0.5, "insufficient_packets"))

    def test_stale_feedback_fails_closed_and_resets(self):
        d = enabled()
        self.assertEqual(d.observe(fb(tick=0)).beta, 0.85)
        dec = d.observe(fb(tick=10))
        self.assertEqual((dec.beta, dec.reason), (0.5, "stale_feedback"))
        self.assertEqual(d.consecutive_mild, 0)

    def test_consecutive_mild_cap_then_cooldown(self):
        d = enabled()
        betas = [d.observe(fb(tick=t)).beta for t in range(7)]
        # 3 mild, cap forces full, 2 cooldown fulls, then mild again.
        self.assertEqual(betas, [0.85, 0.85, 0.85, 0.5, 0.5, 0.5, 0.85])

    def test_clean_epoch_resets_consecutive_mild(self):
        d = enabled()
        d.observe(fb(tick=0))
        d.observe(fb(tick=1, lost=0))
        self.assertEqual(d.consecutive_mild, 0)


class TestValidation(unittest.TestCase):
    def test_invalid_config_rejected(self):
        for kw in ({"full_beta": 0.0}, {"full_beta": 1.0},
                   {"mild_beta": 0.5}, {"mild_beta": 1.0},
                   {"bdp_headroom": 0.9}, {"min_packets": 0},
                   {"max_consecutive_mild": 0},
                   {"queue_delay_abs_ms": 0, "queue_delay_ratio": 0}):
            with self.assertRaises(ValueError, msg=str(kw)):
                LossDiffConfig(enabled=True, authenticated_feedback=True,
                               **kw)

    def test_invalid_feedback_rejected(self):
        for kw in ({"sent": 0}, {"lost": 101}, {"ecn": 101},
                   {"rtt": 0}, {"min_rtt": 90.0}, {"bdp": 0},
                   {"sent": True}, {"rtt": float("nan")}):
            with self.assertRaises(ValueError, msg=str(kw)):
                fb(**kw)

    def test_tick_regression_rejected(self):
        d = enabled()
        d.observe(fb(tick=5))
        with self.assertRaises(ValueError):
            d.observe(fb(tick=4))


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model(trials=4)

    def gp(self, scenario, arm):
        return self.r["scenarios"][scenario][arm][
            "goodput_pkts_per_epoch"]

    def test_random_loss_gain_near_oracle(self):
        for sc in ("random_loss_0p5pct_cap120", "random_loss_1pct_cap120",
                   "random_loss_2pct_cap120"):
            self.assertGreater(self.gp(sc, "diff"),
                               1.5 * self.gp(sc, "legacy"), sc)
            self.assertGreater(self.gp(sc, "diff"),
                               0.9 * self.gp(sc, "oracle"), sc)

    def test_congestion_matches_legacy_not_always_mild(self):
        sc = "congestion_only_cap40"
        self.assertAlmostEqual(self.gp(sc, "diff"), self.gp(sc, "legacy"),
                               places=6)
        qd = self.r["scenarios"][sc]["diff"]["queue_delay_mean_ms"]
        qd_mild = self.r["scenarios"][sc]["always_mild"][
            "queue_delay_mean_ms"]
        self.assertLess(qd, 0.5 * qd_mild)

    def test_hidden_signals_rescued_only_by_bdp_guard(self):
        sc = "hidden_signals_congestion_cap40"
        self.assertAlmostEqual(self.gp(sc, "diff"), self.gp(sc, "legacy"),
                               places=6)
        self.assertGreater(self.gp(sc, "diff_no_bdp_guard"),
                           self.gp(sc, "legacy"))

    def test_honest_negatives(self):
        # Cross-traffic queue: signals are path-wide, gain vanishes.
        sc = "cross_traffic_queue30ms_random1pct_cap120"
        self.assertAlmostEqual(self.gp(sc, "diff"), self.gp(sc, "legacy"),
                               places=6)
        # Inflated BDP estimate defeats the guard: diff == always-mild.
        sc = "hidden_signals_inflated_bdp2x_cap40"
        self.assertAlmostEqual(self.gp(sc, "diff"),
                               self.gp(sc, "always_mild"), places=6)
        # Jitter / spurious ECN erode but do not erase the gain.
        for sc in ("jitter30ms_random1pct_cap120",
                   "spurious_ecn5pct_random1pct_cap120"):
            self.assertGreater(self.gp(sc, "diff"), self.gp(sc, "legacy"))
            self.assertLess(self.gp(sc, "diff"), self.gp(sc, "oracle"))

    def test_fairness_pairs(self):
        cong = self.r["pairs"]["congestion_cap40_legacy_vs_diff"]
        self.assertAlmostEqual(cong["share_b"], 0.5, places=3)
        steal = self.r["pairs"]["congestion_cap40_legacy_vs_always_mild"]
        self.assertGreater(steal["share_b"], 0.7)
        rand = self.r["pairs"]["random1pct_cap120_legacy_vs_diff"]
        self.assertGreater(rand["share_b"], 0.55)  # grabs vs legacy

    def test_determinism(self):
        again = run_paired_model(trials=2)
        first = run_paired_model(trials=2)
        self.assertEqual(again, first)


if __name__ == "__main__":
    unittest.main()
