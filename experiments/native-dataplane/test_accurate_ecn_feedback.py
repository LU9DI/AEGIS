#!/usr/bin/env python3
"""Tests for accurate_ecn_feedback (opt-in, default off = legacy)."""
import unittest

from accurate_ecn_feedback import (
    AccurateEcnConfig, AccurateEcnGate, WindowFeedback, paired_model)

MOD = 1 << 24


def enabled(**kw):
    return AccurateEcnGate(AccurateEcnConfig(
        enabled=True, authenticated_ack=True, **kw))


def fb(acked=100, ece=False, ect=0, ce=0, sent_ect=True):
    return WindowFeedback(acked_packets=acked, ece_seen=ece,
                          ect_counter=ect, ce_counter=ce,
                          sent_ect=sent_ect)


class LegacyDefaultTests(unittest.TestCase):
    def test_default_off_binary_ece_ignores_counters(self):
        g = AccurateEcnGate()
        self.assertEqual(g.on_window(fb(ece=True, ect=999, ce=999)).factor,
                         0.5)
        self.assertEqual(g.on_window(fb(ece=False)).factor, 1.0)
        self.assertEqual(g.alpha, 0.0)

    def test_enable_without_authenticated_ack_refused(self):
        with self.assertRaises(ValueError):
            AccurateEcnGate(AccurateEcnConfig(enabled=True))

    def test_invalid_config_refused(self):
        for kw in ({"alpha_gain": 0.0}, {"alpha_gain": 0.9},
                   {"counter_modulus": 1000}, {"bleach_tolerance": 0.5},
                   {"min_window_packets": 0}):
            with self.assertRaises(ValueError):
                enabled(**kw)


class AccurateFractionTests(unittest.TestCase):
    def test_baseline_then_proportional_factor(self):
        g = enabled()
        v0 = g.on_window(fb(ect=100, ce=0))
        self.assertEqual(v0.reason, "counter_baseline")
        v = g.on_window(fb(acked=100, ece=True, ect=190, ce=10))
        self.assertAlmostEqual(v.marked_fraction, 0.10)
        self.assertAlmostEqual(v.alpha, (1 / 16) * 0.10)
        self.assertAlmostEqual(v.factor, 1 - v.alpha / 2)
        self.assertFalse(v.fallback_classic)

    def test_no_marks_no_reduction(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=100, ect=100, ce=0))
        self.assertEqual((v.marked_fraction, v.factor), (0.0, 1.0))

    def test_counter_wraparound_delta(self):
        g = enabled()
        g.on_window(fb(ect=MOD - 50, ce=MOD - 5))
        v = g.on_window(fb(acked=100, ece=True, ect=45, ce=5))
        self.assertAlmostEqual(v.marked_fraction, 0.10)

    def test_small_window_classic_alpha_kept(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=2, ece=True, ect=1, ce=1))
        self.assertEqual((v.factor, v.reason), (0.5, "window_too_small"))
        self.assertEqual(g.alpha, 0.0)

    def test_abrupt_step_alpha_lag_negative(self):
        # Honest negative: g=1/16 EWMA reacts far slower than the
        # binary halving to a sudden 50% marking step.
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=100, ece=True, ect=50, ce=50))
        self.assertGreater(v.factor, 0.98)   # legacy would be 0.5


class FailClosedTests(unittest.TestCase):
    def test_ece_without_ce_count_latches_fallback(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=100, ece=True, ect=100, ce=0))
        self.assertTrue(v.fallback_classic)
        self.assertEqual(v.factor, 0.5)
        v2 = g.on_window(fb(acked=100, ece=True, ect=190, ce=10))
        self.assertEqual(v2.reason, "fallback_latched")
        self.assertEqual(v2.factor, 0.5)

    def test_ce_exceeds_acked_refused_to_classic(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=10, ece=True, ect=0, ce=50))
        self.assertEqual(v.reason, "ce_exceeds_acked")
        self.assertEqual(v.factor, 0.5)

    def test_counter_regression_latches(self):
        g = enabled()
        g.on_window(fb(ect=1000, ce=100))
        v = g.on_window(fb(acked=100, ece=False, ect=900, ce=100))
        self.assertEqual(v.reason, "counter_regression")

    def test_bleaching_detected_and_flagged(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0))
        v = g.on_window(fb(acked=100, ece=False, ect=0, ce=0))
        self.assertTrue(v.ecn_bleached)
        self.assertEqual(v.reason, "ecn_bleached")

    def test_not_sent_ect_no_bleach_verdict(self):
        g = enabled()
        g.on_window(fb(ect=0, ce=0, sent_ect=False))
        v = g.on_window(fb(acked=100, ect=0, ce=0, sent_ect=False))
        self.assertFalse(v.ecn_bleached)
        self.assertEqual(v.marked_fraction, 0.0)

    def test_invalid_inputs_raise(self):
        g = enabled()
        with self.assertRaises(ValueError):
            g.on_window(fb(acked=-1))
        with self.assertRaises(ValueError):
            g.on_window(fb(ect=MOD))          # counter out of range
        with self.assertRaises(ValueError):
            g.on_window(fb(ce=-1))


class PairedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = {s["scenario"]: s
                 for s in paired_model(trials=12)["scenarios"]}

    def test_queue_marking_accurate_higher_cwnd_higher_queue(self):
        s = self.r["aqm_queue_marking_bdp100"]
        self.assertGreater(s["accurate"]["mean_cwnd_tail"],
                           s["legacy"]["mean_cwnd_tail"])
        # Negative: utilization is bought with standing queue.
        self.assertGreater(s["accurate"]["mean_queue_tail"],
                           s["legacy"]["mean_queue_tail"])

    def test_low_fixed_marking_legacy_collapses(self):
        s = self.r["fixed_low_marking_p0.01"]
        self.assertLess(s["legacy"]["mean_cwnd_tail"], 25)
        self.assertGreater(s["accurate"]["mean_cwnd_tail"], 80)

    def test_cheat_counters_only_caught_equals_legacy(self):
        s = self.r["cheat_counters_only_ece_honest"]
        self.assertTrue(s["accurate"]["fallback_seen"])
        self.assertAlmostEqual(s["accurate"]["mean_cwnd_tail"],
                               s["legacy"]["mean_cwnd_tail"], places=2)

    def test_cheat_all_undetectable_negative(self):
        s = self.r["cheat_all_ece_and_counters"]
        self.assertFalse(s["accurate"]["fallback_seen"])
        self.assertEqual(s["accurate"]["final_cwnd"], 400.0)

    def test_bleaching_flagged_but_no_queue_benefit(self):
        s = self.r["middlebox_bleaching"]
        self.assertTrue(s["accurate"]["bleached_seen"])
        self.assertFalse(s["legacy"]["bleached_seen"])
        # Detection alone restores no signal: same runaway cwnd.
        self.assertAlmostEqual(s["accurate"]["mean_cwnd_tail"],
                               s["legacy"]["mean_cwnd_tail"], places=2)

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=3), paired_model(trials=3))


if __name__ == "__main__":
    unittest.main()
