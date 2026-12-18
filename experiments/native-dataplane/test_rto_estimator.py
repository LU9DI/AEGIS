"""Tests for the opt-in Jacobson/Karels RTO estimator (model only)."""

import math
import unittest

from rto_estimator import (JacobsonEstimator, LegacyEstimator, RtoConfig,
                           RtoPolicy, paired_model)


class TestDefaultOff(unittest.TestCase):
    def test_default_is_legacy_fixed_rto(self):
        p = RtoPolicy()
        self.assertIsInstance(p.estimator, LegacyEstimator)
        self.assertEqual(p.rto_ms, 1000.0)
        for _ in range(50):
            p.on_sample(40.0)
        self.assertEqual(p.rto_ms, 1000.0)  # unchanged by samples
        self.assertEqual(p.on_timeout(), 1000.0)  # no backoff

    def test_legacy_reproduces_experiment_estimator(self):
        est = LegacyEstimator(RtoConfig(assumed_rtt_ms=40.0))
        self.assertEqual(est.srtt_ms, 40.0)
        est.on_sample(10_000.0)  # capped at 4 * assumed = 160
        self.assertAlmostEqual(est.srtt_ms, 0.875 * 40 + 0.125 * 160)
        self.assertEqual(est.pto_ms, max(10.0, 2 * est.srtt_ms))
        # legacy never learns an RTT above its cap, however long it runs
        for _ in range(500):
            est.on_sample(320.0)
        self.assertLessEqual(est.srtt_ms, 160.0)


class TestJacobson(unittest.TestCase):
    def setUp(self):
        self.est = JacobsonEstimator(RtoConfig(enabled=True))

    def test_first_sample_rfc6298_init(self):
        self.assertEqual(self.est.rto_ms, 1000.0)  # initial, pre-sample
        self.est.on_sample(400.0)
        self.assertEqual(self.est.srtt_ms, 400.0)
        self.assertEqual(self.est.rttvar_ms, 200.0)
        self.assertEqual(self.est.rto_ms, 400.0 + 4 * 200.0)

    def test_ewma_updates(self):
        self.est.on_sample(100.0)
        self.est.on_sample(200.0)
        # err=100; rttvar=.75*50+.25*100=62.5; srtt=.875*100+.125*200=112.5
        self.assertAlmostEqual(self.est.rttvar_ms, 62.5)
        self.assertAlmostEqual(self.est.srtt_ms, 112.5)
        self.assertAlmostEqual(self.est.rto_ms, 112.5 + 4 * 62.5)

    def test_min_rto_floor_binds_on_fast_path(self):
        for _ in range(100):
            self.est.on_sample(40.0)
        self.assertEqual(self.est.rto_ms, 200.0)  # floor, not srtt+4*var

    def test_karn_excludes_retransmitted_samples(self):
        self.est.on_sample(40.0)
        before = (self.est.srtt_ms, self.est.rto_ms)
        self.assertFalse(self.est.on_sample(5000.0, retransmitted=True))
        self.assertEqual((self.est.srtt_ms, self.est.rto_ms), before)
        self.assertEqual(self.est.karn_dropped, 1)

    def test_karn_can_be_disabled_for_ablation(self):
        est = JacobsonEstimator(RtoConfig(enabled=True, karn_exclude=False))
        est.on_sample(40.0)
        self.assertTrue(est.on_sample(5000.0, retransmitted=True))
        self.assertGreater(est.srtt_ms, 40.0)

    def test_backoff_doubles_until_valid_sample(self):
        self.est.on_sample(400.0)  # rto 1200
        self.assertEqual(self.est.on_timeout(), 2400.0)
        self.assertEqual(self.est.on_timeout(), 4800.0)
        self.est.on_sample(400.0)  # valid sample clears backoff
        self.assertLess(self.est.rto_ms, 1200.0)

    def test_backoff_capped_at_max_rto(self):
        est = JacobsonEstimator(RtoConfig(enabled=True, max_rto_ms=3000.0))
        for _ in range(10):
            est.on_timeout()
        self.assertEqual(est.rto_ms, 3000.0)

    def test_pto_before_first_sample_is_initial_rto(self):
        self.assertEqual(self.est.pto_ms, 1000.0)
        self.est.on_sample(40.0)
        self.assertEqual(self.est.pto_ms, 80.0)


class TestFailClosed(unittest.TestCase):
    def test_invalid_samples_raise(self):
        est = JacobsonEstimator(RtoConfig(enabled=True))
        for bad in (0.0, -1.0, math.nan, math.inf, True, "40"):
            with self.assertRaises(ValueError):
                est.on_sample(bad)
        with self.assertRaises(ValueError):
            est.on_sample(40.0, retransmitted=1)

    def test_invalid_config_raises(self):
        for cfg in (RtoConfig(enabled=True, min_rto_ms=5000.0, max_rto_ms=100.0),
                    RtoConfig(enabled=True, initial_rto_ms=10.0),
                    RtoConfig(enabled=True, backoff_factor=0.5),
                    RtoConfig(enabled=True, assumed_rtt_ms=math.nan),
                    RtoConfig(enabled="yes")):
            with self.assertRaises(ValueError):
                RtoPolicy(cfg)


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = paired_model()["regimes"]

    def test_deterministic(self):
        self.assertEqual(paired_model(flights=500), paired_model(flights=500))

    def test_detection_faster_but_spurious_cost(self):
        for name in self.r:
            leg, jac = self.r[name]["legacy_fixed_rto"], self.r[name]["jacobson_karn"]
            self.assertEqual(leg["mean_loss_detection_ms"], 1000.0)
            self.assertLess(jac["mean_loss_detection_ms"], 1000.0, name)
            self.assertEqual(leg["spurious_timeouts"], 0, name)
        # honest negative: jitter/spike/step pay spurious timeouts legacy avoids
        for name in ("jitter_40ms", "spike_40ms", "step_40_320ms"):
            self.assertGreater(self.r[name]["jacobson_karn"]["spurious_rate"], 0, name)

    def test_no_karn_feedback_runaway_under_loss(self):
        lossy = self.r["lossy_80ms"]
        self.assertGreater(lossy["jacobson_no_karn_ablation"]["final_rto_ms"], 10_000)
        self.assertLess(lossy["jacobson_karn"]["final_srtt_ms"], 120.0)
        # legacy cap prevents runaway but biases SRTT far above the true ~84 ms
        self.assertGreater(lossy["legacy_fixed_rto"]["final_srtt_ms"], 140.0)

    def test_step_change_learned_only_by_jacobson(self):
        step = self.r["step_40_320ms"]
        self.assertGreater(step["jacobson_karn"]["final_srtt_ms"], 300.0)
        self.assertLessEqual(step["legacy_fixed_rto"]["final_srtt_ms"], 160.0)

    def test_invalid_flights_raise(self):
        with self.assertRaises(ValueError):
            paired_model(flights=10)


if __name__ == "__main__":
    unittest.main()
