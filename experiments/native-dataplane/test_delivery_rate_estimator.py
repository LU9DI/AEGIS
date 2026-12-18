"""Standalone tests (unittest; pytest not required)."""
import math
import unittest

from delivery_rate_estimator import (
    DeliveryRateConfig, DeliveryRateEstimator, paired_model)


def enabled(**kw):
    kw.setdefault("authenticated_ack", True)
    return DeliveryRateEstimator(DeliveryRateConfig(enabled=True, **kw))


class TestDeliveryRateEstimator(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        e = DeliveryRateEstimator()
        self.assertFalse(e.enabled)
        e.on_send(1, 1000, 0.0)
        self.assertIsNone(e.on_ack([1], 50.0))
        self.assertIsNone(e.estimate(50.0))
        self.assertEqual(len(e._packets), 0)   # nothing recorded

    def test_enable_without_authenticated_ack_fails_closed(self):
        with self.assertRaises(ValueError):
            DeliveryRateEstimator(DeliveryRateConfig(enabled=True))
        with self.assertRaises(ValueError):
            DeliveryRateEstimator(DeliveryRateConfig(
                enabled=True, authenticated_ack=False))

    def test_invalid_config_rejected(self):
        for kw in (dict(window_ms=0), dict(window_ms=math.inf),
                   dict(max_tracked=0)):
            with self.assertRaises(ValueError):
                enabled(**kw)

    def test_steady_rate_sample(self):
        # Paced 1 seg/ms, ACKs of 2 every 2 ms -> 1000 bytes/ms.
        e = enabled()
        for i in range(4):
            e.on_send(i, 1000, float(i))
        self.assertAlmostEqual(e.on_ack([0, 1], 52.0), 2000 / 52.0)
        self.assertAlmostEqual(e.on_ack([2, 3], 54.0), 1000.0)
        self.assertAlmostEqual(e.estimate(54.0), 1000.0)

    def test_ack_compression_bounded_by_send_spacing(self):
        # 10 packets paced 1/ms, all ACKed back-to-back 0.05 ms apart
        # in groups of 2: sample bounded by pacing rate 1000 B/ms,
        # not 2000/0.05.
        e = enabled()
        for i in range(10):
            e.on_send(i, 1000, float(i))
        e.on_ack([0, 1], 100.0)
        for g in range(1, 5):
            rate = e.on_ack([2 * g, 2 * g + 1], 100.0 + 0.05 * g)
            self.assertLessEqual(rate, 1000.0)

    def test_app_limited_samples_excluded(self):
        e = enabled()
        e.on_send(0, 1000, 0.0, app_limited=True)
        e.on_send(1, 1000, 10.0, app_limited=True)
        self.assertIsNone(e.on_ack([0, 1], 60.0))
        self.assertEqual(e.excluded_app_limited, 1)
        self.assertIsNone(e.estimate(60.0))    # fail-closed, no guess

    def test_retransmitted_sample_excluded(self):
        e = enabled()
        e.on_send(0, 1000, 0.0)
        e.on_send(1, 1000, 1.0)
        e.mark_retransmitted(1)
        self.assertIsNone(e.on_ack([0, 1], 52.0))
        self.assertEqual(e.excluded_retransmit, 1)
        with self.assertRaises(ValueError):
            e.mark_retransmitted(99)

    def test_forged_or_duplicate_ack_raises(self):
        e = enabled()
        e.on_send(0, 1000, 0.0)
        with self.assertRaises(ValueError):
            e.on_ack([7], 50.0)                # unknown id
        with self.assertRaises(ValueError):
            e.on_ack([0, 0], 50.0)             # duplicate in group
        e.on_ack([0], 50.0)
        with self.assertRaises(ValueError):
            e.on_ack([0], 51.0)                # already acked

    def test_invalid_inputs_raise(self):
        e = enabled()
        with self.assertRaises(ValueError):
            e.on_send(0, 0, 0.0)
        with self.assertRaises(ValueError):
            e.on_send(0, 1000, math.nan)
        e.on_send(0, 1000, 10.0)
        with self.assertRaises(ValueError):
            e.on_send(0, 1000, 11.0)           # duplicate in flight
        with self.assertRaises(ValueError):
            e.on_ack([], 60.0)
        with self.assertRaises(ValueError):
            e.on_ack([0], 5.0)                 # clock regression

    def test_max_filter_expires(self):
        e = enabled(window_ms=100.0)
        for i in range(2):
            e.on_send(i, 1000, float(i))
        e.on_ack([0, 1], 52.0)
        self.assertIsNotNone(e.estimate(100.0))
        self.assertIsNone(e.estimate(200.0))   # stale -> None

    def test_max_tracked_fail_closed(self):
        e = enabled(max_tracked=2)
        e.on_send(0, 1000, 0.0)
        e.on_send(1, 1000, 1.0)
        with self.assertRaises(ValueError):
            e.on_send(2, 1000, 2.0)

    def test_paired_model_shape_and_direction(self):
        r = paired_model(trials=8)
        self.assertEqual(r["label"], "seeded emulation, not WAN")
        comp = r["scenarios"]["bulk_ack_compression"]
        self.assertLess(
            comp["treatment"]["mean_abs_rel_err"],
            comp["legacy"]["mean_abs_rel_err"])
        # Honest negative kept in the model, not tuned away:
        drop = r["scenarios"]["app_limited_and_capacity_drop"]
        self.assertGreater(drop["treatment"]["no_estimate_frac"], 0.0)


if __name__ == "__main__":
    unittest.main()
