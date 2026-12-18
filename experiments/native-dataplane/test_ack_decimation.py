import unittest

from ack_decimation import (
    AckDecimationConfig,
    AckDecimator,
    decimation_factor,
    paired_model,
)

ON = AckDecimationConfig(enabled=True)


class TestAckDecimation(unittest.TestCase):
    def test_default_off_is_ack_per_segment(self):
        d = AckDecimator()
        self.assertTrue(all(d.on_segment(t * 1.0, cwnd_segments=200, hole=(t == 3))
                            for t in range(20)))
        self.assertEqual(d.acks_emitted, 20)
        self.assertFalse(d.tick(1000.0))

    def test_factor_scales_with_window_and_caps(self):
        self.assertEqual(decimation_factor(ON, 200), 8)   # cap
        self.assertEqual(decimation_factor(ON, 32), 8)
        self.assertEqual(decimation_factor(ON, 12), 3)    # >=4 ACKs/RTT
        self.assertEqual(decimation_factor(ON, 4), 1)
        self.assertEqual(decimation_factor(ON, 1), 1)

    def test_factor_fails_safe_on_unknown_window(self):
        for bad in (None, 0, -5, float("nan"), float("inf"), "200", True):
            self.assertEqual(decimation_factor(ON, bad), 1, bad)

    def test_bulk_decimates(self):
        d = AckDecimator(ON)
        acks = sum(d.on_segment(i * 0.25, cwnd_segments=200) for i in range(80))
        self.assertEqual(acks, 10)

    def test_small_window_keeps_ack_clock(self):
        d = AckDecimator(ON)
        acks = sum(d.on_segment(i * 4.0, cwnd_segments=12) for i in range(12))
        self.assertEqual(acks, 4)  # min_acks_per_rtt, not 12//8=1

    def test_hole_ecn_duplicate_end_of_flight_immediate(self):
        for kw in ({"hole": True}, {"ecn": True}, {"duplicate": True},
                   {"end_of_flight": True}):
            d = AckDecimator(ON)
            self.assertFalse(d.on_segment(0.0, cwnd_segments=200))
            self.assertTrue(d.on_segment(0.25, cwnd_segments=200, **kw), kw)
            self.assertEqual(d.pending, 0)

    def test_timer_flush_and_no_early_flush(self):
        d = AckDecimator(ON)
        self.assertFalse(d.on_segment(100.0, cwnd_segments=200))
        self.assertFalse(d.tick(109.9))
        self.assertTrue(d.tick(110.0))
        self.assertFalse(d.tick(200.0))  # nothing pending

    def test_delay_cap_inside_on_segment(self):
        d = AckDecimator(ON)
        self.assertFalse(d.on_segment(0.0, cwnd_segments=200))
        self.assertTrue(d.on_segment(10.0, cwnd_segments=200))

    def test_clock_regression_and_bad_time_rejected(self):
        d = AckDecimator(ON)
        d.on_segment(10.0, cwnd_segments=200)
        with self.assertRaises(ValueError):
            d.on_segment(9.0, cwnd_segments=200)
        with self.assertRaises(ValueError):
            d.tick(float("nan"))

    def test_invalid_config_fail_closed(self):
        for kw in ({"max_segments_per_ack": 0}, {"max_segments_per_ack": 65},
                   {"max_segments_per_ack": True}, {"min_acks_per_rtt": 0},
                   {"max_delay_ms": 0}, {"max_delay_ms": 201},
                   {"max_delay_ms": float("inf")}, {"enabled": "yes"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                AckDecimationConfig(**kw)

    def test_immediate_flags_can_be_disabled_explicitly(self):
        cfg = AckDecimationConfig(enabled=True, immediate_on_hole=False)
        d = AckDecimator(cfg)
        self.assertFalse(d.on_segment(0.0, cwnd_segments=200, hole=True))

    def test_paired_model_bulk_saving_and_burst_cost(self):
        r = paired_model()["regimes"]["bulk_cwnd200"]
        self.assertLess(r["adaptive"]["acks"], r["legacy"]["acks"] // 4)
        self.assertEqual(r["adaptive"]["max_burst_segments"], 8)
        self.assertEqual(r["legacy"]["max_burst_segments"], 1)

    def test_paired_model_small_window_clock_preserved(self):
        r = paired_model()["regimes"]["small_cwnd12"]
        # adaptive keeps >= ~4 ACKs per 12-segment window; fixed8 does not
        self.assertGreater(r["adaptive"]["acks"], 2 * r["fixed8"]["acks"])

    def test_paired_model_hole_detection_not_delayed(self):
        r = paired_model()["regimes"]["lossy_cwnd100"]
        self.assertEqual(r["adaptive"]["hole_detect_delay_ms_mean"], 0.0)
        self.assertGreater(r["fixed8"]["hole_detect_delay_ms_mean"], 0.0)

    def test_paired_model_sparse_negative_timer_acks(self):
        r = paired_model()["regimes"]["sparse_interactive"]
        # honest negative: decimation buys nothing sparse, ACKs ride timer
        self.assertGreater(r["adaptive"]["timer_acks"], 0)
        self.assertEqual(r["adaptive"]["acks"], r["legacy"]["acks"])
        self.assertEqual(r["adaptive"]["ack_delay_ms_mean"], 10.0)

    def test_paired_model_ack_loss_hurts_decimated_more(self):
        r = paired_model()["regimes"]["bulk_cwnd200"]
        self.assertGreater(r["adaptive"]["release_delay_ms_mean_ackloss"],
                           r["legacy"]["release_delay_ms_mean_ackloss"])

    def test_paired_model_deterministic(self):
        self.assertEqual(paired_model(), paired_model())


if __name__ == "__main__":
    unittest.main()
