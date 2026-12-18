import unittest

from bbr_controller import (
    DRAIN_GAIN,
    PROBE_BW_GAINS,
    STARTUP_GAIN,
    BbrConfig,
    BbrController,
    paired_model,
)

MSS = 1460


def bps(segments_per_round, rtt_ms=50.0):
    return segments_per_round * 8 * MSS / (rtt_ms / 1000.0)


def enabled(**kw):
    return BbrController(BbrConfig(enabled=True, authenticated_ack=True, **kw))


def feed(ctl, rounds, rate_segs, rtt_ms=50.0, inflight=100.0, start=0):
    d = None
    for i in range(rounds):
        r = start + i
        d = ctl.on_sample(now_s=r * 0.05, round_id=r,
                          delivery_rate_bps=bps(rate_segs),
                          rtt_ms=rtt_ms, inflight_segments=inflight)
    return d


class TestBbrController(unittest.TestCase):
    def test_default_off_is_legacy_passthrough(self):
        ctl = BbrController()
        d = ctl.decision(legacy_cwnd_segments=42.0)
        self.assertEqual(d.mode, "legacy")
        self.assertEqual(d.cwnd_segments, 42.0)
        self.assertIsNone(d.pacing_rate_bps)
        # Samples keep no state while off.
        ctl.on_sample(now_s=0.0, round_id=0, delivery_rate_bps=bps(100),
                      rtt_ms=50.0, inflight_segments=10.0)
        self.assertEqual(ctl.decision(legacy_cwnd_segments=42.0).mode, "legacy")

    def test_fail_closed_without_authenticated_ack(self):
        with self.assertRaises(ValueError):
            BbrConfig(enabled=True, authenticated_ack=False)

    def test_invalid_config_and_inputs_raise(self):
        for kw in ({"mss_bytes": 0}, {"bw_window_rounds": 0},
                   {"min_rtt_window_s": 0}, {"plateau_growth": 1.5}):
            with self.assertRaises(ValueError):
                BbrConfig(enabled=True, authenticated_ack=True, **kw)
        ctl = enabled()
        with self.assertRaises(ValueError):
            ctl.on_sample(now_s=0.0, round_id=0, delivery_rate_bps=-1,
                          rtt_ms=50.0, inflight_segments=0.0)
        with self.assertRaises(ValueError):
            ctl.on_sample(now_s=0.0, round_id=0, delivery_rate_bps=bps(10),
                          rtt_ms=0.0, inflight_segments=0.0)

    def test_clock_and_round_regression_raise(self):
        ctl = enabled()
        feed(ctl, 2, 50)
        with self.assertRaises(ValueError):
            ctl.on_sample(now_s=0.01, round_id=5, delivery_rate_bps=bps(50),
                          rtt_ms=50.0, inflight_segments=0.0)
        with self.assertRaises(ValueError):
            ctl.on_sample(now_s=1.0, round_id=0, delivery_rate_bps=bps(50),
                          rtt_ms=50.0, inflight_segments=0.0)

    def test_startup_gain_and_bdp_cwnd(self):
        ctl = enabled()
        d = feed(ctl, 1, 100)
        self.assertEqual(d.mode, "startup")
        self.assertEqual(d.pacing_gain, STARTUP_GAIN)
        self.assertAlmostEqual(d.bw_est_bps, bps(100))
        # cwnd = cwnd_gain * BDP = 2 * 100 segments.
        self.assertAlmostEqual(d.cwnd_segments, 200.0)
        self.assertAlmostEqual(d.pacing_rate_bps, STARTUP_GAIN * bps(100))

    def test_startup_plateau_exits_to_drain_then_probe_bw(self):
        ctl = enabled()
        # Constant rate: plateau after 3 non-growing rounds -> drain.
        d = feed(ctl, 6, 100, inflight=300.0)
        self.assertEqual(d.mode, "drain")
        self.assertEqual(d.pacing_gain, DRAIN_GAIN)
        # Inflight at/below BDP (100) ends drain.
        d = ctl.on_sample(now_s=0.30, round_id=6, delivery_rate_bps=bps(100),
                          rtt_ms=50.0, inflight_segments=90.0)
        self.assertEqual(d.mode, "probe_bw")
        self.assertEqual(d.pacing_gain, PROBE_BW_GAINS[0])

    def test_growing_bw_stays_in_startup(self):
        ctl = enabled()
        d = None
        for r, rate in enumerate((10, 29, 84, 100)):
            d = ctl.on_sample(now_s=r * 0.05, round_id=r,
                              delivery_rate_bps=bps(rate), rtt_ms=50.0,
                              inflight_segments=rate)
        self.assertEqual(d.mode, "startup")

    def test_probe_bw_gain_cycle(self):
        ctl = enabled()
        feed(ctl, 6, 100, inflight=300.0)
        ctl.on_sample(now_s=0.30, round_id=6, delivery_rate_bps=bps(100),
                      rtt_ms=50.0, inflight_segments=90.0)
        gains = []
        for r in range(7, 15):
            d = ctl.on_sample(now_s=r * 0.05, round_id=r,
                              delivery_rate_bps=bps(100), rtt_ms=50.0,
                              inflight_segments=100.0)
            gains.append(d.pacing_gain)
        self.assertEqual(gains, list(PROBE_BW_GAINS[1:]) + [PROBE_BW_GAINS[0]])

    def test_bw_max_filter_expires_after_window(self):
        ctl = enabled(bw_window_rounds=3)
        feed(ctl, 1, 100)
        d = feed(ctl, 5, 40, start=1)
        self.assertAlmostEqual(d.bw_est_bps, bps(40))

    def test_app_limited_sample_never_lowers_bw(self):
        ctl = enabled(bw_window_rounds=2)
        feed(ctl, 1, 100)
        d = None
        for r in range(1, 6):
            d = ctl.on_sample(now_s=r * 0.05, round_id=r,
                              delivery_rate_bps=bps(10), rtt_ms=50.0,
                              inflight_segments=10.0, app_limited=True)
        # Old samples expired and app-limited ones were not admitted as
        # evidence of a slower path; estimate must not drop to 10.
        self.assertNotAlmostEqual(d.bw_est_bps or 0, bps(10))

    def test_min_rtt_is_windowed_minimum(self):
        ctl = enabled()
        feed(ctl, 1, 100, rtt_ms=80.0)
        d = feed(ctl, 1, 100, rtt_ms=50.0, start=1)
        self.assertEqual(d.min_rtt_ms, 50.0)
        d = feed(ctl, 1, 100, rtt_ms=120.0, start=2)
        self.assertEqual(d.min_rtt_ms, 50.0)

    def test_probe_rtt_after_min_rtt_expiry(self):
        ctl = enabled(min_rtt_window_s=1.0, probe_rtt_ms=200.0)
        feed(ctl, 6, 100, inflight=300.0)
        ctl.on_sample(now_s=0.30, round_id=6, delivery_rate_bps=bps(100),
                      rtt_ms=50.0, inflight_segments=90.0)
        # Jump past the min-RTT window with queued RTT samples.
        d = ctl.on_sample(now_s=1.40, round_id=7, delivery_rate_bps=bps(100),
                          rtt_ms=90.0, inflight_segments=100.0)
        self.assertEqual(d.mode, "probe_rtt")
        self.assertEqual(d.cwnd_segments, 4.0)
        # Still probing before 200 ms elapse.
        d = ctl.on_sample(now_s=1.50, round_id=8, delivery_rate_bps=bps(20),
                          rtt_ms=55.0, inflight_segments=4.0)
        self.assertEqual(d.mode, "probe_rtt")
        # After 200 ms and a full round: back to probe_bw, floor refreshed.
        d = ctl.on_sample(now_s=1.65, round_id=9, delivery_rate_bps=bps(20),
                          rtt_ms=52.0, inflight_segments=4.0)
        self.assertEqual(d.mode, "probe_bw")
        d = ctl.on_sample(now_s=1.70, round_id=10, delivery_rate_bps=bps(100),
                          rtt_ms=52.0, inflight_segments=100.0)
        self.assertEqual(d.min_rtt_ms, 52.0)

    def test_cwnd_floor(self):
        ctl = enabled()
        d = feed(ctl, 1, 1)  # tiny BDP
        self.assertGreaterEqual(d.cwnd_segments, 4.0)


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = paired_model(trials=10)

    def test_random_loss_collapses_aimd_not_bbr(self):
        s = self.res["scenarios"]["random_loss_1pct"]
        self.assertLess(s["legacy_aimd"]["delivered_per_round"], 30)
        self.assertGreater(s["bbr"]["delivered_per_round"], 90)

    def test_clean_deep_buffer_lower_queue(self):
        s = self.res["scenarios"]["clean_deep_buffer"]
        self.assertGreater(s["bbr"]["delivered_per_round"],
                           s["legacy_aimd"]["delivered_per_round"])
        self.assertLess(s["bbr"]["mean_queue_rtts"],
                        s["legacy_aimd"]["mean_queue_rtts"])

    def test_honest_negatives_shallow_and_capacity_drop(self):
        shallow = self.res["scenarios"]["shallow_buffer"]
        # No loss response: BBR-style probing drops far more than AIMD
        # in a shallow buffer.
        self.assertGreater(shallow["bbr"]["loss_rate"],
                           10 * shallow["legacy_aimd"]["loss_rate"])
        drop = self.res["scenarios"]["capacity_drop_halfway"]
        # Stale bw max-filter after a capacity drop = standing queue.
        self.assertGreater(drop["bbr"]["mean_queue_rtts"],
                           drop["legacy_aimd"]["mean_queue_rtts"])
        self.assertGreater(drop["bbr"]["loss_rate"],
                           drop["legacy_aimd"]["loss_rate"])

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=2), paired_model(trials=2))


if __name__ == "__main__":
    unittest.main()
