import math, unittest
from hystart_exit import HystartConfig, HystartExit, paired_model

ON = HystartConfig(enabled=True)

def feed(det, rtt, cwnd, n):
    d = None
    for _ in range(n):
        d = det.observe(rtt, cwnd)
    return d

class TestHystartExit(unittest.TestCase):
    def test_default_off_legacy_exact(self):
        det = HystartExit()
        d = feed(det, 1.0, 500.0, 100)
        self.assertFalse(d.exited); self.assertIsNone(d.ssthresh)
    def test_no_exit_at_baseline(self):
        det = HystartExit(ON)
        d = feed(det, 0.04, 80.0, 50)
        self.assertFalse(d.exited)
    def test_exit_after_streak(self):
        det = HystartExit(ON); det.observe(0.04, 40.0)
        d = feed(det, 0.06, 80.0, 8)  # > min+eta (0.04+0.005)
        self.assertTrue(d.exit_slow_start); self.assertEqual(d.ssthresh, 80.0)
    def test_single_spike_no_exit(self):
        det = HystartExit(ON); det.observe(0.04, 40.0)
        det.observe(0.20, 80.0)
        d = feed(det, 0.04, 80.0, 20)
        self.assertFalse(d.exited)
    def test_streak_resets_on_good_sample(self):
        det = HystartExit(ON); det.observe(0.04, 40.0)
        feed(det, 0.06, 80.0, 7); det.observe(0.04, 80.0)
        d = feed(det, 0.06, 80.0, 7)
        self.assertFalse(d.exited)
    def test_latch_and_ssthresh_pinned(self):
        det = HystartExit(ON); det.observe(0.04, 40.0)
        feed(det, 0.06, 80.0, 8)
        d = feed(det, 0.04, 160.0, 10)
        self.assertTrue(d.exited); self.assertFalse(d.exit_slow_start)
        self.assertEqual(d.ssthresh, 80.0)
    def test_eta_clamped_low(self):
        det = HystartExit(ON); det.observe(0.008, 10.0)  # min/8=1ms -> 4ms
        self.assertAlmostEqual(det.eta(), 0.004)
    def test_eta_clamped_high(self):
        det = HystartExit(ON); det.observe(0.4, 10.0)  # min/8=50ms -> 16ms
        self.assertAlmostEqual(det.eta(), 0.016)
    def test_eta_mid(self):
        det = HystartExit(ON); det.observe(0.08, 10.0)
        self.assertAlmostEqual(det.eta(), 0.01)
    def test_min_rtt_updates_down(self):
        det = HystartExit(ON); det.observe(0.08, 10.0); det.observe(0.04, 10.0)
        d = feed(det, 0.05, 20.0, 8)  # > 0.04+0.005
        self.assertTrue(d.exited)
    def test_just_below_threshold_no_exit(self):
        det = HystartExit(ON); det.observe(0.04, 40.0)
        d = feed(det, 0.0449, 80.0, 30)
        self.assertFalse(d.exited)
    def test_custom_samples_required(self):
        det = HystartExit(HystartConfig(enabled=True, samples_required=3))
        det.observe(0.04, 40.0)
        self.assertTrue(feed(det, 0.06, 80.0, 3).exited)
    def test_invalid_rtt_fail_closed(self):
        det = HystartExit(ON)
        for bad in (0.0, -0.01, math.inf, math.nan):
            with self.assertRaises(ValueError): det.observe(bad, 10.0)
    def test_invalid_cwnd_fail_closed(self):
        det = HystartExit(ON)
        for bad in (0.0, 0.5, math.inf, math.nan):
            with self.assertRaises(ValueError): det.observe(0.04, bad)
    def test_invalid_config_fail_closed(self):
        for kw in (dict(eta_min_s=0), dict(eta_min_s=-1),
                   dict(eta_max_s=0.001), dict(samples_required=0),
                   dict(samples_required=1.5)):
            with self.assertRaises(ValueError): HystartConfig(**kw)
    def test_paired_model_shape_and_label(self):
        out = paired_model(trials=20)
        self.assertIn("not WAN", out["label"])
        for arms in out["scenarios"].values():
            self.assertEqual(arms["legacy_off"]["exit_fraction"], 0.0)
    def test_paired_shallow_queue_fewer_drops(self):
        s = paired_model(trials=50)["scenarios"]["shallow_queue"]
        self.assertLess(s["hystart_on"]["drops"], s["legacy_off"]["drops"])
    def test_paired_huge_capacity_identical(self):
        s = paired_model(trials=20)["scenarios"]["huge_capacity"]
        self.assertEqual(s["hystart_on"]["delivered"],
                         s["legacy_off"]["delivered"])
        self.assertEqual(s["hystart_on"]["drops"], 0.0)

if __name__ == "__main__":
    unittest.main()
