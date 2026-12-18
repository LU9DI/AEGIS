import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spin_bit_rtt_observer import SpinBitRttObserver  # noqa: E402


def on(**kw):
    kw.setdefault("authenticated_control", True)
    return SpinBitRttObserver(enabled=True, **kw)


def feed_edges(obs, rtt=0.1, edges=6, start=0.0, per_edge=5):
    """Packets every rtt/per_edge; spin flips every rtt. Returns samples."""
    samples = []
    spin = 0
    t = start
    for _ in range(edges):
        for _ in range(per_edge):
            s = obs.observe(t, spin)
            if s is not None:
                samples.append(s)
            t += rtt / per_edge
        spin ^= 1
    s = obs.observe(t, spin)
    if s is not None:
        samples.append(s)
    return samples


class TestLegacyOff(unittest.TestCase):
    def test_off_ignores_everything_including_malformed(self):
        o = SpinBitRttObserver()
        self.assertIsNone(o.observe(0.0, 0))
        self.assertIsNone(o.observe("bad", "bad"))
        self.assertIsNone(o.observe(float("nan"), 7))
        self.assertIsNone(o.estimate())
        self.assertIsNone(o.estimate(now_s="bad"))
        self.assertEqual(
            o.counters(),
            {"packets": 0, "edges": 0, "valid_samples": 0,
             "invalid_edges": 0, "valid_edges": 0,
             "suspected_bleach_episodes": 0, "rebaselines": 0},
        )

    def test_off_ignores_bad_config(self):
        o = SpinBitRttObserver(enabled=False, min_rtt_s=-1, alpha=99)
        self.assertFalse(o.enabled)
        self.assertIsNone(o.observe(0.0, 1))


class TestFailClosed(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            SpinBitRttObserver(enabled=True)
        with self.assertRaises(ValueError):
            SpinBitRttObserver(enabled=True, authenticated_control=1)

    def test_bad_config_rejected(self):
        for kw in ({"min_rtt_s": 0}, {"min_rtt_s": 2, "max_rtt_s": 1},
                   {"ratio": 0.5}, {"alpha": 0}, {"alpha": 1.5},
                   {"stale_factor": 0.5}, {"bleach_min_packets": 0},
                   {"max_rtt_s": math.inf}, {"alpha": True}):
            with self.assertRaises(ValueError, msg=str(kw)):
                on(**kw)

    def test_malformed_observation_rejected_state_intact(self):
        o = on()
        feed_edges(o, edges=3)
        before = o.counters()
        for ts, spin in (("x", 0), (float("nan"), 0), (1.0, 2),
                         (1.0, "1"), (True, 0), (0.01, 0)):  # last: regression
            with self.assertRaises(ValueError, msg=f"{ts},{spin}"):
                o.observe(ts, spin)
        self.assertEqual(o.counters(), before)


class TestEstimation(unittest.TestCase):
    def test_constant_rtt_recovered(self):
        o = on()
        samples = feed_edges(o, rtt=0.08, edges=8)
        self.assertTrue(samples)
        for s in samples:
            self.assertAlmostEqual(s, 0.08, places=9)
        est = o.estimate()
        self.assertAlmostEqual(est.srtt_s, 0.08, places=9)
        self.assertGreaterEqual(est.valid_edges, 6)
        self.assertGreater(est.confidence, 0.7)

    def test_no_estimate_before_first_valid_edge(self):
        o = on()
        o.observe(0.0, 0)
        o.observe(0.05, 0)
        self.assertIsNone(o.estimate())

    def test_first_edge_only_arms_clock(self):
        o = on()
        self.assertIsNone(o.observe(0.0, 0))
        # First flip after 0.1s completes the first interval.
        self.assertAlmostEqual(o.observe(0.1, 1), 0.1)

    def test_smoothing_tracks_step_within_ratio(self):
        o = on(alpha=0.5)
        feed_edges(o, rtt=0.1, edges=4)
        t = 0.4
        spin = 0  # after 4 flips from 0, next spin block is 0... feed manually
        # Continue with rtt=0.2 blocks starting at t=0.4, spin currently 0
        # in flight; observer last_spin is 0 after final packet at 0.4.
        for block_spin in (1, 0, 1, 0):
            t += 0.2
            o.observe(t, block_spin)
        est = o.estimate()
        self.assertGreater(est.srtt_s, 0.15)
        self.assertLessEqual(est.srtt_s, 0.2)

    def test_stale_estimate_withheld(self):
        o = on()
        feed_edges(o, rtt=0.1, edges=4)  # last edge ~0.4
        self.assertIsNotNone(o.estimate(now_s=0.7))
        self.assertIsNone(o.estimate(now_s=0.4 + 4 * 0.1 + 0.01))

    def test_estimate_clock_regression_rejected(self):
        o = on()
        feed_edges(o, edges=2)
        with self.assertRaises(ValueError):
            o.estimate(now_s=0.0)


class TestPlausibility(unittest.TestCase):
    def test_too_fast_flip_burst_rejected_and_resyncs(self):
        o = on()
        feed_edges(o, rtt=0.1, edges=4)  # srtt 0.1, last t 0.4 spin 0
        # Forged flips every 1ms: below srtt/ratio=25ms.
        t, spin = 0.4, 0
        for _ in range(5):  # < rebaseline_streak=8
            t += 0.001
            spin ^= 1
            self.assertIsNone(o.observe(t, spin))
        est = o.estimate(now_s=t)
        self.assertAlmostEqual(est.srtt_s, 0.1, places=9)
        self.assertEqual(est.valid_edges, 0)
        self.assertEqual(o.counters()["invalid_edges"], 5)

    def test_huge_gap_rejected_not_averaged(self):
        o = on()
        feed_edges(o, rtt=0.1, edges=4)
        self.assertIsNone(o.observe(0.4 + 5.0, 1))  # > srtt*ratio
        self.assertEqual(o.counters()["invalid_edges"], 1)

    def test_below_min_and_above_max_rejected_without_estimate(self):
        o = on(min_rtt_s=0.01, max_rtt_s=1.0)
        o.observe(0.0, 0)
        self.assertIsNone(o.observe(0.005, 1))
        self.assertIsNone(o.observe(3.0, 0))
        self.assertIsNone(o.estimate(now_s=3.0))
        self.assertEqual(o.counters()["invalid_edges"], 2)

    def test_genuine_large_step_rebaselines_after_consistent_streak(self):
        # A real 10x RTT jump is rejected by the ratio gate at first, then
        # re-baselined after 8 mutually consistent intervals. A consistent
        # forger gets the same recovery -- documented negative.
        o = on()
        feed_edges(o, rtt=0.05, edges=4)  # srtt .05, t=.2
        t, spin = 0.2, 0
        results = []
        for _ in range(10):
            t += 0.5
            spin ^= 1
            results.append(o.observe(t, spin))
        self.assertEqual(results[:7], [None] * 7)
        self.assertAlmostEqual(results[7], 0.5)
        self.assertEqual(o.counters()["rebaselines"], 1)
        est = o.estimate(now_s=t)
        self.assertAlmostEqual(est.srtt_s, 0.5)

    def test_inconsistent_invalid_intervals_never_rebaseline(self):
        o = on()
        feed_edges(o, rtt=0.05, edges=4)
        t, spin = 0.2, 0
        for gap in (0.5, 0.01, 0.5, 0.01, 0.5, 0.01, 0.5, 0.01, 0.5, 0.01):
            t += gap
            spin ^= 1
            self.assertIsNone(o.observe(t, spin))
        self.assertEqual(o.counters()["rebaselines"], 0)


class TestBleachSuspicion(unittest.TestCase):
    def test_bleached_spin_counted_once_per_episode(self):
        o = on(bleach_min_packets=16)
        feed_edges(o, rtt=0.1, edges=4)  # t=0.4, spin 0
        t = 0.4
        for _ in range(100):  # spin stuck at 0 (bleached), packets flow
            t += 0.01
            o.observe(t, 0)
        self.assertEqual(o.counters()["suspected_bleach_episodes"], 1)
        self.assertIsNone(o.estimate(now_s=t))  # stale, withheld

    def test_short_same_spin_run_not_bleach(self):
        o = on(bleach_min_packets=64)
        feed_edges(o, rtt=0.1, edges=4)
        t = 0.4
        for _ in range(10):
            t += 0.01
            o.observe(t, 0)
        self.assertEqual(o.counters()["suspected_bleach_episodes"], 0)


if __name__ == "__main__":
    unittest.main()
