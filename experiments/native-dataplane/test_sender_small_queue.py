#!/usr/bin/env python3
import unittest

from sender_small_queue import (
    EnqueueRequest, SmallQueueConfig, SmallQueueGate, paired_model)


def enabled(**kw):
    return SmallQueueGate(SmallQueueConfig(
        enabled=True, authenticated_ack=True, **kw))


class TestSmallQueueGate(unittest.TestCase):
    def test_default_off_is_legacy_unlimited(self):
        gate = SmallQueueGate()
        v = gate.decide(EnqueueRequest(queued_bytes=10**9,
                                       pacing_rate_bps=0))
        self.assertIsNone(v.allowed_bytes)
        self.assertIsNone(v.limit_bytes)
        self.assertFalse(v.throttled)
        self.assertEqual(v.reason, "legacy_off")

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            SmallQueueGate(SmallQueueConfig(enabled=True))

    def test_limit_is_rate_times_horizon(self):
        gate = enabled()
        # 6.25 MB/s * 1 ms = 6250 B, above the 2*MSS floor.
        v = gate.decide(EnqueueRequest(0, 6.25e6))
        self.assertEqual(v.limit_bytes, 6250)
        self.assertEqual(v.allowed_bytes, 6250)

    def test_floor_two_mss_at_low_rate(self):
        gate = enabled()
        v = gate.decide(EnqueueRequest(0, 1e5))  # 100 B by horizon
        self.assertEqual(v.limit_bytes, 2 * 1460)

    def test_cap_bounds_inflated_rate(self):
        gate = enabled()
        v = gate.decide(EnqueueRequest(0, 1e12))  # lying receiver
        self.assertEqual(v.limit_bytes, 256 * 1024)

    def test_stale_or_zero_rate_falls_back_to_floor_never_unlimited(self):
        gate = enabled()
        v = gate.decide(EnqueueRequest(0, 6.25e6, rate_age_s=2.0))
        self.assertEqual(v.limit_bytes, 2 * 1460)
        v = gate.decide(EnqueueRequest(0, 0))
        self.assertEqual(v.limit_bytes, 2 * 1460)
        self.assertEqual(gate.stale_rate_fallbacks, 2)

    def test_throttle_at_limit_and_hysteresis_resume(self):
        gate = enabled()
        v = gate.decide(EnqueueRequest(6250, 6.25e6))
        self.assertTrue(v.throttled)
        self.assertEqual(v.allowed_bytes, 0)
        # Still above resume point (3125): stays throttled even though
        # queued < limit again.
        v = gate.decide(EnqueueRequest(4000, 6.25e6))
        self.assertTrue(v.throttled)
        self.assertEqual(v.reason, "throttled_hysteresis")
        v = gate.decide(EnqueueRequest(3000, 6.25e6))
        self.assertFalse(v.throttled)
        self.assertEqual(v.allowed_bytes, 3250)

    def test_empty_queue_always_progresses_one_frame(self):
        gate = enabled(floor_segments=1, horizon_s=0.0001)
        # limit = max(1460, 625) = 1460; queued 0 -> allowed > 0.
        v = gate.decide(EnqueueRequest(0, 6.25e6))
        self.assertGreaterEqual(v.allowed_bytes, 1460)
        self.assertFalse(v.throttled)

    def test_retransmit_bypasses_and_is_counted(self):
        gate = enabled()
        v = gate.decide(EnqueueRequest(10**6, 6.25e6, is_retransmit=True))
        self.assertIsNone(v.allowed_bytes)
        self.assertFalse(v.throttled)
        self.assertEqual(gate.retransmit_bypasses, 1)

    def test_invalid_inputs_raise(self):
        gate = enabled()
        with self.assertRaises(ValueError):
            gate.decide(EnqueueRequest(-1, 6.25e6))
        with self.assertRaises(ValueError):
            gate.decide(EnqueueRequest(0, 6.25e6, mss_bytes=0))
        with self.assertRaises(ValueError):
            gate.decide(EnqueueRequest(0, float("inf")))
        with self.assertRaises(ValueError):
            SmallQueueGate(SmallQueueConfig(
                enabled=True, authenticated_ack=True, horizon_s=1.0))
        with self.assertRaises(ValueError):
            SmallQueueGate(SmallQueueConfig(
                enabled=True, authenticated_ack=True, resume_fraction=1.0))


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["scenario"]: r for r in paired_model(trials=120)}

    def test_burst_control_wait_collapses_without_completion_cost(self):
        r = self.rows["burst_fifo_wakeup_0.2ms"]
        self.assertGreater(r["legacy_control_wait_mean"], 0.2)
        self.assertLess(r["tsq_control_wait_mean"], 0.002)
        self.assertAlmostEqual(r["completion_ratio"], 1.0, places=3)

    def test_slow_wakeup_collapses_utilization_negative(self):
        # Central honest negative: wakeup > resume_fraction*horizon
        # (0.5 ms at defaults) idles the link every refill cycle.
        r = self.rows["burst_fifo_wakeup_5ms"]
        self.assertGreater(r["completion_ratio"], 3.0)
        self.assertGreater(r["tsq_idle_mean"], 1.0)

    def test_wakeup_cliff_at_1ms(self):
        r = self.rows["burst_fifo_wakeup_1ms"]
        self.assertGreater(r["completion_ratio"], 1.3)

    def test_longer_horizon_restores_utilization_at_queue_cost(self):
        r = self.rows["burst_fifo_wakeup_5ms_horizon_10ms"]
        self.assertAlmostEqual(r["completion_ratio"], 1.0, places=2)
        # ...but control wait grows ~7x vs the 1 ms horizon arm.
        base = self.rows["burst_fifo_wakeup_0.2ms"]
        self.assertGreater(r["tsq_control_wait_mean"],
                           5 * base["tsq_control_wait_mean"])

    def test_rate_overestimate_and_lying_receiver_bounded_by_cap(self):
        over = self.rows["rate_overestimated_10x"]
        self.assertGreater(over["tsq_control_wait_mean"], 0.005)
        lying = self.rows["rate_inflated_100x_lying_receiver"]
        self.assertEqual(lying["tsq_limit_mean"], 256 * 1024)
        self.assertGreater(lying["tsq_control_wait_mean"], 0.02)
        # Still far below legacy, but the gate is mostly defeated.
        self.assertLess(lying["tsq_control_wait_mean"],
                        lying["legacy_control_wait_mean"] / 5)

    def test_ideal_pacing_gain_is_zero_negative(self):
        r = self.rows["ideal_pacing_already"]
        self.assertEqual(r["legacy_control_wait_mean"],
                         r["tsq_control_wait_mean"])
        self.assertEqual(r["completion_ratio"], 1.0)

    def test_determinism(self):
        a = paired_model(trials=20)
        b = paired_model(trials=20)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
