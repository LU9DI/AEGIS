"""Tests for watermark_jitter (opt-in, default off = exact legacy)."""
import unittest

from watermark_jitter import (
    JitterConfig, WatermarkJitterGate, run_paired_model)


def enabled(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return WatermarkJitterGate(JitterConfig(**kw))


class LegacyOffTest(unittest.TestCase):
    def test_off_is_exact_legacy_immediate_no_state(self):
        g = WatermarkJitterGate()
        r = g.enqueue(7, 1200, 100.0)          # no uniform needed
        self.assertTrue(r.immediate)
        self.assertEqual(r.release_at_ms, 100.0)
        self.assertEqual(r.added_delay_ms, 0.0)
        self.assertEqual(g.poll(100.0), [])
        self.assertIsNone(g.next_release_ms())
        self.assertEqual(g.buffered_packets, 0)
        self.assertEqual(g.stats.bypassed_legacy, 1)

    def test_off_ignores_uniform_and_id_order(self):
        g = WatermarkJitterGate()
        g.enqueue(5, 100, 0.0, uniform=99.0)   # ignored in legacy
        g.enqueue(5, 100, 0.0)                 # duplicate id ignored
        self.assertEqual(g.stats.bypassed_legacy, 2)

    def test_off_still_validates_basic_inputs(self):
        g = WatermarkJitterGate()
        with self.assertRaises(ValueError):
            g.enqueue(-1, 100, 0.0)
        with self.assertRaises(ValueError):
            g.enqueue(0, 0, 0.0)
        with self.assertRaises(ValueError):
            g.enqueue(0, 100, -1.0)


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            JitterConfig(enabled=True, authenticated_control=False)

    def test_invalid_config_refused(self):
        for kw in ({"cap_ms": 0.0}, {"cap_ms": 501.0},
                   {"cap_ms": float("nan")}, {"max_buffer_packets": 0},
                   {"max_packet_bytes": 10 ** 9}, {"degenerate_run": 1}):
            with self.assertRaises(ValueError, msg=str(kw)):
                JitterConfig(enabled=True, authenticated_control=True, **kw)

    def test_uniform_required_and_in_range(self):
        g = enabled()
        for u in (None, -0.1, 1.0, float("inf"), "x"):
            with self.assertRaises(ValueError, msg=repr(u)):
                g.enqueue(0, 100, 0.0, uniform=u)

    def test_id_must_increase_and_clock_not_regress(self):
        g = enabled()
        g.enqueue(3, 100, 10.0, uniform=0.5)
        with self.assertRaises(ValueError):
            g.enqueue(3, 100, 11.0, uniform=0.6)
        with self.assertRaises(ValueError):
            g.poll(9.0)

    def test_oversize_packet_refused(self):
        g = enabled(max_packet_bytes=1000)
        with self.assertRaises(ValueError):
            g.enqueue(0, 1001, 0.0, uniform=0.5)

    def test_buffer_full_refuses_never_releases_early(self):
        g = enabled(cap_ms=100.0, max_buffer_packets=2)
        g.enqueue(0, 100, 0.0, uniform=0.9)
        g.enqueue(1, 100, 0.0, uniform=0.8)
        with self.assertRaises(ValueError):
            g.enqueue(2, 100, 0.0, uniform=0.1)
        self.assertEqual(g.stats.overflow_rejected, 1)
        self.assertEqual(g.poll(0.0), [])       # nothing leaked early
        self.assertEqual(g.poll(90.0), [0, 1])

    def test_byte_cap_refuses(self):
        g = enabled(max_buffer_bytes=250, max_packet_bytes=250)
        g.enqueue(0, 200, 0.0, uniform=0.5)
        with self.assertRaises(ValueError):
            g.enqueue(1, 100, 0.0, uniform=0.6)
        self.assertEqual(g.stats.overflow_rejected, 1)

    def test_degenerate_randomness_refused(self):
        g = enabled(degenerate_run=4)
        for i in range(3):
            g.enqueue(i, 100, float(i), uniform=0.42)
        with self.assertRaises(ValueError):
            g.enqueue(3, 100, 3.0, uniform=0.42)
        self.assertEqual(g.stats.degenerate_rejected, 1)

    def test_unauthenticated_reconfigure_refused_and_counted(self):
        g = enabled(cap_ms=50.0)
        with self.assertRaises(ValueError):
            g.reconfigure(1.0, authenticated=False)   # shrink = disable
        with self.assertRaises(ValueError):
            g.reconfigure(500.0, authenticated=False)  # inflate = DoS
        self.assertEqual(g.cap_ms, 50.0)
        self.assertEqual(g.stats.unauthenticated_reconfigure_refused, 2)

    def test_authenticated_reconfigure_future_packets_only(self):
        g = enabled(cap_ms=100.0)
        r0 = g.enqueue(0, 100, 0.0, uniform=0.9)
        g.reconfigure(10.0, authenticated=True)
        self.assertEqual(g.next_release_ms(), r0.release_at_ms)  # queued kept
        g.poll(90.0)
        r1 = g.enqueue(1, 100, 100.0, uniform=0.9)
        self.assertAlmostEqual(r1.added_delay_ms, 9.0)


class BehaviourTest(unittest.TestCase):
    def test_delay_is_cap_times_uniform(self):
        g = enabled(cap_ms=40.0)
        r = g.enqueue(0, 100, 10.0, uniform=0.25)
        self.assertAlmostEqual(r.added_delay_ms, 10.0)
        self.assertEqual(g.poll(19.9), [])
        self.assertEqual(g.poll(20.0), [0])
        self.assertEqual(g.stats.released, 1)

    def test_fifo_order_preserved_despite_draws(self):
        g = enabled(cap_ms=100.0)
        g.enqueue(0, 100, 0.0, uniform=0.99)   # long delay head
        r1 = g.enqueue(1, 100, 1.0, uniform=0.0)  # would leave first
        self.assertGreaterEqual(r1.release_at_ms, 99.0)  # held behind head
        self.assertEqual(g.poll(98.0), [])
        self.assertEqual(g.poll(99.0), [0, 1])  # burst, in order (cost)

    def test_stats_track_delay_and_buffer(self):
        g = enabled(cap_ms=10.0)
        g.enqueue(0, 100, 0.0, uniform=0.5)
        g.enqueue(1, 100, 0.0, uniform=0.6)
        self.assertEqual(g.stats.max_buffer_packets_seen, 2)
        self.assertAlmostEqual(g.stats.max_added_delay_ms, 6.0)
        self.assertEqual(g.buffered_bytes, 200)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = run_paired_model()["scenarios"]

    def arm(self, sc, arm):
        return self.res[sc]["arms"][arm]

    def test_fixed_delay_is_no_defence(self):
        for sc in self.res:
            self.assertAlmostEqual(self.arm(sc, "fixed25")["corr"],
                                   self.arm(sc, "legacy")["corr"], places=3)

    def test_jitter_attenuates_correlation_monotonically(self):
        corrs = [self.arm("interactive", a)["corr"] for a in
                 ("legacy", "jitter10", "jitter25", "jitter50", "jitter100")]
        self.assertEqual(corrs, sorted(corrs, reverse=True))
        self.assertGreater(corrs[0], 0.99)
        self.assertLess(corrs[-1], 0.5)

    def test_negative_long_flow_still_detected(self):
        # Central honest negative: bounded jitter does not stop a
        # matched filter given enough packets.
        self.assertEqual(self.arm("interactive_long", "jitter100")
                         ["detected"], 1.0)
        self.assertEqual(self.arm("interactive", "jitter100")
                         ["detected"], 1.0)
        self.assertEqual(self.arm("strong_watermark", "jitter100")
                         ["detected"], 1.0)

    def test_gain_is_observation_length_and_weak_watermark(self):
        legacy = self.arm("weak_watermark", "legacy")
        j100 = self.arm("weak_watermark", "jitter100")
        self.assertLess(j100["detected"], 0.1)
        self.assertGreater(j100["packets_to_detect_z3"],
                           20 * legacy["packets_to_detect_z3"])
        short = self.arm("interactive_short", "jitter100")
        self.assertLess(short["detected"], 1.0)

    def test_negative_latency_and_bulk_burst_cost(self):
        j50 = self.arm("interactive", "jitter50")
        self.assertAlmostEqual(j50["added_mean_ms"], 25.0, delta=1.0)
        bulk = self.arm("bulk_high_rate", "jitter25")
        self.assertGreater(bulk["burst_share"], 0.5)     # gaps collapse
        self.assertGreater(bulk["added_mean_ms"], 12.5)  # queueing > cap/2
        self.assertGreater(bulk["peak_buffer_pkts"], 10)

    def test_negative_size_channel_untouched(self):
        for sc in self.res.values():
            self.assertAlmostEqual(sc["size_corr_untouched"], 1.0)

    def test_determinism(self):
        self.assertEqual(run_paired_model(), run_paired_model())


if __name__ == "__main__":
    unittest.main()
