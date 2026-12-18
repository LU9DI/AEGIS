import unittest

from receive_window_autotune import (
    KIB, AutotuneConfig, ReceiveWindowAutotuner, paired_model)

ON = AutotuneConfig(enabled=True)


def tuner(**kw):
    t = ReceiveWindowAutotuner(AutotuneConfig(enabled=True, **kw))
    t.observe(0.0, 0, 0.08, 0)  # baseline
    return t


class TestAutotune(unittest.TestCase):
    def test_default_off_is_exact_legacy_no_state(self):
        t = ReceiveWindowAutotuner()
        for now in (0.0, 1.0, 100.0):
            d = t.observe(now, 10**9, 0.08, 0, 99, sender_stalled=True)
            self.assertEqual((d.mode, d.window_bytes),
                             ("legacy", 64 * KIB))
        self.assertEqual(t.window_bytes, 64 * KIB)

    def test_invalid_config_fail_closed(self):
        for kw in (dict(min_window_bytes=128 * KIB),
                   dict(max_window_bytes=32 * KIB),
                   dict(global_budget_bytes=1024),
                   dict(target_factor=0.5), dict(target_factor=9.0),
                   dict(growth_factor=1.0), dict(shrink_factor=1.0),
                   dict(initial_window_bytes=True),
                   dict(min_window_bytes=0)):
            with self.assertRaises(ValueError, msg=str(kw)):
                ReceiveWindowAutotuner(
                    AutotuneConfig(enabled=True, **kw))

    def test_invalid_inputs_and_clock_regression(self):
        t = tuner()
        for args in ((-1.0, 0, 0.08, 0), (1.0, -1, 0.08, 0),
                     (1.0, 0, 0.0, 0), (1.0, 0, float("inf"), 0),
                     (1.0, 0, 0.08, -1), (1.0, 0, 0.08, 5 * 1024 * KIB),
                     (1.0, True, 0.08, 0)):
            with self.assertRaises(ValueError, msg=str(args)):
                t.observe(*args)
        with self.assertRaises(ValueError):
            t.observe(1.0, 0, 0.08, 0, active_streams=0)
        t.observe(2.0, 0, 0.08, 0)
        with self.assertRaises(ValueError):
            t.observe(1.5, 0, 0.08, 0)

    def test_growth_capped_per_observation(self):
        t = tuner()
        # App consumed 64 KiB in 80 ms at RTT 80 ms: desired 128 KiB.
        d = t.observe(0.08, 64 * KIB, 0.08, 0, sender_stalled=True)
        self.assertEqual((d.mode, d.window_bytes), ("grow", 128 * KIB))
        # Absurd rate sample still only doubles.
        d = t.observe(0.16, 100 * 1024 * KIB, 0.08, 0,
                      sender_stalled=True)
        self.assertEqual(d.window_bytes, 256 * KIB)

    def test_growth_needs_window_limited_evidence(self):
        t = tuner()
        # High rate x RTT but consumed < half window, no stall: hold.
        d = t.observe(0.01, 8 * KIB, 0.5, 0)
        self.assertEqual((d.mode, d.window_bytes), ("hold", 64 * KIB))

    def test_fast_sender_slow_app_does_not_grow(self):
        # Rate is app consumption, not arrivals: buffered full,
        # consumption tiny -> shrink, never grow.
        t = tuner()
        d = t.observe(0.08, 1 * KIB, 0.08, 60 * KIB)
        self.assertEqual(d.mode, "shrink")
        self.assertEqual(d.window_bytes, 32 * KIB)  # halving cap

    def test_shrink_floor_and_buffered_drains_not_revoked(self):
        t = tuner()
        for i in range(1, 8):
            d = t.observe(i * 0.08, 0, 0.08, 60 * KIB)
        self.assertEqual(d.window_bytes, 16 * KIB)  # min floor
        self.assertLess(d.window_bytes, 60 * KIB)   # excess drains

    def test_idle_low_occupancy_holds(self):
        t = tuner()
        d = t.observe(10.0, 0, 0.08, 0)
        self.assertEqual((d.mode, d.window_bytes), ("hold", 64 * KIB))

    def test_fair_cap_bounds_total_memory(self):
        t = tuner()  # budget 16 MiB
        d = t.observe(0.08, 64 * KIB, 0.08, 0, active_streams=64,
                      sender_stalled=True)
        self.assertEqual(d.fair_cap_bytes, 256 * KIB)
        self.assertLessEqual(d.window_bytes, 256 * KIB)
        self.assertFalse(d.over_budget)

    def test_fair_cap_drop_clamps_immediately(self):
        t = tuner()
        t.observe(0.08, 64 * KIB, 0.08, 0, sender_stalled=True)
        t.observe(0.16, 128 * KIB, 0.08, 0, sender_stalled=True)
        self.assertEqual(t.window_bytes, 256 * KIB)
        d = t.observe(0.24, 0, 0.08, 0, active_streams=256)
        self.assertEqual((d.mode, d.window_bytes),
                         ("clamp", 64 * KIB))  # 16 MiB / 256

    def test_min_floor_over_budget_is_flagged(self):
        t = ReceiveWindowAutotuner(AutotuneConfig(
            enabled=True, global_budget_bytes=64 * KIB))
        d = t.observe(0.0, 0, 0.08, 0, active_streams=8)
        self.assertTrue(d.over_budget)
        self.assertEqual(d.fair_cap_bytes, 16 * KIB)

    def test_max_window_ceiling(self):
        t = tuner(max_window_bytes=128 * KIB,
                  global_budget_bytes=128 * KIB)
        for i in range(1, 6):
            d = t.observe(i * 0.08, 1024 * KIB, 0.08, 0,
                          sender_stalled=True)
        self.assertEqual(d.window_bytes, 128 * KIB)

    def test_paired_model_directions_and_negatives(self):
        r = paired_model(trials=60)
        s = r["scenarios"]
        hi = s["high_bdp"]
        self.assertLess(hi["adaptive"]["mean_s"],
                        hi["legacy64k"]["mean_s"] / 4)
        self.assertLess(hi["adaptive"]["mean_s"],
                        hi["fixed256k"]["mean_s"])
        # Negative: low RTT legacy already fills the link; adaptive
        # gains ~nothing and holds a larger peak window (headroom).
        lo = s["low_rtt"]
        self.assertGreater(lo["adaptive"]["mean_s"],
                           lo["legacy64k"]["mean_s"] * 0.9)
        self.assertGreater(lo["adaptive"]["mean_peak_window_kib"], 64)
        # Slow app: completion is app-bound in every arm; adaptive
        # parks less total memory than either fixed window.
        slow = s["slow_app_many"]
        self.assertAlmostEqual(slow["adaptive"]["mean_s"],
                               slow["legacy64k"]["mean_s"], delta=1.0)
        # Peak includes the 64 KiB start; parked (final) memory is
        # where shrink shows up.
        self.assertLess(slow["adaptive"]["mean_final_total_mib"],
                        slow["legacy64k"]["mean_final_total_mib"])
        self.assertLess(slow["adaptive"]["mean_final_total_mib"],
                        slow["fixed256k"]["mean_final_total_mib"])
        # Many streams, honest negative: growth lag makes adaptive
        # mean completion no better than fixed256k despite spending
        # up to the global budget; only p95 improves.
        many = s["many_streams_bdp"]
        self.assertGreater(many["adaptive"]["mean_s"],
                           many["fixed256k"]["mean_s"] * 0.95)
        self.assertLess(many["adaptive"]["p95_s"],
                        many["fixed256k"]["p95_s"])
        self.assertGreater(many["adaptive"]["mean_peak_total_mib"],
                           many["fixed256k"]["mean_peak_total_mib"])
        self.assertLessEqual(many["adaptive"]["mean_peak_total_mib"],
                             16.0)

    def test_paired_model_deterministic(self):
        self.assertEqual(paired_model(trials=10),
                         paired_model(trials=10))


if __name__ == "__main__":
    unittest.main()
