#!/usr/bin/env python3
"""Tests for middlebox_pmtu_probe (model gates M0-M3, cell 500/150/20)."""
import os, random, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import middlebox_pmtu_probe as m


class TestM0Overhead(unittest.TestCase):
    def test_breakeven_1400_at_108_overhead(self):
        self.assertAlmostEqual(m.breakeven_pmtu(108, 40), 1400.0, places=6)

    def test_small_pmtu_fails_gate_on_overhead_alone(self):
        self.assertLess(m.ratio_vs_direct(1280), 0.95)
        self.assertLess(m.ratio_vs_direct(576), 0.90)
        self.assertGreaterEqual(m.ratio_vs_direct(1500), 0.95)

    def test_compact_overhead_recovers_1280(self):
        self.assertGreaterEqual(m.ratio_vs_direct(1280, 76), 0.95)
        self.assertLess(m.breakeven_pmtu(76), 1280)


class TestM1Probe(unittest.TestCase):
    def test_never_accepts_oversize_under_blackhole(self):
        rng = random.Random(1)
        for pmtu in [576, 1000, 1280, 1450, 1500, 9000]:
            for _ in range(300):
                r = m.probe_pmtu(pmtu, 20.0, rng)
                self.assertFalse(r["accepted_oversize"])
                self.assertLessEqual(r["chosen_wire"] or 0, pmtu)

    def test_converges_near_pmtu_and_bounded_rounds(self):
        r = m.run(reps=200)
        self.assertEqual(r["m1_probe"][1280]["chosen_med"], 1280)
        self.assertEqual(r["m1_probe"][1500]["chosen_med"], 1500)
        self.assertLessEqual(max(v["rounds_max"]
                                 for v in r["m1_probe"].values()), 10)

    def test_naive_fixed_frame_blackholes(self):
        self.assertEqual(m.run(reps=20)["m1_probe"][1280]
                         ["naive_fixed_1500_goodput"], 0)


class TestM2AckAsymmetry(unittest.TestCase):
    def test_thin_reverse_needs_aggregation(self):
        plan = m.ack_plan(500, 1280, rev_mbps=20, rtt_ms=150)
        self.assertEqual(plan["gate_m2"], "PASS")
        self.assertGreater(plan["k"], 1)
        self.assertLessEqual(plan["rev_util"], 0.50)
        self.assertLessEqual(plan["ack_interval_ms"], 15.0)

    def test_unaggregated_ack_saturates_20mbps_reverse(self):
        pps = 500e6 / (8 * 1280)
        self.assertGreater(pps * 96 * 8 / 1e6, 20)  # 37.5 Mb/s of ACKs


class TestM3Nat(unittest.TestCase):
    def test_keepalive_overhead_negligible(self):
        for t in [30, 60, 120, 300]:
            p = m.nat_plan(t, 500)
            self.assertEqual(p["gate_m3_overhead"], "PASS")
            self.assertLess(p["keepalive_interval_s"], t)

    def test_rebind_rejects_stale(self):
        r = m.simulate_rebind()
        self.assertEqual(r["stale_token_accepted"], 0)
        self.assertEqual(r["dropped_before_rebind"], r["trials"])


class TestHonesty(unittest.TestCase):
    def test_deterministic_and_non_claims(self):
        self.assertEqual(m.run(reps=50), m.run(reps=50))
        r = m.run(reps=20)
        self.assertIn("not WAN", r["non_claims"])
        self.assertEqual(r["cache_hit"]["wire_bulk_bytes"], 0)
        self.assertEqual(r["cache_hit"]["reported"], "SEPARATE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
