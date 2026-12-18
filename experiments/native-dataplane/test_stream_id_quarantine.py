"""Tests for the opt-in stream-ID quarantine guard (seeded model, not WAN)."""

import unittest

from stream_id_quarantine import (QuarantineConfig, StreamIdQuarantine,
                                  analytic_reuse_per_hour, run_paired_model)


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return StreamIdQuarantine(QuarantineConfig(enabled=True, **kw))


class TestStreamIdQuarantine(unittest.TestCase):
    def test_off_is_legacy_exact_no_state(self):
        g = StreamIdQuarantine()          # default off
        self.assertFalse(g.note_close(7, 0.0))
        self.assertEqual(g.admit_open(7, 0.0).action, "legacy")
        self.assertEqual(g.allocate([7, 8], 0.0).stream_id, 7)
        self.assertEqual(g.occupancy(100.0), 0)
        self.assertTrue(all(v == 0 for v in g.stats.values()))

    def test_enabling_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            QuarantineConfig(enabled=True)
        with self.assertRaises(ValueError):
            QuarantineConfig(enabled=True, authenticated_control=True,
                             quarantine_s=0)
        with self.assertRaises(ValueError):
            QuarantineConfig(enabled=True, authenticated_control=True,
                             max_quarantined=0)
        with self.assertRaises(ValueError):
            QuarantineConfig(enabled=True, authenticated_control=True,
                             id_bits=7)

    def test_quarantine_blocks_then_expires(self):
        g = enabled(quarantine_s=30.0)
        self.assertTrue(g.note_close(42, 100.0))
        self.assertEqual(g.admit_open(42, 110.0).action,
                         "refuse_quarantined")
        self.assertEqual(g.admit_open(43, 110.0).action, "admit")
        self.assertEqual(g.admit_open(42, 130.0).action, "admit")
        self.assertEqual(g.occupancy(130.0), 0)

    def test_unauthenticated_close_never_quarantines(self):
        g = enabled()
        for sid in range(1, 51):          # spoofed-close flood
            self.assertFalse(g.note_close(sid, 0.0, authenticated=False))
        self.assertEqual(g.occupancy(0.0), 0)
        self.assertEqual(g.admit_open(1, 0.0).action, "admit")
        self.assertEqual(g.stats["closes_ignored_unauthenticated"], 50)

    def test_unauthenticated_open_refused(self):
        g = enabled()
        d = g.admit_open(9, 0.0, authenticated=False)
        self.assertEqual(d.action, "refuse_unauthenticated")

    def test_allocate_resamples_quarantined_and_zero(self):
        g = enabled()
        g.note_close(5, 0.0)
        d = g.allocate([0, 5, 6], 1.0)
        self.assertEqual((d.action, d.stream_id, d.resamples),
                         ("allocated", 6, 2))

    def test_allocate_resample_budget_fails_closed(self):
        g = enabled(max_resamples=3)
        g.note_close(5, 0.0)
        d = g.allocate([5] * 20, 1.0)
        self.assertEqual(d.action, "refuse_saturated")

    def test_saturation_refuses_opens_then_recovers(self):
        g = enabled(quarantine_s=10.0, max_quarantined=2)
        self.assertTrue(g.note_close(1, 0.0))
        self.assertTrue(g.note_close(2, 0.0))
        self.assertFalse(g.note_close(3, 0.0))     # overflow: latch
        self.assertEqual(g.admit_open(99, 1.0).action, "refuse_saturated")
        self.assertEqual(g.allocate([99], 1.0).action, "refuse_saturated")
        # After expiry the latch clears and opens admit again.
        self.assertEqual(g.admit_open(99, 11.0).action, "admit")

    def test_reclose_extends_never_shortens(self):
        g = enabled(quarantine_s=30.0)
        g.note_close(7, 0.0)
        g.note_close(7, 20.0)                       # extends to t=50
        self.assertEqual(g.admit_open(7, 35.0).action,
                         "refuse_quarantined")
        self.assertEqual(g.admit_open(7, 50.0).action, "admit")

    def test_invalid_inputs_and_clock_fail_closed(self):
        g = enabled(id_bits=8)
        for bad in (0, 256, -1, True, 1.5, "7"):
            with self.assertRaises(ValueError):
                g.note_close(bad, 0.0)
        g.note_close(7, 10.0)
        with self.assertRaises(ValueError):
            g.admit_open(8, 9.0)                    # clock regression
        with self.assertRaises(ValueError):
            g.allocate([999], 11.0)                 # candidate out of range
        with self.assertRaises(ValueError):
            g.allocate([], 11.0)

    def test_analytic_scaling(self):
        # Reuse rate is quadratic in churn, inverse in ID-space size.
        base = analytic_reuse_per_hour(100.0, 30.0, 32)
        self.assertAlmostEqual(base, 0.2515, places=3)
        self.assertAlmostEqual(
            analytic_reuse_per_hour(1000.0, 30.0, 32) / base, 100.0)
        self.assertAlmostEqual(
            analytic_reuse_per_hour(100.0, 30.0, 20) / base, 4096.0)
        self.assertLess(analytic_reuse_per_hour(1.0, 30.0, 32), 1e-4)

    def test_paired_model_direction_and_negatives(self):
        r = run_paired_model(trials=2)
        hi = r["scenarios"]["high_churn_scaled"]
        self.assertGreater(hi["legacy"]["reuse_exposure"], 50)
        self.assertEqual(hi["guard"]["reuse_exposure"], 0)
        self.assertLess(hi["guard"]["crosstalk"],
                        hi["legacy"]["crosstalk"])
        self.assertEqual(hi["guard"]["refused"], 0)
        # Negative: low churn buys ~nothing (legacy already ~0).
        lo = r["scenarios"]["low_churn_scaled"]
        self.assertLess(lo["legacy"]["reuse_exposure"], 1)
        self.assertEqual(lo["legacy"]["crosstalk"], 0)
        # Negative: heavy-tail late frames outlive quarantine; residual
        # crosstalk remains, only reduced.
        ht = r["scenarios"]["heavy_tail_late"]
        self.assertGreater(ht["guard"]["crosstalk"], 0)
        self.assertLess(ht["guard"]["crosstalk"],
                        ht["legacy"]["crosstalk"])
        # Negative: undersized registry under churn refuses most opens
        # and overflowed closes leak reuse exposure back in.
        cap = r["scenarios"]["cap_saturation"]
        self.assertGreater(cap["guard"]["refused"],
                           cap["guard"]["admitted"])
        self.assertGreater(cap["guard"]["reuse_exposure"], 0)

    def test_model_deterministic(self):
        a = run_paired_model(trials=1)
        b = run_paired_model(trials=1)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
