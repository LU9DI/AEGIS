#!/usr/bin/env python3
import unittest

from sack_reneging_guard import (SackRenegingConfig, SackRenegingGuard,
                                 run_model)


def guard(enabled=True, n=10, size=1200, **kw):
    g = SackRenegingGuard(SackRenegingConfig(
        enabled=enabled, authenticated_ack=enabled, **kw))
    for s in range(n):
        g.register_sent(s, size)
    return g


class TestSackRenegingGuard(unittest.TestCase):
    def test_off_is_legacy_exact_discards_on_sack(self):
        g = guard(enabled=False)
        d = g.on_ack(2, [(3, 6)], 0)
        self.assertEqual(d.reason, "legacy_off")
        self.assertEqual(d.sack_credited, (3, 4, 5))
        self.assertEqual(d.retained_bytes, 0)
        # Withdrawal ignored; cumulative reaching the discarded
        # segments reports them unrecoverable, nothing to retransmit.
        d = g.on_ack(3, [], 60)
        self.assertEqual(d.retransmit, ())
        d = g.on_ack(6, [], 120)
        self.assertEqual(d.unrecoverable, (3, 4, 5))

    def test_enabled_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            SackRenegingGuard(SackRenegingConfig(enabled=True))

    def test_retains_until_cumulative_then_frees(self):
        g = guard()
        d = g.on_ack(2, [(3, 6)], 0)
        self.assertEqual(d.sack_credited, (3, 4, 5))
        self.assertEqual((d.retained_segments, d.retained_bytes),
                         (3, 3600))
        d = g.on_ack(6, [], 60)
        self.assertEqual(d.cumulative_acked, 4)
        self.assertEqual(d.retained_bytes, 0)
        self.assertEqual(d.reneged, ())

    def test_confirmed_withdrawal_retransmits_retained(self):
        g = guard()
        g.on_ack(2, [(3, 7)], 0)          # 3,4,5,6 SACKed
        d = g.on_ack(2, [(3, 5), (6, 7)], 60)   # 5 missing: 1st obs
        self.assertEqual(d.reneged, ())
        d = g.on_ack(2, [(3, 5), (6, 7)], 120)  # 5 missing: confirmed
        self.assertEqual(d.reneged, (5,))
        self.assertEqual(d.retransmit, (5,))
        self.assertEqual(d.reason, "reneging_confirmed")
        self.assertEqual(d.strikes, 1)
        self.assertTrue(d.sack_trusted)

    def test_reappearance_resets_withdrawal_counter(self):
        g = guard()
        g.on_ack(2, [(3, 6)], 0)
        g.on_ack(2, [(3, 5)], 60)         # 5 missing once
        g.on_ack(2, [(3, 6)], 120)        # 5 back: counter reset
        d = g.on_ack(2, [(3, 5)], 180)    # missing once again
        self.assertEqual(d.reneged, ())

    def test_empty_ack_is_not_withdrawal_evidence(self):
        g = guard()
        g.on_ack(2, [(3, 6)], 0)
        for t in (60, 120, 180):
            d = g.on_ack(2, [], t)        # dupack/truncated: no count
            self.assertEqual(d.reason, "uninformative_ack")
            self.assertEqual(d.reneged, ())
        self.assertEqual(d.retained_segments, 3)

    def test_stale_ack_is_noop_not_withdrawal(self):
        g = guard()
        g.on_ack(4, [(5, 8)], 0)
        d = g.on_ack(2, [(3, 4)], 60)
        self.assertEqual(d.reason, "stale_ack")
        self.assertEqual(d.reneged, ())
        self.assertEqual(d.retained_segments, 3)

    def test_strike_limit_withdraws_sack_trust_not_cumulative(self):
        g = guard(strike_limit=1)
        g.on_ack(2, [(3, 7)], 0)
        g.on_ack(2, [(3, 5), (6, 7)], 60)
        d = g.on_ack(2, [(3, 5), (6, 7)], 120)
        self.assertFalse(d.sack_trusted)
        self.assertFalse(d.sack_credit_allowed)
        # New SACKs earn no credit, cumulative still advances (no
        # deadlock).
        d = g.on_ack(2, [(3, 5), (6, 9)], 180)
        self.assertEqual(d.sack_credited, ())
        d = g.on_ack(9, [], 240)
        self.assertEqual(d.cumulative_acked, 7)
        self.assertEqual(d.retained_bytes, 0)

    def test_retention_cap_stops_credit_not_memory(self):
        g = guard(n=20, max_retained_segments=3)
        d = g.on_ack(1, [(2, 10)], 0)
        self.assertEqual(d.sack_credited, (2, 3, 4))
        self.assertEqual(d.retained_segments, 3)
        self.assertEqual(d.reason, "retention_cap")
        self.assertFalse(d.sack_credit_allowed)
        g2 = guard(n=20, max_retained_bytes=2500)
        d = g2.on_ack(1, [(2, 10)], 0)
        self.assertEqual(d.sack_credited, (2, 3))   # 2400 B <= cap
        self.assertLessEqual(d.retained_bytes, 2500)

    def test_fail_closed_inputs(self):
        g = guard()
        with self.assertRaises(ValueError):
            g.on_ack(11, [], 0)            # cumulative beyond sent
        with self.assertRaises(ValueError):
            g.on_ack(2, [(3, 11)], 0)      # SACK beyond sent
        with self.assertRaises(ValueError):
            g.on_ack(2, [(5, 5)], 0)       # empty range
        with self.assertRaises(ValueError):
            g.register_sent(99, 1200)      # non-contiguous
        g.on_ack(2, [(3, 5)], 100)
        with self.assertRaises(ValueError):
            g.on_ack(2, [(3, 5)], 50)      # clock regression
        with self.assertRaises(ValueError):
            SackRenegingGuard(SackRenegingConfig(
                enabled=True, authenticated_ack=True,
                confirm_withdrawals=0))

    def test_model_negatives_and_direction(self):
        r = run_model(trials=60)
        a = r["arms"]
        # Reneging: legacy pays stall+refetch, guard does not.
        self.assertGreater(a["reneging_legacy"]["refetches"]["mean"], 0)
        self.assertEqual(a["reneging_guard"]["refetches"]["mean"], 0)
        self.assertLess(a["reneging_guard"]["time_ms"]["mean"],
                        a["reneging_legacy"]["time_ms"]["mean"])
        # Honest: no time gain, retention memory is the cost.
        self.assertEqual(a["honest_guard"]["time_ms"]["mean"],
                         a["honest_legacy"]["time_ms"]["mean"])
        self.assertGreater(
            a["honest_guard"]["peak_retained_bytes"]["mean"], 0)
        self.assertEqual(
            a["honest_legacy"]["peak_retained_bytes"]["mean"], 0)
        # SACK-block truncation pressure creates spurious retransmits.
        self.assertGreaterEqual(
            a["truncate_guard_heavy"]["spurious_retransmits"]["mean"],
            a["truncate_guard"]["spurious_retransmits"]["mean"])
        for arm in a.values():
            self.assertEqual(arm["completed_frac"], 1.0)

    def test_model_deterministic(self):
        self.assertEqual(run_model(trials=12), run_model(trials=12))


if __name__ == "__main__":
    unittest.main()
