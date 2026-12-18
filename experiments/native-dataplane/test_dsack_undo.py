"""Tests for opt-in DSACK detection + cwnd undo (model, not WAN)."""

import unittest

from dsack_undo import (DsackBlock, DsackConfig, ReceiverDsack, SenderUndo,
                        paired_model)

ON = DsackConfig(enabled=True, authenticated_ack=True)


def sender(cwnd=100.0, ssthresh=100.0, config=ON):
    return SenderUndo(config, cwnd=cwnd, ssthresh=ssthresh)


class ReceiverTest(unittest.TestCase):
    def test_new_segment_is_not_duplicate(self):
        r = ReceiverDsack()
        r.note_cumulative(10)
        self.assertIsNone(r.on_segment(10, 11))

    def test_below_cumulative_ack_is_duplicate(self):
        r = ReceiverDsack()
        r.note_cumulative(10)
        self.assertEqual(r.on_segment(4, 5), DsackBlock(4, 5))

    def test_partial_overlap_reports_duplicate_subrange(self):
        r = ReceiverDsack()
        r.note_cumulative(10)
        self.assertEqual(r.on_segment(8, 12), DsackBlock(8, 10))

    def test_sacked_range_duplicate(self):
        r = ReceiverDsack()
        r.note_cumulative(10)
        r.note_sacked(20, 25)
        self.assertEqual(r.on_segment(22, 23), DsackBlock(22, 23))
        self.assertIsNone(r.on_segment(25, 26))

    def test_cumulative_ack_must_not_regress(self):
        r = ReceiverDsack()
        r.note_cumulative(10)
        with self.assertRaises(ValueError):
            r.note_cumulative(9)

    def test_invalid_ranges_fail_closed(self):
        r = ReceiverDsack()
        for bad in ((5, 5), (6, 5), (-1, 2), (True, 2)):
            with self.assertRaises(ValueError):
                r.on_segment(*bad)
        with self.assertRaises(ValueError):
            DsackBlock(3, 3)


class SenderTest(unittest.TestCase):
    def test_default_off_is_legacy_halving_and_ignores_dsack(self):
        s = sender(config=DsackConfig())
        s.on_loss_event(1, ((0, 1),))
        self.assertEqual((s.cwnd, s.ssthresh), (50.0, 50.0))
        res = s.on_dsack(1, DsackBlock(0, 1))
        self.assertFalse(res.restored)
        self.assertEqual(res.reason, "disabled")
        self.assertEqual(s.cwnd, 50.0)

    def test_enabled_without_authenticated_ack_refused(self):
        with self.assertRaises(ValueError):
            sender(config=DsackConfig(enabled=True))
        with self.assertRaises(ValueError):
            sender(config=DsackConfig(enabled=True, authenticated_ack=True,
                                      restore_fraction=1.5))

    def test_dsack_restores_snapshot_once(self):
        s = sender()
        s.on_loss_event(1, ((0, 1),))
        res = s.on_dsack(1, DsackBlock(0, 1))
        self.assertTrue(res.restored)
        self.assertEqual((s.cwnd, s.ssthresh), (100.0, 100.0))
        again = s.on_dsack(1, DsackBlock(0, 1))
        self.assertFalse(again.restored)
        self.assertEqual(s.undos, 1)

    def test_restore_never_exceeds_snapshot(self):
        s = sender()
        s.on_loss_event(1, ((0, 1),))
        s.cwnd = 90.0  # AIMD already climbed before the DSACK landed
        s.on_dsack(1, DsackBlock(0, 1))
        self.assertLessEqual(s.cwnd, 100.0)

    def test_partial_restore_fraction(self):
        cfg = DsackConfig(enabled=True, authenticated_ack=True,
                          restore_fraction=0.5)
        s = sender(config=cfg)
        s.on_loss_event(1, ((0, 1),))
        s.on_dsack(1, DsackBlock(0, 1))
        self.assertEqual(s.cwnd, 75.0)

    def test_stale_flight_rejected(self):
        s = sender()
        s.on_loss_event(1, ((0, 1),))
        s.on_loss_event(2, ((5, 6),))  # newer loss supersedes
        res = s.on_dsack(1, DsackBlock(0, 1))
        self.assertFalse(res.restored)
        self.assertEqual(res.reason, "stale flight")

    def test_range_not_retransmitted_rejected(self):
        s = sender()
        s.on_loss_event(1, ((0, 1),))
        for block in (DsackBlock(7, 8), DsackBlock(0, 2)):  # alien/straddle
            self.assertFalse(s.on_dsack(1, block).restored)
        self.assertEqual(s.cwnd, 50.0)

    def test_subrange_of_retransmitted_accepted(self):
        s = sender()
        s.on_loss_event(1, ((0, 10),))
        self.assertTrue(s.on_dsack(1, DsackBlock(3, 4)).restored)

    def test_no_pending_flight_rejected(self):
        self.assertFalse(sender().on_dsack(1, DsackBlock(0, 1)).restored)

    def test_min_cwnd_floor(self):
        s = sender(cwnd=6.0, ssthresh=6.0)
        s.on_loss_event(1, ((0, 1),))
        self.assertEqual(s.cwnd, 4.0)

    def test_invalid_sender_inputs_fail_closed(self):
        with self.assertRaises(ValueError):
            sender(cwnd=0)
        s = sender()
        with self.assertRaises(ValueError):
            s.on_loss_event(1, ())
        with self.assertRaises(ValueError):
            s.on_loss_event(-1, ((0, 1),))


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = paired_model()["regimes"]

    def test_clean_and_real_loss_identical(self):
        for name in ("clean", "real_loss_2pct"):
            self.assertEqual(
                self.r[name]["completion_rounds_ratio_undo_over_legacy"], 1.0)
            self.assertEqual(self.r[name]["dsack_undo"]["undos"], 0)

    def test_spurious_regime_completes_faster_with_queue_cost(self):
        r = self.r["reorder_spurious_2pct"]
        self.assertLess(r["completion_rounds_ratio_undo_over_legacy"], 0.8)
        self.assertGreater(r["dsack_undo"]["undos"], 0)
        self.assertEqual(r["dsack_undo"]["false_undos"], 0)
        # Honest cost: staying near the cap queues more above capacity.
        self.assertGreater(r["dsack_undo"]["excess_segment_rounds"],
                           r["legacy_no_undo"]["excess_segment_rounds"])

    def test_forged_dsack_bounded_but_real(self):
        r = self.r["forged_dsack_real_loss_2pct"]
        self.assertGreater(r["dsack_undo"]["false_undos"], 0)
        # Bounded by snapshot/inflight cap: mean cwnd never exceeds cap.
        self.assertLessEqual(r["dsack_undo"]["mean_cwnd"], 120.0)
        self.assertGreater(r["dsack_undo"]["excess_segment_rounds"],
                           2 * r["legacy_no_undo"]["excess_segment_rounds"])

    def test_dsack_overhead_negligible(self):
        for regime in self.r.values():
            self.assertLess(regime["dsack_undo"]["dsack_overhead_pct"], 0.001)

    def test_deterministic(self):
        self.assertEqual(paired_model(), paired_model())


if __name__ == "__main__":
    unittest.main()
