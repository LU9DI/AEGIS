import unittest

from frto_spurious_timeout import FrtoConfig, FrtoGate, paired_model


def gate(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_ack", True)
    return FrtoGate(FrtoConfig(**kw))


def rto(g, now=10.0, cwnd=32.0, flight=32):
    return g.on_rto(cwnd=cwnd, ssthresh=40.0, flight=flight,
                    oldest_unacked=100, snd_max=100 + flight,
                    min_rtt=0.1, now=now)


class FrtoTests(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        g = FrtoGate()
        out = rto(g)
        self.assertEqual((out.cwnd, out.ssthresh, out.snapshot_kept),
                         (1.0, 16.0, False))
        ack = g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.01)
        self.assertEqual(ack.action, "legacy")
        self.assertEqual(ack.cwnd, 1.0)

    def test_enabling_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            FrtoGate(FrtoConfig(enabled=True, authenticated_ack=False))

    def test_invalid_config_rejected(self):
        for kw in ({"detect_window_rtt": 0.5}, {"detect_window_rtt": 5.0},
                    {"max_consecutive_restores": 0},
                    {"max_consecutive_restores": 9}):
            with self.assertRaises(ValueError):
                gate(**kw)

    def test_spurious_proof_restores_snapshot_capped(self):
        g = gate()
        rto(g)
        ack = g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.05)
        self.assertEqual(ack.action, "restore")
        self.assertEqual((ack.cwnd, ack.ssthresh), (32.0, 40.0))
        self.assertTrue(ack.rto_backoff_hint)
        self.assertEqual(ack.burst_segments, 31.0)

    def test_ack_covering_only_retransmit_is_legacy(self):
        g = gate()
        rto(g)
        early = g.on_ack(ack=101, cwnd=1.0, ssthresh=16.0, now=10.05)
        self.assertEqual(early.action, "inconclusive")
        late = g.on_ack(ack=101, cwnd=2.0, ssthresh=16.0, now=10.15)
        self.assertEqual(late.action, "legacy")
        self.assertEqual(late.cwnd, 2.0)

    def test_hole_fill_jump_at_or_after_min_rtt_not_restored(self):
        g = gate()
        rto(g)
        ack = g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.10)
        self.assertEqual(ack.action, "inconclusive")
        self.assertEqual(ack.cwnd, 1.0)

    def test_snapshot_expires(self):
        g = gate()
        rto(g)
        ack = g.on_ack(ack=132, cwnd=4.0, ssthresh=16.0, now=10.25)
        self.assertEqual(ack.action, "expired")
        self.assertEqual(ack.cwnd, 4.0)

    def test_ack_beyond_snd_max_rejected_and_clears(self):
        g = gate()
        rto(g)
        with self.assertRaises(ValueError):
            g.on_ack(ack=133, cwnd=1.0, ssthresh=16.0, now=10.01)
        ack = g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.02)
        self.assertEqual(ack.action, "legacy")

    def test_one_restore_per_episode(self):
        g = gate()
        rto(g)
        self.assertEqual(
            g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.01).action,
            "restore")
        self.assertEqual(
            g.on_ack(ack=132, cwnd=32.0, ssthresh=40.0, now=10.02).action,
            "legacy")

    def test_consecutive_restore_cap_forces_legacy(self):
        g = gate(max_consecutive_restores=2)
        for i in range(2):
            self.assertTrue(rto(g, now=10.0 + i).snapshot_kept)
            g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=10.01 + i)
        self.assertFalse(rto(g, now=13.0).snapshot_kept)

    def test_invalid_rto_inputs_and_clock_regression(self):
        g = gate()
        with self.assertRaises(ValueError):
            g.on_rto(cwnd=32.0, ssthresh=40.0, flight=31,
                     oldest_unacked=100, snd_max=132, min_rtt=0.1, now=1.0)
        with self.assertRaises(ValueError):
            rto(g, now=2.0, cwnd=0.0)
        rto(g, now=3.0)
        with self.assertRaises(ValueError):
            g.on_ack(ack=132, cwnd=1.0, ssthresh=16.0, now=2.5)

    def test_paired_model_negatives_and_determinism(self):
        a, b = paired_model(), paired_model()
        self.assertEqual(a, b)
        self.assertLess(a["spurious"]["frto_mean_rtt"],
                        a["spurious"]["legacy_mean_rtt"])
        # Missed detections and lost ACKs are real negatives, not hidden.
        self.assertLess(a["detection_rate_spurious"], 0.75)
        self.assertGreater(a["false_positive_rate_real"], 0.3)
        self.assertEqual(a["spurious_ack_lost"]["frto_mean_rtt"],
                         a["spurious_ack_lost"]["legacy_mean_rtt"])
        self.assertEqual(a["extra_wire_segments"], 0)
        self.assertGreater(a["restore_burst_segments_mean"], 10)


if __name__ == "__main__":
    unittest.main()
