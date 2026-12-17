#!/usr/bin/env python3
"""Tests: aggregated SACK codec + paired reverse-path emulation gate."""
import hashlib, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aggregated_sack as s

KEY = hashlib.sha256(b"test-key").digest()
SALT = hashlib.sha256(b"salt").digest()[:12]


class TestSack(unittest.TestCase):
    def test_wire_84_and_holes_exact(self):
        self.assertEqual(s.SACK_WIRE, 84)
        ch = s.SackChannel(KEY, SALT)
        for seq in range(50):
            if seq not in (0, 5, 49):
                ch.tracker.observe(seq)
        frame = ch.emit()
        self.assertEqual(len(frame) + 48, s.SACK_WIRE)  # +IP/UDP
        d = ch.decode(frame)
        self.assertEqual(d["holes"], {0, 5})
        self.assertNotIn(49, d["acked"])  # unknown above top, not assumed

    def test_base_advances_and_window_bound(self):
        t = s.SackTracker()
        for seq in range(200):
            t.observe(seq)
        self.assertEqual((t.base, t.bitmap), (200, 0))
        t.observe(200 + 64)  # beyond bitmap: ignored, not acked
        self.assertEqual(t.bitmap, 0)

    def test_tamper_replay_and_non_sack_rejected(self):
        ch = s.SackChannel(KEY, SALT); ch.tracker.observe(0)
        frame = ch.emit()
        bad = bytearray(frame); bad[-1] ^= 1
        with self.assertRaises(Exception):
            s.SackChannel(KEY, SALT).decode(bytes(bad))
        ch.decode(frame)
        with self.assertRaises(Exception):
            ch.decode(frame)  # replay
        import compact_framing as c
        bulk = c.CompactSender(KEY, SALT).encode(b"x" * 10)
        with self.assertRaises(Exception):
            s.SackChannel(KEY, SALT).decode(bulk)

    def test_aggregation_due(self):
        t = s.SackTracker()
        for seq in range(7):
            t.observe(seq)
        self.assertFalse(t.due(8)); t.observe(7); self.assertTrue(t.due(8))

    def test_paired_emulation_gate(self):
        r = s.run()
        self.assertEqual(r["gate"], "PASS")
        for rev, row in r["emulation"]["by_rev_mbps"].items():
            agg, leg = row["arms"]["aggregated_sack"], row["arms"]["legacy_ack_per_frame"]
            self.assertLessEqual(agg["rev_util"], 0.50, rev)
            self.assertLessEqual(agg["ack_interval_ms"], 15.0, rev)
            self.assertGreater(leg["rev_util"], 1.0, rev)  # collapse arm
            self.assertLess(agg["ack_bytes_per_fwd_MiB"],
                            leg["ack_bytes_per_fwd_MiB"] / 4, rev)


if __name__ == "__main__":
    unittest.main()
