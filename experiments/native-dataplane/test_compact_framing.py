#!/usr/bin/env python3
"""Tests for compact_framing (72 B wire overhead, PMTU break-even gate)."""
import hashlib, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compact_framing as c

KEY = hashlib.sha256(b"test-key").digest()
SALT = hashlib.sha256(b"salt").digest()[:12]


class TestGate(unittest.TestCase):
    def test_overhead_72_and_breakeven_680(self):
        self.assertEqual(c.OVERHEAD_COMPACT, 72)
        self.assertAlmostEqual(c.breakeven_pmtu(72), 680.0, places=6)
        self.assertAlmostEqual(c.breakeven_pmtu(108), 1400.0, places=6)

    def test_ratio_gate_at_760_1280_1400(self):
        for pmtu in (760, 1280, 1400):
            self.assertGreaterEqual(c.ratio_vs_direct(pmtu, 72), 0.95, pmtu)
        # legacy 108 B fails at 760/1280 (the #197 problem this fixes)
        self.assertLess(c.ratio_vs_direct(760, 108), 0.95)
        self.assertLess(c.ratio_vs_direct(1280, 108), 0.95)

    def test_run_gate_pass_and_frame_fills_pmtu(self):
        r = c.run()
        self.assertEqual(r["gate"], "PASS")
        for pmtu, row in r["by_pmtu"].items():
            self.assertEqual(row["wire_bytes"], pmtu)
        self.assertEqual(r["tamper"]["rejected"], r["tamper"]["trials"])
        self.assertTrue(r["replay_rejected"])
        self.assertIn("not WAN", r["non_claims"])


class TestCodec(unittest.TestCase):
    def test_roundtrip_streams_and_seq(self):
        s, r = c.CompactSender(KEY, SALT), c.CompactReceiver(KEY, SALT)
        for i in range(50):
            sid, pt = r.decode(s.encode(b"payload-%d" % i, stream_id=i % 4))
            self.assertEqual((sid, pt), (i % 4, b"payload-%d" % i))

    def test_out_of_order_within_window_then_replay_rejected(self):
        s, r = c.CompactSender(KEY, SALT), c.CompactReceiver(KEY, SALT)
        frames = [s.encode(b"f%d" % i) for i in range(10)]
        for i in (0, 2, 1, 5, 3, 4, 9, 8, 7, 6):
            r.decode(frames[i])
        with self.assertRaises(ValueError):
            r.decode(frames[3])

    def test_tamper_every_region_rejected(self):
        s = c.CompactSender(KEY, SALT)
        frame = bytearray(s.encode(b"y" * 300, stream_id=3))
        for pos in (0, 1, 3, 7, 8, 100, len(frame) - 1):
            bad = bytearray(frame); bad[pos] ^= 0x40
            with self.assertRaises(ValueError, msg=str(pos)):
                c.CompactReceiver(KEY, SALT).decode(bytes(bad))

    def test_wrong_epoch_and_truncation_rejected(self):
        s = c.CompactSender(KEY, SALT, epoch=1)
        frame = s.encode(b"data")
        with self.assertRaises(ValueError):
            c.CompactReceiver(KEY, SALT, epoch=0).decode(frame)
        with self.assertRaises(ValueError):
            c.CompactReceiver(KEY, SALT, epoch=1).decode(frame[:20])

    def test_seq_wrap_fails_closed_and_rekey_resets(self):
        s = c.CompactSender(KEY, SALT)
        s.seq = c.SEQ_MAX
        s.encode(b"last")
        with self.assertRaises(OverflowError):
            s.encode(b"wrap would reuse nonce")
        s.rekey(KEY, SALT)
        self.assertEqual(s.seq, 0)
        self.assertEqual(s.epoch, 1)

    def test_stale_below_window_rejected(self):
        s, r = c.CompactSender(KEY, SALT), c.CompactReceiver(KEY, SALT)
        first = s.encode(b"old")
        for _ in range(c.REPLAY_WINDOW + 5):
            r.decode(s.encode(b"bulk"))
        with self.assertRaises(ValueError):
            r.decode(first)

    def test_rfc8439_aead_vector(self):
        key = bytes.fromhex("808182838485868788898a8b8c8d8e8f"
                            "909192939495969798999a9b9c9d9e9f")
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        pt = (b"Ladies and Gentlemen of the class of '99: If I could "
              b"offer you only one tip for the future, sunscreen "
              b"would be it.")
        ct = c.aead_encrypt(key, nonce, pt, aad)
        self.assertEqual(ct[-16:].hex(),
                         "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(c.aead_decrypt(key, nonce, ct, aad), pt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
