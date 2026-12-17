import hashlib, random, unittest
import compact_framing as c
from aggregated_sack import SackTracker
import range_sack as r

KEY = hashlib.sha256(b"aegis-range-sack-test-key").digest()
SALT = hashlib.sha256(b"range-sack-epoch-salt").digest()[:12]


class TestRangeSack(unittest.TestCase):
    def test_old_tracker_stalls_range_completes(self):
        old, new = SackTracker(), r.RangeTracker()
        for s in range(8192):
            if s != 3:
                old.observe(s); new.observe(s)
        old.observe(3); new.observe(3)
        self.assertLess(old.base, 8192)   # >64 seqs were dropped
        self.assertEqual(new.base, 8192)

    def test_holes_exact_and_wire(self):
        tr = r.RangeTracker()
        for s in range(5000):
            if s not in (10, 11, 4000):
                tr.observe(s)
        ch = r.RangeSackChannel(KEY, SALT); ch.tracker = tr
        frame = ch.emit()
        d = r.RangeSackChannel(KEY, SALT).decode(frame)
        self.assertEqual(d["holes"], {10, 11, 4000})
        self.assertEqual(len(frame) + c.IP_UDP, r.sack_wire(2))

    def test_block_cap_never_false_acks(self):
        rng = random.Random(7)
        lost = {s for s in range(8192) if rng.random() < 0.05}
        tr = r.RangeTracker()
        for s in range(8192):
            if s not in lost:
                tr.observe(s)
        self.assertGreater(len(tr.iv), r.MAX_BLOCKS)
        d = r.decode_payload(tr.payload())
        self.assertEqual(len(d["blocks"]), r.MAX_BLOCKS)
        self.assertFalse(d["acked"] & lost)
        self.assertEqual(d["holes"],
                         {s for s in lost if s <= d["covered_top"]})

    def test_late_hole_accepted_once_replay_rejected(self):
        tx = c.CompactSender(KEY, SALT)
        frames = [tx.encode(b"y" * 32) for _ in range(3000)]
        rx = r.ScaledReplayReceiver(KEY, SALT)
        for s in range(3000):
            if s != 5:
                rx.decode(frames[s])
        self.assertEqual(rx.decode(frames[5])[0], 5)  # >1024 behind top
        with self.assertRaises(ValueError):
            rx.decode(frames[5])

    def test_tamper_and_wrong_flag_rejected(self):
        ch = r.RangeSackChannel(KEY, SALT)
        ch.tracker.observe(1)
        frame = bytearray(ch.emit()); frame[-1] ^= 1
        with self.assertRaises(ValueError):
            r.RangeSackChannel(KEY, SALT).decode(bytes(frame))
        plain = c.CompactSender(KEY, SALT).encode(b"z" * 12)
        with self.assertRaises(ValueError):
            r.RangeSackChannel(KEY, SALT).decode(plain)

    def test_noncanonical_payload_rejected(self):
        import struct
        with self.assertRaises(ValueError):  # block at offset 0 = base acked
            r.decode_payload(struct.pack(">IBHH", 10, 1, 0, 5))
        with self.assertRaises(ValueError):  # overlapping blocks
            r.decode_payload(struct.pack(">IBHHHH", 10, 2, 1, 5, 3, 5))

    def test_gate_and_aggregation(self):
        out = r.run()
        self.assertEqual(out["gate"], "PASS", out)
        self.assertGreaterEqual(r.WINDOW_FRAMES, out["bdp_frames"])
        for v in out["iid_cells"].values():
            self.assertLessEqual(v["rev_util"], 0.5)
            self.assertLessEqual(v["ack_interval_ms"], 15.0)
            self.assertEqual(v["false_ack"], 0)


if __name__ == "__main__":
    unittest.main()
