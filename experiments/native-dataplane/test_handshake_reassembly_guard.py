import unittest

from handshake_reassembly_guard import HandshakeReassemblyGuard


def on(**kw):
    return HandshakeReassemblyGuard(enabled=True, authenticated_control=True, **kw)


class LegacyOff(unittest.TestCase):
    def test_off_accepts_everything_no_state(self):
        g = HandshakeReassemblyGuard()
        for off, ln in [(10**12, 1200), (-5, 0), (0, 10**9)]:
            d = g.offer(off, ln)
            self.assertTrue(d.accept)
            self.assertEqual(d.reason, "legacy")
        self.assertEqual(g.buffered_bytes, 0)
        self.assertFalse(g.exceeded)

    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            HandshakeReassemblyGuard(enabled=True)
        with self.assertRaises(ValueError):
            HandshakeReassemblyGuard(enabled=True, authenticated_control=1)


class ContiguousAndReorder(unittest.TestCase):
    def test_in_order_delivers_and_frees(self):
        g = on()
        d = g.offer(0, 1200)
        self.assertEqual((d.accept, d.deliverable, d.buffered_bytes, d.watermark),
                         (True, 1200, 0, 1200))
        d = g.offer(1200, 800)
        self.assertEqual((d.deliverable, d.watermark), (800, 2000))

    def test_out_of_order_then_gap_fill_delivers_all(self):
        g = on()
        d = g.offer(1200, 1200)
        self.assertEqual((d.deliverable, d.buffered_bytes), (0, 1200))
        d = g.offer(0, 1200)
        self.assertEqual((d.deliverable, d.buffered_bytes, d.watermark), (2400, 0, 2400))

    def test_duplicate_and_overlap_not_double_counted(self):
        g = on()
        g.offer(1200, 1200)
        d = g.offer(1200, 1200)
        self.assertEqual((d.reason, d.buffered_bytes), ("duplicate", 1200))
        d = g.offer(0, 1800)  # 1200 new + 600 overlap; delivers 0..2400
        self.assertEqual((d.deliverable, d.buffered_bytes, d.watermark), (2400, 0, 2400))
        d = g.offer(0, 500)  # fully below watermark
        self.assertEqual(d.reason, "duplicate")


class Caps(unittest.TestCase):
    def test_sparse_huge_offset_rejected_and_latched(self):
        g = on()
        d = g.offer(10**9, 1200)
        self.assertEqual((d.accept, d.reason), (False, "total_cap"))
        self.assertTrue(g.exceeded)
        d = g.offer(0, 1200)  # latch: even legit fragment now refused
        self.assertEqual((d.accept, d.reason), (False, "exceeded"))
        self.assertEqual(g.watermark, 0)

    def test_gap_cap_within_total(self):
        g = on(max_gap_bytes=4096)
        d = g.offer(8192, 1200)
        self.assertEqual((d.accept, d.reason, d.buffered_bytes), (False, "gap_cap", 0))

    def test_buffered_cap_state_intact_on_reject(self):
        g = on(max_buffered_bytes=2400, max_gap_bytes=10**6, max_total_bytes=10**6)
        self.assertTrue(g.offer(1200, 1200).accept)
        self.assertTrue(g.offer(3600, 1200).accept)
        d = g.offer(6000, 1200)
        self.assertEqual((d.accept, d.reason), (False, "buffered_cap"))
        self.assertEqual(g.buffered_bytes, 2400)  # prior state untouched
        self.assertFalse(g.exceeded)  # drop, not latch: recovery possible
        d = g.offer(0, 1200)  # gap fills, buffer drains
        self.assertEqual((d.deliverable, d.buffered_bytes), (2400, 1200))
        self.assertTrue(g.offer(6000, 1200).accept)  # retransmit now fits

    def test_fragment_interval_cap(self):
        g = on(max_intervals=4, max_gap_bytes=10**6, max_total_bytes=10**6,
               max_buffered_bytes=10**6)
        for i in range(4):
            self.assertTrue(g.offer(100 + i * 10, 1).accept)
        d = g.offer(200, 1)
        self.assertEqual((d.accept, d.reason), (False, "fragment_cap"))

    def test_merging_fragments_frees_interval_slots(self):
        g = on(max_intervals=2, max_gap_bytes=10**6)
        g.offer(100, 10)
        g.offer(120, 10)
        d = g.offer(110, 10)  # bridges both intervals into one
        self.assertTrue(d.accept)
        self.assertTrue(g.offer(200, 10).accept)

    def test_exact_cap_boundaries_accepted(self):
        g = on(max_buffered_bytes=1200, max_gap_bytes=1200, max_total_bytes=3600)
        d = g.offer(1200, 1200)  # gap == cap, buffered == cap
        self.assertTrue(d.accept)
        d = g.offer(0, 1200)
        self.assertEqual(d.deliverable, 2400)


class Malformed(unittest.TestCase):
    def test_malformed_raises_counted_state_intact(self):
        g = on()
        g.offer(1200, 100)
        for off, ln in [(True, 10), (0, 0), (-1, 10), (0, -3), ("0", 10), (0, 1.5)]:
            with self.assertRaises(ValueError):
                g.offer(off, ln)
        self.assertEqual(g.counters["malformed"], 6)
        self.assertEqual(g.buffered_bytes, 100)
        self.assertFalse(g.exceeded)  # malformed does not latch

    def test_bad_config_raises(self):
        with self.assertRaises(ValueError):
            on(max_buffered_bytes=0)
        with self.assertRaises(ValueError):
            on(max_intervals=True)


if __name__ == "__main__":
    unittest.main()
