import unittest
from reorder_buffer import (WINDOW, ReorderBuffer, adversarial, payload_of,
                            run, simulate, tag)

def feed(rx, seq, t=0.0):
    return rx.receive(seq, payload_of(seq), tag(seq, payload_of(seq)), t)

class TestReorderBuffer(unittest.TestCase):
    def test_gate(self):
        self.assertEqual(run()["gate"], "PASS")
    def test_in_order_delivery_only(self):
        rx = ReorderBuffer()
        self.assertEqual(feed(rx, 2, 1.0), [])
        self.assertEqual(feed(rx, 1, 2.0), [])
        self.assertEqual(feed(rx, 0, 3.0), [0, 1, 2])
        self.assertEqual([s for s, _d, _a in rx.delivered], [0, 1, 2])
    def test_out_of_window_not_acked(self):
        rx = ReorderBuffer(window=4)
        self.assertEqual(feed(rx, 4), [])
        self.assertNotIn(4, rx.acked)
        self.assertEqual(rx.dropped_window, 1)
        feed(rx, 0); feed(rx, 1); feed(rx, 2); feed(rx, 3)
        self.assertEqual(feed(rx, 4, 1.0), [4])  # in window after base moves
    def test_tamper_never_buffered_or_acked(self):
        rx = ReorderBuffer()
        bad = bytes([tag(0, payload_of(0))[0] ^ 1]) + tag(0, payload_of(0))[1:]
        self.assertEqual(rx.receive(0, payload_of(0), bad, 0.0), [])
        self.assertEqual(rx.acked, set()); self.assertEqual(rx.base, 0)
    def test_duplicate_and_stale_dropped(self):
        rx = ReorderBuffer()
        feed(rx, 1); feed(rx, 1); feed(rx, 0); feed(rx, 0)
        self.assertEqual(rx.dropped_dup, 2)
        self.assertEqual([s for s, _d, _a in rx.delivered], [0, 1])
    def test_adversarial_flood_and_tamper(self):
        a = adversarial()
        self.assertEqual(a["forged_buffered"], 0)
        self.assertEqual(a["forged_acked"], 0)
        self.assertEqual(a["forged_dropped_window"], 100000)
        self.assertEqual(a["tamper_accepted"], 0)
        self.assertEqual(a["tamper_rejected"], 1000)
    def test_cells_complete_no_false_ack(self):
        for loss in (0.001, 0.01):
            for reorder, extra in ((0.005, 30.0), (0.05, 80.0)):
                r = simulate("proposed", loss, reorder, extra)
                self.assertTrue(r["complete"])
                self.assertEqual(r["false_ack"], 0)
                self.assertLessEqual(r["max_buffered"], WINDOW)
                self.assertGreater(
                    simulate("naive", loss, reorder, extra)
                    ["order_violations"], 0)
if __name__ == "__main__":
    unittest.main()
