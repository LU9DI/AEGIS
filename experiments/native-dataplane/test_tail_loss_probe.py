import unittest
import tail_loss_probe as tlp


class TestTailLossProbe(unittest.TestCase):
    def test_gate(self):
        self.assertEqual(tlp.run()["gate"], "PASS")

    def test_pto_fail_closed(self):
        for bad in (0, -1, 10001):
            with self.assertRaises(ValueError):
                tlp.pto_ms(bad)
        self.assertEqual(tlp.pto_ms(20.0), 40.0)
        self.assertEqual(tlp.pto_ms(1.0), 10.0)

    def test_forged_ack_cannot_cancel_or_mark(self):
        g = tlp.ProbeGuard(80.0)
        g.try_probe(0.0, tlp.N - 1)
        for _ in range(1000):
            self.assertFalse(g.on_ack("deadbeefdeadbeef", tlp.N, tlp.N - 1))
        self.assertEqual((g.delivered_marked, g.forged), (0, 1000))

    def test_probe_budget(self):
        g = tlp.ProbeGuard(80.0)
        self.assertIsNotNone(g.try_probe(0.0, 511))
        self.assertIsNone(g.try_probe(1.0, 511))          # spacing
        self.assertIsNotNone(g.try_probe(g.pto, 511))
        self.assertIsNone(g.try_probe(3 * g.pto, 511))    # cap = 2

    def test_tail_beats_rto_no_loss_no_probe(self):
        leg = tlp.simulate("legacy", 150.0, 4)
        new = tlp.simulate("tlp", 150.0, 4)
        self.assertGreaterEqual(
            leg["completion_ms"] - new["completion_ms"], 400)
        self.assertEqual(tlp.simulate("tlp", 80.0, 0)["probes"], 0)

    def test_determinism(self):
        self.assertEqual(tlp.simulate("tlp", 80.0, 4),
                         tlp.simulate("tlp", 80.0, 4))


if __name__ == "__main__":
    unittest.main()
