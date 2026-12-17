import unittest
import inflight_cap as ic


class TestInflightCap(unittest.TestCase):
    def test_gate(self):
        self.assertEqual(ic.run()["gate"], "PASS")

    def test_window_cap_fail_closed(self):
        for bad in [(0, ic.RTT_MS, 32), (-1, ic.RTT_MS, 32),
                    (ic.MU, 0, 32), (ic.MU, ic.RTT_MS, 65),
                    (ic.MU, ic.RTT_MS, -1)]:
            with self.assertRaises(ValueError):
                ic.window_cap(*bad)
        self.assertEqual(ic.window_cap(ic.MU), 1497)

    def test_forged_ack_cannot_inflate(self):
        s = ic.Sender(ic.window_cap(ic.MU))
        for _ in range(1000):
            self.assertFalse(s.on_ack(known=False))
        self.assertEqual((s.inflight, s.w), (0, 1497))

    def test_stress_cell(self):
        leg = ic.simulate("legacy", 1024, 0.0, 1.1)
        cap = ic.simulate("capped", 1024, 0.0, 1.1)
        self.assertTrue(leg["complete"] and cap["complete"])
        self.assertEqual(cap["drops_queue"], 0)
        self.assertGreater(leg["drops_queue"], 0)
        self.assertLessEqual(cap["probe_steady_p95_ms"],
                             leg["probe_steady_p95_ms"] / 4)
        self.assertLessEqual(cap["completion_ms"],
                             leg["completion_ms"] * 1.03)

    def test_determinism(self):
        self.assertEqual(ic.simulate("capped", 256, 0.01, 1.1),
                         ic.simulate("capped", 256, 0.01, 1.1))


if __name__ == "__main__":
    unittest.main()
