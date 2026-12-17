import unittest
import retransmit_pacing as rp


class TestPacing(unittest.TestCase):
    def test_gate(self):
        self.assertEqual(rp.run()["gate"], "PASS")

    def test_alpha_fail_closed(self):
        for bad in (0.0, -0.1, 0.26, 1.0):
            with self.assertRaises(ValueError):
                rp.Pacer(bad)
        rp.Pacer(0.25)

    def test_injection_bound(self):
        p = rp.Pacer()
        times = p.rtx_times(409)
        worst = max(sum(1 for x in times if t <= x < t + 10.0)
                    for t in times)
        self.assertLessEqual(worst, p.max_injected(10.0))

    def test_forward_share_floor(self):
        p = rp.Pacer()
        self.assertAlmostEqual(p.forward_rate(True),
                               (1 - rp.ALPHA) * rp.MU)
        self.assertEqual(p.forward_rate(False), rp.MU)

    def test_main_cell(self):
        k = rp.k_for(0.01)
        b, p = rp.simulate("burst", k, 256), rp.simulate("paced", k, 256)
        self.assertTrue(b["complete"] and p["complete"])
        self.assertEqual(p["drops_total"], 0)
        self.assertGreater(b["drops_total"], 0)
        self.assertLessEqual(p["completion_ms"], b["completion_ms"])
        self.assertLessEqual(p["forward_deferred"], k)
        self.assertLessEqual(p["rtx_frames"], b["rtx_frames"])

    def test_determinism(self):
        self.assertEqual(rp.simulate("paced", 85, 256),
                         rp.simulate("paced", 85, 256))


if __name__ == "__main__":
    unittest.main()
