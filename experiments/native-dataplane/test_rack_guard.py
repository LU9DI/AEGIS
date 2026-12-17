import unittest
import rack_guard as rg

class RackGuard(unittest.TestCase):
    def test_gate_pass(self):
        self.assertEqual(rg.run()["gate"], "PASS")
    def test_guard20_cuts_p99_and_rtx(self):
        a = rg.run()["agg"]
        self.assertLessEqual(a["20"]["recovery_p99"], 0.9 * a["joint208"]["recovery_p99"])
        self.assertLessEqual(a["20"]["rtx_mean"], 0.6 * a["joint208"]["rtx_mean"])
        self.assertEqual(a["20"]["drops_mean"], 0.0)
    def test_baseline_reproduces_joint208(self):
        a = rg.run()["agg"]["joint208"]
        self.assertEqual((a["recovery_p99"], a["rtx_mean"]), (429.4, 271.2))
    def test_invalid_fail_closed(self):
        for args in [(1000,0,0,20),(1000,0,80,0),(1000,0,80,61)]:
            with self.assertRaises(ValueError):
                rg.hole_eligible(*args)
        with self.assertRaises(ValueError):
            rg.simulate_guard(99.0)
    def test_non_claims(self):
        r = rg.run()
        self.assertIn("not WAN", r["non_claims"])
        self.assertEqual(r["tamper"]["forged_probe_ack_ignored"], 1001)

if __name__ == "__main__":
    unittest.main()
