import unittest

import joint_bdp_tlp as j


class JointBdpTlp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = j.run()

    def test_gate_pass(self):
        self.assertEqual(self.r["gate"], "PASS")

    def test_joint_cuts_tail_p99_without_rtx_or_throughput_cost(self):
        a = self.r["agg"]
        self.assertLessEqual(a["joint"]["recovery_p99"],
                             0.70 * a["legacy"]["recovery_p99"])
        self.assertLessEqual(a["joint"]["rtx_mean"],
                             1.10 * a["legacy"]["rtx_mean"] + 4)
        self.assertLessEqual(a["joint"]["completion_p50"],
                             1.03 * a["legacy"]["completion_p50"])
        self.assertEqual(a["joint"]["drops_mean"], 0.0)
        self.assertGreater(a["legacy"]["drops_mean"], 0)

    def test_deterministic_paired(self):
        self.assertEqual(j.simulate("joint", 42), j.simulate("joint", 42))

    def test_probe_ack_tamper_and_replay(self):
        g = j.ProbeAckGuard()
        g.arm(777)
        for i in range(1000):
            self.assertFalse(g.accept(i, cumulative=10**9, sent=j.N))
        self.assertTrue(g.accept(777, cumulative=10, sent=j.N))
        self.assertFalse(g.accept(777, cumulative=10, sent=j.N))

    def test_invalid_inputs_fail_closed(self):
        for bad in (0, -5, float("nan")):
            with self.assertRaises(ValueError):
                j.pto_ms(bad)
        with self.assertRaises(ValueError):
            j.simulate("bogus")

    def test_non_claims_present(self):
        self.assertIn("not WAN", self.r["non_claims"])
        self.assertIn("no ZK", self.r["non_claims"])


if __name__ == "__main__":
    unittest.main()
