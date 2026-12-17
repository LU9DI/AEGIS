import unittest
from sender_retransmit import SenderPolicy, adversarial, run, simulate

class TestSenderRetransmit(unittest.TestCase):
    def test_gate(self):
        self.assertEqual(run()["gate"], "PASS")
    def test_rack_no_spurious(self):
        for loss in (0.001, 0.01):
            r = simulate("rack", loss, 0.005)
            self.assertTrue(r["complete"]); self.assertEqual(r["spurious"], 0)
    def test_naive_spurious_worse(self):
        self.assertGreater(simulate("naive", 0.01, 0.005)["spurious"], 100)
    def test_adversarial_cap_cooldown_escalation(self):
        a = adversarial()
        self.assertLessEqual(a["forged_first"], a["cap"])
        self.assertEqual(a["cooldown_repeat"], 0)
        self.assertEqual(a["stale_hole_sent"], 0)
        self.assertEqual(a["escalated"], [0])
    def test_stale_sack_ignored(self):
        p = SenderPolicy(8192, "rack")
        for s in range(100): p.note_sent(s, 0.0)
        p.on_sack(50, [(1, 10)], 60, 1000.0)
        self.assertEqual(p.on_sack(10, [(1, 10)], 20, 2000.0), [])
    def test_acked_never_retransmitted(self):
        p = SenderPolicy(8192, "rack")
        for s in range(100): p.note_sent(s, 0.0)
        out = p.on_sack(0, [(1, 99)], 99, 1000.0)
        self.assertEqual(out, [0])
if __name__ == "__main__":
    unittest.main()
