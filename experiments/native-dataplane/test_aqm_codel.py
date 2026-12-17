import unittest
from aqm_codel import gate, run, simulate
class T(unittest.TestCase):
    def test_gate_single_seed_and_determinism(self):
        r = run(seeds=(1,)); self.assertTrue(gate(r))
        self.assertEqual(simulate("codel", 1, dur=3000.0),
                         simulate("codel", 1, dur=3000.0))
    def test_codel_bounds_interactive_tail(self):
        td = simulate("taildrop", 42); cd = simulate("codel", 42)
        self.assertGreaterEqual(td["int_p99_ms"], 90.0)
        self.assertLessEqual(cd["int_p99_ms"], 20.0)
        self.assertGreaterEqual(cd["bulk_done"], 0.93 * td["bulk_done"])
    def test_ecn_no_loss_but_weaker(self):
        ec = simulate("ecn", 42); cd = simulate("codel", 42)
        self.assertEqual(ec["drops"], 0); self.assertGreater(ec["marks"], 0)
        self.assertGreater(ec["int_p99_ms"], cd["int_p99_ms"])
    def test_fail_closed(self):
        with self.assertRaises(ValueError): simulate("fq_codel")
        with self.assertRaises(ValueError): simulate("codel", buf=0)
if __name__ == "__main__": unittest.main()
