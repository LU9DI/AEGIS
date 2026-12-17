import unittest
from flow_state_cap import gate, run, simulate
class T(unittest.TestCase):
    def test_gate_and_determinism(self):
        r = run(); self.assertTrue(gate(r)); self.assertEqual(r, run())
    def test_cookie_bounds_and_protects(self):
        r = run()
        self.assertLessEqual(r["cookie512"]["peak_entries"], 512)
        self.assertEqual(r["cookie512"]["attacker_retained"], 0)
        self.assertLess(r["cap512"]["legit_done"], 200)  # cap alone loses legit
    def test_no_attack_legit_unaffected(self):
        r = run(attack=0)
        self.assertEqual(r["cookie512"]["legit_done"], 200)
    def test_fail_closed(self):
        with self.assertRaises(ValueError): simulate("bogus")
if __name__ == "__main__": unittest.main()
