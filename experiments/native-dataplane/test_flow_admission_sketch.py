import unittest
from flow_admission_sketch import SKETCH_BYTES, gate, run, simulate_sketch
class T(unittest.TestCase):
    def test_gate_and_determinism(self):
        r = run(); self.assertTrue(gate(r)); self.assertEqual(r, run())
    def test_adapted_attacker_protected(self):
        r = run()
        self.assertLessEqual(r["baseline_cookie_adapted2"]["legit_done"], 185)
        for k in (2, 3):
            self.assertGreaterEqual(r[f"sketch_k{k}"]["legit_done"], 198)
            self.assertEqual(r[f"sketch_k{k}"]["attacker_established"], 0)
            self.assertLessEqual(r[f"sketch_k{k}"]["peak_entries"], 512)
    def test_sketch_memory_fixed_and_no_attack(self):
        self.assertEqual(SKETCH_BYTES, 4096)
        self.assertEqual(simulate_sketch(2, attack=0)["legit_done"], 200)
        self.assertEqual(simulate_sketch(3, seed=42)["legit_done"], 200)
    def test_fail_closed(self):
        with self.assertRaises(ValueError): simulate_sketch(0)
if __name__ == "__main__": unittest.main()
