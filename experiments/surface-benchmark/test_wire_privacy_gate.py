import unittest
from wire_privacy_gate import run, wire
import random

class WirePrivacyGateTest(unittest.TestCase):
    def test_fast_wire_matches_10102_at_256kib(self):
        w = wire(262144, "fast_10102", random.Random(1))
        self.assertAlmostEqual(w / 262144, 1.0102, places=3)

    def test_verdict_blocks_ge_tor_claim(self):
        v = run()
        self.assertFalse(v["gates"]["fast_strong_size_privacy"])
        self.assertTrue(v["gates"]["fast_no_worse_than_tor_cells_size"])
        self.assertTrue(v["gates"]["fast_declared_sacrifice_only"])
        self.assertGreater(
            v["metrics"]["fast_10102"]["classifier_accuracy"],
            v["metrics"]["shielded"]["classifier_accuracy"])

if __name__ == "__main__":
    unittest.main()
