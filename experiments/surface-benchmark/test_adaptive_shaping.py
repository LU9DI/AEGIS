import unittest
from adaptive_shaping import (route_entropy_bits, shape_sizes,
                              trilemma_declaration)


class ShapingTest(unittest.TestCase):
    def test_shape_and_overhead(self):
        shaped, overhead = shape_sizes([10, 2000], "balanced")
        self.assertEqual(shaped, [1024, 2048])
        self.assertGreater(overhead, 0)
        shaped, overhead = shape_sizes([10], "speed")
        self.assertEqual((shaped, overhead), ([10], 0.0))

    def test_fail_closed(self):
        with self.assertRaises(ValueError):
            shape_sizes([10], "unknown")
        with self.assertRaises(ValueError):
            shape_sizes([-1], "balanced")

    def test_entropy_and_trilemma(self):
        self.assertAlmostEqual(route_entropy_bits([1, 1, 1, 1]), 2.0)
        self.assertEqual(route_entropy_bits([10]), 0.0)
        for profile in ("speed", "balanced", "privacy"):
            d = trilemma_declaration(profile)
            self.assertFalse(d["claims_all_three"])


if __name__ == "__main__":
    unittest.main()
