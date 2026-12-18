import unittest
from route_profiles import CircuitLimiter, Hop, PROFILES, select_route

HOPS = [
    Hop("a", "sa-east-1", "BR", "op1", 100, 0.8),
    Hop("b", "sa-east-1", "BR", "op2", 200, 0.9),
    Hop("c", "sa-east-1", "BR", "op3", 300, 1.0),
    Hop("d", "us-east-1", "US", "op4", 400, 55.0),
    Hop("e", "sa-east-1", "BR", "op1", 500, 0.5),  # same operator as a
]


class RouteProfilesTest(unittest.TestCase):
    def test_same_region_distinct_operator_asn(self):
        r = select_route(HOPS, "sa-east-1", "speed")
        self.assertIsNotNone(r)
        self.assertEqual(r["same_region_hops"], 3)
        self.assertTrue(r["overhead_band_1_3ms"])
        ops = [h.operator for h in r["route"]]
        self.assertEqual(len(set(ops)), 3)

    def test_fail_closed_no_distinct(self):
        same = [Hop(str(i), "r", "BR", "op", 100 + i, 1.0)
                for i in range(4)]
        self.assertIsNone(select_route(same, "r", "speed"))

    def test_fail_closed_over_budget(self):
        far = [Hop(str(i), "x", "US", f"op{i}", 100 + i, 40.0)
               for i in range(3)]
        self.assertIsNone(select_route(far, "sa-east-1", "speed"))

    def test_circuit_limits(self):
        lim = CircuitLimiter("privacy", created_at=0.0)
        self.assertTrue(lim.allow(1024, now=1.0))
        self.assertFalse(lim.allow(1024, now=2.0))  # 1 request max
        lim = CircuitLimiter("speed", created_at=0.0)
        self.assertFalse(lim.allow(17 << 20, now=1.0))  # volume
        self.assertFalse(lim.allow(1, now=61.0))  # age
        self.assertEqual(CircuitLimiter("balanced").padded_size(10), 1024)
        self.assertEqual(CircuitLimiter("speed").padded_size(10), 10)

    def test_profiles_declared_tradeoff(self):
        self.assertLess(PROFILES["privacy"]["max_requests"],
                        PROFILES["speed"]["max_requests"])
        self.assertGreater(PROFILES["privacy"]["mixing_ms"],
                           PROFILES["speed"]["mixing_ms"])


if __name__ == "__main__":
    unittest.main()
