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


class CorridorPoolTransportTest(unittest.TestCase):
    def test_corridor_and_randomized_below_ceiling(self):
        import random
        from route_profiles import select_route_randomized
        hops = [Hop(f"h{i}", "sa-east-1", "BR", f"op{i}", 100 + i,
                    0.5 + i * 0.1, latlon=(-23.5 + i * 0.1, -46.6))
                for i in range(8)]
        hops.append(Hop("far", "us", "US", "opx", 999, 0.1,
                        latlon=(40.0, -74.0)))
        r = select_route_randomized(hops, "sa-east-1", (-23.5, -46.6),
                                    "speed", corridor_km=500,
                                    rng=random.Random(7))
        self.assertIsNotNone(r)
        self.assertNotIn("far", [h.name for h in r["route"]])
        self.assertLessEqual(r["est_route_rtt_ms"], 30)
        self.assertGreater(r["candidates"], 1)

    def test_reserve_pool_short_life(self):
        from route_profiles import ReservePool
        pool = ReservePool("balanced", reserve_ttl_s=15)
        pool.add("c1", now=0.0); pool.add("c2", now=10.0)
        self.assertEqual(pool.size(now=20.0), 1)
        cid, limiter = pool.checkout(now=20.0)
        self.assertEqual(cid, "c2")
        self.assertIsNone(pool.checkout(now=20.0))

    def test_transport_params_tlp_rack_bdp(self):
        from route_profiles import transport_params
        t = transport_params(rtt_ms=80, bandwidth_mbps=100)
        self.assertEqual(t["tlp_probe_timeout_ms"], 160)
        self.assertEqual(t["rack_reo_window_ms"], 20)
        self.assertEqual(t["bdp_bytes"], 1000000)
