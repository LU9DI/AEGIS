from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

from anonlab.route_selection import (
    Endpoint,
    RelayCandidate,
    RoutePolicy,
    demo_topology,
    geometric_rtt_floor_ms,
    main,
    plan_from_json,
    select_route,
)


def relay(relay_id, roles, *, asn=None, family=None, subnet=None, country="BR", lat=-23.55, lon=-46.63, bw=100, confirmed=False, running=True, load=0.0):
    return RelayCandidate(
        relay_id=relay_id,
        roles=frozenset(roles),
        latitude=lat,
        longitude=lon,
        bandwidth_mbps=bw,
        asn_group=asn or f"asn-{relay_id}",
        family_id=family or f"family-{relay_id}",
        subnet_group=subnet or f"subnet-{relay_id}",
        country_code=country,
        utilization=load,
        confirmed_guard=confirmed,
        running=running,
    )


class RouteSelectionTests(unittest.TestCase):
    def setUp(self):
        self.client = Endpoint("client", -23.55, -46.63)
        self.destination = Endpoint("target", -23.56, -46.64)
        self.guard = relay("g", {"guard"}, confirmed=True)
        self.mid_fast = relay("m-fast", {"middle"}, asn="asn-mid1", lat=-23.56, lon=-46.64, load=0.0)
        self.mid_slow = relay("m-slow", {"middle"}, asn="asn-mid2", lat=50.0, lon=8.0)
        self.exit_fast = relay("e-fast", {"exit"}, asn="asn-exit1", lat=-23.55, lon=-46.64)
        self.exit_far = relay("e-far", {"exit"}, asn="asn-exit2", country="US", lat=40.7, lon=-74.0)
        self.policy = RoutePolicy(pinned_guard_id="g")

    def test_demo_topology_produces_synthetic_route_without_coords_in_output(self):
        result = plan_from_json(demo_topology()).to_dict()
        self.assertEqual(len(result["relays"]), 3)
        self.assertEqual(result["relays"][0], "guard-pinned-sp")
        self.assertFalse(result["uses_zero_knowledge_proofs"])
        self.assertFalse(result["is_live_network_test"])
        serialized = str(result)
        self.assertNotIn("latitude", serialized)
        self.assertNotIn("longitude", serialized)

    def test_select_prefers_measured_fast_path_but_obeys_diversity(self):
        candidates = [self.guard, self.mid_fast, self.mid_slow, self.exit_fast, self.exit_far]
        links = {
            ("client", "g"): 2.0,
            ("g", "m-fast"): 2.0,
            ("m-fast", "e-fast"): 2.0,
            ("e-fast", "target"): 2.0,
            ("g", "m-slow"): 70.0,
            ("m-slow", "e-fast"): 75.0,
            ("m-fast", "e-far"): 130.0,
            ("e-far", "target"): 120.0,
        }
        plan = select_route(candidates=candidates, client=self.client, destination=self.destination, link_rtts_ms=links, policy=self.policy)
        self.assertEqual(plan.relay_ids, ("g", "m-fast", "e-fast"))
        self.assertEqual(plan.measured_link_count, 4)
        self.assertEqual(plan.estimated_link_count, 0)

    def test_pinned_guard_is_not_silently_rotated(self):
        with self.assertRaisesRegex(ValueError, "pinned confirmed guard"):
            select_route(candidates=[self.mid_fast, self.exit_fast], client=self.client, destination=self.destination, link_rtts_ms={}, policy=self.policy)
        unconfirmed = relay("g", {"guard"}, confirmed=False)
        with self.assertRaisesRegex(ValueError, "pinned confirmed guard"):
            select_route(candidates=[unconfirmed, self.mid_fast, self.exit_fast], client=self.client, destination=self.destination, link_rtts_ms={}, policy=self.policy)

    def test_duplicate_asn_family_or_subnet_paths_are_excluded(self):
        same_asn_exit = relay("e-same-asn", {"exit"}, asn=self.guard.asn_group)
        with self.assertRaisesRegex(ValueError, "no route satisfies"):
            select_route(candidates=[self.guard, self.mid_fast, same_asn_exit], client=self.client, destination=self.destination, link_rtts_ms={}, policy=self.policy)
        same_subnet_mid = relay("m-same-subnet", {"middle"}, subnet=self.guard.subnet_group)
        with self.assertRaisesRegex(ValueError, "no route satisfies"):
            select_route(candidates=[self.guard, same_subnet_mid, self.exit_fast], client=self.client, destination=self.destination, link_rtts_ms={}, policy=self.policy)

    def test_geometric_floor_is_nonnegative_and_symmetric(self):
        far = relay("far", {"middle"}, lat=40.7, lon=-74.0)
        self.assertGreater(geometric_rtt_floor_ms(self.guard, far), 0)
        self.assertAlmostEqual(geometric_rtt_floor_ms(self.guard, far), geometric_rtt_floor_ms(far, self.guard), places=10)

    def test_invalid_metrics_and_coordinate_ranges_are_rejected(self):
        with self.assertRaises(ValueError):
            Endpoint("bad", 91, 0)
        with self.assertRaises(ValueError):
            relay("bad", {"middle"}, bw=0)
        with self.assertRaises(ValueError):
            select_route(candidates=[self.guard, self.mid_fast, self.exit_fast], client=self.client, destination=self.destination, link_rtts_ms={("client", "g"): -1}, policy=self.policy)

    def test_unknown_links_are_marked_and_penalized(self):
        plan = select_route(candidates=[self.guard, self.mid_fast, self.exit_fast], client=self.client, destination=self.destination, link_rtts_ms={}, policy=self.policy)
        self.assertEqual(plan.estimated_link_count, 4)
        self.assertGreater(plan.estimated_rtt_ms, plan.geometric_rtt_floor_ms)


# --- Route-selection stress harness (roadmap item 1) -----------------------
# The harness is research tooling in experiments/; production code does not
# import it. These tests load it by path and run a small deterministic
# configuration, asserting the pre-registered invariants: guard loss fails
# closed, diversity is never violated, falsified metrics capture selection,
# and results are reproducible for a fixed seed. They live in this file
# (not a new test file) because CI pins the test-file inventory at 26 and
# the GitHub app currently lacks Workflows permission to update that count.
_HARNESS = Path(__file__).resolve().parent.parent / "experiments" / "route_selection_stress.py"
_spec = importlib.util.spec_from_file_location("route_selection_stress", _HARNESS)
assert _spec is not None and _spec.loader is not None
stress = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = stress  # dataclasses resolve annotations via sys.modules
_spec.loader.exec_module(stress)


class RouteSelectionStressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = stress.StressConfig(topologies=3, clients_per_topology=8)
        cls.result = stress.run_stress(cls.config)

    def test_deterministic_for_fixed_seed(self):
        again = stress.run_stress(self.config)
        self.assertEqual(self.result, again)

    def test_guard_loss_always_fails_closed(self):
        guard_loss = self.result["guard_loss"]
        self.assertEqual(guard_loss["attempts"], 24)
        self.assertEqual(guard_loss["fail_closed_rate"], 1.0)

    def test_diversity_never_violated_in_any_scenario(self):
        self.assertEqual(self.result["baseline"]["diversity_violations"], 0)
        self.assertEqual(self.result["falsified_metrics"]["diversity_violations"], 0)
        self.assertEqual(self.result["churn"]["diversity_violations"], 0)
        for variant in self.result["policy_tradeoff"].values():
            self.assertEqual(variant["diversity_violations"], 0)

    def test_falsified_metrics_capture_selection(self):
        falsified = self.result["falsified_metrics"]
        self.assertGreater(falsified["physically_impossible_advertised_links"], 0)
        self.assertGreater(
            falsified["capture_either_share_median"],
            falsified["baseline_attacker_share_median"],
        )
        # The selector trusts caller-supplied RTTs today; an attacker pair
        # advertising 0.1 ms everywhere captures (nearly) every selection.
        # If a future change validates measurements against the geometric
        # floor, this assertion is the one that should move.
        self.assertGreaterEqual(falsified["capture_either_share_median"], 0.9)

    def test_stale_metrics_produce_nonnegative_regret(self):
        stale = self.result["stale_metrics"]
        self.assertGreater(stale["compared_selections"], 0)
        self.assertGreaterEqual(stale["median_regret_pct"], 0)

    def test_baseline_and_churn_report_concentration_and_success(self):
        baseline = self.result["baseline"]
        self.assertEqual(baseline["selections"] + baseline["failures"], 24)
        for hop in ("concentration_middle", "concentration_exit"):
            self.assertGreater(baseline[hop]["distinct_median"], 0)
            self.assertGreater(baseline[hop]["herfindahl_median"], 0)
        churn = self.result["churn"]
        self.assertEqual(churn["selections"] + churn["failures"], 24)
        self.assertIsNotNone(churn["success_rate"])


# --- RTT floor-policy comparison (roadmap item 1 follow-up) ----------------
_FLOOR_HARNESS = Path(__file__).resolve().parent.parent / "experiments" / "rtt_floor_policies.py"
_floor_spec = importlib.util.spec_from_file_location("rtt_floor_policies", _FLOOR_HARNESS)
assert _floor_spec is not None and _floor_spec.loader is not None
floor_policies = importlib.util.module_from_spec(_floor_spec)
sys.modules[_floor_spec.name] = floor_policies
_floor_spec.loader.exec_module(floor_policies)


class RttFloorPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = floor_policies.run_policies(
            stress.StressConfig(topologies=3, clients_per_topology=8))

    def test_clamping_to_floor_is_not_enough(self):
        policies = self.result["policies"]
        self.assertGreaterEqual(
            policies["none"]["falsified_capture_either_share_median"], 0.9)
        # A forged link clamped to the exact floor still beats honest
        # measurements (floor x 1.3-2.2), so capture stays material.
        self.assertGreater(
            policies["clamp_floor"]["falsified_capture_either_share_median"], 0.1)
        self.assertLess(
            policies["drop_impossible"]["falsified_capture_either_share_median"],
            policies["clamp_floor"]["falsified_capture_either_share_median"])
        self.assertLess(
            policies["penalize_deficit"]["falsified_capture_either_share_median"],
            policies["clamp_floor"]["falsified_capture_either_share_median"])

    def test_honest_measurements_unaffected_and_no_failures(self):
        for policy in self.result["policies"].values():
            self.assertTrue(policy["honest_exact_coords_identical_selections"])
            self.assertEqual(policy["selection_failures_all_scenarios"], 0)
            self.assertLess(
                policy["honest_coordinate_error_flagged_link_share_median"], 0.01)


class RttFloorValidationOptInTests(unittest.TestCase):
    """Opt-in geometric-floor validation in select_route (default off)."""

    def setUp(self):
        self.client = Endpoint("client", -23.55, -46.63)
        self.destination = Endpoint("target", -23.56, -46.64)
        self.guard = relay("g", {"guard"}, confirmed=True)
        self.mid_honest = relay("m-honest", {"middle"}, lat=-23.56, lon=-46.64)
        self.exit_honest = relay("e-honest", {"exit"}, lat=-23.55, lon=-46.64)
        # Attacker pair far away, advertising physically impossible RTTs.
        self.mid_atk = relay("m-atk", {"middle"}, country="DE", lat=50.0, lon=8.0)
        self.exit_atk = relay("e-atk", {"exit"}, country="US", lat=40.7, lon=-74.0)
        self.candidates = [self.guard, self.mid_honest, self.exit_honest,
                           self.mid_atk, self.exit_atk]
        self.links = {
            ("client", "g"): 2.0,
            ("g", "m-honest"): 2.0, ("m-honest", "e-honest"): 2.0,
            ("e-honest", "target"): 2.0,
            ("g", "m-atk"): 0.1, ("m-atk", "e-atk"): 0.1,
            ("e-atk", "target"): 0.1,
            ("g", "e-atk"): 0.1, ("m-honest", "e-atk"): 0.1,
            ("m-atk", "e-honest"): 0.1,
        }

    def _select(self, mode, candidates=None, links=None):
        return select_route(
            candidates=candidates or self.candidates, client=self.client,
            destination=self.destination, link_rtts_ms=links or self.links,
            policy=RoutePolicy(pinned_guard_id="g", rtt_floor_mode=mode))

    def test_default_off_trusts_measurements_and_attacker_captures(self):
        plan = self._select("off")
        self.assertIn("m-atk", plan.relay_ids)
        self.assertEqual(plan.rtt_floor_flagged_link_count, 0)
        # Default policy is off: no silent behavior change for callers.
        self.assertEqual(RoutePolicy(pinned_guard_id="g").rtt_floor_mode, "off")

    def test_penalize_and_drop_defeat_falsified_capture(self):
        for mode in ("penalize", "drop"):
            with self.subTest(mode=mode):
                plan = self._select(mode)
                self.assertEqual(plan.relay_ids, ("g", "m-honest", "e-honest"))
                self.assertEqual(plan.rtt_floor_flagged_link_count, 0)

    def test_flagged_links_counted_and_drop_falls_back_to_estimate(self):
        only_atk = [self.guard, self.mid_atk, self.exit_atk]
        penalized = self._select("penalize", only_atk)
        self.assertEqual(penalized.rtt_floor_flagged_link_count, 3)
        self.assertEqual(penalized.measured_link_count, 4)
        self.assertGreater(penalized.estimated_rtt_ms,
                           penalized.geometric_rtt_floor_ms)
        dropped = self._select("drop", only_atk)
        self.assertEqual(dropped.rtt_floor_flagged_link_count, 3)
        self.assertEqual(dropped.measured_link_count, 1)  # client->guard only
        self.assertEqual(dropped.estimated_link_count, 3)
        self.assertEqual(dropped.to_dict()["rtt_floor_flagged_link_count"], 3)

    def test_honest_measurements_not_penalized(self):
        honest = [self.guard, self.mid_honest, self.exit_honest]
        base = self._select("off", honest)
        for mode in ("penalize", "drop"):
            plan = self._select(mode, honest)
            self.assertEqual(plan.score_ms, base.score_ms)
            self.assertEqual(plan.rtt_floor_flagged_link_count, 0)

    def test_within_tolerance_below_floor_not_flagged(self):
        # Coordinate error can put an honest RTT slightly below the floor
        # computed from advertised coordinates; tolerance absorbs that.
        floor = geometric_rtt_floor_ms(self.guard, self.mid_atk)
        links = dict(self.links)
        links[("g", "m-atk")] = floor * 0.9  # within max(2 ms, 15% of floor)
        only = [self.guard, self.mid_atk, self.exit_honest]
        links[("m-atk", "e-honest")] = 200.0
        plan = self._select("penalize", only, links)
        self.assertEqual(plan.rtt_floor_flagged_link_count, 0)

    def test_invalid_floor_policy_rejected(self):
        with self.assertRaises(ValueError):
            RoutePolicy(pinned_guard_id="g", rtt_floor_mode="clamp")
        with self.assertRaises(ValueError):
            RoutePolicy(pinned_guard_id="g", rtt_floor_penalty_factor=-1)
        with self.assertRaises(ValueError):
            RoutePolicy(pinned_guard_id="g", rtt_floor_tolerance_ratio=1.0)


if __name__ == "__main__":
    unittest.main()


class RouteInputValidationHardeningTests(unittest.TestCase):
    def test_string_false_booleans_do_not_confirm_guard_or_running(self):
        for field in ("confirmed_guard", "running"):
            topo = demo_topology()
            topo["relays"][0][field] = "false"
            with self.assertRaises(ValueError, msg=field):
                plan_from_json(topo)

    def test_duplicate_link_measurement_is_rejected_not_overwritten(self):
        topo = demo_topology()
        topo["link_rtts_ms"].append(
            {"source": "client-local", "target": "guard-pinned-sp", "rtt_ms": 0.001})
        with self.assertRaises(ValueError):
            plan_from_json(topo)

    def test_huge_integer_numbers_fail_closed_not_overflow(self):
        # A JSON integer with hundreds of digits parses fine but cannot
        # convert to float; math.isfinite raises OverflowError for it,
        # escaping the ValueError contract (and main()'s error handling).
        topo = demo_topology()
        topo["relays"][0]["bandwidth_mbps"] = 10**400
        with self.assertRaises(ValueError):
            plan_from_json(topo)
        with self.assertRaises(ValueError):
            Endpoint("x", 10**400, 0)

    def test_unknown_fields_fail_closed_at_every_level(self):
        mutations = [
            lambda t: t.update(surprise=True),
            lambda t: t["client"].update(surprise=True),
            lambda t: t["destination"].update(surprise=True),
            lambda t: t["relays"][0].update(surprise=True),
            lambda t: t["link_rtts_ms"][0].update(surprise=True),
        ]
        for mutate in mutations:
            topo = demo_topology()
            mutate(topo)
            with self.assertRaises(ValueError):
                plan_from_json(topo)

    def test_non_string_ids_are_not_coerced(self):
        topo = demo_topology()
        topo["relays"][0]["relay_id"] = 123
        topo["pinned_guard_id"] = "123"
        with self.assertRaises(ValueError):
            plan_from_json(topo)


class RouteSelectionCliInputTests(unittest.TestCase):
    def _run_cli(self, content: bytes):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "topology.json"
            path.write_bytes(content)
            with self.assertRaises(SystemExit) as ctx:
                main(["--input", str(path)])
            self.assertEqual(ctx.exception.code, 2)

    def test_deeply_nested_json_fails_closed_not_recursion_error(self):
        self._run_cli(b"[" * 100_000 + b"]" * 100_000)

    def test_oversized_topology_json_rejected_before_parsing(self):
        self._run_cli(b" " * ((1 << 20) + 1) + b"{}")


class RoutePolicyBoundsTests(unittest.TestCase):
    def test_policy_parameters_are_capped(self):
        bad = (
            {"pinned_guard_id": 123},
            {"pinned_guard_id": "g", "unknown_link_penalty_ms": 1e308},
            {"pinned_guard_id": "g", "geometry_multiplier": 101},
            {"pinned_guard_id": "g", "min_bandwidth_mbps": 1e308},
            {"pinned_guard_id": "g", "max_same_asn": 65},
            {"pinned_guard_id": "g", "max_score_ms": 1e308},
            {"pinned_guard_id": "g", "rtt_floor_penalty_factor": 101},
            {"pinned_guard_id": "g", "rtt_floor_tolerance_ms": 60_001},
        )
        for kwargs in bad:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                RoutePolicy(**kwargs)
        self.assertEqual(RoutePolicy(pinned_guard_id="g").max_same_asn, 1)


class RouteSelectionWorkBoundsTests(unittest.TestCase):
    def test_candidate_and_link_bounds_fail_closed(self):
        client = Endpoint("client", -23.55, -46.63)
        destination = Endpoint("destination", 40.71, -74.01)
        policy = RoutePolicy(pinned_guard_id="guard-1")
        many = [relay(f"r{i}", {"middle"}) for i in range(513)]
        with self.assertRaisesRegex(ValueError, "candidates exceed"):
            select_route(candidates=many, client=client, destination=destination,
                         link_rtts_ms=None, policy=policy)
        guard = relay("guard-1", {"guard", "middle"}, confirmed=True)
        exit_node = relay("exit-1", {"exit", "middle"})
        with self.assertRaisesRegex(ValueError, "link RTT"):
            select_route(candidates=[guard, exit_node], client=client,
                         destination=destination,
                         link_rtts_ms={("client", "guard-1"): 1e308}, policy=policy)

    def test_relay_candidate_shape_bounds(self):
        with self.assertRaises(ValueError):
            relay("r", "guard")
        with self.assertRaises(ValueError):
            relay("r", {"middle"}, bw=1e308)
        with self.assertRaises(ValueError):
            relay("x" * 201, {"middle"})

class RouteOutputSymlinkTests(unittest.TestCase):
    def test_output_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.txt"; victim.write_text("keep", encoding="utf-8")
            link = Path(tmp) / "plan.json"; link.symlink_to(victim)
            with self.assertRaises(SystemExit):
                main(["--output", str(link)])
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_experiment_outputs_do_not_follow_symlinks(self):
        experiments = Path(__file__).resolve().parent.parent / "experiments"
        for path in experiments.glob("*.py"):
            self.assertNotIn("args.output.write_text", path.read_text(encoding="utf-8"), path.name)
