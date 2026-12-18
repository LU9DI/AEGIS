import hashlib
import math
import unittest

from bounded_load_placement import BoundedLoadPlacement, run_paired_model

NODES = [f"node-{i:02d}" for i in range(16)]


def enabled(**kwargs):
    kwargs.setdefault("authenticated_membership", True)
    return BoundedLoadPlacement(enabled=True, **kwargs)


def assign(placer, key, nodes=NODES, loads=None, epoch=1):
    if loads is None:
        loads = {n: 0 for n in nodes}
    return placer.assign(
        key, nodes, epoch=epoch, membership_authenticated=True,
        loads=loads, load_snapshot_authenticated=True)


class LegacyModeTest(unittest.TestCase):
    def test_off_is_exact_modulo(self):
        placer = BoundedLoadPlacement()
        for key in ("a", "shard-1", "hot-0", "x" * 100):
            expected = NODES[int.from_bytes(
                hashlib.sha256(key.encode()).digest()[:8], "big") % len(NODES)]
            decision = placer.assign(key, NODES)
            self.assertEqual(decision.node, expected)
            self.assertEqual(decision.reason, "legacy")
            self.assertIsNone(decision.epoch)
            self.assertIsNone(decision.capacity)

    def test_off_ignores_auth_epoch_and_loads(self):
        placer = BoundedLoadPlacement()
        bare = placer.assign("k", NODES)
        loaded = placer.assign(
            "k", NODES, epoch=99, membership_authenticated=False,
            loads={n: 10**6 for n in NODES},
            load_snapshot_authenticated=False)
        self.assertEqual(bare.node, loaded.node)

    def test_off_membership_change_remaps_almost_everything(self):
        placer = BoundedLoadPlacement()
        keys = [f"shard-{i}" for i in range(4000)]
        before = [placer.assign(k, NODES).node for k in keys]
        after = [placer.assign(k, NODES + ["node-16"]).node for k in keys]
        remapped = sum(a != b for a, b in zip(before, after)) / len(keys)
        self.assertGreater(remapped, 0.85)


class FailClosedTest(unittest.TestCase):
    def test_enabling_without_authenticated_membership_refused(self):
        with self.assertRaises(ValueError):
            BoundedLoadPlacement(enabled=True)

    def test_unauthenticated_membership_or_loads_refused(self):
        placer = enabled()
        loads = {n: 0 for n in NODES}
        with self.assertRaises(ValueError):
            placer.assign("k", NODES, epoch=1, loads=loads,
                          load_snapshot_authenticated=True)
        with self.assertRaises(ValueError):
            placer.assign("k", NODES, epoch=1, membership_authenticated=True,
                          loads=loads)

    def test_missing_or_partial_loads_refused(self):
        placer = enabled()
        with self.assertRaises(ValueError):
            placer.assign("k", NODES, epoch=1, membership_authenticated=True,
                          load_snapshot_authenticated=True)
        with self.assertRaises(ValueError):
            assign(placer, "k", loads={NODES[0]: 0})

    def test_epoch_required_and_never_backwards(self):
        placer = enabled()
        with self.assertRaises(ValueError):
            placer.assign("k", NODES, membership_authenticated=True,
                          loads={n: 0 for n in NODES},
                          load_snapshot_authenticated=True)
        assign(placer, "k", epoch=5)
        with self.assertRaises(ValueError):
            assign(placer, "k", epoch=4)

    def test_epoch_reuse_for_different_node_set_refused(self):
        placer = enabled()
        assign(placer, "k", epoch=3)
        with self.assertRaises(ValueError):
            assign(placer, "k", nodes=NODES[:-1], epoch=3)
        # Same epoch, same set (any order) is fine; newer epoch may change it.
        assign(placer, "k", nodes=list(reversed(NODES)), epoch=3)
        assign(placer, "k", nodes=NODES[:-1], epoch=4)

    def test_node_cap_and_invalid_inputs(self):
        placer = enabled(max_nodes=4)
        with self.assertRaises(ValueError):
            assign(placer, "k", nodes=[f"n{i}" for i in range(5)])
        for bad_key in ("", "x" * 513, None, 7):
            with self.assertRaises(ValueError):
                assign(enabled(), bad_key)
        for bad_nodes in ([], ["a", "a"], [""], ["x" * 129]):
            with self.assertRaises(ValueError):
                assign(enabled(), "k", nodes=bad_nodes)
        with self.assertRaises(ValueError):
            assign(enabled(), "k", loads={n: -1 for n in NODES})

    def test_invalid_config_refused(self):
        for kwargs in ({"epsilon": 0}, {"epsilon": 2.5},
                       {"epsilon": float("nan")}, {"vnodes_per_node": 0},
                       {"vnodes_per_node": 2048}, {"max_nodes": 0}):
            with self.assertRaises(ValueError):
                enabled(**kwargs)


class RingTest(unittest.TestCase):
    def test_deterministic_and_order_independent(self):
        a = assign(enabled(), "shard-42")
        b = assign(enabled(), "shard-42", nodes=list(reversed(NODES)))
        self.assertEqual(a.node, b.node)
        self.assertEqual(a.reason, "ring")
        self.assertEqual(a.walk, 1)
        self.assertFalse(a.spilled)

    def test_join_remaps_only_about_joining_share(self):
        keys = [f"shard-{i}" for i in range(8000)]
        placer = enabled()
        before = [assign(placer, k).node for k in keys]
        # Zero loads in both: primary-only placement, no spill noise.
        after = [assign(placer, k, nodes=NODES + ["node-16"], epoch=2).node
                 for k in keys]
        remapped = sum(a != b for a, b in zip(before, after)) / len(keys)
        self.assertLess(remapped, 0.12)  # ~1/17, not ~16/17
        moved_to_joiner = sum(
            a == "node-16" for a, b in zip(after, before) if a != b)
        self.assertEqual(moved_to_joiner,
                         sum(a != b for a, b in zip(before, after)))

    def test_bound_respected_under_sequential_loads(self):
        placer = enabled(epsilon=0.25)
        loads = {n: 0 for n in NODES}
        for i in range(16000):
            decision = assign(placer, f"key-{i}", loads=loads)
            loads[decision.node] += 1
        capacity = math.ceil(1.25 * 16000 / len(NODES))
        self.assertLessEqual(max(loads.values()), capacity)

    def test_spill_walks_to_distinct_node_below_bound(self):
        placer = enabled()
        primary = assign(placer, "hot-0").node
        loads = {n: 100 for n in NODES}
        loads[primary] = 10_000
        decision = assign(placer, "hot-0", loads=loads)
        self.assertTrue(decision.spilled)
        self.assertEqual(decision.reason, "spill")
        self.assertNotEqual(decision.node, primary)
        self.assertGreaterEqual(decision.walk, 2)
        self.assertLessEqual(decision.walk, len(NODES))

    def test_walk_always_finds_node_below_bound(self):
        # The least-loaded node is at most the mean, hence always
        # below a (1+epsilon) bound: the walk cannot exhaust.
        placer = enabled()
        loads = {n: 100_000 for n in NODES}
        loads["node-07"] = 0
        decision = assign(placer, "k", loads=loads)
        self.assertLess(loads[decision.node], decision.capacity)
        self.assertLessEqual(decision.walk, len(NODES))

    def test_single_node_always_places(self):
        decision = assign(enabled(), "k", nodes=["only"], loads={"only": 50})
        self.assertEqual(decision.node, "only")


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model()

    def test_churn_remap_collapses_vs_legacy(self):
        for scenario in ("join_16_to_17", "leave_16_to_15"):
            row = self.results[scenario]
            self.assertGreater(row["legacy"]["remapped_frac"], 0.9)
            self.assertLess(row["bounded"]["remapped_frac"], 0.09)

    def test_hot_keys_bound_bought_with_locality(self):
        row = self.results["hot_keys_zipf"]
        self.assertGreater(row["legacy"]["max_mean_load"], 2.0)
        self.assertLessEqual(row["bounded"]["max_mean_load"], 1.26)
        self.assertLess(row["bounded"]["locality_frac"], 0.85)
        self.assertEqual(row["legacy"]["locality_frac"], 1.0)

    def test_tighter_epsilon_spills_more(self):
        row = self.results["epsilon_sweep_hot"]
        self.assertGreater(row["eps_0.05"]["spill_frac"],
                           row["eps_0.25"]["spill_frac"])
        self.assertGreater(row["eps_0.25"]["spill_frac"],
                           row["eps_1.0"]["spill_frac"])

    def test_stale_snapshot_herds_spill(self):
        row = self.results["stale_snapshot_herd"]
        self.assertEqual(row["stale_distinct_spill_targets"], 1)
        self.assertGreater(row["fresh_distinct_spill_targets"], 5)

    def test_grinding_cheap_but_bound_caps_target(self):
        row = self.results["key_grinding"]
        # ~16 trials per minted key: grinding is trivially cheap.
        self.assertLess(row["trials_to_mint_2000_ring_target_keys"], 40000)
        self.assertLessEqual(row["bounded"]["target_share"], 0.08)
        # ...paid for with near-total spill (locality destroyed).
        self.assertGreater(row["bounded"]["spill_frac"], 0.85)

    def test_few_vnodes_worse_primary_imbalance(self):
        row = self.results["vnodes_4_nodes"]
        self.assertGreater(row["vnodes_8"]["median_max_mean_primary"],
                           row["vnodes_128"]["median_max_mean_primary"])

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(keys_n=2000),
                         run_paired_model(keys_n=2000))


if __name__ == "__main__":
    unittest.main()
