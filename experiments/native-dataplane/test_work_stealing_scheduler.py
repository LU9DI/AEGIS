import math
import random
import unittest

from work_stealing_scheduler import WorkStealingScheduler, run_paired_model


def enabled(**kw):
    return WorkStealingScheduler(enabled=True, authenticated_control=True, **kw)


class LegacyTests(unittest.TestCase):
    def test_off_is_exact_legacy_ignoring_everything(self):
        s = WorkStealingScheduler(enabled=False, steal_overhead_s="junk")
        d = s.decide("junk", None, float("nan"))
        self.assertEqual((d.kind, d.count, d.victim), ("legacy", 0, None))
        self.assertEqual((s.decisions, s.refused, s.steals), (0, 0, 0))

    def test_off_never_steals_even_when_idle_and_skewed(self):
        s = WorkStealingScheduler()
        d = s.decide(0, {0: [], 1: [1.0] * 10}, 0.0, authenticated=True)
        self.assertEqual(d.kind, "legacy")


class FailClosedTests(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            WorkStealingScheduler(enabled=True)
        with self.assertRaises(ValueError):
            WorkStealingScheduler(enabled=True, authenticated_control=1)

    def test_unauthenticated_decide_refused_and_counted(self):
        s = enabled()
        d = s.decide(0, {0: [], 1: [1.0] * 10}, 0.0)
        self.assertEqual((d.kind, d.count), ("refused", 0))
        self.assertEqual((s.refused, s.steals), (1, 0))

    def test_bad_config_rejected_when_enabled(self):
        for kw in ({"steal_overhead_s": -1}, {"steal_overhead_s": math.inf},
                    {"min_gain_factor": 0.5}, {"cooldown_s": math.nan},
                    {"cooldown_s": True}):
            with self.assertRaises(ValueError):
                enabled(**kw)

    def test_bad_snapshot_rejected_when_enabled(self):
        s = enabled()
        bad = [(0, {1: []}, 0.0),                      # thief missing
               (0, {0: [], 1: [-1.0]}, 0.0),           # negative cost
               (0, {0: [], 1: [math.nan]}, 0.0),       # NaN cost
               (0, {0: [], 1: [True]}, 0.0),           # bool cost
               (True, {0: []}, 0.0),                   # bool thief
               (0, {0: []}, -1.0),                     # negative time
               (0, "junk", 0.0)]
        for thief, queues, now in bad:
            with self.assertRaises(ValueError):
                s.decide(thief, queues, now, authenticated=True)

    def test_non_monotonic_time_rejected(self):
        s = enabled()
        s.decide(0, {0: [], 1: [0.01, 0.01]}, 1.0, authenticated=True)
        with self.assertRaises(ValueError):
            s.decide(0, {0: [], 1: [0.01, 0.01]}, 0.5, authenticated=True)


class PolicyTests(unittest.TestCase):
    def test_busy_thief_never_steals(self):
        d = enabled().decide(0, {0: [0.1], 1: [1.0] * 10}, 0.0,
                             authenticated=True)
        self.assertEqual((d.kind, d.reason), ("no_steal", "thief_busy"))

    def test_steals_balanced_tail_suffix(self):
        d = enabled().decide(0, {0: [], 1: [0.1] * 10}, 0.0,
                             authenticated=True)
        self.assertEqual((d.kind, d.victim, d.count), ("steal", 1, 5))
        self.assertAlmostEqual(d.stolen_cost_s, 0.5)

    def test_never_steals_victims_last_queued_task(self):
        d = enabled().decide(0, {0: [], 1: [5.0]}, 0.0, authenticated=True)
        self.assertEqual(d.kind, "no_steal")
        d = enabled().decide(0, {0: [], 1: [0.01, 5.0]}, 0.0,
                             authenticated=True)
        self.assertLessEqual(d.count, 1)

    def test_gain_gate_blocks_tiny_queues(self):
        # Total 20 ms, best gain < 2 * 5 ms overhead gate.
        d = enabled().decide(0, {0: [], 1: [0.01, 0.01]}, 0.0,
                             authenticated=True)
        self.assertEqual((d.kind, d.reason), ("no_steal", "insufficient_gain"))

    def test_picks_largest_victim_deterministic_tiebreak(self):
        queues = {0: [], 1: [0.1] * 10, 2: [0.1] * 10, 3: [0.05] * 10}
        d = enabled().decide(0, queues, 0.0, authenticated=True)
        self.assertEqual(d.victim, 1)

    def test_cooldown_bounds_steal_frequency(self):
        s = enabled(cooldown_s=0.02)
        q = {0: [], 1: [0.1] * 10}
        self.assertEqual(s.decide(0, q, 0.0, authenticated=True).kind, "steal")
        d = s.decide(0, q, 0.01, authenticated=True)
        self.assertEqual((d.kind, d.reason), ("no_steal", "cooldown"))
        self.assertEqual(s.decide(0, q, 0.02, authenticated=True).kind, "steal")
        self.assertEqual((s.steals, s.tasks_stolen), (2, 10))

    def test_count_balances_cost_not_task_count(self):
        # Tail task is huge: stealing it alone is the balanced suffix.
        d = enabled().decide(0, {0: [], 1: [0.01] * 9 + [0.91]}, 0.0,
                             authenticated=True)
        self.assertEqual((d.kind, d.count), ("steal", 1))
        self.assertAlmostEqual(d.stolen_cost_s, 0.91)

    def test_invariants_over_seeded_snapshots(self):
        rng = random.Random(20261218)
        s = enabled(cooldown_s=0.0)
        for i in range(300):
            queues = {w: [rng.lognormvariate(-4, 1)
                          for _ in range(rng.randrange(0, 12))]
                      for w in range(6)}
            queues[0] = []
            d = s.decide(0, queues, float(i), authenticated=True)
            if d.kind == "steal":
                self.assertNotEqual(d.victim, 0)
                self.assertGreaterEqual(len(queues[d.victim]) - d.count, 1)
                self.assertAlmostEqual(
                    d.stolen_cost_s, sum(queues[d.victim][-d.count:]))


class PairedModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_skewed_random_order_wins_modestly(self):
        r = self.r["skewed_random_order"]
        self.assertLess(r["ratio"], 0.95)
        self.assertGreater(r["steals"], 0)

    def test_sorted_partition_is_adversarial_upper_bound(self):
        self.assertLess(self.r["skewed_sorted_partition"]["ratio"], 0.4)

    def test_negatives_are_quantified(self):
        # Overhead underestimated 50x on tiny tasks: strictly slower.
        self.assertGreater(
            self.r["tiny_tasks_overhead_underestimated"]["ratio"], 1.1)
        # Stale snapshot keeps only part of the sorted-partition win.
        self.assertGreater(self.r["skewed_stale_snapshot"]["ratio"],
                           self.r["skewed_sorted_partition"]["ratio"])
        # Unsplittable huge tail / uniform / quiet: exact no-op.
        for name in ("single_huge_tail_task", "uniform_costs",
                     "quiet_balanced"):
            self.assertEqual(self.r[name]["ratio"], 1.0)
            self.assertEqual(self.r[name]["steals"], 0)

    def test_deterministic(self):
        self.assertEqual(run_paired_model(), self.r)


if __name__ == "__main__":
    unittest.main()
