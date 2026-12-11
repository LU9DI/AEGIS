"""Regression tests for the route-selection stress harness.

The harness is research tooling in ``experiments/`` (roadmap item 1 in
``docs/ROADMAP.md``); production code does not import it. These tests load it
by path and run a small deterministic configuration, asserting the
pre-registered invariants: guard loss fails closed, diversity is never
violated, falsified metrics capture selection, and results are reproducible
for a fixed seed.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
import unittest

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


if __name__ == "__main__":
    unittest.main()
