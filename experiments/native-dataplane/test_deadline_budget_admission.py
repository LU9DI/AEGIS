"""Tests for the opt-in deadline-budget admission gate (standalone)."""

import unittest

from deadline_budget_admission import DeadlineBudgetGate, run_paired_model


def enabled_gate(**kw):
    return DeadlineBudgetGate(enabled=True, authenticated_control=True, **kw)


class LegacyMode(unittest.TestCase):
    def test_off_is_exact_pass_through(self):
        gate = DeadlineBudgetGate()
        for budget in (0.001, 1.0, 1e9):
            verdict = gate.decide(now_ms=0.0, remaining_budget_ms=budget)
            self.assertTrue(verdict.admit)
            self.assertEqual(verdict.reason, "legacy")
            self.assertIsNone(verdict.effective_budget_ms)
        self.assertEqual(gate.admitted + gate.shed_doomed
                         + gate.shed_unauthenticated, 0)

    def test_off_needs_no_authentication_and_keeps_no_estimate(self):
        gate = DeadlineBudgetGate(initial_service_estimate_ms=40.0)
        self.assertFalse(gate.observe_completion(
            service_ms=400.0, authenticated=True))
        self.assertEqual(gate.service_estimate_ms, 40.0)


class FailClosed(unittest.TestCase):
    def test_enabling_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            DeadlineBudgetGate(enabled=True)

    def test_unauthenticated_budget_shed_and_counted(self):
        gate = enabled_gate()
        verdict = gate.decide(now_ms=0.0, remaining_budget_ms=1000.0,
                              authenticated=False)
        self.assertFalse(verdict.admit)
        self.assertEqual(verdict.reason, "unauthenticated")
        self.assertEqual(gate.shed_unauthenticated, 1)

    def test_unauthenticated_completion_never_moves_estimate(self):
        gate = enabled_gate(initial_service_estimate_ms=40.0)
        self.assertFalse(gate.observe_completion(
            service_ms=4000.0, authenticated=False))
        self.assertEqual(gate.service_estimate_ms, 40.0)
        self.assertTrue(gate.observe_completion(
            service_ms=4000.0, authenticated=True))
        self.assertGreater(gate.service_estimate_ms, 40.0)

    def test_clock_regression_refused(self):
        gate = enabled_gate()
        gate.decide(now_ms=100.0, remaining_budget_ms=1000.0,
                    authenticated=True)
        with self.assertRaises(ValueError):
            gate.decide(now_ms=99.0, remaining_budget_ms=1000.0,
                        authenticated=True)

    def test_invalid_config_and_inputs_refused(self):
        for kw in ({"max_budget_ms": 0}, {"max_budget_ms": float("inf")},
                   {"margin": 0.5}, {"estimate_alpha": 1.0},
                   {"initial_service_estimate_ms": -1}):
            with self.assertRaises(ValueError):
                enabled_gate(**kw)
        gate = enabled_gate()
        for kw in ({"remaining_budget_ms": 0},
                   {"remaining_budget_ms": float("nan")},
                   {"remaining_budget_ms": 100.0,
                    "queue_wait_estimate_ms": -1.0},
                   {"remaining_budget_ms": 100.0,
                    "service_estimate_ms": 0}):
            with self.assertRaises(ValueError):
                gate.decide(now_ms=0.0, authenticated=True, **kw)


class Decision(unittest.TestCase):
    def test_doomed_request_shed_before_service(self):
        gate = enabled_gate(initial_service_estimate_ms=160.0)
        verdict = gate.decide(now_ms=0.0, remaining_budget_ms=100.0,
                              authenticated=True)
        self.assertFalse(verdict.admit)
        self.assertEqual(verdict.reason, "doomed")
        self.assertEqual(gate.shed_doomed, 1)

    def test_viable_request_admitted(self):
        gate = enabled_gate(initial_service_estimate_ms=40.0)
        verdict = gate.decide(now_ms=0.0, remaining_budget_ms=1000.0,
                              queue_wait_estimate_ms=100.0,
                              authenticated=True)
        self.assertTrue(verdict.admit)
        self.assertEqual(verdict.needed_ms, 140.0)

    def test_inflated_claim_capped_at_policy_max(self):
        gate = enabled_gate(max_budget_ms=1000.0,
                            initial_service_estimate_ms=40.0)
        verdict = gate.decide(now_ms=0.0, remaining_budget_ms=1e9,
                              queue_wait_estimate_ms=2000.0,
                              authenticated=True)
        self.assertFalse(verdict.admit)  # cap, not claim, decides
        self.assertEqual(verdict.effective_budget_ms, 1000.0)
        self.assertEqual(gate.capped_claims, 1)

    def test_margin_and_per_request_estimate(self):
        gate = enabled_gate(initial_service_estimate_ms=40.0, margin=2.0)
        self.assertFalse(gate.decide(
            now_ms=0.0, remaining_budget_ms=70.0,
            authenticated=True).admit)
        self.assertTrue(gate.decide(
            now_ms=1.0, remaining_budget_ms=70.0,
            service_estimate_ms=30.0, authenticated=True).admit)


class PairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model(trials=20)["scenarios"]

    def test_healthy_identical_to_legacy(self):
        healthy = self.results["healthy"]
        self.assertEqual(healthy["gate"]["success_rate"],
                         healthy["legacy"]["success_rate"])
        self.assertEqual(healthy["gate"]["shed_rate"], 0.0)

    def test_degrade_success_up_waste_down(self):
        degrade = self.results["degrade_x4_10s"]
        self.assertGreater(degrade["gate"]["success_rate"],
                           degrade["legacy"]["success_rate"] + 0.2)
        self.assertLess(degrade["gate"]["wasted_service_s"],
                        degrade["legacy"]["wasted_service_s"] / 3)

    def test_negative_conditional_latency_worse(self):
        # Survivorship: legacy successes are the early/lucky ones.
        degrade = self.results["degrade_x4_10s"]
        self.assertGreater(degrade["gate"]["mean_success_latency_ms"],
                           degrade["legacy"]["mean_success_latency_ms"])

    def test_negative_liars_erode_gain(self):
        liars = self.results["liars_30pct"]["gate"]
        honest = self.results["degrade_x4_10s"]["gate"]
        self.assertLess(liars["success_rate"], honest["success_rate"])
        self.assertGreater(liars["wasted_service_s"],
                           honest["wasted_service_s"])

    def test_negative_long_class_disparity_widens(self):
        long_class = self.results["long_class_10pct_x5"]
        gate_ratio = (long_class["gate"]["long_success_rate"]
                      / long_class["gate"]["short_success_rate"])
        legacy_ratio = (long_class["legacy"]["long_success_rate"]
                        / long_class["legacy"]["short_success_rate"])
        self.assertLess(gate_ratio, legacy_ratio)

    def test_negative_heavy_tail_wastes_more_than_mild_tail(self):
        self.assertGreater(
            self.results["heavy_tail_sigma1.5"]["gate"]["wasted_service_s"],
            self.results["degrade_x4_10s"]["gate"]["wasted_service_s"])

    def test_deterministic(self):
        again = run_paired_model(trials=3)["scenarios"]
        first = run_paired_model(trials=3)["scenarios"]
        self.assertEqual(again, first)


if __name__ == "__main__":
    unittest.main()
