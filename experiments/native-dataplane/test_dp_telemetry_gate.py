"""Standalone unittest suite for the DP telemetry gate (no pytest)."""

import math
import random
import unittest

from dp_telemetry_gate import DpTelemetryGate, paired_model


def seeded_gate(**kw):
    rng = random.Random(7)
    kw.setdefault("uniform_source", lambda: rng.random() or 0.5)
    return DpTelemetryGate(enabled=True, authenticated_control=True, **kw)


class LegacyTests(unittest.TestCase):
    def test_off_is_exact_legacy_ignoring_policy_junk(self):
        gate = DpTelemetryGate()  # default off, garbage policy below
        gate2 = DpTelemetryGate(
            enabled=False, epsilon_total=-5, epsilon_per_release=999,
            contribution_cap=0, authenticated_control=False,
        )
        for g in (gate, gate2):
            d = g.release([1.0, 2.5, 10_000.0], epsilon=-1)
            self.assertTrue(d.released)
            self.assertEqual(d.value, 10_003.5)  # unclipped, exact
            self.assertEqual(d.reason, "legacy")
            self.assertIsNone(d.epsilon_remaining)
            self.assertEqual(g.releases, 0)

    def test_off_empty_is_zero(self):
        self.assertEqual(DpTelemetryGate().release([]).value, 0.0)


class FailClosedTests(unittest.TestCase):
    def test_enabling_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            DpTelemetryGate(enabled=True, authenticated_control=False)

    def test_release_without_auth_refused_and_spends_nothing(self):
        gate = seeded_gate()
        d = gate.release([1.0] * 100)  # no authenticated_control
        self.assertFalse(d.released)
        self.assertIsNone(d.value)
        self.assertEqual(d.reason, "unauthenticated")
        self.assertEqual(gate.epsilon_remaining, 1.0)
        self.assertEqual(gate.refusals_unauthenticated, 1)

    def test_invalid_config_refused(self):
        for kw in (
            {"epsilon_total": 0},
            {"epsilon_per_release": -0.1},
            {"epsilon_total": 0.05, "epsilon_per_release": 0.1},
            {"contribution_cap": math.inf},
            {"suppress_below": -1},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                seeded_gate(**kw)

    def test_epsilon_above_per_release_cap_refused(self):
        gate = seeded_gate()
        with self.assertRaises(ValueError):
            gate.release([1.0], authenticated_control=True, epsilon=0.5)
        self.assertEqual(gate.epsilon_remaining, 1.0)

    def test_invalid_contributions_refused(self):
        gate = seeded_gate()
        for bad in ([-1.0], [math.nan], [math.inf]):
            with self.assertRaises(ValueError):
                gate.release(bad, authenticated_control=True)


class BudgetTests(unittest.TestCase):
    def test_budget_exhaustion_is_fail_closed(self):
        gate = seeded_gate(epsilon_total=1.0, epsilon_per_release=0.1)
        for _ in range(10):
            d = gate.release([1.0] * 50, authenticated_control=True)
            self.assertTrue(d.released)
        d = gate.release([1.0] * 50, authenticated_control=True)
        self.assertFalse(d.released)
        self.assertIsNone(d.value)  # never falls back to exact
        self.assertEqual(d.reason, "budget_exhausted")
        self.assertEqual(gate.epsilon_remaining, 0.0)
        self.assertEqual(gate.refusals_budget, 1)

    def test_no_silent_epsilon_shrink_at_budget_edge(self):
        gate = seeded_gate(epsilon_total=0.15, epsilon_per_release=0.1)
        self.assertTrue(
            gate.release([1.0], authenticated_control=True).released
        )
        # 0.05 remains; a 0.1 release is refused whole, not shrunk.
        d = gate.release([1.0], authenticated_control=True)
        self.assertFalse(d.released)
        self.assertAlmostEqual(gate.epsilon_remaining, 0.05)
        # An explicit smaller epsilon within the remainder works.
        d = gate.release([1.0], authenticated_control=True, epsilon=0.05)
        self.assertTrue(d.released)
        self.assertEqual(gate.epsilon_remaining, 0.0)

    def test_micro_epsilon_debit_rounds_up(self):
        gate = seeded_gate(epsilon_total=1.0, epsilon_per_release=0.1)
        d = gate.release([1.0], authenticated_control=True, epsilon=0.0000001)
        self.assertEqual(d.epsilon_spent, 0.000001)  # ceil to 1e-6

    def test_broken_uniform_source_spends_nothing(self):
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True,
            uniform_source=lambda: 1.0,  # outside (0, 1)
        )
        with self.assertRaises(ValueError):
            gate.release([1.0], authenticated_control=True)
        self.assertEqual(gate.epsilon_remaining, 1.0)
        self.assertEqual(gate.releases, 0)


class MechanismTests(unittest.TestCase):
    def test_clipping_bounds_one_principal(self):
        # u=0.5 -> zero noise; whale clipped to cap.
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True,
            uniform_source=lambda: 0.5,
        )
        d = gate.release([1.0] * 100 + [10_000.0], authenticated_control=True)
        self.assertEqual(d.value, 101.0)

    def test_noise_scale_is_sensitivity_over_epsilon(self):
        # u chosen so Laplace sample = +scale * ln(2) exactly:
        # p=0.25 -> -scale*sign*log1p(-0.5) = scale*ln2, scale=1/0.1=10.
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True,
            uniform_source=lambda: 0.75,
        )
        d = gate.release([1.0] * 100, authenticated_control=True)
        self.assertAlmostEqual(d.value, 100.0 + 10.0 * math.log(2), places=9)

    def test_zero_clamp_is_post_processing(self):
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True,
            uniform_source=lambda: 0.25,  # noise = -10*ln2
        )
        d = gate.release([1.0], authenticated_control=True)
        self.assertEqual(d.value, 0.0)
        self.assertTrue(d.released)

    def test_suppression_spends_budget_and_hides_value(self):
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True, suppress_below=20.0,
            uniform_source=lambda: 0.5,  # zero noise, value would be 5
        )
        d = gate.release([1.0] * 5, authenticated_control=True)
        self.assertFalse(d.released)
        self.assertIsNone(d.value)
        self.assertEqual(d.reason, "suppressed")
        self.assertAlmostEqual(gate.epsilon_remaining, 0.9)
        self.assertEqual(gate.suppressions, 1)

    def test_contribution_cap_scales_sensitivity(self):
        gate = DpTelemetryGate(
            enabled=True, authenticated_control=True, contribution_cap=4.0,
            uniform_source=lambda: 0.75,  # noise = (4/0.1)*ln2
        )
        d = gate.release([100.0], authenticated_control=True)
        self.assertAlmostEqual(d.value, 4.0 + 40.0 * math.log(2), places=9)


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = paired_model()

    def test_deterministic(self):
        self.assertEqual(paired_model(trials=2_000), paired_model(trials=2_000))

    def test_large_count_utility_and_small_count_destruction(self):
        self.assertLess(self.m["large_count"]["dp_mae_rel"], 0.01)
        self.assertGreater(self.m["small_count"]["dp_mae_rel"], 0.5)
        # Zero clamp biases the small count upward.
        self.assertGreater(self.m["small_count"]["dp_mean_value"], 5.0)

    def test_differencing_accuracy_collapses_toward_chance(self):
        d = self.m["differencing_adjacent_100_vs_101"]
        self.assertEqual(d["legacy_guess_accuracy"], 1.0)
        self.assertGreater(d["dp_guess_accuracy_eps_0.1"], 0.45)
        self.assertLess(d["dp_guess_accuracy_eps_0.1"], 0.60)

    def test_averaging_erodes_noise_so_budget_must_cap(self):
        a = self.m["averaging_vs_budget"]
        self.assertGreater(a["mae_1_release"], a["mae_10_releases_budget_cap"])
        self.assertGreater(
            a["mae_10_releases_budget_cap"], a["mae_100_releases_no_budget"]
        )

    def test_epsilon_sweep_monotone(self):
        s = self.m["epsilon_sweep_count_1000"]
        self.assertGreater(s["eps_0.01"]["dp_mae"], s["eps_0.1"]["dp_mae"])
        self.assertGreater(s["eps_0.1"]["dp_mae"], s["eps_1.0"]["dp_mae"])

    def test_clipping_whale_negative(self):
        c = self.m["clipping_whale"]
        self.assertEqual(c["legacy_total"], 10_100.0)
        self.assertLess(c["dp_mean_value"], 200.0)  # whale flattened


if __name__ == "__main__":
    unittest.main()
