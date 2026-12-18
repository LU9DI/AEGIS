import unittest

from circuit_build_timeout import CircuitBuildTimeout


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return CircuitBuildTimeout(enabled=True, **kw)


def warm(cbt, duration=1.0, n=40):
    for _ in range(n):
        cbt.record_success(duration)
    return cbt


class LegacyTest(unittest.TestCase):
    def test_default_off_is_exact_legacy(self):
        c = CircuitBuildTimeout()
        self.assertEqual(c.deadline().timeout_s, 10.0)
        self.assertEqual(c.deadline().source, "legacy")
        warm(c, 0.1, 100)
        c.record_abandon()
        self.assertEqual(c.deadline().timeout_s, 10.0)
        self.assertEqual(c.successes, 0)
        self.assertTrue(c.should_abandon(10.0))
        self.assertFalse(c.should_abandon(9.99))

    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            CircuitBuildTimeout(enabled=True)
        with self.assertRaises(ValueError):
            CircuitBuildTimeout(enabled=True, authenticated_control=False)


class EstimatorTest(unittest.TestCase):
    def test_cold_start_is_fixed_timeout(self):
        c = enabled(min_samples=20)
        warm(c, 0.1, 19)
        d = c.deadline()
        self.assertEqual((d.timeout_s, d.source), (10.0, "cold_start"))

    def test_quantile_deadline_after_warmup(self):
        c = warm(enabled(), 1.0, 60)
        d = c.deadline()
        self.assertEqual(d.source, "quantile")
        self.assertAlmostEqual(d.timeout_s, 1.5)  # margin * Q85(=1.0)

    def test_floor_and_ceiling_clamp(self):
        c = warm(enabled(floor_s=0.5), 0.01, 60)
        self.assertAlmostEqual(c.deadline().timeout_s, 0.5)
        c = warm(enabled(ceiling_s=30.0, max_step_ratio=100.0), 40.0, 60)
        self.assertAlmostEqual(c.deadline().timeout_s, 30.0)

    def test_step_limit_bounds_single_recompute(self):
        c = warm(enabled(), 1.0, 60)
        before = c.deadline().timeout_s
        c.record_success(60.0)
        self.assertLessEqual(c.deadline().timeout_s, before * 1.25 + 1e-9)

    def test_abandon_is_counted_never_sampled(self):
        c = warm(enabled(), 1.0, 60)
        before = c.deadline()
        c.record_abandon()
        after = c.deadline()
        self.assertEqual(after.samples, before.samples)
        self.assertEqual(after.timeout_s, before.timeout_s)
        self.assertEqual(c.abandons, 1)

    def test_widening_after_consecutive_abandons(self):
        c = warm(enabled(widen_after_abandons=3), 1.0, 60)
        for _ in range(3):
            c.record_abandon()
        d = c.deadline()
        self.assertEqual((d.timeout_s, d.source), (10.0, "widened"))
        c.record_success(1.0)
        self.assertEqual(c.deadline().source, "quantile")

    def test_window_evicts_oldest(self):
        c = enabled(window=20, min_samples=20, max_step_ratio=100.0)
        warm(c, 1.0, 20)
        warm(c, 4.0, 20)
        self.assertEqual(c.deadline().samples, 20)
        self.assertAlmostEqual(c.deadline().timeout_s, 6.0)

    def test_winsorized_samples(self):
        c = enabled(max_step_ratio=100.0, ceiling_s=1000.0, sample_cap_s=60.0)
        warm(c, 10_000.0, 40)
        self.assertAlmostEqual(c.deadline().timeout_s, 90.0)  # 1.5 * cap 60

    def test_should_abandon_uses_current_deadline(self):
        c = warm(enabled(), 1.0, 60)
        self.assertFalse(c.should_abandon(1.49))
        self.assertTrue(c.should_abandon(1.5))


class ValidationTest(unittest.TestCase):
    def test_bad_constructor_params(self):
        for kw in (
            {"quantile": 1.0},
            {"quantile": 0.0},
            {"floor_s": 5.0, "ceiling_s": 1.0},
            {"min_samples": 0},
            {"min_samples": 10, "window": 5},
            {"max_step_ratio": 0.5},
            {"fixed_timeout_s": -1.0},
            {"margin": float("inf")},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_malformed_sample_leaves_state_intact(self):
        c = warm(enabled(), 1.0, 60)
        before = c.deadline()
        for bad in (-1.0, float("nan"), float("inf"), "1", True, None):
            with self.assertRaises(ValueError):
                c.record_success(bad)
        self.assertEqual(c.deadline(), before)
        self.assertEqual(c.successes, 60)

    def test_malformed_elapsed_rejected(self):
        c = enabled()
        for bad in (-0.1, float("nan"), "x", False):
            with self.assertRaises(ValueError):
                c.should_abandon(bad)


if __name__ == "__main__":
    unittest.main()
