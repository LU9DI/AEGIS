import unittest

from retry_budget import RetryBudget, run_paired_model


def enabled(**kw):
    kw.setdefault("authenticated_feedback", True)
    return RetryBudget(enabled=True, **kw)


def retry(b, now=0.0, attempt=0, **kw):
    kw.setdefault("authenticated", True)
    kw.setdefault("idempotent", True)
    kw.setdefault("failure_kind", "timeout")
    return b.request_retry("d", now, attempt, **kw)


class TestRetryBudget(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        b = RetryBudget()  # default off, no auth anywhere
        b.record_original("d", 0.0)  # ignored, no raise
        for attempt in range(10):  # no attempt cap in legacy
            d = b.request_retry("d", 0.0, attempt, False, "bad_request")
            self.assertTrue(d.allowed)
            self.assertEqual(d.delay_s, 0.0)
            self.assertEqual(d.reason, "legacy-off")
        self.assertEqual(b.available("d", 0.0), float("inf"))

    def test_enabling_requires_authenticated_feedback(self):
        with self.assertRaises(ValueError):
            RetryBudget(enabled=True)
        with self.assertRaises(ValueError):
            RetryBudget(enabled=True, authenticated_feedback=False)

    def test_invalid_config_refused(self):
        for kw in (dict(retry_ratio=0), dict(retry_ratio=1.5),
                   dict(window_s=0), dict(min_retries=-1),
                   dict(backoff_base_s=0), dict(backoff_cap_s=0.01),
                   dict(max_retries_per_request=-1), dict(max_downstreams=0)):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_unauthenticated_original_refused_state_intact(self):
        b = enabled(min_retries=0)
        with self.assertRaises(ValueError):
            b.record_original("d", 0.0)  # forged original must not inflate
        self.assertEqual(b.stats["unauthenticated_refused"], 1)
        self.assertEqual(b.available("d", 0.0), 0.0)
        self.assertFalse(retry(b).allowed)

    def test_unauthenticated_retry_refused(self):
        b = enabled()
        with self.assertRaises(ValueError):
            b.request_retry("d", 0.0, 0, True, "timeout")
        self.assertEqual(b.stats["unauthenticated_refused"], 1)
        self.assertEqual(b.stats["retries_allowed"], 0)

    def test_budget_is_ratio_of_originals(self):
        b = enabled(min_retries=0, retry_ratio=0.2)
        for _ in range(100):
            b.record_original("d", 0.0, authenticated=True)
        allowed = sum(retry(b).allowed for _ in range(30))
        self.assertEqual(allowed, 20)  # exactly 20% of 100
        self.assertEqual(b.stats["retries_denied_budget"], 10)

    def test_min_retries_floor_at_low_traffic(self):
        b = enabled(min_retries=10, retry_ratio=0.2)
        b.record_original("d", 0.0, authenticated=True)
        allowed = sum(retry(b).allowed for _ in range(15))
        self.assertEqual(allowed, 10)  # floor, not 0.2 -- the known weakness

    def test_window_expiry_restores_budget(self):
        b = enabled(min_retries=0, retry_ratio=1.0, window_s=10.0)
        b.record_original("d", 0.0, authenticated=True)
        self.assertTrue(retry(b, now=0.0).allowed)
        self.assertFalse(retry(b, now=1.0).allowed)  # spend still in window
        b.record_original("d", 11.0, authenticated=True)
        self.assertTrue(retry(b, now=11.0).allowed)  # old spend expired

    def test_originals_expire_so_allowance_decays(self):
        b = enabled(min_retries=0, retry_ratio=0.2, window_s=10.0)
        for _ in range(100):
            b.record_original("d", 0.0, authenticated=True)
        self.assertEqual(b.available("d", 5.0), 20.0)
        self.assertEqual(b.available("d", 11.0), 0.0)

    def test_non_idempotent_never_retried(self):
        b = enabled()
        d = retry(b, idempotent=False)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "non-idempotent")

    def test_non_retryable_and_unknown_kinds_denied(self):
        b = enabled()
        for kind in ("bad_request", "unauthorized", "not_found", "mystery"):
            d = retry(b, failure_kind=kind)
            self.assertFalse(d.allowed, kind)
            self.assertEqual(d.reason, "non-retryable")

    def test_attempt_cap(self):
        b = enabled(max_retries_per_request=3)
        self.assertTrue(retry(b, attempt=2).allowed)
        d = retry(b, attempt=3)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "attempt-cap")
        self.assertFalse(retry(b, attempt=-1).allowed)

    def test_backoff_delay_bounds_and_growth_ceiling(self):
        b = enabled(min_retries=1000, backoff_base_s=0.05, backoff_cap_s=0.2)
        for attempt, ceiling in ((0, 0.05), (1, 0.10), (2, 0.20)):
            for _ in range(50):
                d = retry(b, attempt=attempt)
                self.assertTrue(0.0 <= d.delay_s <= ceiling)

    def test_overloaded_honours_retry_after(self):
        b = enabled()
        d = retry(b, failure_kind="overloaded", retry_after_s=1.5)
        self.assertTrue(d.allowed)
        self.assertGreaterEqual(d.delay_s, 1.5)

    def test_per_downstream_isolation(self):
        b = enabled(min_retries=0, retry_ratio=1.0)
        b.record_original("a", 0.0, authenticated=True)
        self.assertTrue(b.request_retry("a", 0.0, 0, True, "timeout",
                                        authenticated=True).allowed)
        self.assertFalse(b.request_retry("b", 0.0, 0, True, "timeout",
                                         authenticated=True).allowed)

    def test_downstream_bound_fail_closed(self):
        b = enabled(max_downstreams=1)
        b.record_original("a", 0.0, authenticated=True)
        with self.assertRaises(ValueError):
            b.record_original("b", 0.0, authenticated=True)
        d = b.request_retry("b", 0.0, 0, True, "timeout", authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "downstream-bound")

    def test_time_regression_refused(self):
        b = enabled()
        b.record_original("d", 5.0, authenticated=True)
        with self.assertRaises(ValueError):
            b.record_original("d", 4.0, authenticated=True)
        with self.assertRaises(ValueError):
            retry(b, now=4.5)

    def test_denied_retry_does_not_spend(self):
        b = enabled(min_retries=1)
        self.assertFalse(retry(b, idempotent=False).allowed)
        self.assertTrue(retry(b).allowed)  # the one token is still there
        self.assertFalse(retry(b).allowed)

    def test_deterministic_jitter_same_seed(self):
        delays = []
        for _ in range(2):
            b = enabled(min_retries=100, seed=7)
            delays.append([retry(b).delay_s for _ in range(5)])
        self.assertEqual(delays[0], delays[1])


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = run_paired_model(trials=20)["scenarios"]

    def test_storm_budget_beats_legacy_but_not_noretry(self):
        s = self.m["degradation_storm"]
        self.assertGreater(s["budget"]["success_rate"],
                           s["legacy"]["success_rate"] + 0.1)
        self.assertLess(s["budget"]["attempts_per_original"], 1.2)
        self.assertGreater(s["legacy"]["attempts_per_original"], 3.0)
        # Honest negative: even budgeted retries hurt vs not retrying.
        self.assertLess(s["budget"]["success_rate"],
                        s["noretry"]["success_rate"])

    def test_transient_10pct_success_preserved(self):
        s = self.m["transient_fail_10pct"]
        self.assertGreaterEqual(s["budget"]["success_rate"], 0.999)
        self.assertGreater(s["budget"]["success_rate"],
                           s["noretry"]["success_rate"] + 0.05)

    def test_transient_30pct_budget_costs_success(self):
        # Honest negative: needed retries (~43%) exceed the 20% budget.
        s = self.m["transient_fail_30pct"]
        self.assertLess(s["budget"]["success_rate"],
                        s["legacy"]["success_rate"] - 0.1)

    def test_low_traffic_floor_permits_over_ratio_retries(self):
        # Honest negative: min_retries floor => >20% extra attempts.
        s = self.m["low_traffic_degradation"]
        self.assertGreater(s["budget"]["attempts_per_original"], 1.2)

    def test_healthy_identical(self):
        s = self.m["healthy"]
        self.assertEqual(s["budget"], s["legacy"])

    def test_model_deterministic(self):
        a = run_paired_model(trials=3)
        b = run_paired_model(trials=3)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
