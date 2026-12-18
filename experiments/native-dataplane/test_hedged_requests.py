import unittest

from hedged_requests import HedgePolicy, HedgeRace, run_paired_model


def warmed(**kw):
    p = HedgePolicy(enabled=True, authenticated_control=True, **kw)
    for _ in range(100):
        p.observe_completion(0.100)
    return p


class TestHedgePolicy(unittest.TestCase):
    def test_off_is_exact_legacy_no_state(self):
        p = HedgePolicy()
        p.observe_completion(5.0)
        d = p.decide(elapsed_s=99.0, idempotent=True)
        self.assertEqual((d.hedge, d.reason), (False, "off"))
        self.assertEqual((p.completions, p.hedges_issued), (0, 0))
        self.assertIsNone(p.hedge_delay_s())

    def test_enable_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            HedgePolicy(enabled=True)

    def test_invalid_params_refused(self):
        for kw in ({"hedge_fraction": 0}, {"hedge_fraction": 1.5},
                   {"burst": 0.5}, {"quantile": 0.4},
                   {"min_delay_s": 3.0, "max_delay_s": 1.0}):
            with self.assertRaises(ValueError):
                HedgePolicy(enabled=True, authenticated_control=True, **kw)

    def test_no_hedge_before_tail_or_without_samples(self):
        p = HedgePolicy(enabled=True, authenticated_control=True)
        self.assertEqual(p.decide(elapsed_s=9, idempotent=True).reason,
                         "insufficient_samples")
        p = warmed()
        d = p.decide(elapsed_s=0.050, idempotent=True)
        self.assertEqual((d.hedge, d.reason), (False, "primary_not_in_tail_yet"))

    def test_hedge_issued_once_in_tail_and_spends_token(self):
        p = warmed()
        before = p.tokens
        d = p.decide(elapsed_s=0.500, idempotent=True)
        self.assertTrue(d.hedge)
        self.assertAlmostEqual(p.tokens, before - 1.0)
        self.assertEqual(p.decide(elapsed_s=0.500, idempotent=True,
                                  already_hedged=True).reason, "already_hedged")

    def test_sensitive_and_non_idempotent_never_hedged(self):
        p = warmed()
        self.assertEqual(p.decide(elapsed_s=9, idempotent=True,
                                  sensitive=True).reason, "sensitive_refused")
        self.assertEqual(p.decide(elapsed_s=9, idempotent=False).reason,
                         "not_idempotent")
        self.assertEqual(p.hedges_issued, 0)

    def test_no_distinct_replica_and_deadline_guard(self):
        p = warmed()
        self.assertEqual(p.decide(elapsed_s=9, idempotent=True,
                                  distinct_replica_available=False).reason,
                         "no_distinct_replica")
        self.assertEqual(p.decide(elapsed_s=9, idempotent=True,
                                  deadline_remaining_s=0.01).reason,
                         "deadline_too_close")

    def test_budget_caps_extra_load_fraction(self):
        p = warmed(hedge_fraction=0.10, burst=4.0)
        issued = sum(p.decide(elapsed_s=9, idempotent=True).hedge
                     for _ in range(1000))
        self.assertLessEqual(issued, 4)  # burst only; no completions, no refill
        self.assertGreater(p.hedges_denied_budget, 900)
        for _ in range(100):
            p.observe_completion(0.100)
        issued2 = sum(p.decide(elapsed_s=9, idempotent=True).hedge
                      for _ in range(1000))
        self.assertLessEqual(issued2, 4)  # capped at burst despite 100 credits

    def test_hedge_completions_do_not_feed_quantile_or_budget(self):
        p = warmed()
        tokens, delay = p.tokens, p.hedge_delay_s()
        p.observe_completion(0.001, was_hedge=True)
        self.assertEqual((p.tokens, p.hedge_delay_s()), (tokens, delay))

    def test_delay_clamped(self):
        p = HedgePolicy(enabled=True, authenticated_control=True,
                        min_delay_s=0.05, max_delay_s=0.20)
        for _ in range(100):
            p.observe_completion(10.0)
        self.assertEqual(p.hedge_delay_s(), 0.20)

    def test_bad_latency_rejected(self):
        p = warmed()
        for bad in (0.0, -1.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                p.observe_completion(bad)


class TestHedgeRace(unittest.TestCase):
    def test_first_wins_loser_cancelled_late_ignored(self):
        r = HedgeRace()
        r.add_attempt("primary")
        r.add_attempt("hedge")
        self.assertEqual(r.complete("hedge"), ["primary"])
        self.assertEqual(r.complete("primary"), [])
        self.assertEqual((r.winner, r.late_completions), ("hedge", 1))

    def test_race_validation(self):
        r = HedgeRace()
        r.add_attempt("a")
        with self.assertRaises(ValueError):
            r.add_attempt("a")
        with self.assertRaises(ValueError):
            r.complete("nope")
        r.complete("a")
        with self.assertRaises(ValueError):
            r.add_attempt("b")


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = run_paired_model()

    def test_deterministic(self):
        self.assertEqual(self.m, run_paired_model())

    def test_independent_tail_hedge_cuts_p99_bounded_load(self):
        s = self.m["independent_tail"]
        self.assertLess(s["hedge_budget10"]["p99_ms"], s["legacy"]["p99_ms"])
        self.assertLessEqual(s["hedge_budget10"]["extra_attempts_pct"], 11.0)

    def test_negative_correlated_and_calm(self):
        c = self.m["correlated_slowdown"]
        gain = 1 - c["hedge_budget10"]["p99_ms"] / c["legacy"]["p99_ms"]
        i = self.m["independent_tail"]
        gain_i = 1 - i["hedge_budget10"]["p99_ms"] / i["legacy"]["p99_ms"]
        self.assertLess(gain, gain_i)  # correlated: hedge replica slow too
        calm = self.m["calm_service_delay_at_p50"]
        # Mis-set delay on calm service: mean gets WORSE under load charge.
        self.assertGreater(calm["hedge_unlimited"]["mean_ms"],
                           calm["legacy"]["mean_ms"])
        self.assertGreater(calm["hedge_unlimited"]["extra_attempts_pct"], 40.0)

    def test_negative_budget_starved_in_storm(self):
        s = self.m["straggler_storm_budget_starved"]
        self.assertLessEqual(s["hedge_budget10"]["extra_attempts_pct"], 11.0)
        self.assertGreater(s["hedge_budget10"]["p99_ms"],
                           s["hedge_unlimited"]["p99_ms"])


if __name__ == "__main__":
    unittest.main()
