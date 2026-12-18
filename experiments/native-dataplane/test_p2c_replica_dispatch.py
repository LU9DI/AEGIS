"""Tests for opt-in P2C replica dispatch. Standalone unittest."""
import random
import unittest

from p2c_replica_dispatch import P2CReplicaDispatcher, run_paired_model

REPLICAS = ["r0", "r1", "r2", "r3"]


def enabled(**kw):
    return P2CReplicaDispatcher(REPLICAS, enabled=True,
                                authenticated_feedback=True, **kw)


def report_all(d, queues, now=0.0):
    for r, q in zip(REPLICAS, queues):
        assert d.report_load(r, q, now_ms=now, authenticated=True)


class TestLegacy(unittest.TestCase):
    def test_off_is_exact_uniform_random_no_state(self):
        d = P2CReplicaDispatcher(REPLICAS)
        self.assertFalse(d.report_load("r0", 99, now_ms=0.0,
                                       authenticated=True))
        rng, ref = random.Random(7), random.Random(7)
        for _ in range(50):
            v = d.choose(now_ms=0.0, rng=rng)
            self.assertEqual(v.replica, ref.choice(REPLICAS))
            self.assertEqual(v.reason, "legacy")
            self.assertIsNone(v.scores)
        self.assertEqual(d.choices, 0)
        d.complete("r0")  # no-op, no error

    def test_off_needs_no_authentication(self):
        P2CReplicaDispatcher(REPLICAS)  # must not raise


class TestFailClosed(unittest.TestCase):
    def test_enabling_without_authenticated_feedback_refused(self):
        with self.assertRaises(ValueError):
            P2CReplicaDispatcher(REPLICAS, enabled=True)

    def test_enabling_with_one_replica_refused(self):
        with self.assertRaises(ValueError):
            P2CReplicaDispatcher(["r0"], enabled=True,
                                 authenticated_feedback=True)

    def test_unauthenticated_report_ignored_and_counted(self):
        d = enabled()
        self.assertFalse(d.report_load("r0", 0, now_ms=0.0))
        self.assertEqual(d.unauthenticated_reports, 1)
        v = d.choose(now_ms=0.0, rng=random.Random(1))
        self.assertIsNone(v.replica)
        self.assertEqual(v.reason, "no_fresh_feedback")

    def test_no_reports_fail_closed(self):
        d = enabled()
        v = d.choose(now_ms=0.0, rng=random.Random(1))
        self.assertIsNone(v.replica)
        self.assertEqual(d.no_fresh_feedback, 1)
        self.assertEqual(d.choices, 0)

    def test_stale_reports_fail_closed(self):
        d = enabled(max_report_age_ms=500.0)
        report_all(d, [0, 0, 0, 0], now=0.0)
        v = d.choose(now_ms=501.0, rng=random.Random(1))
        self.assertIsNone(v.replica)
        self.assertEqual(v.reason, "no_fresh_feedback")

    def test_single_fresh_candidate_chosen(self):
        d = enabled()
        report_all(d, [5, 5, 5, 5], now=0.0)
        # refresh only r2; force sampling to include it by trying seeds
        d.report_load("r2", 9, now_ms=400.0, authenticated=True)
        for seed in range(50):
            dd = enabled()
            report_all(dd, [5, 5, 5, 5], now=0.0)
            dd.report_load("r2", 9, now_ms=400.0, authenticated=True)
            v = dd.choose(now_ms=600.0, rng=random.Random(seed))
            if "r2" in v.sampled:
                self.assertEqual(v.replica, "r2")
                self.assertEqual(v.reason, "single_fresh")
                return
        self.fail("r2 never sampled")


class TestChoice(unittest.TestCase):
    def test_picks_lower_queue_of_sampled_pair(self):
        for seed in range(30):
            d = enabled(tie_epsilon=0.0)
            report_all(d, [0, 10, 20, 30])
            v = d.choose(now_ms=0.0, rng=random.Random(seed))
            queues = dict(zip(REPLICAS, [0, 10, 20, 30]))
            self.assertEqual(v.replica,
                             min(v.sampled, key=lambda r: queues[r]))
            self.assertEqual(len(set(v.sampled)), 2)

    def test_local_inflight_penalises_score(self):
        d = enabled(tie_epsilon=0.0, local_inflight_weight=10.0)
        report_all(d, [0, 0, 0, 0])
        rng = random.Random(3)
        first = d.choose(now_ms=0.0, rng=rng)
        self.assertEqual(d.inflight(first.replica), 1)
        # same pair again would now avoid the loaded one
        for seed in range(50):
            dd = enabled(tie_epsilon=0.0, local_inflight_weight=10.0)
            report_all(dd, [0, 0, 0, 0])
            a = dd.choose(now_ms=0.0, rng=random.Random(seed))
            b = dd.choose(now_ms=0.0, rng=random.Random(seed + 1000))
            if set(b.sampled) == set(a.sampled):
                self.assertNotEqual(b.replica, a.replica)
                return
        self.fail("pair never repeated")

    def test_complete_decrements_and_underflow_refused(self):
        d = enabled()
        report_all(d, [0, 1, 2, 3])
        v = d.choose(now_ms=0.0, rng=random.Random(0))
        d.complete(v.replica)
        self.assertEqual(d.inflight(v.replica), 0)
        with self.assertRaises(ValueError):
            d.complete(v.replica)

    def test_ewma_smooths_reports(self):
        d = enabled(ewma_alpha=0.5, tie_epsilon=0.0)
        report_all(d, [0, 100, 100, 100])
        d.report_load("r0", 100, now_ms=10.0, authenticated=True)
        # r0 EWMA now 50, still below others at 100 when sampled
        for seed in range(50):
            dd = enabled(ewma_alpha=0.5, tie_epsilon=0.0)
            report_all(dd, [0, 100, 100, 100])
            dd.report_load("r0", 100, now_ms=10.0, authenticated=True)
            v = dd.choose(now_ms=10.0, rng=random.Random(seed))
            if "r0" in v.sampled:
                self.assertEqual(v.replica, "r0")
                self.assertIn(50.0, v.scores)
                return
        self.fail("r0 never sampled")

    def test_share_accounting(self):
        d = enabled()
        report_all(d, [0, 0, 0, 0])
        rng = random.Random(5)
        for _ in range(40):
            d.choose(now_ms=0.0, rng=rng)
        self.assertAlmostEqual(sum(d.share(r) for r in REPLICAS), 1.0)


class TestValidation(unittest.TestCase):
    def test_bad_replicas_refused(self):
        for bad in ([], ["r0", "r0"], ["r0", ""], ["r0", 1]):
            with self.assertRaises(ValueError):
                P2CReplicaDispatcher(bad)

    def test_bad_config_refused(self):
        for kw in ({"max_report_age_ms": 0}, {"ewma_alpha": 0},
                   {"ewma_alpha": 1.5}, {"local_inflight_weight": -1},
                   {"tie_epsilon": -0.1}):
            with self.assertRaises(ValueError):
                enabled(**kw)

    def test_bad_inputs_and_clock_regression_refused(self):
        d = enabled()
        with self.assertRaises(ValueError):
            d.report_load("nope", 0, now_ms=0.0, authenticated=True)
        with self.assertRaises(ValueError):
            d.report_load("r0", -1, now_ms=0.0, authenticated=True)
        with self.assertRaises(ValueError):
            d.report_load("r0", float("nan"), now_ms=0.0,
                          authenticated=True)
        report_all(d, [0, 0, 0, 0], now=100.0)
        with self.assertRaises(ValueError):
            d.choose(now_ms=99.0, rng=random.Random(0))


class TestPairedModel(unittest.TestCase):
    def test_direction_and_negatives(self):
        r = run_paired_model(trials=20)
        het = r["heterogeneous"]
        self.assertLess(het["p2c"]["mean_ms"], het["legacy"]["mean_ms"])
        self.assertLess(het["p2c"]["p95_ms"], het["legacy"]["p95_ms"])
        # slowest replica shed share, fastest concentrates (negative)
        self.assertLess(het["p2c"]["shares"][3], 0.25)
        self.assertGreater(het["p2c"]["shares"][0], 0.25)
        # liar attracts share and eats much of the gain (negative)
        liar = r["lying_slowest"]["p2c"]
        self.assertGreater(liar["shares"][3], het["p2c"]["shares"][3])
        self.assertGreater(liar["mean_ms"], het["p2c"]["mean_ms"])
        # stale reports worse than fresh (negative)
        self.assertGreater(r["stale_reports"]["p2c"]["mean_ms"],
                           het["p2c"]["mean_ms"])
        # overload: dispatch cannot create capacity (negative)
        over = r["all_overloaded"]
        self.assertGreater(over["p2c"]["mean_ms"],
                           0.9 * over["legacy"]["mean_ms"])
        for scen in r.values():
            self.assertEqual(scen["p2c"]["shed_no_fresh"], 0)

    def test_deterministic(self):
        self.assertEqual(run_paired_model(trials=3),
                         run_paired_model(trials=3))


if __name__ == "__main__":
    unittest.main()
