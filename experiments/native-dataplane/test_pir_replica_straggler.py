import unittest

from pir_replica_straggler import (
    ReplicaLatencyTracker,
    StragglerConfig,
    paired_model,
)

IDS = tuple(f"r{i}" for i in range(7))


def _tracker(**kw):
    return ReplicaLatencyTracker(StragglerConfig(enabled=True, **kw), IDS)


def _feed(tracker, latencies, rounds=20):
    for _ in range(rounds):
        for rid, lat in latencies.items():
            tracker.observe(rid, lat)


class ConfigValidation(unittest.TestCase):
    def test_invalid_configs_raise(self):
        bad = [
            StragglerConfig(k=0), StragglerConfig(k=8),
            StragglerConfig(k=3, margin=5), StragglerConfig(margin=-1),
            StragglerConfig(slow_factor=1.0), StragglerConfig(min_samples=0),
            StragglerConfig(ewma_alpha=0.0), StragglerConfig(ewma_alpha=1.5),
            StragglerConfig(deadline_seconds=0.0),
            StragglerConfig(deadline_seconds=float("inf")),
        ]
        for cfg in bad:
            with self.assertRaises(ValueError):
                ReplicaLatencyTracker(cfg, IDS)

    def test_duplicate_or_empty_ids_raise(self):
        with self.assertRaises(ValueError):
            ReplicaLatencyTracker(StragglerConfig(), ("a", "a"))
        with self.assertRaises(ValueError):
            ReplicaLatencyTracker(StragglerConfig(), ())

    def test_unknown_replica_and_bad_latency_raise(self):
        t = _tracker()
        with self.assertRaises(ValueError):
            t.observe("nope", 0.1)
        with self.assertRaises(ValueError):
            t.observe("r0", -0.1)
        with self.assertRaises(ValueError):
            t.observe("r0", float("nan"))


class Flagging(unittest.TestCase):
    def test_default_off_never_excludes(self):
        t = ReplicaLatencyTracker(StragglerConfig(), IDS)  # enabled=False
        _feed(t, {rid: (3.0 if rid == "r6" else 0.3) for rid in IDS})
        self.assertEqual(t.candidates(), IDS)

    def test_slow_replica_flagged_and_excluded(self):
        t = _tracker()
        _feed(t, {rid: (3.0 if rid == "r6" else 0.3) for rid in IDS})
        self.assertTrue(t.is_flagged("r6"))
        self.assertNotIn("r6", t.candidates())
        self.assertEqual(len(t.candidates()), 6)

    def test_no_flag_before_min_samples(self):
        t = _tracker(min_samples=8)
        _feed(t, {rid: (3.0 if rid == "r6" else 0.3) for rid in IDS}, rounds=4)
        self.assertFalse(t.is_flagged("r6"))

    def test_uniform_latency_flags_nobody(self):
        t = _tracker()
        _feed(t, {rid: 0.3 for rid in IDS})
        self.assertEqual(t.candidates(), IDS)

    def test_flag_clears_after_recovery_and_cooldown(self):
        t = _tracker(cooldown_observations=4)
        _feed(t, {rid: (3.0 if rid == "r6" else 0.3) for rid in IDS})
        self.assertTrue(t.is_flagged("r6"))
        _feed(t, {rid: 0.3 for rid in IDS}, rounds=40)  # r6 recovers
        self.assertFalse(t.is_flagged("r6"))
        self.assertIn("r6", t.candidates())

    def test_fast_byzantine_does_not_flag_honest_peers(self):
        # Reference poisoning: one 0.06s replica must not make 0.3s honest
        # replicas look "slow" (a min-based reference would flag them all).
        t = _tracker()
        _feed(t, {rid: (0.06 if rid == "r6" else 0.3) for rid in IDS})
        self.assertEqual(t.candidates(), IDS)

    def test_candidate_floor_is_fail_closed(self):
        # 5 of 7 slow: exclusion must stop at k+margin=4 candidates,
        # keeping the least-slow flagged replicas rather than shrinking.
        t = _tracker(k=3, margin=1)
        lat = {rid: 0.3 for rid in IDS}
        for i, rid in enumerate(IDS[2:]):
            lat[rid] = 2.0 + i  # r2..r6 all slow vs r0/r1
        _feed(t, lat)
        cands = t.candidates()
        self.assertEqual(len(cands), 4)
        self.assertIn("r0", cands)
        self.assertIn("r1", cands)
        self.assertIn("r2", cands)  # least-slow flagged kept


class PairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = paired_model(trials=2000, seed=20261218)
        cls.by_policy = {r["policy"]: r for r in cls.model["results"]}

    def test_first_k_cuts_tail_vs_wait_all(self):
        self.assertLess(self.by_policy["first_k"]["completion_p95_s"],
                        self.by_policy["wait_all"]["completion_p95_s"])

    def test_fast_byzantine_selection_bias_is_real(self):
        # Honest negative: speed selection over-selects the fast Byzantine
        # replica vs the uniform 1/7 share.  This must stay visible.
        uniform = self.model["scenario"]["uniform_byzantine_share"]
        self.assertGreater(self.by_policy["first_k"]["byzantine_used_share"], uniform)
        self.assertGreater(
            self.by_policy["first_k_exclude_slow"]["byzantine_used_share"], uniform)

    def test_exclusion_actually_engages(self):
        self.assertGreater(
            self.by_policy["first_k_exclude_slow"]["rounds_with_exclusion"], 0)

    def test_deterministic_for_same_seed(self):
        again = paired_model(trials=200, seed=20261218)
        twice = paired_model(trials=200, seed=20261218)
        self.assertEqual(again, twice)


if __name__ == "__main__":
    unittest.main()
