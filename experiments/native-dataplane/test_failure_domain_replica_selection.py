"""Tests for the opt-in failure-domain replica selection gate."""

import unittest

from failure_domain_replica_selection import (
    Candidate,
    Decision,
    FailureDomainReplicaSelection,
    paired_model,
)


def cand(rid, domain, score, auth=True):
    return Candidate(rid, domain, score, label_authenticated=auth)


def clustered_pool():
    # 4 fastest all in domain-a, then one each in b/c/d/e.
    return [
        cand("a1", "domain-a", 20), cand("a2", "domain-a", 21),
        cand("a3", "domain-a", 22), cand("a4", "domain-a", 23),
        cand("b1", "domain-b", 45), cand("c1", "domain-c", 70),
        cand("d1", "domain-d", 95), cand("e1", "domain-e", 120),
    ]


def enabled(**kw):
    return FailureDomainReplicaSelection(
        enabled=True, authenticated_control=True, **kw
    )


class TestLegacyOff(unittest.TestCase):
    def test_off_is_exact_legacy_clustering(self):
        sel = FailureDomainReplicaSelection().select(clustered_pool(), 4, 3)
        self.assertEqual(sel.decision, Decision.LEGACY_SELECTED)
        self.assertEqual(sel.replica_ids, ("a1", "a2", "a3", "a4"))
        self.assertEqual(sel.distinct_domains, 1)
        self.assertEqual(sel.max_per_domain, 4)
        self.assertIsNone(sel.cap)

    def test_off_ignores_unauthenticated_labels(self):
        pool = [cand("x1", "", 1, auth=False), cand("x2", "", 2, auth=False)]
        sel = FailureDomainReplicaSelection().select(pool, 2, 2)
        self.assertEqual(sel.replica_ids, ("x1", "x2"))

    def test_off_partial_pool_returns_what_exists(self):
        sel = FailureDomainReplicaSelection().select(clustered_pool()[:2], 4, 3)
        self.assertEqual(sel.replica_ids, ("a1", "a2"))


class TestFailClosed(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            FailureDomainReplicaSelection(enabled=True)

    def test_enabled_with_no_cap_refused(self):
        with self.assertRaises(ValueError):
            enabled(require_privacy_cap=False,
                    require_availability_cap=False)

    def test_invalid_hard_cap_refused(self):
        with self.assertRaises(ValueError):
            enabled(hard_cap_per_domain=0)

    def test_unauthenticated_labels_excluded_and_counted(self):
        pool = clustered_pool()
        pool[4] = cand("b1", "domain-b", 45, auth=False)
        sel = enabled().select(pool, 4, 3)
        self.assertEqual(sel.decision, Decision.SELECTED)
        self.assertEqual(sel.replica_ids, ("a1", "c1", "d1", "e1"))
        self.assertEqual(sel.excluded_unauthenticated, 1)

    def test_insufficient_domains_rejects_no_partial(self):
        pool = clustered_pool()[:6]  # domains a,b,c only; cap=1, n=4
        sel = enabled().select(pool, 4, 3)
        self.assertEqual(sel.decision,
                         Decision.REJECTED_INSUFFICIENT_DOMAINS)
        self.assertEqual(sel.replica_ids, ())

    def test_k_equals_n_with_availability_cap_infeasible(self):
        sel = enabled().select(clustered_pool(), 4, 4)
        self.assertEqual(sel.decision, Decision.REJECTED_INFEASIBLE_CAP)
        self.assertEqual(sel.replica_ids, ())

    def test_k_equals_n_privacy_only_selects_with_cap_k_minus_1(self):
        gate = enabled(require_availability_cap=False)
        sel = gate.select(clustered_pool(), 4, 4)
        self.assertEqual(sel.decision, Decision.SELECTED)
        self.assertEqual(sel.cap, 3)
        self.assertEqual(sel.replica_ids, ("a1", "a2", "a3", "b1"))


class TestCapDerivation(unittest.TestCase):
    def test_cap_is_min_of_privacy_and_availability(self):
        # n=4,k=3: min(2,1)=1 -> four distinct domains.
        sel = enabled().select(clustered_pool(), 4, 3)
        self.assertEqual(sel.cap, 1)
        self.assertEqual(sel.replica_ids, ("a1", "b1", "c1", "d1"))
        self.assertEqual(sel.distinct_domains, 4)
        self.assertEqual(sel.max_per_domain, 1)

    def test_n5_k3_cap2_allows_two_per_domain(self):
        # n=5,k=3: min(2,2)=2.
        pool = clustered_pool() + [cand("b2", "domain-b", 46)]
        sel = enabled().select(pool, 5, 3)
        self.assertEqual(sel.cap, 2)
        self.assertEqual(sel.replica_ids, ("a1", "a2", "b1", "b2", "c1"))
        self.assertEqual(sel.max_per_domain, 2)

    def test_hard_cap_tighter_than_derived(self):
        gate = enabled(hard_cap_per_domain=1)
        pool = clustered_pool() + [cand("b2", "domain-b", 46)]
        sel = gate.select(pool, 5, 3)
        self.assertEqual(sel.cap, 1)
        self.assertEqual(sel.replica_ids, ("a1", "b1", "c1", "d1", "e1"))

    def test_privacy_cap_alone_bounds_single_domain_below_k(self):
        gate = enabled(require_availability_cap=False)
        sel = gate.select(clustered_pool(), 4, 3)
        self.assertEqual(sel.cap, 2)
        self.assertLess(sel.max_per_domain, 3)

    def test_tie_break_deterministic_by_replica_id(self):
        pool = [cand("z1", "domain-z", 50), cand("a1", "domain-a", 50),
                cand("m1", "domain-m", 50), cand("b1", "domain-b", 50)]
        sel = enabled().select(pool, 4, 3)
        self.assertEqual(sel.replica_ids, ("a1", "b1", "m1", "z1"))


class TestValidationAndCounters(unittest.TestCase):
    def test_invalid_inputs_raise_in_both_modes(self):
        for gate in (FailureDomainReplicaSelection(), enabled()):
            with self.assertRaises(ValueError):
                gate.select(clustered_pool(), 4, 5)  # k > n
            with self.assertRaises(ValueError):
                gate.select(clustered_pool(), 0, 0)
            with self.assertRaises(ValueError):
                gate.select([cand("a1", "d", 1), cand("a1", "e", 2)], 2, 1)
            with self.assertRaises(ValueError):
                gate.select([cand("a1", "d", float("nan"))], 1, 1)
            with self.assertRaises(ValueError):
                gate.select([cand("a1", "d", -1)], 1, 1)

    def test_counters_track_decisions(self):
        gate = enabled()
        gate.select(clustered_pool(), 4, 3)
        gate.select(clustered_pool()[:6], 4, 3)
        gate.select(clustered_pool(), 4, 4)
        stats = gate.stats()
        self.assertEqual(stats["selected"], 1)
        self.assertEqual(stats["rejected_insufficient_domains"], 1)
        self.assertEqual(stats["rejected_infeasible_cap"], 1)


class TestPairedModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = paired_model(trials=4_000)

    def test_gate_cuts_breach_and_quorum_loss(self):
        m = self.m
        self.assertLess(m["gate"]["breach_rate"],
                        m["legacy"]["breach_rate"] / 5)
        self.assertLess(m["gate"]["quorum_loss_rate"],
                        m["legacy"]["quorum_loss_rate"] / 3)
        self.assertEqual(m["gate"]["mean_distinct_domains"], 4.0)
        self.assertLess(m["legacy"]["mean_distinct_domains"], 1.5)

    def test_negative_latency_cost(self):
        m = self.m
        self.assertGreater(m["gate"]["mean_kth_latency_ms"],
                           m["legacy"]["mean_kth_latency_ms"] * 2)

    def test_negative_small_pool_rejection(self):
        self.assertEqual(self.m["small_pool_gate_rejection_rate"], 1.0)
        self.assertEqual(self.m["small_pool_legacy_served_rate"], 1.0)

    def test_negative_fake_labels_restore_breach(self):
        # Authenticated-but-fake diversity breaches at the single
        # operator rate, orders above the honest-diversity gate.
        self.assertGreater(self.m["fake_label_gate_breach_rate"], 0.03)
        self.assertGreater(self.m["fake_label_gate_breach_rate"],
                           self.m["gate"]["breach_rate"] * 10)

    def test_negative_global_correlation_floor(self):
        self.assertGreater(self.m["global_correlated_floor_rate"], 0.005)
        self.assertGreater(self.m["global_correlated_floor_rate"],
                           self.m["gate"]["breach_rate"])

    def test_determinism(self):
        self.assertEqual(paired_model(trials=500), paired_model(trials=500))


if __name__ == "__main__":
    unittest.main()
