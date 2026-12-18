import unittest

from shared_credit_partition import (
    KIB, MIB, PartitionConfig, SharedCreditPartition, run_paired_model)


def enabled(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return SharedCreditPartition(PartitionConfig(**kw))


def register_n(part, n, auth=True):
    for sid in range(n):
        part.register(sid, authenticated=auth)


class LegacyOffTest(unittest.TestCase):
    def test_off_is_exact_legacy_fixed_window(self):
        part = SharedCreditPartition(PartitionConfig(
            total_budget_bytes=1 * MIB))
        register_n(part, 16, auth=False)
        for sid in range(16):
            part.update_demand(sid, 8 * MIB, observed_consumed_bytes=0)
        allocs = part.allocate()
        for a in allocs.values():
            self.assertEqual(a.target_bytes, 64 * KIB)
            self.assertEqual(a.grantable_bytes, 64 * KIB)
        # Legacy total (1 MiB) may exceed a smaller budget: labelled.
        part.issue_grants()
        self.assertEqual(part.total_outstanding(), 16 * 64 * KIB)

    def test_off_needs_no_auth_and_ignores_evidence(self):
        part = SharedCreditPartition()
        part.register(0)
        part.update_demand(0, 0, observed_consumed_bytes=0)
        self.assertEqual(part.allocate()[0].target_bytes, 64 * KIB)


class FailClosedTest(unittest.TestCase):
    def test_enabling_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            PartitionConfig(enabled=True, authenticated_control=False)

    def test_unauthenticated_signals_refused_and_counted(self):
        part = enabled()
        with self.assertRaises(ValueError):
            part.register(0, authenticated=False)
        part.register(0, authenticated=True)
        with self.assertRaises(ValueError):
            part.update_demand(0, 1 * MIB, authenticated=False)
        with self.assertRaises(ValueError):
            part.unregister(0, authenticated=False)
        self.assertEqual(part.rejected_unauthenticated, 3)
        # State intact: demand never landed.
        self.assertEqual(part.allocate()[0].effective_demand_bytes, 0)

    def test_invalid_config_and_inputs(self):
        for kw in ({"total_budget_bytes": 0}, {"floor_bytes": -1},
                   {"floor_bytes": 9 * MIB, "max_stream_bytes": 8 * MIB},
                   {"max_streams": True}, {"evidence_multiplier": 0}):
            with self.assertRaises(ValueError):
                PartitionConfig(**kw)
        part = enabled(max_streams=2)
        register_n(part, 2)
        with self.assertRaises(ValueError):
            part.register(2, authenticated=True)
        with self.assertRaises(ValueError):
            part.register(0, authenticated=True)  # duplicate
        with self.assertRaises(ValueError):
            part.update_demand(0, -1, authenticated=True)
        with self.assertRaises(ValueError):
            part.update_demand(99, 1, authenticated=True)
        with self.assertRaises(ValueError):
            part.note_consumed(0, 1)  # exceeds outstanding

    def test_unregister_with_outstanding_refused(self):
        part = enabled()
        register_n(part, 1)
        part.update_demand(0, 64 * KIB, authenticated=True)
        part.issue_grants()
        with self.assertRaises(ValueError):
            part.unregister(0, authenticated=True)
        part.note_consumed(0, part.outstanding(0))
        part.unregister(0, authenticated=True)
        self.assertEqual(part.allocate(), {})


class AllocationTest(unittest.TestCase):
    def test_borrows_idle_shares_above_static_cap(self):
        part = enabled(total_budget_bytes=16 * MIB)
        register_n(part, 16)
        part.update_demand(0, 8 * MIB,
                           observed_consumed_bytes=2 * MIB,
                           authenticated=True)
        for sid in range(1, 16):
            part.update_demand(sid, 64 * KIB, authenticated=True)
        a = part.allocate()
        # Static share would be 1 MiB; borrowing reaches demand cap
        # floor + 4*2MiB evidence = 8MiB+floor, capped at max_stream.
        self.assertGreater(a[0].target_bytes, 7 * MIB)
        self.assertLessEqual(sum(x.target_bytes for x in a.values()),
                             16 * MIB)
        for sid in range(1, 16):
            self.assertEqual(a[sid].target_bytes, 64 * KIB)  # floor kept

    def test_floor_guaranteed_under_contention(self):
        part = enabled(total_budget_bytes=1 * MIB)
        register_n(part, 8)
        for sid in range(8):
            part.update_demand(sid, 8 * MIB,
                               observed_consumed_bytes=8 * MIB,
                               authenticated=True)
        a = part.allocate()
        for x in a.values():
            self.assertGreaterEqual(x.target_bytes, 64 * KIB)
        self.assertLessEqual(sum(x.target_bytes for x in a.values()),
                             1 * MIB)

    def test_floor_shrinks_and_is_flagged_when_budget_tight(self):
        part = enabled(total_budget_bytes=256 * KIB)
        register_n(part, 8)  # 8 * 64KiB floors > 256KiB budget
        for sid in range(8):
            part.update_demand(sid, 64 * KIB, authenticated=True)
        a = part.allocate()
        for x in a.values():
            self.assertTrue(x.floor_shrunk)
            self.assertEqual(x.floor_bytes, 32 * KIB)
            self.assertEqual(x.target_bytes, 32 * KIB)

    def test_evidence_cap_limits_demand_inflation(self):
        part = enabled(total_budget_bytes=8 * MIB)
        register_n(part, 2)
        # Inflater: huge demand, tiny receiver-observed consumption.
        part.update_demand(0, 8 * MIB, observed_consumed_bytes=64 * KIB,
                           authenticated=True)
        part.update_demand(1, 8 * MIB, observed_consumed_bytes=2 * MIB,
                           authenticated=True)
        a = part.allocate()
        self.assertEqual(a[0].effective_demand_bytes,
                         64 * KIB + 4 * 64 * KIB)
        self.assertGreater(a[1].target_bytes, a[0].target_bytes)

    def test_demand_above_max_stream_clipped_and_counted(self):
        part = enabled()
        register_n(part, 1)
        part.update_demand(0, 100 * MIB,
                           observed_consumed_bytes=100 * MIB,
                           authenticated=True)
        self.assertEqual(part.demand_clipped, 1)
        self.assertLessEqual(part.allocate()[0].target_bytes, 8 * MIB)

    def test_never_revokes_and_hard_budget_headroom(self):
        part = enabled(total_budget_bytes=4 * MIB)
        register_n(part, 16)
        part.update_demand(0, 8 * MIB,
                           observed_consumed_bytes=2 * MIB,
                           authenticated=True)
        for sid in range(1, 16):
            part.update_demand(sid, 0, authenticated=True)
        part.issue_grants()
        borrowed = part.outstanding(0)
        self.assertGreater(borrowed, 3 * MIB)
        # Everyone wakes: bulk target collapses, credit not revoked.
        for sid in range(16):
            part.update_demand(sid, 1 * MIB,
                               observed_consumed_bytes=512 * KIB,
                               authenticated=True)
        a = part.allocate()
        self.assertEqual(part.outstanding(0), borrowed)
        self.assertGreater(a[0].over_allocation_bytes, 0)
        self.assertEqual(a[0].grantable_bytes, 0)
        grants = part.issue_grants()
        self.assertLessEqual(part.total_outstanding(), 4 * MIB)
        # Borrowed credit filled the budget: floor *allocation* is
        # guaranteed but floor *grants* wait for drain (no revocation).
        self.assertTrue(all(a[sid].target_bytes >= 64 * KIB
                            for sid in range(1, 16)))
        self.assertTrue(all(grants[sid] == 0 for sid in range(1, 16)))
        # As borrowed credit drains, freed headroom goes to floor
        # deficits of waking streams first.
        part.note_consumed(0, 1 * MIB)
        grants = part.issue_grants()
        self.assertTrue(all(grants[sid] > 0 for sid in range(1, 16)))
        self.assertEqual(grants[0], 0)
        self.assertLessEqual(part.total_outstanding(), 4 * MIB)

    def test_allocate_is_pure_preview(self):
        part = enabled()
        register_n(part, 4)
        for sid in range(4):
            part.update_demand(sid, 1 * MIB,
                               observed_consumed_bytes=256 * KIB,
                               authenticated=True)
        first = part.allocate()
        second = part.allocate()
        self.assertEqual(first, second)
        self.assertEqual(part.total_outstanding(), 0)
        self.assertEqual(part.grants_issued_bytes, 0)

    def test_equal_demand_equal_targets(self):
        part = enabled(total_budget_bytes=8 * MIB)
        register_n(part, 8)
        for sid in range(8):
            part.update_demand(sid, 1 * MIB,
                               observed_consumed_bytes=512 * KIB,
                               authenticated=True)
        targets = {a.target_bytes for a in part.allocate().values()}
        self.assertEqual(len(targets), 1)


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model(trials=40)

    def test_skew_dynamic_beats_static_below_oracle(self):
        s = self.r["skew_16streams_1bulk_40epochs"]
        self.assertGreater(s["dynamic"]["bulk"],
                           1.5 * s["static"]["bulk"])
        self.assertLess(s["dynamic"]["bulk"], s["oracle"]["bulk"])

    def test_wake_reclaim_negative(self):
        w = self.r["wake_reclaim_budget4MiB"]
        self.assertLess(w["dynamic"]["waking_first5"],
                        w["static"]["waking_first5"])
        self.assertLessEqual(w["dynamic"]["max_outstanding"], 4 * MIB)

    def test_evidence_cap_protects_legit_streams(self):
        i = self.r["demand_inflation"]
        self.assertGreater(i["dynamic"]["legit"],
                           1.3 * i["dynamic_no_evidence"]["legit"])
        self.assertLess(i["dynamic"]["legit"], i["static"]["legit"])

    def test_fast_churn_negative_and_slow_churn_gain(self):
        fast = self.r["churn_rotate1epoch"]
        slow = self.r["churn_rotate8epochs"]
        self.assertLess(fast["dynamic"]["total"],
                        0.25 * fast["static"]["total"])
        self.assertGreater(slow["dynamic"]["total"],
                           slow["static"]["total"])

    def test_equal_demand_no_gain_ramp_cost(self):
        e = self.r["equal_demand"]
        self.assertLess(e["dynamic"]["total"], e["static"]["total"])
        self.assertGreater(e["dynamic"]["total"],
                           0.9 * e["static"]["total"])

    def test_determinism(self):
        self.assertEqual(run_paired_model(trials=5),
                         run_paired_model(trials=5))


if __name__ == "__main__":
    unittest.main()
