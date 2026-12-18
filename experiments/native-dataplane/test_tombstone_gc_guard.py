"""Standalone unittest for tombstone_gc_guard (no pytest needed)."""

import math
import unittest

from tombstone_gc_guard import TombstoneGcGuard

AUTH = {"authenticated": True}


def enabled(**overrides):
    kwargs = dict(
        enabled=True,
        authenticated_control=True,
        replica_ids=["r1", "r2", "r3", "r4"],
        legacy_ttl_s=86400.0,
        grace_s=3600.0,
    )
    kwargs.update(overrides)
    return TombstoneGcGuard(**kwargs)


def ack_all(guard, epoch, replicas=("r1", "r2", "r3", "r4")):
    for replica in replicas:
        assert guard.ack(replica, epoch, **AUTH)


class LegacyExactTest(unittest.TestCase):
    def test_off_purges_by_ttl_only(self):
        guard = TombstoneGcGuard()  # default off
        self.assertFalse(guard.purge_decision("t1", 0.0, 86399.0))
        self.assertTrue(guard.purge_decision("t1", 0.0, 86400.0))
        self.assertTrue(guard.purge_decision("t1", 0.0, 10**9))

    def test_off_ignores_acks_membership_and_config(self):
        guard = TombstoneGcGuard(
            enabled=False, replica_ids=None, grace_s=-5, max_tombstones=0
        )
        self.assertTrue(guard.register("t1", 7, 0.0))  # unauthenticated ok
        self.assertTrue(guard.ack("anyone", 0))
        self.assertTrue(guard.remove_replica("anyone"))
        self.assertTrue(guard.admit_replica("anyone", 0))  # snapshot unchecked
        self.assertEqual(guard.collect(10**9), ())
        self.assertEqual(guard.retained_count, 0)
        # TTL decides even though no replica ever acked the deletion.
        self.assertTrue(guard.purge_decision("t1", 0.0, 86400.0))


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            TombstoneGcGuard(enabled=True, replica_ids=["r1"])
        with self.assertRaises(ValueError):
            TombstoneGcGuard(
                enabled=True, authenticated_control=1, replica_ids=["r1"]
            )

    def test_enabling_requires_valid_config(self):
        for bad in (
            dict(replica_ids=[]),
            dict(replica_ids="r1"),
            dict(replica_ids=["r1", "r1"]),
            dict(replica_ids=[""]),
            dict(replica_ids=[42]),
            dict(legacy_ttl_s=0),
            dict(legacy_ttl_s=math.inf),
            dict(grace_s=-1),
            dict(grace_s=True),
            dict(max_tombstones=0),
            dict(max_tombstones=1.5),
            dict(replica_ids=["a", "b"], max_replicas=1),
        ):
            with self.assertRaises(ValueError, msg=str(bad)):
                enabled(**bad)

    def test_unauthenticated_calls_counted_and_ignored(self):
        guard = enabled()
        self.assertFalse(guard.register("t1", 5, 0.0))
        self.assertTrue(guard.register("t1", 5, 0.0, **AUTH))
        # Spoofed acks from every replica must not unlock purge.
        for replica in ("r1", "r2", "r3", "r4"):
            self.assertFalse(guard.ack(replica, 99))
        self.assertFalse(guard.remove_replica("r4"))
        self.assertFalse(guard.admit_replica("r9", 99))
        self.assertFalse(guard.purge_decision("t1", 0.0, 10**9))
        self.assertEqual(guard.stats()["unauthenticated_ignored"], 7)
        self.assertEqual(guard.stats()["replicas"], 4)

    def test_unknown_tombstone_denied_never_ttl(self):
        guard = enabled()
        ack_all(guard, 100)
        self.assertFalse(guard.purge_decision("nope", 0.0, 10**9))
        self.assertEqual(guard.stats()["unknown_decisions_denied"], 1)

    def test_malformed_authenticated_raises_state_intact(self):
        guard = enabled()
        guard.register("t1", 5, 100.0, **AUTH)
        for call in (
            lambda: guard.register("", 6, 0.0, **AUTH),
            lambda: guard.register("t2", True, 0.0, **AUTH),
            lambda: guard.register("t2", -1, 0.0, **AUTH),
            lambda: guard.register("t2", 6, math.nan, **AUTH),
            lambda: guard.register("t1", 6, 100.0, **AUTH),  # conflict
            lambda: guard.ack("ghost", 5, **AUTH),
            lambda: guard.ack("r1", 1.5, **AUTH),
            lambda: guard.purge_decision("t1", 999.0, 10**9),  # mismatch
            lambda: guard.collect(-1.0),
        ):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(guard.retained_count, 1)
        self.assertIsNone(guard.min_ack_epoch)


class PurgeRuleTest(unittest.TestCase):
    def test_purge_needs_all_acks_and_grace(self):
        guard = enabled()
        guard.register("t1", 5, 0.0, **AUTH)
        ack_all(guard, 5, replicas=("r1", "r2", "r3"))
        self.assertFalse(guard.purge_decision("t1", 0.0, 10**9))  # r4 silent
        guard.ack("r4", 4, **AUTH)
        self.assertFalse(guard.purge_decision("t1", 0.0, 10**9))  # r4 behind
        guard.ack("r4", 5, **AUTH)
        self.assertFalse(guard.purge_decision("t1", 0.0, 3599.0))  # grace
        self.assertTrue(guard.purge_decision("t1", 0.0, 3600.0))

    def test_ack_never_regresses(self):
        guard = enabled()
        guard.register("t1", 5, 0.0, **AUTH)
        ack_all(guard, 5)
        self.assertFalse(guard.ack("r1", 3, **AUTH))
        self.assertEqual(guard.stats()["ack_regressions_ignored"], 1)
        self.assertTrue(guard.purge_decision("t1", 0.0, 3600.0))

    def test_collect_advances_watermark_and_is_sorted(self):
        guard = enabled()
        guard.register("tb", 6, 0.0, **AUTH)
        guard.register("ta", 5, 0.0, **AUTH)
        guard.register("tc", 9, 0.0, **AUTH)
        ack_all(guard, 6)
        self.assertEqual(guard.collect(3600.0), ("ta", "tb"))
        self.assertEqual(guard.purge_watermark, 6)
        self.assertEqual(guard.retained_count, 1)
        self.assertEqual(guard.collect(3600.0), ())  # tc still blocked
        self.assertEqual(guard.stats()["purged_total"], 2)

    def test_late_registration_at_or_below_watermark_refused(self):
        guard = enabled()
        guard.register("t1", 5, 0.0, **AUTH)
        ack_all(guard, 5)
        guard.collect(3600.0)
        self.assertFalse(guard.register("t-old", 5, 0.0, **AUTH))
        self.assertTrue(guard.register("t-new", 6, 0.0, **AUTH))
        self.assertEqual(guard.stats()["late_refused"], 1)

    def test_capacity_refuses_never_evicts(self):
        guard = enabled(max_tombstones=2)
        self.assertTrue(guard.register("t1", 1, 0.0, **AUTH))
        self.assertTrue(guard.register("t2", 2, 0.0, **AUTH))
        self.assertFalse(guard.register("t3", 3, 0.0, **AUTH))
        self.assertEqual(guard.retained_count, 2)  # t1/t2 not evicted
        self.assertEqual(guard.stats()["overflow_refused"], 1)
        ack_all(guard, 2)
        guard.collect(3600.0)
        self.assertTrue(guard.register("t3", 3, 0.0, **AUTH))

    def test_idempotent_reregister(self):
        guard = enabled()
        self.assertTrue(guard.register("t1", 5, 10.0, **AUTH))
        self.assertTrue(guard.register("t1", 5, 10.0, **AUTH))
        self.assertEqual(guard.retained_count, 1)


class MembershipTest(unittest.TestCase):
    def test_remove_dead_replica_unblocks_purge(self):
        guard = enabled()
        guard.register("t1", 5, 0.0, **AUTH)
        ack_all(guard, 5, replicas=("r1", "r2", "r3"))  # r4 dead, silent
        self.assertFalse(guard.purge_decision("t1", 0.0, 10**9))
        self.assertTrue(guard.remove_replica("r4", **AUTH))
        self.assertTrue(guard.purge_decision("t1", 0.0, 3600.0))

    def test_last_replica_never_removed(self):
        guard = enabled(replica_ids=["only"])
        self.assertFalse(guard.remove_replica("only", **AUTH))
        self.assertEqual(guard.stats()["last_replica_refused"], 1)
        self.assertEqual(guard.stats()["replicas"], 1)

    def test_rejoin_with_stale_snapshot_fenced(self):
        guard = enabled()
        guard.register("t1", 5, 0.0, **AUTH)
        ack_all(guard, 5, replicas=("r1", "r2", "r3"))
        guard.remove_replica("r4", **AUTH)
        guard.collect(3600.0)  # watermark = 5, tombstone gone
        # r4 returns holding a pre-deletion snapshot: refused.
        self.assertFalse(guard.admit_replica("r4", 4, **AUTH))
        self.assertEqual(guard.stats()["fenced_rejoins"], 1)
        # After full resync to the watermark it may rejoin.
        self.assertTrue(guard.admit_replica("r4", 5, **AUTH))

    def test_admitted_replica_blocks_newer_purge_until_caught_up(self):
        guard = enabled()
        ack_all(guard, 10)
        self.assertTrue(guard.admit_replica("r5", 7, **AUTH))
        guard.register("t1", 9, 0.0, **AUTH)
        self.assertFalse(guard.purge_decision("t1", 0.0, 3600.0))
        guard.ack("r5", 9, **AUTH)
        self.assertTrue(guard.purge_decision("t1", 0.0, 3600.0))

    def test_admit_existing_and_capacity(self):
        guard = enabled(max_replicas=4)
        self.assertTrue(guard.admit_replica("r1", 0, **AUTH))  # already in
        self.assertFalse(guard.admit_replica("r5", 0, **AUTH))  # at capacity
        self.assertEqual(guard.stats()["replicas"], 4)


if __name__ == "__main__":
    unittest.main()
