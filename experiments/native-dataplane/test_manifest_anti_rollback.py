import hashlib
import unittest

from manifest_anti_rollback import (
    ManifestAntiRollbackGuard, ManifestRecord, run_paired_model,
)


def d(n):
    return hashlib.sha256(f"manifest-{n}".encode()).digest()


def rec(epoch, digest=None, prev="auto"):
    if prev == "auto":
        prev = None if epoch == 0 else d(epoch - 1)
    return ManifestRecord(epoch, digest or d(epoch), prev)


def guard(**kw):
    return ManifestAntiRollbackGuard(enabled=True,
                                     authenticated_control=True, **kw)


class TestLegacyOff(unittest.TestCase):
    def test_off_accepts_rollback_and_keeps_no_state(self):
        g = ManifestAntiRollbackGuard()  # default off
        for e in (5, 3, 5, 0, 9):
            dec = g.observe(rec(e))
            self.assertTrue(dec.accepted)
            self.assertEqual(dec.reason, "legacy_off")
        self.assertIsNone(g.highest_epoch)
        self.assertEqual(g.export_state(), b"")


class TestFailClosed(unittest.TestCase):
    def test_enable_without_authenticated_control_refused(self):
        with self.assertRaises(ValueError):
            ManifestAntiRollbackGuard(enabled=True)
        with self.assertRaises(ValueError):
            ManifestAntiRollbackGuard(enabled=True,
                                      authenticated_control=False)
        with self.assertRaises(ValueError):
            ManifestAntiRollbackGuard.from_state(b"", authenticated_control=False)


class TestGuard(unittest.TestCase):
    def test_tofu_flagged_then_advance_chain(self):
        g = guard()
        dec = g.observe(rec(0))
        self.assertTrue(dec.accepted and dec.tofu)
        dec = g.observe(rec(1))
        self.assertTrue(dec.accepted and not dec.tofu and not dec.gap)
        self.assertEqual(g.highest_epoch, 1)

    def test_rollback_rejected_without_state_mutation(self):
        g = guard()
        g.observe(rec(3))  # TOFU at 3
        dec = g.observe(rec(2))
        self.assertFalse(dec.accepted)
        self.assertEqual(dec.reason, "rollback")
        self.assertEqual(g.highest_epoch, 3)
        self.assertTrue(g.observe(rec(4)).accepted)  # still advances after

    def test_idempotent_refetch_accepted(self):
        g = guard()
        g.observe(rec(2))
        dec = g.observe(rec(2))
        self.assertTrue(dec.accepted)
        self.assertEqual(dec.reason, "idempotent_refetch")

    def test_same_epoch_fork_rejected(self):
        g = guard()
        g.observe(rec(2))
        other = hashlib.sha256(b"fork").digest()
        dec = g.observe(rec(2, digest=other))
        self.assertFalse(dec.accepted)
        self.assertEqual(dec.reason, "same_epoch_fork")
        self.assertEqual(g.highest_epoch, 2)

    def test_chain_break_rejected(self):
        g = guard()
        g.observe(rec(2))
        bad_prev = hashlib.sha256(b"wrong-prev").digest()
        dec = g.observe(rec(3, prev=bad_prev))
        self.assertFalse(dec.accepted)
        self.assertEqual(dec.reason, "chain_break")
        self.assertTrue(g.observe(rec(3)).accepted)

    def test_gap_rejected_by_default_accepted_flagged_when_allowed(self):
        g = guard()
        g.observe(rec(2))
        dec = g.observe(rec(5))
        self.assertFalse(dec.accepted)
        self.assertEqual(dec.reason, "epoch_gap")
        self.assertEqual(g.highest_epoch, 2)  # stuck, fail-closed
        g2 = guard(allow_epoch_gap=True)
        g2.observe(rec(2))
        dec = g2.observe(rec(5))
        self.assertTrue(dec.accepted and dec.gap)
        # and rollback to 4 is now blocked
        self.assertFalse(g2.observe(rec(4)).accepted)


class TestStatePersistence(unittest.TestCase):
    def test_roundtrip_preserves_anchor(self):
        g = guard()
        g.observe(rec(0)); g.observe(rec(1)); g.observe(rec(2))
        g2 = ManifestAntiRollbackGuard.from_state(
            g.export_state(), authenticated_control=True)
        self.assertEqual(g2.highest_epoch, 2)
        self.assertFalse(g2.observe(rec(1)).accepted)
        self.assertTrue(g2.observe(rec(3)).accepted)

    def test_empty_state_is_tofu_again(self):
        g = ManifestAntiRollbackGuard.from_state(
            b"", authenticated_control=True)
        dec = g.observe(rec(7))
        self.assertTrue(dec.accepted and dec.tofu)

    def test_corrupt_state_rejected(self):
        for blob in (b"not json", b'{"epoch":1}',
                     b'{"epoch":1,"digest":"zz"}',
                     b'{"epoch":-1,"digest":"' + b"00" * 32 + b'"}',
                     b'{"epoch":1,"digest":"' + b"00" * 32 + b'","x":1}'):
            with self.assertRaises(ValueError):
                ManifestAntiRollbackGuard.from_state(
                    blob, authenticated_control=True)


class TestValidation(unittest.TestCase):
    def test_invalid_records(self):
        with self.assertRaises(ValueError):
            ManifestRecord(-1, d(0))
        with self.assertRaises(ValueError):
            ManifestRecord(True, d(0))
        with self.assertRaises(ValueError):
            ManifestRecord(1.5, d(0))
        with self.assertRaises(ValueError):
            ManifestRecord(0, b"short")
        with self.assertRaises(ValueError):
            ManifestRecord(0, d(0), d(9))       # genesis with prev
        with self.assertRaises(ValueError):
            ManifestRecord(3, d(3), None)       # non-genesis without prev
        with self.assertRaises(ValueError):
            guard().observe("not a record")


class TestModel(unittest.TestCase):
    def test_paired_model_directions_and_negatives(self):
        r = run_paired_model(trials=4000)
        b = r["breach_rate"]
        self.assertGreater(b["legacy"], 0.5)
        # honest: anti-rollback != freshness. A stale manifest that is still
        # ahead of a lagging anchor is accepted; strict-gap lag makes it worse.
        self.assertGreater(b["guard"], 0.0)
        self.assertLess(b["guard"], b["legacy"])
        self.assertGreater(b["guard_allow_gap"], 0.0)
        self.assertLess(b["guard_allow_gap"], b["guard"])
        # honest negatives: no persisted anchor == legacy; state loss hurts
        self.assertEqual(b["guard_fresh"], b["legacy"])
        self.assertGreater(b["guard_state_loss"], 0.0)
        self.assertLess(b["guard_state_loss"], b["legacy"])
        # availability cost of strict chain, removed by allow-gap
        s = r["stuck_legit_syncs_per_trial"]
        self.assertGreater(s["guard"], 0.0)
        self.assertEqual(s["guard_allow_gap"], 0.0)
        self.assertEqual(s["legacy"], 0.0)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=500),
                         run_paired_model(trials=500))


if __name__ == "__main__":
    unittest.main()
