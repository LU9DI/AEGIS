import unittest

from nullifier_double_signal_guard import (
    DEFAULT_PRIME, NullifierDoubleSignalGuard, make_share, recover_secret,
)

P = DEFAULT_PRIME
SECRET, SLOPE = 12345678901234567890, 98765432109876543210


def guard(**kw):
    return NullifierDoubleSignalGuard(
        enabled=True, authenticated_control=True, **kw)


def share(x, secret=SECRET, slope=SLOPE):
    return make_share(secret, slope, x, P)


class TestLegacy(unittest.TestCase):
    def test_off_admits_everything_no_state(self):
        g = NullifierDoubleSignalGuard()
        self.assertTrue(g.submit(None, None, None, None).admitted)
        self.assertTrue(g.submit("n", 0, 0, 0).admitted)  # x=0: legacy
        self.assertTrue(g.advance_epoch(None))
        self.assertEqual(g.snapshot(), {})


class TestConstruction(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            NullifierDoubleSignalGuard(enabled=True)
        with self.assertRaises(ValueError):
            NullifierDoubleSignalGuard(
                enabled=True, authenticated_control="yes")

    def test_invalid_config(self):
        for kw in ({"field_prime": 2**127}, {"field_prime": 97},
                   {"max_nullifiers": 0}, {"max_nullifiers": True},
                   {"current_epoch": -1}, {"current_epoch": 1.5}):
            with self.assertRaises(ValueError):
                guard(**kw)


class TestAlgebra(unittest.TestCase):
    def test_two_shares_recover_secret(self):
        y1, y2 = share(111), share(222)
        self.assertEqual(recover_secret(111, y1, 222, y2, P), SECRET)

    def test_helpers_reject_degenerate_inputs(self):
        for fn in (lambda: make_share(0, SLOPE, 1, P),
                   lambda: make_share(SECRET, 0, 1, P),
                   lambda: make_share(SECRET, SLOPE, 0, P),  # y would be s
                   lambda: recover_secret(5, 1, 5, 2, P),
                   lambda: recover_secret(5, 1, 6, P, P)):
            with self.assertRaises(ValueError):
                fn()


class TestAdmission(unittest.TestCase):
    def test_first_signal_admitted_second_distinct_slashes(self):
        g = guard()
        d1 = g.submit("n1", 0, 111, share(111), proof_verified=True)
        self.assertTrue(d1.admitted)
        d2 = g.submit("n1", 0, 222, share(222), proof_verified=True)
        self.assertFalse(d2.admitted)
        self.assertEqual(d2.reason, "double_signal")
        self.assertEqual(d2.recovered_secret, SECRET)
        d3 = g.submit("n1", 0, 333, share(333), proof_verified=True)
        self.assertEqual(d3.reason, "slashed")
        self.assertIsNone(d3.recovered_secret)  # revealed exactly once
        snap = g.snapshot()
        self.assertEqual(
            (snap["admitted"], snap["double_signals"],
             snap["slashed_refusals"]), (1, 1, 1))

    def test_exact_duplicate_refused_not_punished(self):
        g = guard()
        g.submit("n1", 0, 111, share(111), proof_verified=True)
        d = g.submit("n1", 0, 111, share(111), proof_verified=True)
        self.assertFalse(d.admitted)
        self.assertTrue(d.duplicate)
        self.assertIsNone(d.recovered_secret)
        # Still only one stored share: a distinct signal still slashes.
        d2 = g.submit("n1", 0, 222, share(222), proof_verified=True)
        self.assertEqual(d2.recovered_secret, SECRET)

    def test_same_x_different_y_conflict_no_recovery(self):
        g = guard()
        g.submit("n1", 0, 111, share(111), proof_verified=True)
        d = g.submit("n1", 0, 111, (share(111) + 1) % P,
                     proof_verified=True)
        self.assertEqual(d.reason, "share_conflict")
        self.assertIsNone(d.recovered_secret)
        self.assertEqual(g.snapshot()["slashed_nullifiers"], 0)

    def test_unverified_proof_refused_and_not_stored(self):
        g = guard()
        d = g.submit("n1", 0, 111, share(111))  # proof_verified missing
        self.assertEqual(d.reason, "unauthenticated")
        self.assertEqual(g.snapshot()["stored_nullifiers"], 0)
        # A planted unverified share cannot frame the honest member:
        # their real first signal is still admitted, not slashed.
        d2 = g.submit("n1", 0, 222, share(222), proof_verified=True)
        self.assertTrue(d2.admitted)

    def test_distinct_nullifiers_independent(self):
        g = guard()
        self.assertTrue(g.submit(
            "n1", 0, 111, share(111), proof_verified=True).admitted)
        self.assertTrue(g.submit(
            "n2", 0, 111, share(111, secret=42, slope=7),
            proof_verified=True).admitted)

    def test_wrong_epoch_refused(self):
        g = guard(current_epoch=3)
        d = g.submit("n1", 2, 111, share(111), proof_verified=True)
        self.assertEqual(d.reason, "wrong_epoch")
        self.assertEqual(g.snapshot()["stored_nullifiers"], 0)

    def test_malformed_raises_state_intact(self):
        g = guard()
        g.submit("n1", 0, 111, share(111), proof_verified=True)
        for args in (("", 0, 1, 1), ("x" * 129, 0, 1, 1),
                     ("n2", 0, 0, SECRET), ("n2", 0, P, 1),
                     ("n2", 0, 1, -1), ("n2", "0", 1, 1),
                     ("n2", 0, True, 1)):
            with self.assertRaises(ValueError):
                g.submit(*args, proof_verified=True)
        self.assertEqual(g.snapshot()["stored_nullifiers"], 1)


class TestStorageCap(unittest.TestCase):
    def test_full_refuses_new_but_never_evicts(self):
        g = guard(max_nullifiers=2)
        g.submit("n1", 0, 111, share(111), proof_verified=True)
        g.submit("n2", 0, 111, share(111, secret=42, slope=7),
                 proof_verified=True)
        d = g.submit("n3", 0, 111, share(111, secret=43, slope=8),
                     proof_verified=True)
        self.assertEqual(d.reason, "storage_full")
        # Known nullifiers still process when full: no eviction means
        # the double-signal check for n1 still fires.
        d2 = g.submit("n1", 0, 222, share(222), proof_verified=True)
        self.assertEqual(d2.recovered_secret, SECRET)


class TestEpochAdvance(unittest.TestCase):
    def test_authenticated_advance_purges_and_readmits(self):
        g = guard()
        g.submit("n1", 0, 111, share(111), proof_verified=True)
        g.submit("n1", 0, 222, share(222), proof_verified=True)  # slash
        self.assertTrue(g.advance_epoch(1, authenticated=True))
        snap = g.snapshot()
        self.assertEqual((snap["epoch"], snap["stored_nullifiers"],
                          snap["slashed_nullifiers"]), (1, 0, 0))
        # Guard forgets across epochs by design: cross-epoch slashing
        # is the caller's blocklist of the recovered secret.
        self.assertTrue(g.submit(
            "n1-next", 1, 111, share(111), proof_verified=True).admitted)

    def test_unauthenticated_advance_counted_ignored(self):
        g = guard()
        self.assertFalse(g.advance_epoch(1))
        self.assertFalse(g.advance_epoch(1, authenticated="yes"))
        self.assertEqual(g.snapshot()["epoch"], 0)
        self.assertEqual(g.snapshot()["unauthenticated_control"], 2)

    def test_non_monotonic_advance_raises(self):
        g = guard(current_epoch=2)
        for bad in (2, 1, "3", True):
            with self.assertRaises(ValueError):
                g.advance_epoch(bad, authenticated=True)


if __name__ == "__main__":
    unittest.main()
