"""Standalone unittest suite for nonce_counter_lease (no pytest)."""

import unittest

from nonce_counter_lease import NonceCounterLeaseGuard


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return NonceCounterLeaseGuard(enabled=True, **kw)


def leased(guard, high_water=0):
    assert guard.recover(high_water)
    pending = guard.reserve_block()
    assert pending is not None
    assert guard.confirm_persisted(pending, authenticated=True)
    return pending


class LegacyOffTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        g = NonceCounterLeaseGuard()  # default off
        self.assertIsNone(g.allocate())
        self.assertFalse(g.recover(12345))
        self.assertIsNone(g.reserve_block())
        self.assertFalse(g.confirm_persisted(999, authenticated=True))
        self.assertIsNone(g.allocate())
        self.assertFalse(g.rekey_required)
        self.assertEqual(sum(g.counters().values()), 0)

    def test_off_ignores_malformed_config_and_inputs(self):
        g = NonceCounterLeaseGuard(enabled=False, block_size="junk",
                                   max_counter=-5)
        self.assertIsNone(g.allocate())
        self.assertFalse(g.recover("junk"))


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            NonceCounterLeaseGuard(enabled=True)
        with self.assertRaises(ValueError):
            NonceCounterLeaseGuard(enabled=True, authenticated_control=1)

    def test_bad_config_rejected(self):
        for kw in ({"block_size": 0}, {"block_size": True},
                   {"block_size": 1.5}, {"max_counter": -1},
                   {"max_counter": 1 << 64},
                   {"expected_minimum": -1},
                   {"expected_minimum": 10, "max_counter": 5}):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_no_allocation_before_recovery(self):
        g = enabled()
        self.assertIsNone(g.allocate())
        self.assertIsNone(g.reserve_block())
        self.assertEqual(g.counters()["unrecovered_refusals"], 1)

    def test_recover_once_and_validated(self):
        g = enabled()
        with self.assertRaises(ValueError):
            g.recover(-1)
        with self.assertRaises(ValueError):
            g.recover(True)
        self.assertTrue(g.recover(0))
        with self.assertRaises(ValueError):
            g.recover(0)


class LeaseTest(unittest.TestCase):
    def test_unconfirmed_block_allocates_nothing(self):
        g = enabled(block_size=4)
        self.assertTrue(g.recover(0))
        self.assertIsNone(g.allocate())  # no block yet
        pending = g.reserve_block()
        self.assertEqual(pending, 4)
        self.assertIsNone(g.allocate())  # reserved != persisted
        self.assertFalse(g.confirm_persisted(4))  # unauthenticated
        self.assertIsNone(g.allocate())
        self.assertTrue(g.confirm_persisted(4, authenticated=True))
        self.assertEqual([g.allocate() for _ in range(4)], [0, 1, 2, 3])
        self.assertIsNone(g.allocate())  # boundary: reserve again
        self.assertEqual(g.counters()["boundary_refusals"], 4)

    def test_reserve_idempotent_and_confirm_exact(self):
        g = enabled(block_size=8)
        g.recover(100)
        self.assertEqual(g.reserve_block(), 108)
        self.assertEqual(g.reserve_block(), 108)
        self.assertFalse(g.confirm_persisted(107, authenticated=True))
        self.assertFalse(g.confirm_persisted(109, authenticated=True))
        self.assertTrue(g.confirm_persisted(108, authenticated=True))
        self.assertFalse(g.confirm_persisted(108, authenticated=True))
        self.assertEqual(g.allocate(), 100)

    def test_crash_skips_tail_never_reuses(self):
        g = enabled(block_size=1024)
        hw = leased(g, 0)
        used = [g.allocate() for _ in range(10)]
        # Crash: instance discarded; durable store holds confirmed hw.
        g2 = enabled(block_size=1024)
        hw2 = leased(g2, hw)
        first = g2.allocate()
        self.assertEqual(first, 1024)
        self.assertTrue(set(used).isdisjoint({first}))
        self.assertEqual(hw2, 2048)

    def test_crash_between_reserve_and_confirm_reuses_nothing(self):
        g = enabled(block_size=16)
        hw = leased(g, 0)
        [g.allocate() for _ in range(16)]
        self.assertEqual(g.reserve_block(), 32)  # never confirmed/persisted
        g2 = enabled(block_size=16)
        leased(g2, hw)  # store still holds 16
        self.assertEqual(g2.allocate(), 16)

    def test_rollback_below_anchor_latches_rekey(self):
        g = enabled(expected_minimum=5000)
        self.assertFalse(g.recover(4999))
        self.assertTrue(g.rekey_required)
        self.assertIsNone(g.reserve_block())
        self.assertIsNone(g.allocate())
        self.assertEqual(g.counters()["rollback_refusals"], 1)

    def test_recovery_at_anchor_ok(self):
        g = enabled(expected_minimum=5000, block_size=4)
        leased(g, 5000)
        self.assertEqual(g.allocate(), 5000)

    def test_exhaustion_never_wraps(self):
        g = enabled(block_size=4, max_counter=5)
        self.assertTrue(g.recover(4))
        pending = g.reserve_block()
        self.assertEqual(pending, 6)  # clamped to max_counter + 1
        self.assertTrue(g.confirm_persisted(pending, authenticated=True))
        self.assertEqual([g.allocate(), g.allocate()], [4, 5])
        self.assertIsNone(g.allocate())
        self.assertTrue(g.rekey_required)
        self.assertIsNone(g.reserve_block())

    def test_recovery_beyond_space_latches_rekey(self):
        g = enabled(max_counter=5)
        self.assertFalse(g.recover(6))
        self.assertTrue(g.rekey_required)
        self.assertIsNone(g.allocate())

    def test_monotonic_across_blocks(self):
        g = enabled(block_size=3)
        leased(g, 0)
        values = []
        for _ in range(10):
            v = g.allocate()
            if v is None:
                pending = g.reserve_block()
                self.assertTrue(g.confirm_persisted(pending,
                                                     authenticated=True))
                v = g.allocate()
            values.append(v)
        self.assertEqual(values, list(range(10)))
        self.assertEqual(g.counters()["allocated"], 10)


if __name__ == "__main__":
    unittest.main()
