"""Tests for nat_keepalive_adaptive (standalone unittest, no pytest)."""

import unittest

from nat_keepalive_adaptive import NatKeepaliveAdaptive


def enabled(**kw):
    return NatKeepaliveAdaptive(enabled=True, authenticated_feedback=True, **kw)


def succeed(guard, n=3):
    for _ in range(n):
        guard.observe(guard.interval_s(), "same_mapping", authenticated=True)


class LegacyOff(unittest.TestCase):
    def test_off_is_legacy_exact(self):
        g = NatKeepaliveAdaptive()
        self.assertEqual(g.interval_s(), 25.0)
        self.assertFalse(g.due(24.9))
        self.assertTrue(g.due(25.0))
        # Observations/resets are no-ops, inputs not validated.
        self.assertEqual(g.observe("junk", "bogus", authenticated="x"), 25.0)
        self.assertEqual(g.observe(-5, "mapping_changed"), 25.0)
        self.assertFalse(g.reset(authenticated=True))
        self.assertEqual(g.interval_s(), 25.0)
        self.assertEqual(g.stats(), {"enabled": False, "interval_s": 25.0})

    def test_off_custom_legacy_and_bad_config_ignored(self):
        g = NatKeepaliveAdaptive(legacy_interval_s=30.0, grow_factor=99)
        self.assertEqual(g.interval_s(), 30.0)
        self.assertTrue(g.due(30.0))


class FailClosed(unittest.TestCase):
    def test_enable_requires_authenticated_feedback(self):
        with self.assertRaises(ValueError):
            NatKeepaliveAdaptive(enabled=True)
        with self.assertRaises(ValueError):
            NatKeepaliveAdaptive(enabled=True, authenticated_feedback=1)

    def test_bad_config_rejected(self):
        for kw in (
            {"legacy_interval_s": True},
            {"legacy_interval_s": float("inf")},
            {"min_interval_s": 30.0},  # min > legacy
            {"max_interval_s": 20.0},  # max < legacy
            {"max_interval_s": 7200.0},
            {"grow_factor": 1.0},
            {"grow_factor": 2.5},
            {"shrink_factor": 1.0},
            {"shrink_factor": 0.0},
            {"successes_to_grow": 0},
            {"successes_to_grow": True},
            {"successes_to_grow": 2.5},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_unauthenticated_observation_never_grows(self):
        g = enabled()
        for _ in range(50):
            g.observe(25.0, "same_mapping", authenticated=False)
        self.assertEqual(g.interval_s(), 25.0)
        self.assertEqual(g.stats()["ignored_unauthenticated"], 50)
        self.assertEqual(g.stats()["proven_gap_s"], 0.0)

    def test_unauthenticated_loss_and_reset_ignored(self):
        g = enabled()
        succeed(g)
        self.assertEqual(g.interval_s(), 37.5)
        g.observe(37.5, "mapping_changed", authenticated=False)
        self.assertEqual(g.interval_s(), 37.5)
        self.assertFalse(g.reset(authenticated=False))
        self.assertEqual(g.interval_s(), 37.5)
        self.assertEqual(g.stats()["losses"], 0)

    def test_malformed_enabled_raises_state_intact(self):
        g = enabled()
        succeed(g, n=2)
        before = g.stats()
        for gap, outcome, auth in (
            (-1.0, "same_mapping", True),
            (float("nan"), "same_mapping", True),
            (True, "same_mapping", True),
            (25.0, "bogus", True),
            (25.0, "same_mapping", "yes"),
        ):
            with self.assertRaises(ValueError):
                g.observe(gap, outcome, authenticated=auth)
        with self.assertRaises(ValueError):
            g.due(-1.0)
        self.assertEqual(g.stats(), before)


class Learning(unittest.TestCase):
    def test_grows_after_k_successes_and_caps_at_max(self):
        g = enabled()
        succeed(g)
        self.assertEqual(g.interval_s(), 37.5)
        for _ in range(30):
            succeed(g)
        self.assertEqual(g.interval_s(), 240.0)
        self.assertGreaterEqual(g.stats()["proven_gap_s"], 160.0)

    def test_short_gaps_prove_nothing(self):
        g = enabled()
        for _ in range(20):
            g.observe(5.0, "same_mapping", authenticated=True)
        self.assertEqual(g.interval_s(), 25.0)
        self.assertEqual(g.stats()["consecutive_successes"], 0)
        self.assertEqual(g.stats()["proven_gap_s"], 5.0)

    def test_failure_shrinks_and_ceiling_blocks_reprobe_past_proven(self):
        g = enabled()
        succeed(g)  # proven 25, interval 37.5
        succeed(g)  # proven 37.5, interval 56.25
        g.observe(56.25, "mapping_changed", authenticated=True)
        self.assertEqual(g.stats()["ceiling_s"], 0.9 * 37.5)
        self.assertEqual(g.interval_s(), 28.125)
        for _ in range(20):
            succeed(g)
        self.assertLessEqual(g.interval_s(), 0.9 * 37.5 + 1e-9)
        self.assertEqual(g.stats()["losses"], 1)

    def test_failure_before_any_proof_learns_from_below(self):
        g = enabled()
        g.observe(25.0, "no_reply", authenticated=True)
        self.assertEqual(g.interval_s(), 12.5)
        self.assertEqual(g.stats()["ceiling_s"], 22.5)  # failed gap is evidence
        succeed(g)  # proven 12.5, grow to 18.75
        self.assertEqual(g.interval_s(), 18.75)

    def test_floor_at_min_interval(self):
        g = enabled()
        for _ in range(10):
            g.observe(g.interval_s(), "no_reply", authenticated=True)
        self.assertEqual(g.interval_s(), 10.0)
        self.assertEqual(g.stats()["losses"], 10)

    def test_success_streak_reset_by_loss(self):
        g = enabled()
        succeed(g, n=2)
        g.observe(25.0, "no_reply", authenticated=True)
        self.assertEqual(g.stats()["consecutive_successes"], 0)

    def test_authenticated_reset_forgets(self):
        g = enabled()
        succeed(g)
        g.observe(37.5, "mapping_changed", authenticated=True)
        self.assertTrue(g.reset(authenticated=True))
        self.assertEqual(g.interval_s(), 25.0)
        self.assertEqual(g.stats()["proven_gap_s"], 0.0)
        self.assertEqual(g.stats()["ceiling_s"], 240.0)

    def test_ceiling_below_floor_never_shrinks_via_growth(self):
        g = enabled()
        for _ in range(5):
            g.observe(g.interval_s(), "no_reply", authenticated=True)
        self.assertEqual(g.interval_s(), 10.0)
        self.assertLess(g.stats()["ceiling_s"], 10.0)
        for _ in range(20):
            succeed(g)
        self.assertEqual(g.interval_s(), 10.0)

    def test_no_reply_ambiguous_never_ratchets_ceiling(self):
        g = enabled()
        succeed(g); succeed(g)  # proven 37.5, interval 56.25
        g.observe(56.25, "no_reply", authenticated=True)
        self.assertEqual(g.stats()["ceiling_s"], 0.9 * 37.5)
        for _ in range(10):  # repeated ack loss at ceiling: no ratchet
            succeed(g)
            g.observe(g.interval_s(), "no_reply", authenticated=True)
        self.assertEqual(g.stats()["ceiling_s"], 0.9 * 37.5)

    def test_mapping_changed_ratchets_proven_down(self):
        g = enabled()
        succeed(g); succeed(g)  # proven 37.5, interval 56.25
        g.observe(30.0, "mapping_changed", authenticated=True)
        self.assertEqual(g.stats()["proven_gap_s"], 30.0)
        self.assertEqual(g.stats()["ceiling_s"], 27.0)

    def test_due_uses_current_interval(self):
        g = enabled()
        succeed(g)
        self.assertFalse(g.due(37.4))
        self.assertTrue(g.due(37.5))


if __name__ == "__main__":
    unittest.main()
