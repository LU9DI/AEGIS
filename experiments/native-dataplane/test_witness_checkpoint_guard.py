"""Tests for witness_checkpoint_guard (unittest, standalone)."""

import unittest

from witness_checkpoint_guard import WitnessCheckpointGuard

ROOT_A = "a" * 64
ROOT_B = "b" * 64
W = ("w1", "w2", "w3", "w4", "w5")
NOW = 1_700_000_000


def on(quorum=3, **kw):
    return WitnessCheckpointGuard(mode="on", authenticated_control=True,
                                  witnesses=W, quorum=quorum, **kw)


def decide(g, epoch=1, size=100, root=ROOT_A, issued=NOW, now=NOW,
           cosigners=("w1", "w2", "w3"), auth=True):
    return g.decide(epoch, size, root, issued, now,
                    cosigners if isinstance(cosigners, str) else list(cosigners),
                    authenticated_signatures=auth)


class TestLegacyOff(unittest.TestCase):
    def test_off_accepts_anything_no_state(self):
        g = WitnessCheckpointGuard()
        d = g.decide("junk", None, 123, "x", "y", None)
        self.assertTrue(d.accepted)
        self.assertEqual(d.reason, "legacy_off")
        self.assertEqual(g.counts(), {})
        self.assertIsNone(g.anchor())

    def test_off_ignores_bad_policy(self):
        g = WitnessCheckpointGuard(mode="off", witnesses=("dup", "dup"), quorum=99)
        self.assertTrue(decide(g, cosigners=()).accepted)


class TestConstruction(unittest.TestCase):
    def test_on_requires_authenticated_control(self):
        with self.assertRaises(PermissionError):
            WitnessCheckpointGuard(mode="on", witnesses=W, quorum=3)

    def test_bad_mode_and_quorum(self):
        with self.assertRaises(ValueError):
            WitnessCheckpointGuard(mode="maybe")
        with self.assertRaises(ValueError):
            on(quorum=0)
        with self.assertRaises(ValueError):
            on(quorum=6)

    def test_duplicate_or_empty_witnesses(self):
        with self.assertRaises(ValueError):
            WitnessCheckpointGuard(mode="on", authenticated_control=True,
                                   witnesses=("w1", "w1"), quorum=1)
        with self.assertRaises(ValueError):
            WitnessCheckpointGuard(mode="on", authenticated_control=True,
                                   witnesses=(), quorum=1)


class TestDecide(unittest.TestCase):
    def test_quorum_accepts_and_anchors(self):
        g = on()
        d = decide(g)
        self.assertEqual((d.accepted, d.reason), (True, "accepted"))
        self.assertEqual(g.anchor(), (1, 100, ROOT_A))

    def test_unauthenticated_refuses(self):
        g = on()
        d = decide(g, auth=False)
        self.assertEqual((d.accepted, d.reason),
                         (False, "unauthenticated_attestations"))
        self.assertIsNone(g.anchor())

    def test_duplicates_and_unlisted_never_count(self):
        g = on()
        d = decide(g, cosigners=("w1", "w1", "w1", "mallory", "mallory"))
        self.assertEqual(d.reason, "quorum_not_met")
        d = decide(g, cosigners=("w1", "w2", "mallory"))
        self.assertEqual(d.reason, "quorum_not_met")

    def test_stale_and_future_refuse(self):
        g = on(max_age_s=3600, max_future_skew_s=300)
        self.assertEqual(decide(g, issued=NOW - 3601).reason, "stale_checkpoint")
        self.assertEqual(decide(g, issued=NOW + 301).reason, "future_checkpoint")
        self.assertTrue(decide(g, issued=NOW - 3600).accepted)

    def test_same_checkpoint_reaccepts(self):
        g = on()
        decide(g)
        self.assertEqual(decide(g).reason, "accepted_same")

    def test_growth_accepts(self):
        g = on()
        decide(g)
        d = decide(g, epoch=2, size=150, root=ROOT_B)
        self.assertEqual(d.reason, "accepted")
        self.assertEqual(g.anchor(), (2, 150, ROOT_B))

    def test_same_size_different_root_latches_fork(self):
        g = on()
        decide(g)
        d = decide(g, epoch=2, size=100, root=ROOT_B)
        self.assertEqual((d.accepted, d.reason), (False, "fork_detected"))
        # Even a later honest-looking growth refuses while latched.
        d = decide(g, epoch=3, size=200, root=ROOT_B)
        self.assertEqual(d.reason, "fork_latched")
        self.assertEqual(g.anchor(), (1, 100, ROOT_A))

    def test_regression_latches_fork(self):
        g = on()
        decide(g, epoch=2, size=100)
        d = decide(g, epoch=3, size=99, root=ROOT_B)
        self.assertEqual(d.reason, "fork_detected")

    def test_fork_below_quorum_does_not_latch(self):
        # An unbacked conflicting claim is just refused; it must not let an
        # attacker DoS the stream by latching the alarm without a quorum.
        g = on()
        decide(g)
        d = decide(g, epoch=2, size=100, root=ROOT_B, cosigners=("w1",))
        self.assertEqual(d.reason, "quorum_not_met")
        self.assertTrue(decide(g, epoch=2, size=150, root=ROOT_B).accepted)

    def test_reset_fork_fail_closed(self):
        g = on()
        decide(g)
        decide(g, epoch=2, size=100, root=ROOT_B)
        with self.assertRaises(PermissionError):
            g.reset_fork()
        g.reset_fork(authenticated_control=True)
        self.assertIsNone(g.anchor())
        self.assertTrue(decide(g, epoch=2, size=100, root=ROOT_B).accepted)

    def test_malformed_raises_counts_intact(self):
        g = on()
        decide(g)
        before = g.counts()
        for bad in (dict(root=ROOT_A.upper()), dict(root="abc"),
                    dict(epoch=-1), dict(size=True), dict(cosigners="w1")):
            with self.assertRaises(ValueError):
                decide(g, **bad)
        self.assertEqual(g.counts(), before)
        self.assertEqual(g.anchor(), (1, 100, ROOT_A))

    def test_counts_accounting(self):
        g = on()
        decide(g)
        decide(g, auth=False)
        decide(g, cosigners=("w1",))
        self.assertEqual(g.counts(), {"accepted": 1,
                                      "unauthenticated_attestations": 1,
                                      "quorum_not_met": 1})


if __name__ == "__main__":
    unittest.main()
