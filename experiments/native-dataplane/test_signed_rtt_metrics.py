#!/usr/bin/env python3
"""Tests for signed_rtt_metrics (paired model, not WAN)."""
import unittest

from signed_rtt_metrics import EPOCH, Verifier, forgery_battery, gate, run, sign


class SignedRttMetricsTest(unittest.TestCase):
    def test_gate_and_determinism(self):
        res = run(trials=200)
        self.assertTrue(gate(res), res)
        self.assertEqual(run(trials=200), res)

    def test_forgery_battery_all_rejected(self):
        rejected = forgery_battery()  # asserts internally per class
        self.assertGreaterEqual(sum(rejected.values()), 8)

    def test_quorum_median_and_fail_closed(self):
        v = Verifier()
        self.assertIsNone(v.relay_rtt([sign("m0", "x", 1.0, EPOCH)], "x"))
        self.assertEqual(
            v.relay_rtt([sign("m0", "x", 1.0, EPOCH),
                         sign("m1", "x", 12.0, EPOCH),
                         sign("m2", "x", 11.0, EPOCH)], "x"), 11.0)

    def test_replay_state_survives_export(self):
        # Caller persists state; a restored verifier still rejects replay.
        v = Verifier()
        self.assertEqual(v.accept(sign("m0", "x", 10.0, EPOCH + 1),
                                  now_epoch=EPOCH + 1), 10.0)
        restored = Verifier(state=dict(v.state))
        self.assertIsNone(restored.accept(sign("m0", "x", 1.0, EPOCH),
                                          now_epoch=EPOCH + 1))


if __name__ == "__main__":
    unittest.main()
