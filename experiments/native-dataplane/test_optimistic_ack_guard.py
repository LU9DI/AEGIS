#!/usr/bin/env python3
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from optimistic_ack_guard import (  # noqa: E402
    AckChainReceiver, OptimisticAckConfig, OptimisticAckGate,
    paired_model)

NONCES = [bytes([i + 1]) * 8 for i in range(64)]


def enabled(**kw):
    return OptimisticAckConfig(enabled=True, authenticated_ack=True, **kw)


def gate_with(n, cfg=None):
    g = OptimisticAckGate(cfg or enabled())
    for seq in range(n):
        g.register_sent(seq, NONCES[seq], now_ms=seq)
    return g


def receiver_with(seqs, cfg=None):
    r = AckChainReceiver(cfg or enabled())
    out = None
    for seq in seqs:
        out = r.receive(seq, NONCES[seq]) or out
    return r, out


class OptimisticAckGuardTest(unittest.TestCase):
    def test_default_off_is_legacy_exact_beyond_sent(self):
        g = OptimisticAckGate()  # off, unauthenticated: legacy
        g.register_sent(0, None, now_ms=0)
        d = g.on_ack(500, None, now_ms=1)  # ACK of unsent data
        self.assertTrue(d.accepted)
        self.assertEqual(d.reason, "legacy_off_exact")
        self.assertTrue(d.cwnd_growth_allowed)
        self.assertEqual(d.advanced_segments, 501)

    def test_enabling_without_authenticated_ack_refused(self):
        with self.assertRaises(ValueError):
            OptimisticAckGate(OptimisticAckConfig(enabled=True))

    def test_honest_chain_ack_accepted_and_grows(self):
        g = gate_with(10)
        _, (cum, echo) = receiver_with(range(10))
        d = g.on_ack(cum, echo, now_ms=100)
        self.assertTrue(d.accepted)
        self.assertEqual((d.advanced_segments, d.reason), (10, "verified"))
        self.assertTrue(d.cwnd_growth_allowed)
        self.assertEqual(g.acked_seq, 9)

    def test_optimistic_future_ack_rejected(self):
        g = gate_with(10)
        d = g.on_ack(10, b"\x00" * 16, now_ms=10)  # never sent
        self.assertFalse(d.accepted)
        self.assertEqual(d.reason, "beyond_sent")
        self.assertEqual(g.acked_seq, -1)

    def test_predicted_seq_without_nonce_rejected(self):
        # Receiver ACKs the full window instantly, guessing seqs but
        # unable to echo the chain over nonces it never received.
        g = gate_with(10)
        d = g.on_ack(9, b"\x00" * 16, now_ms=10)
        self.assertFalse(d.accepted)
        self.assertEqual(d.reason, "echo_mismatch")
        self.assertFalse(d.cwnd_growth_allowed)
        self.assertEqual(g.acked_seq, -1)

    def test_hole_skip_cannot_forge_chain(self):
        # Seq 3 lost; receiver has 0-2 and 4-9.  Its honest echo only
        # covers 2; claiming 9 with any echo it can compute fails.
        g = gate_with(10)
        r, (cum, echo) = receiver_with([0, 1, 2, 4, 5, 6, 7, 8, 9])
        self.assertEqual(cum, 2)
        self.assertFalse(g.on_ack(9, echo, now_ms=50).accepted)
        d = g.on_ack(cum, echo, now_ms=51)
        self.assertTrue(d.accepted)
        self.assertEqual(g.acked_seq, 2)
        # Retransmit of the hole (same nonce) unblocks the chain.
        g.register_retransmit(3, NONCES[3], now_ms=52)
        cum, echo = r.receive(3, NONCES[3])
        self.assertEqual(cum, 9)
        self.assertTrue(g.on_ack(cum, echo, now_ms=53).accepted)
        self.assertEqual(g.acked_seq, 9)

    def test_strikes_freeze_growth_but_not_delivery(self):
        g = gate_with(10, enabled(strike_limit=3, freeze_ms=1000))
        for t in (10, 11, 12):
            self.assertFalse(g.on_ack(9, b"\x00" * 16, now_ms=t).accepted)
        self.assertEqual(g.stats["freezes"], 1)
        _, (cum, echo) = receiver_with(range(10))
        d = g.on_ack(cum, echo, now_ms=100)  # honest, inside freeze
        self.assertTrue(d.accepted)          # delivery advances
        self.assertEqual(d.advanced_segments, 10)
        self.assertFalse(d.cwnd_growth_allowed)  # growth frozen
        g.register_sent(10, NONCES[10], now_ms=2000)
        _, (cum, echo) = receiver_with(range(11))
        d = g.on_ack(cum, echo, now_ms=2001)  # freeze expired
        self.assertTrue(d.cwnd_growth_allowed)

    def test_valid_ack_resets_consecutive_strikes(self):
        g = gate_with(10, enabled(strike_limit=3))
        g.on_ack(9, b"\x00" * 16, now_ms=10)
        g.on_ack(9, b"\x00" * 16, now_ms=11)
        _, (cum, echo) = receiver_with(range(5))
        self.assertTrue(g.on_ack(cum, echo, now_ms=12).accepted)
        g.on_ack(9, b"\x00" * 16, now_ms=13)
        g.on_ack(9, b"\x00" * 16, now_ms=14)
        self.assertEqual(g.stats["freezes"], 0)

    def test_duplicate_and_stale_acks_are_noops(self):
        g = gate_with(10)
        _, (cum, echo) = receiver_with(range(10))
        g.on_ack(cum, echo, now_ms=10)
        d = g.on_ack(cum, echo, now_ms=11)   # duplicate at acked point
        self.assertTrue(d.accepted)
        self.assertEqual((d.advanced_segments, d.reason), (0, "duplicate"))
        self.assertFalse(d.cwnd_growth_allowed)
        d = g.on_ack(4, b"\x00" * 16, now_ms=12)  # stale, unverifiable
        self.assertTrue(d.accepted)
        self.assertEqual(d.reason, "stale_duplicate")
        self.assertEqual(g.stats["acks_rejected"], 0)

    def test_retransmit_nonce_must_match_original(self):
        g = gate_with(5)
        g.register_retransmit(3, NONCES[3], now_ms=10)
        with self.assertRaises(ValueError):
            g.register_retransmit(3, b"\xff" * 8, now_ms=11)
        with self.assertRaises(ValueError):
            g.register_retransmit(9, NONCES[9], now_ms=12)

    def test_receiver_conflicting_nonce_refused_duplicate_ok(self):
        r, _ = receiver_with([0, 1])
        self.assertIsNone(r.receive(1, NONCES[1]))  # exact duplicate
        with self.assertRaises(ValueError):
            r.receive(1, b"\xff" * 8)

    def test_registration_fail_closed(self):
        g = OptimisticAckGate(enabled())
        with self.assertRaises(ValueError):
            g.register_sent(1, NONCES[1], now_ms=0)  # gap at start
        g.register_sent(0, NONCES[0], now_ms=0)
        with self.assertRaises(ValueError):
            g.register_sent(1, NONCES[0], now_ms=1)  # nonce reuse
        with self.assertRaises(ValueError):
            g.register_sent(1, b"short", now_ms=1)
        with self.assertRaises(ValueError):
            g.register_sent(1, NONCES[1], now_ms=-1)  # clock
        with self.assertRaises(ValueError):
            OptimisticAckGate(enabled(nonce_bytes=2))
        with self.assertRaises(ValueError):
            OptimisticAckGate(enabled(echo_bytes=4))

    def test_caps_refuse_unbounded_state(self):
        g = OptimisticAckGate(enabled(max_tracked_segments=3))
        for seq in range(3):
            g.register_sent(seq, NONCES[seq], now_ms=seq)
        with self.assertRaises(ValueError):
            g.register_sent(3, NONCES[3], now_ms=3)
        r = AckChainReceiver(enabled(max_buffered_nonces=2))
        r.receive(5, NONCES[5])
        r.receive(6, NONCES[6])
        with self.assertRaises(ValueError):
            r.receive(7, NONCES[7])

    def test_paired_model_negatives_and_determinism(self):
        a = paired_model(trials=500)
        b = paired_model(trials=500)
        self.assertEqual(a, b)
        self.assertIn("not WAN", a["label"])
        # Attack: legacy injects 63x the gate before a real ACK.
        self.assertEqual(a["legacy_optimistic_injected"]["p50"], 630)
        self.assertEqual(a["gate_optimistic_injected"]["p50"], 10)
        self.assertGreater(a["legacy_optimistic_drops"]["mean"], 0)
        self.assertEqual(a["gate_optimistic_drops"]["mean"], 0)
        self.assertEqual(a["hole_discarded_gate"]["mean"], 0)
        self.assertGreater(a["hole_discarded_legacy"]["mean"], 0)
        # Honest cost is real, and brutal on small frames.
        self.assertGreater(a["honest_gate_ms"]["p50"],
                           a["honest_legacy_ms"]["p50"])
        self.assertEqual(a["honest_overhead_pct_at_64B"], 25.0)
        # Freeze penalty: mixed arm pays ~freeze_ms over honest gate.
        self.assertAlmostEqual(
            a["mixed_gate_ms"]["mean"] - a["honest_gate_ms"]["mean"],
            1000.0, places=1)


if __name__ == "__main__":
    unittest.main()
