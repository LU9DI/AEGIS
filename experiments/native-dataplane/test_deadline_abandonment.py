#!/usr/bin/env python3
import unittest

from deadline_abandonment import (AbandonConfig, AbandonReceiver,
                                  AbandonSender, paired_model)

ON = AbandonConfig(enabled=True, authenticated_ack=True)


class TestDeadlineAbandonment(unittest.TestCase):
    def test_default_off_legacy_exact_never_expires(self):
        s = AbandonSender()
        s.add("a", 0, 100, now_ms=0, lifetime_ms=50)
        self.assertEqual(s.expire(now_ms=10_000), [])
        self.assertEqual(s.pending(), 1)
        r = AbandonReceiver()
        self.assertEqual(r.receive("a", 1, "follower"), [])
        self.assertEqual(r.apply_notice("a", [0]), [])  # ignored off
        self.assertEqual(r.stats["notices_ignored_off"], 1)
        # legacy: follower only released when head finally arrives
        self.assertEqual([d[1] for d in r.receive("a", 0, "head")], [0, 1])

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            AbandonSender(AbandonConfig(enabled=True))
        with self.assertRaises(ValueError):
            AbandonReceiver(AbandonConfig(enabled=True))

    def test_expire_abandons_and_receiver_skips(self):
        s, r = AbandonSender(ON), AbandonReceiver(ON)
        s.add("a", 0, 100, now_ms=0, lifetime_ms=100)
        s.add("a", 1, 100, now_ms=0)  # reliable follower
        self.assertEqual(r.receive("a", 1, "follower"), [])
        self.assertEqual(s.expire(now_ms=99), [])
        notices = s.expire(now_ms=100)
        self.assertEqual(notices, [{"stream": "a", "seqs": [0]}])
        delivered = r.apply_notice("a", notices[0]["seqs"])
        self.assertEqual(delivered, [("a", 1, "follower")])
        self.assertEqual(r.stats["skipped"], 1)

    def test_reliable_frame_never_abandoned(self):
        s = AbandonSender(ON)
        s.add("a", 0, 100, now_ms=0)  # no lifetime
        s.add("a", 1, 100, now_ms=0, lifetime_ms=10)
        self.assertEqual(s.expire(now_ms=1_000_000),
                         [{"stream": "a", "seqs": [1]}])
        self.assertEqual(s.pending(), 1)

    def test_acked_before_expiry_not_abandoned(self):
        s = AbandonSender(ON)
        s.add("a", 0, 100, now_ms=0, lifetime_ms=100)
        self.assertTrue(s.ack("a", 0))
        self.assertEqual(s.expire(now_ms=200), [])
        self.assertFalse(s.ack("a", 0))  # duplicate ACK idempotent

    def test_late_ack_after_abandon_is_noop(self):
        s = AbandonSender(ON)
        s.add("a", 0, 100, now_ms=0, lifetime_ms=100)
        s.expire(now_ms=100)
        self.assertFalse(s.ack("a", 0))
        self.assertEqual(s.stats["late_acks"], 1)
        self.assertEqual(s.pending(), 0)

    def test_notice_idempotent_and_delivered_seq_ignored(self):
        r = AbandonReceiver(ON)
        r.receive("a", 0, "head")
        self.assertEqual(r.apply_notice("a", [0]), [])
        self.assertEqual(r.apply_notice("a", [0]), [])
        self.assertEqual(r.stats["skipped"], 0)

    def test_notice_for_buffered_undelivered_drops_it(self):
        r = AbandonReceiver(ON)
        r.receive("a", 1, "stale")   # buffered behind missing 0
        r.receive("a", 2, "fresh")
        delivered = r.apply_notice("a", [0, 1])
        self.assertEqual(delivered, [("a", 2, "fresh")])
        self.assertEqual(r.stats["skipped"], 2)

    def test_multi_stream_isolation(self):
        s, r = AbandonSender(ON), AbandonReceiver(ON)
        s.add("a", 0, 10, now_ms=0, lifetime_ms=10)
        s.add("b", 0, 10, now_ms=0, lifetime_ms=10_000)
        notices = s.expire(now_ms=50)
        self.assertEqual(notices, [{"stream": "a", "seqs": [0]}])
        r.receive("b", 1, "b1")
        self.assertEqual(r.apply_notice("a", [0]), [])
        self.assertEqual(r.receive("b", 0, "b0"),
                         [("b", 0, "b0"), ("b", 1, "b1")])

    def test_notice_batching_cap(self):
        cfg = AbandonConfig(enabled=True, authenticated_ack=True,
                            max_notice_batch=2)
        s = AbandonSender(cfg)
        for seq in range(5):
            s.add("a", seq, 10, now_ms=0, lifetime_ms=10)
        notices = s.expire(now_ms=10)
        self.assertEqual([n["seqs"] for n in notices],
                         [[0, 1], [2, 3], [4]])
        r = AbandonReceiver(cfg)
        with self.assertRaises(ValueError):
            r.apply_notice("a", [0, 1, 2])  # oversize batch refused

    def test_invalid_inputs_fail_closed(self):
        s = AbandonSender(ON)
        with self.assertRaises(ValueError):
            s.add("a", 0, 10, now_ms=0, lifetime_ms=1)       # < min
        with self.assertRaises(ValueError):
            s.add("a", 0, 10, now_ms=0, lifetime_ms=10**9)   # > max
        with self.assertRaises(ValueError):
            s.add("a", -1, 10, now_ms=0)
        with self.assertRaises(ValueError):
            s.add("a", 0, 0, now_ms=0)
        s.add("a", 0, 10, now_ms=100, lifetime_ms=50)
        with self.assertRaises(ValueError):
            s.add("a", 0, 10, now_ms=100)                    # duplicate
        with self.assertRaises(ValueError):
            s.expire(now_ms=50)                              # clock back
        with self.assertRaises(ValueError):
            s.ack("a", 99)                                   # never added
        with self.assertRaises(ValueError):
            AbandonSender(AbandonConfig(min_lifetime_ms=100,
                                        max_lifetime_ms=10))

    def test_tracked_cap_fail_closed(self):
        cfg = AbandonConfig(enabled=True, authenticated_ack=True,
                            max_tracked_frames=2)
        s = AbandonSender(cfg)
        s.add("a", 0, 10, now_ms=0)
        s.add("a", 1, 10, now_ms=0)
        with self.assertRaises(ValueError):
            s.add("a", 2, 10, now_ms=0)

    def test_duplicate_receive_ignored(self):
        r = AbandonReceiver(ON)
        self.assertEqual(len(r.receive("a", 0, "x")), 1)
        self.assertEqual(r.receive("a", 0, "x"), [])
        self.assertEqual(r.stats["duplicate_receives"], 1)

    def test_paired_model_negatives_and_determinism(self):
        m1, m2 = paired_model(), paired_model()
        self.assertEqual(m1, m2)
        legacy, l200, l50 = (m1["legacy_off"], m1["lifetime_200ms"],
                             m1["lifetime_50ms"])
        # abandonment cuts the loss tail for the follower
        self.assertLess(l200["follower_p95_ms"],
                        legacy["follower_p95_ms"])
        # honest negative: too-short lifetime abandons deliverable
        # data at a high rate -- lifetime is a policy tradeoff
        self.assertGreater(l50["spurious_abandon_rate"], 0.20)
        self.assertGreater(l50["spurious_abandon_rate"],
                           l200["spurious_abandon_rate"])
        # honest negative: lost abandon notice erodes the gain
        self.assertGreaterEqual(
            m1["lifetime_200ms_notice_loss"]["follower_mean_ms"],
            l200["follower_mean_ms"])
        self.assertEqual(legacy["head_abandoned_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
