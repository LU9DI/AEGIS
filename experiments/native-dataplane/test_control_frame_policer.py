"""Tests for the opt-in ingress control-frame policer (night45)."""
import unittest

from control_frame_policer import (
    ControlFramePolicer, PolicerConfig, run_paired_model)


def on(**kw):
    return ControlFramePolicer(
        PolicerConfig(enabled=True, authenticated_control=True, **kw))


class LegacyTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        p = ControlFramePolicer()
        for i in range(1000):  # flood, stale, unauthenticated: all admit
            d = p.offer(0.0, "ping")
            self.assertEqual(d.action, "admit")
            d = p.offer(0.0, "ack_cumulative", 5)
            self.assertEqual((d.action, d.value), ("admit", 5))
        self.assertEqual(p.poll(0.0), [])
        self.assertEqual(p.stats["admitted"], 2000)
        self.assertEqual(p.stats["drop_rate"] + p.stats["drop_stale"], 0)

    def test_off_still_validates_inputs(self):
        p = ControlFramePolicer()
        with self.assertRaises(ValueError):
            p.offer(0.0, "reset")          # night39 owns reset churn
        with self.assertRaises(ValueError):
            p.offer(0.0, "ping", -1)
        with self.assertRaises(ValueError):
            p.offer(0.0, "ping", True)


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            PolicerConfig(enabled=True)
        with self.assertRaises(ValueError):
            PolicerConfig(enabled=True, authenticated_control=False)

    def test_unauthenticated_offer_refused_and_budget_untouched(self):
        p = on(ping_burst=1)
        with self.assertRaises(ValueError):
            p.offer(0.0, "ping", authenticated=False)
        self.assertEqual(p.stats["refused_unauthenticated"], 1)
        d = p.offer(0.0, "ping", authenticated=True)   # token still there
        self.assertEqual(d.action, "admit")

    def test_invalid_config(self):
        for kw in ({"ack_rate": 0}, {"ack_rate": float("inf")},
                   {"ping_burst": 0}, {"signal_burst": 1.5},
                   {"enabled": "yes"}):
            with self.assertRaises(ValueError, msg=str(kw)):
                PolicerConfig(**kw)

    def test_clock_regression_refused(self):
        p = on()
        p.offer(1.0, "ping", authenticated=True)
        with self.assertRaises(ValueError):
            p.offer(0.5, "ping", authenticated=True)
        with self.assertRaises(ValueError):
            p.poll(0.5)


class CoalescingTest(unittest.TestCase):
    def test_stale_cumulative_dropped(self):
        p = on()
        self.assertEqual(p.offer(0.0, "ack_cumulative", 100,
                                 authenticated=True).action, "admit")
        for v in (100, 50, 0):
            self.assertEqual(p.offer(0.0, "ack_cumulative", v,
                                     authenticated=True).action, "drop_stale")
        self.assertEqual(p.stats["drop_stale"], 3)

    def test_over_rate_coalesces_to_max_and_poll_releases(self):
        p = on(ack_rate=100.0, ack_burst=1)
        p.offer(0.0, "ack_cumulative", 10, authenticated=True)
        d = p.offer(0.0, "ack_cumulative", 20, authenticated=True)
        self.assertEqual((d.action, d.value), ("coalesced", 20))
        d = p.offer(0.0, "ack_cumulative", 15, authenticated=True)
        self.assertEqual(d.action, "drop_stale")   # below pending max
        d = p.offer(0.0, "ack_cumulative", 30, authenticated=True)
        self.assertEqual((d.action, d.value), ("coalesced", 30))
        self.assertEqual(p.pending_count, 1)       # bounded by construction
        self.assertEqual(p.poll(0.005), [])        # token not yet refilled
        out = p.poll(0.01)
        self.assertEqual([(d.action, d.value) for d in out],
                         [("admit", 30)])
        self.assertEqual(p.pending_count, 0)
        self.assertEqual(p.stats["released"], 1)

    def test_window_update_coalesces_and_never_revokes(self):
        p = on(window_rate=100.0, window_burst=1)
        p.offer(0.0, "window_update", 1000, authenticated=True)
        d = p.offer(0.0, "window_update", 500, authenticated=True)
        self.assertEqual(d.action, "drop_stale")   # credit shrink = stale
        d = p.offer(0.0, "window_update", 2000, authenticated=True)
        self.assertEqual(d.action, "coalesced")
        self.assertEqual(p.poll(0.01)[0].value, 2000)

    def test_pending_merges_into_next_admit(self):
        p = on(ack_rate=100.0, ack_burst=1)
        p.offer(0.0, "ack_cumulative", 10, authenticated=True)
        p.offer(0.0, "ack_cumulative", 20, authenticated=True)  # pending
        d = p.offer(0.02, "ack_cumulative", 25, authenticated=True)
        self.assertEqual((d.action, d.value), ("admit", 25))
        self.assertEqual(p.pending_count, 0)


class StrictBucketTest(unittest.TestCase):
    def test_ping_burst_then_rate(self):
        p = on(ping_rate=10.0, ping_burst=4)
        actions = [p.offer(0.0, "ping", authenticated=True).action
                   for _ in range(6)]
        self.assertEqual(actions, ["admit"] * 4 + ["drop_rate"] * 2)
        self.assertEqual(p.offer(0.1, "ping",
                                 authenticated=True).action, "admit")

    def test_signal_acks_not_coalesced_not_stale_dropped(self):
        p = on(signal_rate=100.0, signal_burst=2)
        # Same value repeatedly: loss signal, admitted while tokens last.
        actions = [p.offer(0.0, "ack_signal", 7,
                           authenticated=True).action for _ in range(4)]
        self.assertEqual(actions,
                         ["admit", "admit", "drop_rate", "drop_rate"])
        self.assertEqual(p.pending_count, 0)

    def test_classes_isolated(self):
        p = on(ping_burst=1, ack_burst=1)
        p.offer(0.0, "ping", authenticated=True)
        self.assertEqual(p.offer(0.0, "ping",
                                 authenticated=True).action, "drop_rate")
        # Ping flood did not consume the ACK bucket.
        self.assertEqual(p.offer(0.0, "ack_cumulative", 1,
                                 authenticated=True).action, "admit")
        self.assertEqual(p.offer(0.0, "ack_signal",
                                 authenticated=True).action, "admit")


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model(trials=3)

    def test_flood_protects_legit(self):
        f = self.r["flood"]
        self.assertLess(f["policer"]["downstream_frames"] * 10,
                        f["legacy"]["downstream_frames"])
        self.assertLess(f["policer"]["legit_ack_p95_ms"], 1.0)
        self.assertGreater(f["legacy"]["legit_ack_p95_ms"], 100.0)
        self.assertEqual(f["policer"]["legit_acks_covered"],
                         f["legacy"]["legit_acks_covered"])

    def test_high_rate_negative_ack_clock_cap(self):
        h = self.r["high_rate"]
        self.assertLess(h["policer_2k"]["ack_clock_cap_mib_s"],
                        h["legacy"]["ack_clock_cap_mib_s"] / 2)
        self.assertGreater(h["policer_2k"]["legit_ack_p95_ms"],
                           h["legacy"]["legit_ack_p95_ms"])
        # Sized above the legit rate, the policer is transparent.
        self.assertEqual(h["policer_8k"]["admitted_legit_acks"],
                         h["legacy"]["admitted_legit_acks"])

    def test_burst_negative_ack_compression(self):
        b = self.r["burst"]
        self.assertEqual(b["policer"]["legit_acks_covered"], 500)
        self.assertLess(b["policer"]["admitted_legit_acks"], 100)
        self.assertGreater(b["policer"]["max_ack_jump_kib"], 1000)

    def test_signal_drain_negative(self):
        s = self.r["signal_drain"]
        self.assertEqual(s["legacy"]["signal_admits"], 10)
        self.assertLessEqual(s["policer"]["signal_admits"], 1)
        self.assertIsNone(s["policer"]["third_signal_ms"])

    def test_stale_flood_downstream_saved_offers_still_touched(self):
        s = self.r["stale_flood"]
        self.assertLess(s["policer"]["downstream_frames"] * 5,
                        s["legacy"]["downstream_frames"])
        self.assertGreater(s["offers"], s["policer"]["downstream_frames"] * 5)

    def test_deterministic(self):
        self.assertEqual(run_paired_model(trials=1),
                         run_paired_model(trials=1))


if __name__ == "__main__":
    unittest.main()
