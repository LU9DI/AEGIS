"""Standalone tests (unittest; pytest not required)."""
import math
import unittest

from ledbat_scavenger import LedbatConfig, LedbatScavenger, paired_model


def enabled(**kw):
    kw.setdefault("authenticated_ack", True)
    return LedbatScavenger(LedbatConfig(enabled=True, **kw))


class TestLedbatScavenger(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        c = LedbatScavenger()
        self.assertFalse(c.enabled)
        self.assertIsNone(c.on_ack(now_s=1.0, rtt_ms=50.0))
        self.assertIsNone(c.on_loss())
        self.assertEqual(c.cwnd, 10.0)  # untouched

    def test_enable_without_authenticated_ack_fails_closed(self):
        with self.assertRaises(ValueError):
            LedbatScavenger(LedbatConfig(enabled=True))
        with self.assertRaises(ValueError):
            LedbatScavenger(LedbatConfig(enabled=True,
                                         authenticated_ack=False))

    def test_invalid_config_rejected(self):
        for kw in (dict(target_ms=0), dict(target_ms=math.inf),
                   dict(base_window_s=-1), dict(min_cwnd=100, max_cwnd=10),
                   dict(initial_cwnd=99999)):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_invalid_samples_rejected(self):
        c = enabled()
        for kw in (dict(now_s=1.0, rtt_ms=0), dict(now_s=1.0, rtt_ms=-5),
                   dict(now_s=1.0, rtt_ms=math.nan),
                   dict(now_s=math.inf, rtt_ms=50.0),
                   dict(now_s=1.0, rtt_ms=50.0, acked_segments=0)):
            with self.assertRaises(ValueError, msg=str(kw)):
                c.on_ack(**kw)
        c.on_ack(now_s=10.0, rtt_ms=50.0)
        with self.assertRaises(ValueError):  # clock regression
            c.on_ack(now_s=9.0, rtt_ms=50.0)

    def test_slow_start_exits_when_queue_approaches_target(self):
        c = enabled(target_ms=25.0)
        c.on_ack(now_s=1.0, rtt_ms=40.0)          # base=40, queue=0
        self.assertTrue(c.in_slow_start)
        before = c.cwnd
        c.on_ack(now_s=2.0, rtt_ms=40.0 + 20.0)   # queue 20 >= target/2
        self.assertFalse(c.in_slow_start)
        self.assertLess(c.cwnd, before + 1.0)     # no slow-start burst

    def test_yields_when_queuing_above_target_grows_when_below(self):
        c = enabled(target_ms=25.0, initial_cwnd=50.0)
        c.on_ack(now_s=1.0, rtt_ms=40.0)
        grown = c.cwnd                            # slow-start +1
        c.on_ack(now_s=2.0, rtt_ms=90.0)          # exit SS, queue=50>target
        shrunk = c.cwnd
        self.assertLess(shrunk, grown)
        for i in range(3, 30):                    # queue back to 0
            c.on_ack(now_s=float(i), rtt_ms=40.0, acked_segments=10.0)
        self.assertGreater(c.cwnd, shrunk)

    def test_base_delay_min_window_expires(self):
        c = enabled(base_window_s=10.0)
        c.on_ack(now_s=0.0, rtt_ms=30.0)
        c.on_ack(now_s=5.0, rtt_ms=80.0)
        self.assertEqual(c.base_delay_ms, 30.0)
        c.on_ack(now_s=11.0, rtt_ms=80.0)         # 30ms sample expired
        self.assertEqual(c.base_delay_ms, 80.0)

    def test_loss_halves_and_floor_cap_hold(self):
        c = enabled(initial_cwnd=40.0)
        self.assertEqual(c.on_loss(), 20.0)
        self.assertEqual(c.loss_events, 1)
        for _ in range(20):
            c.on_loss()
        self.assertEqual(c.cwnd, 1.0)             # min floor
        c2 = enabled(initial_cwnd=4000.0, max_cwnd=4096.0)
        for i in range(50):
            c2.on_ack(now_s=float(i), rtt_ms=10.0, acked_segments=100.0)
        self.assertLessEqual(c2.cwnd, 4096.0)     # hard cap

    def test_paired_model_deterministic_and_honest_negatives(self):
        a = paired_model(trials=30, rounds=200)
        b = paired_model(trials=30, rounds=200)
        self.assertEqual(a, b)
        self.assertEqual(a["label"], "seeded emulation, not WAN")
        s = a["scenarios"]
        # App-limited foreground: queuing delay drops materially.
        app = s["fg_app_limited_plus_bg"]
        self.assertLess(app["scavenger"]["queuing_ms_mean"],
                        app["legacy"]["queuing_ms_mean"] * 0.8)
        # Bulk foreground refills the queue: share shifts, delay does not
        # materially improve -- the honest negative must stay visible.
        bulk = s["fg_bulk_plus_bg"]
        self.assertGreater(bulk["scavenger"]["fg_segs_per_round"],
                           bulk["legacy"]["fg_segs_per_round"] * 1.2)
        self.assertGreater(bulk["scavenger"]["queuing_ms_mean"],
                           bulk["legacy"]["queuing_ms_mean"] * 0.9)
        # Base-delay drift starves the scavenger further vs no drift.
        drift = s["base_drift_route_change"]
        self.assertLess(drift["scavenger"]["bg_segs_per_round"],
                        bulk["scavenger"]["bg_segs_per_round"])
        # Alone, scavenger still holds a standing queue near target.
        alone = s["bg_alone"]
        self.assertGreater(alone["scavenger"]["queuing_ms_mean"], 10.0)
        self.assertGreater(alone["scavenger"]["utilisation"], 0.9)


if __name__ == "__main__":
    unittest.main()
