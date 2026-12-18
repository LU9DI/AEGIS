import math
import unittest

from persistent_congestion_guard import PersistentCongestionGuard


def on(**kw):
    return PersistentCongestionGuard(enabled=True, authenticated_control=True, **kw)


def loss(g, t, pto=100.0, **kw):
    kw.setdefault("authenticated_feedback", True)
    return g.observe_loss(t, pto, **kw)


class TestPersistentCongestionGuard(unittest.TestCase):
    def test_off_is_exact_legacy_no_state(self):
        g = PersistentCongestionGuard()
        for t in (0, 10_000):
            d = g.observe_loss(t, 100.0)  # unauthenticated, still legacy
            self.assertEqual((d.action, d.reason), ("no_action", "legacy_off"))
        self.assertEqual(g.observe_ack(5).reason, "legacy_off")
        self.assertEqual(g.counters, {})

    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            PersistentCongestionGuard(enabled=True)
        with self.assertRaises(ValueError):
            PersistentCongestionGuard(enabled=True, authenticated_control=1)

    def test_bad_config_rejected(self):
        for kw in ({"threshold_multiplier": 0}, {"threshold_multiplier": math.inf},
                   {"min_cwnd_packets": 0}, {"min_cwnd_packets": True}):
            with self.assertRaises(ValueError):
                on(**kw)

    def test_unauthenticated_feedback_refuses_without_state(self):
        g = on()
        d = g.observe_loss(0, 100.0)
        self.assertEqual((d.action, d.reason), ("refused", "unauthenticated_feedback"))
        # The refused loss must not seed the span: a later loss alone is span 0.
        d = loss(g, 10_000)
        self.assertEqual(d.action, "no_action")
        self.assertEqual(d.span_ms, 0.0)

    def test_span_within_threshold_no_collapse(self):
        g = on()  # threshold 3*100=300
        self.assertEqual(loss(g, 0).action, "no_action")
        d = loss(g, 300)  # strictly greater required
        self.assertEqual(d.action, "no_action")
        self.assertEqual(d.span_ms, 300.0)

    def test_span_beyond_threshold_collapses_once(self):
        g = on()
        loss(g, 0)
        d = loss(g, 301)
        self.assertEqual(d.action, "collapse_to_min_cwnd")
        self.assertEqual(d.recommended_cwnd_packets, 2)
        d = loss(g, 900)
        self.assertEqual((d.action, d.reason),
                         ("no_action", "already_collapsed_this_epoch"))

    def test_order_independent_span(self):
        g = on()
        loss(g, 500)
        d = loss(g, 100)  # span 400 > 300
        self.assertEqual(d.action, "collapse_to_min_cwnd")

    def test_non_evidence_losses_ignored(self):
        g = on()
        loss(g, 0)
        for kw in ({"ack_eliciting": False}, {"in_flight": False}):
            d = loss(g, 10_000, **kw)
            self.assertEqual(d.action, "ignored")
        self.assertEqual(loss(g, 200).action, "no_action")

    def test_ack_closes_epoch_and_rearms(self):
        g = on()
        loss(g, 0)
        self.assertEqual(loss(g, 400).action, "collapse_to_min_cwnd")
        d = g.observe_ack(450, authenticated_feedback=True)
        self.assertEqual(d.reason, "ack_closed_epoch")
        self.assertEqual(d.epoch, 1)
        loss(g, 500)
        d = loss(g, 900)
        self.assertEqual(d.action, "collapse_to_min_cwnd")
        self.assertEqual(d.epoch, 1)

    def test_ack_between_losses_prevents_span(self):
        g = on()
        loss(g, 0)
        g.observe_ack(50, authenticated_feedback=True)
        d = loss(g, 10_000)
        self.assertEqual(d.action, "no_action")
        self.assertEqual(d.span_ms, 0.0)

    def test_stale_loss_before_last_ack_ignored(self):
        g = on()
        g.observe_ack(1_000, authenticated_feedback=True)
        d = loss(g, 1_000)
        self.assertEqual((d.action, d.reason),
                         ("ignored", "stale_loss_before_last_ack"))
        self.assertEqual(loss(g, 1_001).span_ms, 0.0)

    def test_unauthenticated_ack_does_not_rearm(self):
        g = on()
        loss(g, 0)
        loss(g, 400)
        d = g.observe_ack(450)
        self.assertEqual(d.action, "refused")
        self.assertEqual(loss(g, 800).reason, "already_collapsed_this_epoch")

    def test_malformed_numbers_raise_state_intact(self):
        g = on()
        loss(g, 0)
        for args in ((math.nan, 100.0), (-1, 100.0), (10, 0), (10, math.inf),
                     ("10", 100.0), (True, 100.0)):
            with self.assertRaises(ValueError):
                loss(g, *args)
        self.assertEqual(loss(g, 200).span_ms, 200.0)

    def test_custom_threshold_and_min_cwnd(self):
        g = on(threshold_multiplier=2.0, min_cwnd_packets=4)
        loss(g, 0, pto=50.0)
        d = loss(g, 101, pto=50.0)
        self.assertEqual(d.action, "collapse_to_min_cwnd")
        self.assertEqual(d.recommended_cwnd_packets, 4)
        self.assertEqual(d.threshold_ms, 100.0)

    def test_pto_varies_per_call_threshold_uses_current(self):
        g = on()
        loss(g, 0, pto=10.0)
        # Span 250 vs current threshold 3*100=300: no collapse.
        self.assertEqual(loss(g, 250, pto=100.0).action, "no_action")
        self.assertEqual(loss(g, 260, pto=50.0).action, "collapse_to_min_cwnd")

    def test_single_loss_never_collapses(self):
        g = on()
        d = loss(g, 123_456, pto=1.0)
        self.assertEqual(d.action, "no_action")

    def test_ack_without_epoch_is_noop_and_monotonic(self):
        g = on()
        d = g.observe_ack(500, authenticated_feedback=True)
        self.assertEqual((d.reason, d.epoch), ("ack_no_open_epoch", 0))
        g.observe_ack(100, authenticated_feedback=True)  # regression ignored
        self.assertEqual(loss(g, 300).action, "ignored")


if __name__ == "__main__":
    unittest.main()
