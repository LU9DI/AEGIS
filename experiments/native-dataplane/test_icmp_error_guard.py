import unittest

from icmp_error_guard import IcmpErrorGuard, paired_model


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return IcmpErrorGuard(enabled=True, **kw)


class LegacyOff(unittest.TestCase):
    def test_off_honours_forged_ptb_below_floor_unvalidated(self):
        g = IcmpErrorGuard(enabled=False)
        d = g.on_icmp_error("packet_too_big", "junk", None, 576, -5)
        self.assertEqual((d.action, d.effective_mtu), ("legacy_clamp", 576))

    def test_off_unreachable_tears_down_immediately(self):
        g = IcmpErrorGuard(enabled=False)
        d = g.on_icmp_error("unreachable", 1, 1500, 0, 0)
        self.assertTrue(d.teardown)
        self.assertEqual(g.note_sent(1, 1500, 0).action, "legacy_no_state")


class FailClosedConstruction(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            IcmpErrorGuard(enabled=True)
        with self.assertRaises(ValueError):
            IcmpErrorGuard(enabled=True, authenticated_control="yes")

    def test_bad_parameters_rejected(self):
        for kw in ({"floor_mtu": 1500}, {"floor_mtu": 2000},
                   {"current_mtu": 0}, {"max_step_down": 1500},
                   {"quote_ttl_ms": -1}, {"max_quotes": True}):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)


class QuoteValidation(unittest.TestCase):
    def test_unmatched_quote_ignored_mtu_kept(self):
        g = enabled()
        g.note_sent(42, 1500, 0)
        d = g.on_icmp_error("packet_too_big", 43, 1500, 576, 10)
        self.assertEqual((d.action, d.effective_mtu),
                         ("ignored_unmatched_quote", 1500))

    def test_quoted_size_mismatch_ignored(self):
        g = enabled()
        g.note_sent(42, 1500, 0)
        d = g.on_icmp_error("unreachable", 42, 1400, 0, 10)
        self.assertEqual(d.action, "ignored_unmatched_quote")
        self.assertFalse(g.suspect)

    def test_stale_quote_expires(self):
        g = enabled(quote_ttl_ms=1000)
        g.note_sent(42, 1500, 0)
        d = g.on_icmp_error("packet_too_big", 42, 1500, 1400, 1001)
        self.assertEqual(d.action, "ignored_unmatched_quote")

    def test_registry_full_denies_fail_closed(self):
        g = enabled(max_quotes=2)
        self.assertEqual(g.note_sent(1, 1500, 0).action, "registered")
        self.assertEqual(g.note_sent(2, 1500, 0).action, "registered")
        self.assertEqual(g.note_sent(3, 1500, 0).action,
                         "quote_registry_full")
        # re-registering an existing id still works at capacity
        self.assertEqual(g.note_sent(1, 1500, 1).action, "registered")


class PtbPolicy(unittest.TestCase):
    def test_valid_ptb_clamps_but_floored_and_step_limited(self):
        g = enabled()  # 1500, floor 1280, step 220
        g.note_sent(42, 1500, 0)
        d = g.on_icmp_error("packet_too_big", 42, 1500, 576, 10)
        self.assertEqual((d.action, d.effective_mtu),
                         ("tentative_clamp", 1280))

    def test_ptb_never_raises_and_insane_ignored(self):
        g = enabled()
        g.note_sent(42, 1500, 0)
        for adv in (1500, 9000):
            d = g.on_icmp_error("packet_too_big", 42, 1500, adv, 10)
            self.assertEqual(d.action, "ignored_insane_ptb")
            self.assertEqual(g.effective_mtu, 1500)

    def test_ptb_rate_limited_then_allowed(self):
        g = enabled(max_step_down=100, floor_mtu=1000)
        g.note_sent(42, 1500, 0)
        g.on_icmp_error("packet_too_big", 42, 1500, 1200, 0)
        self.assertEqual(g.effective_mtu, 1400)
        d = g.on_icmp_error("packet_too_big", 42, 1500, 1200, 500)
        self.assertEqual(d.action, "ignored_rate_limited")
        d = g.on_icmp_error("packet_too_big", 42, 1500, 1200, 1000)
        self.assertEqual((d.action, d.effective_mtu),
                         ("tentative_clamp", 1300))


class UnreachablePolicy(unittest.TestCase):
    def test_forged_unreachable_suspects_never_tears_down(self):
        g = enabled()
        g.note_sent(42, 1500, 0)
        d = g.on_icmp_error("unreachable", 42, 1500, 0, 10)
        self.assertEqual(d.action, "suspect_probe")
        self.assertTrue(d.probe)
        self.assertFalse(d.teardown)
        self.assertTrue(g.suspect)

    def test_authenticated_ack_clears_unauthenticated_does_not(self):
        g = enabled()
        g.note_sent(42, 1500, 0)
        g.on_icmp_error("unreachable", 42, 1500, 0, 10)
        d = g.note_authenticated_ack(20, authenticated=False)
        self.assertEqual(d.action, "ignored_unauthenticated")
        self.assertTrue(g.suspect)
        d = g.note_authenticated_ack(30, authenticated=True)
        self.assertEqual(d.action, "cleared_by_ack")
        self.assertFalse(g.suspect)

    def test_teardown_only_authenticated_after_probe_window(self):
        g = enabled(probe_window_ms=1000)
        g.note_sent(42, 1500, 0)
        g.on_icmp_error("time_exceeded", 42, 1500, 0, 0)
        self.assertFalse(
            g.confirm_dead(400, authenticated=False).teardown)
        d = g.confirm_dead(500, authenticated=True)
        self.assertEqual((d.action, d.teardown),
                         ("probe_window_open", False))
        d = g.confirm_dead(1000, authenticated=True)
        self.assertEqual((d.action, d.teardown),
                         ("teardown_confirmed", True))

    def test_confirm_dead_without_suspicion_no_teardown(self):
        g = enabled()
        d = g.confirm_dead(0, authenticated=True)
        self.assertEqual((d.action, d.teardown), ("not_suspect", False))


class Malformed(unittest.TestCase):
    def test_malformed_raises_state_untouched(self):
        g = enabled()
        g.note_sent(42, 1500, 100)
        for args in (("bogus", 42, 1500, 1400, 200),
                     ("packet_too_big", -1, 1500, 1400, 200),
                     ("packet_too_big", 42, 1500, 0, 200),
                     ("packet_too_big", 42, True, 1400, 200)):
            with self.assertRaises(ValueError, msg=str(args)):
                g.on_icmp_error(*args)
        self.assertEqual(g.effective_mtu, 1500)
        self.assertFalse(g.suspect)
        # valid error still works afterwards (state intact)
        d = g.on_icmp_error("packet_too_big", 42, 1500, 1400, 200)
        self.assertEqual(d.action, "tentative_clamp")

    def test_clock_regression_raises(self):
        g = enabled()
        g.note_sent(42, 1500, 100)
        with self.assertRaises(ValueError):
            g.on_icmp_error("unreachable", 42, 1500, 0, 99)


class PairedModel(unittest.TestCase):
    def test_model_direction_and_negatives(self):
        r = paired_model(trials=60)
        self.assertEqual(r["legacy_spoof"]["mtu"], 576)
        self.assertEqual(r["legacy_spoof"]["teardown"], 1.0)
        # off-path guessing (scaled space) rarely lands; never teardown
        self.assertGreater(r["guard_offpath"]["mtu"], 1450)
        self.assertEqual(r["guard_offpath"]["teardown"], 0.0)
        # on-path valid quote: bounded at floor, still no teardown
        self.assertEqual(r["guard_onpath"]["mtu"], 1280)
        self.assertEqual(r["guard_onpath"]["teardown"], 0.0)
        # honest negatives: slower legit failover, mangled-quote delay
        self.assertGreater(r["legit_dead_guard"]["delay_ms"],
                           r["legit_dead_legacy"]["delay_ms"])
        self.assertGreater(r["legit_ptb_guard"]["delay_ms"], 0)
        self.assertGreater(r["legit_ptb_guard"]["mtu"],
                           r["legit_ptb_legacy"]["mtu"])

    def test_model_deterministic(self):
        self.assertEqual(paired_model(trials=20), paired_model(trials=20))


if __name__ == "__main__":
    unittest.main()
