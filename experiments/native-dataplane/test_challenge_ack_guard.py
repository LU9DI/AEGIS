import unittest

from challenge_ack_guard import (ChallengeAckGuard, GuardConfig, Segment,
                                 paired_model)

ON = GuardConfig(enabled=True, rcv_window=1 << 20,
                 challenge_rate_per_s=10.0)


class TestChallengeAckGuard(unittest.TestCase):
    def guard(self, cfg=ON, rcv_nxt=1000, **kw):
        return ChallengeAckGuard(cfg, rcv_nxt=rcv_nxt, **kw)

    def test_default_off_is_legacy_exact(self):
        g = self.guard(GuardConfig())  # enabled=False
        self.assertEqual(g.on_segment(Segment("rst", 1500), 0.0).action,
                         "accept")  # in-window non-exact honoured
        self.assertEqual(g.on_segment(Segment("rst", 10**7), 0.0).action,
                         "drop")
        self.assertEqual(g.challenges_sent, 0)

    def test_exact_rst_accepted(self):
        v = self.guard().on_segment(Segment("rst", 1000), 0.0)
        self.assertEqual(v.action, "accept")

    def test_inwindow_nonexact_rst_challenged_not_accepted(self):
        v = self.guard().on_segment(Segment("rst", 1001), 0.0)
        self.assertEqual(v.action, "drop+challenge")
        self.assertEqual(v.challenge_ack, 1000)

    def test_out_of_window_silent_drop_by_default(self):
        v = self.guard().on_segment(Segment("rst", 1000 + (1 << 20)), 0.0)
        self.assertEqual(v.action, "drop")
        self.assertEqual(v.challenge_ack, -1)

    def test_out_of_window_challenge_opt_in(self):
        cfg = GuardConfig(enabled=True, challenge_out_of_window=True)
        v = self.guard(cfg).on_segment(Segment("syn", 5), 0.0)
        self.assertEqual(v.action, "drop+challenge")

    def test_syn_inwindow_nonexact_challenged(self):
        v = self.guard().on_segment(Segment("syn", 2000), 0.0)
        self.assertEqual(v.action, "drop+challenge")

    def test_seq_wraparound_exact_and_window(self):
        g = self.guard(rcv_nxt=(1 << 32) - 10)
        self.assertEqual(
            g.on_segment(Segment("rst", (1 << 32) - 10), 0.0).action,
            "accept")
        self.assertEqual(g.on_segment(Segment("rst", 5), 0.0).action,
                         "drop+challenge")  # wrapped, in-window
        self.assertEqual(
            g.on_segment(Segment("rst", (1 << 32) - 11), 0.0).action,
            "drop")  # just behind rcv_nxt: out-of-window

    def test_challenge_rate_limit_caps_reflection(self):
        g = self.guard()
        actions = [g.on_segment(Segment("rst", 1001), i / 1000.0).action
                   for i in range(1000)]
        self.assertLessEqual(actions.count("drop+challenge"), 11)
        self.assertGreater(g.challenges_suppressed, 900)

    def test_challenge_refills_after_interval(self):
        g = self.guard()
        g.on_segment(Segment("rst", 1001), 0.0)
        self.assertEqual(g.on_segment(Segment("rst", 1001), 0.01).action,
                         "drop")
        self.assertEqual(g.on_segment(Segment("rst", 1001), 0.11).action,
                         "drop+challenge")

    def test_ack_of_unsent_data_challenged(self):
        g = self.guard(snd_max=5000, snd_una=4000)
        v = g.on_segment(Segment("ack", 0, ack=5001), 0.0)
        self.assertEqual(v.action, "drop+challenge")

    def test_ack_regressing_below_snd_una_challenged(self):
        g = self.guard(snd_max=5000, snd_una=4000)
        v = g.on_segment(Segment("ack", 0, ack=3999), 0.0)
        self.assertEqual(v.action, "drop+challenge")

    def test_sane_ack_accepted(self):
        g = self.guard(snd_max=5000, snd_una=4000)
        self.assertEqual(
            g.on_segment(Segment("ack", 0, ack=5000), 0.0).action,
            "accept")

    def test_data_inwindow_left_to_framing(self):
        self.assertEqual(
            self.guard().on_segment(Segment("data", 1500), 0.0).action,
            "accept")
        self.assertEqual(
            self.guard().on_segment(Segment("data", 10**7), 0.0).action,
            "drop")

    def test_invalid_config_fail_closed(self):
        for kw in ({"rcv_window": 0}, {"rcv_window": 1 << 31},
                   {"challenge_rate_per_s": 0},
                   {"challenge_rate_per_s": -1}):
            with self.assertRaises(ValueError):
                GuardConfig(enabled=True, **kw)
        with self.assertRaises(ValueError):
            ChallengeAckGuard(None, rcv_nxt=0)

    def test_unknown_kind_and_clock_regression_raise(self):
        g = self.guard()
        with self.assertRaises(ValueError):
            g.on_segment(Segment("bogus", 1000), 0.0)
        g.on_segment(Segment("rst", 1001), 1.0)
        with self.assertRaises(ValueError):
            g.on_segment(Segment("rst", 1001), 0.5)

    def test_paired_model_deterministic_and_honest(self):
        a = paired_model(trials=200, guesses=2000)
        b = paired_model(trials=200, guesses=2000)
        self.assertEqual(a, b)
        w = a["windows"][str(1 << 20)]
        self.assertGreater(w["legacy_kill_rate"], 0.2)
        self.assertEqual(w["guard_offpath_kill_rate"], 0.0)
        # Honest negative: on-path observer of the challenge ack
        # gains the exact seq; guard buys only +1 packet there.
        self.assertEqual(w["guard_onpath_kill_rate"],
                         w["legacy_kill_rate"])
        self.assertLessEqual(a["reflection"]["challenges_sent"], 11)


if __name__ == "__main__":
    unittest.main()
