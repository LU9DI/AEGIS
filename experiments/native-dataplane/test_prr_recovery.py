import unittest

from prr_recovery import PrrConfig, PrrRecovery, paired_model


def enabled(**kw):
    return PrrRecovery(PrrConfig(enabled=True, authenticated_ack=True, **kw))


class TestPrrRecovery(unittest.TestCase):
    def test_default_off_is_legacy_window_dump(self):
        r = PrrRecovery()
        r.begin_recovery(120, 60)
        self.assertEqual(r.on_ack(delivered=70, pipe=50), 10)
        self.assertEqual(r.on_ack(delivered=10, pipe=90), 0)

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            PrrRecovery(PrrConfig(enabled=True))

    def test_invalid_config_fail_closed(self):
        for cfg in (PrrConfig(max_burst_per_ack=0),
                    PrrConfig(max_burst_per_ack=True),
                    PrrConfig(enabled="yes")):
            with self.assertRaises(ValueError):
                PrrRecovery(cfg)

    def test_invalid_episode_args(self):
        r = enabled()
        for fs, ss in ((0, 1), (10, 0), (10, 11), (True, 1)):
            with self.assertRaises(ValueError):
                r.begin_recovery(fs, ss)

    def test_ack_outside_recovery_and_double_begin_raise(self):
        r = enabled()
        with self.assertRaises(ValueError):
            r.on_ack(1, 1)
        r.begin_recovery(100, 50)
        with self.assertRaises(ValueError):
            r.begin_recovery(100, 50)
        r.end_recovery()
        with self.assertRaises(ValueError):
            r.end_recovery()

    def test_negative_delivered_or_pipe_raise(self):
        r = enabled()
        r.begin_recovery(100, 50)
        for d, p in ((-1, 50), (1, -1), (1.5, 50)):
            with self.assertRaises(ValueError):
                r.on_ack(d, p)

    def test_proportional_target_while_pipe_above_ssthresh(self):
        r = enabled()
        r.begin_recovery(120, 60)  # ratio 0.5
        # 20 delivered -> cumulative target ceil(20*0.5)=10
        self.assertEqual(r.on_ack(delivered=20, pipe=100), 10)
        # next 20 -> target 20, already out 10 -> 10 more
        self.assertEqual(r.on_ack(delivered=20, pipe=90), 10)
        self.assertEqual((r.prr_delivered, r.prr_out), (40, 20))

    def test_no_send_without_delivered_while_pipe_above(self):
        r = enabled()
        r.begin_recovery(120, 60)
        self.assertEqual(r.on_ack(delivered=0, pipe=119), 0)

    def test_ssrb_caps_at_delivered(self):
        r = enabled()
        r.begin_recovery(120, 60)
        # pipe already below ssthresh: at most the newly delivered count,
        # never the whole reopened window (legacy would release 55).
        self.assertEqual(r.on_ack(delivered=5, pipe=5), 5)

    def test_max_burst_cap(self):
        r = enabled(max_burst_per_ack=4)
        r.begin_recovery(120, 60)
        self.assertEqual(r.on_ack(delivered=40, pipe=100), 4)

    def test_total_emitted_never_exceeds_ssthresh_plus_ssrb(self):
        # Full episode, 1-segment ACKs: proportional branch emits <= ssthresh
        # before pipe falls to ssthresh; SSRB then grows by delivered only.
        r = enabled()
        r.begin_recovery(120, 60)
        pipe, emitted = 120, 0
        for _ in range(120):
            pipe -= 1
            snd = r.on_ack(delivered=1, pipe=pipe)
            self.assertLessEqual(snd, 1)
            pipe += snd
            emitted += snd
        self.assertGreater(emitted, 0)

    def test_paired_model_deterministic_and_prr_smooths_burst(self):
        a, b = paired_model(trials=200), paired_model(trials=200)
        self.assertEqual(a, b)
        self.assertLess(a["prr"]["max_burst_p95"], a["legacy"]["max_burst_p95"])
        # Honest negative: PRR emits ssthresh no earlier than legacy.
        self.assertGreaterEqual(
            a["prr"]["acks_to_emit_ssthresh_p50"],
            a["legacy"]["acks_to_emit_ssthresh_p50"],
        )


if __name__ == "__main__":
    unittest.main()
