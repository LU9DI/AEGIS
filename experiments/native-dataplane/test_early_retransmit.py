import unittest

from early_retransmit import (
    EarlyRetransmitConfig,
    on_duplicate_ack,
    run_paired_model,
)

ON = EarlyRetransmitConfig(enabled=True, authenticated_ack=True)
OFF = EarlyRetransmitConfig()


def decide(cfg=ON, **kw):
    base = dict(flight_segments=3, dupack_count=1, unsent_segments=4,
                cwnd_segments=3, rwnd_segments=8)
    base.update(kw)
    return on_duplicate_ack(cfg, **base)


class TestEarlyRetransmit(unittest.TestCase):
    def test_default_off_is_legacy(self):
        self.assertEqual(decide(OFF, dupack_count=2).action, "none")
        d = decide(OFF, flight_segments=8, dupack_count=3, cwnd_segments=8)
        self.assertEqual((d.action, d.early), ("fast_retransmit", False))

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            decide(EarlyRetransmitConfig(enabled=True))

    def test_thresholds_by_flight(self):
        self.assertEqual([ON.dupthresh(f) for f in (2, 3, 4, 5, 32)],
                         [1, 2, 2, 3, 3])
        self.assertEqual([OFF.dupthresh(f) for f in (2, 3, 4)], [3, 3, 3])

    def test_early_retransmit_small_flight(self):
        d = decide(flight_segments=2, dupack_count=1, cwnd_segments=2)
        self.assertEqual((d.action, d.early), ("fast_retransmit", True))
        d = decide(dupack_count=2)
        self.assertEqual((d.action, d.early), ("fast_retransmit", True))

    def test_limited_transmit_clocks_new_data(self):
        d = decide(flight_segments=8, dupack_count=1, cwnd_segments=8, rwnd_segments=16)
        self.assertEqual(d.action, "limited_transmit")
        d = decide(flight_segments=8, dupack_count=2, cwnd_segments=8,
                   limited_sent=1, rwnd_segments=16)
        self.assertEqual(d.action, "limited_transmit")

    def test_limited_transmit_bounds(self):
        # app-limited: nothing to send
        self.assertEqual(decide(flight_segments=8, cwnd_segments=8, rwnd_segments=16,
                                unsent_segments=0).action, "none")
        # receiver window full
        self.assertEqual(decide(flight_segments=8, cwnd_segments=8,
                                rwnd_segments=8).action, "none")
        # flight already at cwnd+2
        self.assertEqual(decide(flight_segments=10, cwnd_segments=8,
                                rwnd_segments=16, limited_sent=2).action,
                         "none")
        # beyond first max_limited dupacks (large flight, below thresh
        # impossible at 3, so use max_limited=0 config)
        cfg = EarlyRetransmitConfig(enabled=True, authenticated_ack=True,
                                    max_limited=0)
        self.assertEqual(decide(cfg, flight_segments=8, rwnd_segments=16,
                                cwnd_segments=8).action, "none")

    def test_in_recovery_no_action(self):
        self.assertEqual(decide(dupack_count=2, in_recovery=True).action,
                         "none")

    def test_impossible_dupack_count_rejected(self):
        with self.assertRaises(ValueError):
            decide(flight_segments=2, dupack_count=2, cwnd_segments=2)

    def test_invalid_inputs_rejected(self):
        for kw in (dict(flight_segments=0), dict(dupack_count=0),
                   dict(unsent_segments=-1), dict(cwnd_segments=True),
                   dict(limited_sent=3), dict(in_recovery="yes")):
            with self.assertRaises(ValueError):
                decide(**kw)
        with self.assertRaises(ValueError):
            EarlyRetransmitConfig(enabled=True, authenticated_ack=True,
                                  max_limited=3).validate()
        with self.assertRaises(ValueError):
            EarlyRetransmitConfig(enabled=True, authenticated_ack=True,
                                  max_er_flight=1).validate()

    def test_paired_model_negatives_and_gains(self):
        r = run_paired_model(trials=2000)
        c = r["classes"]
        small = c["small_flight_loss"]
        self.assertLess(small["enabled"]["rto_fraction"],
                        small["legacy"]["rto_fraction"] - 0.3)
        # honest negative: more spurious retransmits under reordering
        reo = c["reorder_no_loss"]
        self.assertGreater(reo["enabled"]["spurious_fraction"],
                           reo["legacy"]["spurious_fraction"])
        # honest negative: tail loss unchanged (no dupacks at all)
        tail = c["tail_loss"]
        self.assertEqual(tail["enabled"]["rto_fraction"], 1.0)
        self.assertEqual(tail["legacy"]["rto_fraction"], 1.0)
        # app-limited: no limited sends, ER alone still helps
        app = c["app_limited_small_loss"]
        self.assertEqual(app["enabled"]["limited_sent_mean"], 0)
        self.assertLess(app["enabled"]["rto_fraction"],
                        app["legacy"]["rto_fraction"])
        # determinism
        self.assertEqual(r, run_paired_model(trials=2000))


if __name__ == "__main__":
    unittest.main()
