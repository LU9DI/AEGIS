import unittest

from abc_cwnd import SMSS_BYTES as S, AbcConfig, AbcCwnd, paired_model

ABC = AbcConfig(enabled=True, authenticated_ack=True)


class TestAbcCwnd(unittest.TestCase):
    def test_default_off_is_legacy_per_ack(self):
        c = AbcCwnd(10 * S, 100 * S)
        self.assertEqual(c.on_ack(8 * S, 10 * S), S)  # bytes ignored
        ca = AbcCwnd(64 * S, 32 * S)
        self.assertAlmostEqual(ca.on_ack(8 * S, 64 * S), S / 64)

    def test_abc_slow_start_capped_at_l(self):
        c = AbcCwnd(10 * S, 100 * S, ABC)
        self.assertEqual(c.on_ack(8 * S, 10 * S), 2 * S)
        self.assertEqual(c.on_ack(S // 2, 2 * S), S // 2)

    def test_abc_congestion_avoidance_byte_proportional(self):
        c = AbcCwnd(64 * S, 32 * S, ABC)
        self.assertAlmostEqual(c.on_ack(8 * S, 64 * S), S / 8)
        # ACK-per-segment: ABC identical to legacy (no gain, honest).
        a, b = AbcCwnd(64 * S, 32 * S, ABC), AbcCwnd(64 * S, 32 * S)
        self.assertAlmostEqual(a.on_ack(S, 64 * S), b.on_ack(S, 64 * S))

    def test_ack_splitting_cannot_inflate_abc(self):
        abc, legacy = AbcCwnd(10 * S, 100 * S, ABC), AbcCwnd(10 * S, 100 * S)
        for ctl in (abc, legacy):
            remaining = 10 * S
            for _ in range(80):  # each segment ACKed in 8 slices
                ctl.on_ack(S // 8, remaining)
                remaining -= S // 8
        self.assertEqual(abc.cwnd_bytes, 20 * S)  # exactly one doubling
        self.assertEqual(legacy.cwnd_bytes, 90 * S)

    def test_app_limited_no_growth_abc_only(self):
        c = AbcCwnd(10 * S, 100 * S, ABC)
        self.assertEqual(c.on_ack(4 * S, 10 * S, app_limited=True), 0.0)
        self.assertEqual(c.cwnd_bytes, 10 * S)

    def test_dup_ack_never_grows(self):
        for cfg in (None, ABC):
            c = AbcCwnd(10 * S, 100 * S, cfg)
            self.assertEqual(c.on_ack(0, 10 * S), 0.0)
            self.assertEqual(c.cwnd_bytes, 10 * S)

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            AbcCwnd(10 * S, 100 * S, AbcConfig(enabled=True))

    def test_fail_closed_inputs(self):
        c = AbcCwnd(10 * S, 100 * S, ABC)
        for args in ((11 * S, 10 * S), (-1, 10 * S), (S, -1), (1.5, 10 * S),
                     (True, 10 * S)):
            with self.assertRaises(ValueError):
                c.on_ack(*args)
        with self.assertRaises(ValueError):
            c.on_ack(S, 10 * S, app_limited=1)
        for cfg in (AbcConfig(l_segments=3), AbcConfig(l_segments=0),
                    AbcConfig(smss_bytes=0), AbcConfig(enabled=1)):
            with self.assertRaises(ValueError):
                AbcCwnd(10 * S, 100 * S, cfg)
        for cwnd, ssthresh in ((0, S), (S, 0), (float("inf"), S), (True, S)):
            with self.assertRaises(ValueError):
                AbcCwnd(cwnd, ssthresh, ABC)

    def test_max_cwnd_hard_cap(self):
        cfg = AbcConfig(enabled=True, authenticated_ack=True, max_cwnd_bytes=11 * S)
        c = AbcCwnd(10 * S, 100 * S, cfg)
        self.assertEqual(c.on_ack(8 * S, 10 * S), S)
        self.assertEqual(c.on_ack(8 * S, 10 * S), 0.0)
        self.assertEqual(c.cwnd_bytes, 11 * S)

    def test_paired_model_direction_and_negatives(self):
        r = paired_model(trials=200)
        ss = r["slow_start_10_to_256_ack_every_uniform_1_2_4_8"]
        self.assertLess(ss["abc"]["rounds_p50"], ss["legacy"]["rounds_p50"])
        ca = r["congestion_avoidance_64seg_20_rounds"]
        self.assertGreater(ca["abc"]["final_cwnd_segments_p50"],
                           ca["legacy"]["final_cwnd_segments_p50"])
        fixed = r["slow_start_fixed_ack_every"]
        # Negative: decimation 8 > L=2, ABC still far from ideal 5 rounds.
        self.assertGreater(fixed["ack_every_8"]["abc"]["rounds"],
                           fixed["ack_every_1"]["abc"]["rounds"])
        # Negative: ABC per-ACK increase burstier than legacy.
        self.assertEqual(fixed["ack_every_4"]["abc"]["max_ack_increase_segments"], 2.0)
        self.assertEqual(fixed["ack_every_4"]["legacy"]["max_ack_increase_segments"], 1.0)
        split = r["ack_splitting_x8_slow_start_10_to_256"]
        self.assertLess(split["abc"]["final_cwnd_segments"],
                        split["legacy"]["final_cwnd_segments"])


if __name__ == "__main__":
    unittest.main()
