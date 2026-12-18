import unittest

from weighted_deficit_scheduler import (
    DrrConfig, WeightedDeficitScheduler, run_paired_model)


def make(enabled=True, quantum=8192, **kw):
    return WeightedDeficitScheduler(DrrConfig(
        enabled=enabled, authenticated_ack=True,
        quantum_bytes=quantum, **kw))


class TestDrr(unittest.TestCase):
    def test_off_is_legacy_rr_one_frame_each(self):
        s = make(enabled=False)
        s.register("big", weight=16)
        s.register("small", weight=1)
        for _ in range(3):
            s.enqueue("big", 16000)
            s.enqueue("small", 512)
        got = [s.next_frame() for _ in range(6)]
        self.assertEqual([g[0] for g in got],
                         ["big", "small"] * 3)  # weights ignored

    def test_enable_requires_authenticated_ack(self):
        with self.assertRaises(ValueError):
            WeightedDeficitScheduler(DrrConfig(enabled=True))

    def test_byte_fairness_equal_weights(self):
        s = make()
        s.register("big")
        s.register("small")
        for _ in range(2000):
            s.enqueue("big", 16000)
            s.enqueue("small", 512)
        for _ in range(2000):
            s.next_frame()
        st = s.stats()
        ratio = st["big"]["sent_bytes"] / st["small"]["sent_bytes"]
        self.assertLess(ratio, 1.5)   # legacy would be ~32x

    def test_weight_share(self):
        s = make()
        s.register("hi", weight=4)
        s.register("lo", weight=1)
        for _ in range(5000):
            s.enqueue("hi", 1000)
            s.enqueue("lo", 1000)
        for _ in range(2500):
            s.next_frame()
        st = s.stats()
        share = st["hi"]["sent_bytes"] / (
            st["hi"]["sent_bytes"] + st["lo"]["sent_bytes"])
        self.assertAlmostEqual(share, 0.8, delta=0.05)

    def test_idle_deficit_resets_no_hoarding(self):
        s = make()
        s.register("a")
        s.register("b")
        s.enqueue("a", 100)
        for _ in range(50):
            s.enqueue("b", 1000)
        self.assertEqual(s.next_frame(), ("a", 100))
        self.assertEqual(s.deficit("a"), 0)  # leftover wiped
        s.enqueue("a", 8000)
        # a must wait its turn behind b's quantum, no banked credit.
        nxt = s.next_frame()
        self.assertEqual(nxt[0], "b")

    def test_oversize_head_banks_deficit_then_sends(self):
        s = make(quantum=4096)
        s.register("a")
        s.register("b")
        s.enqueue("a", 12000)          # > one quantum
        for _ in range(20):
            s.enqueue("b", 1000)
        seen = [s.next_frame() for _ in range(30)]
        self.assertIn(("a", 12000), seen)   # no deadlock

    def test_frame_above_cap_refused(self):
        s = make(max_deficit_bytes=16384)
        s.register("a")
        with self.assertRaises(ValueError):
            s.enqueue("a", 16385)
        # Legacy mode does not refuse (labelled legacy exact).
        s2 = make(enabled=False, max_deficit_bytes=16384)
        s2.register("a")
        s2.enqueue("a", 100000)

    def test_deficit_capped(self):
        s = make(quantum=8192, max_deficit_bytes=16384)
        s.register("a")
        s.register("b")
        s.enqueue("a", 16384)
        for _ in range(100):
            s.enqueue("b", 1000)
        for _ in range(10):
            s.next_frame()
            self.assertLessEqual(s.deficit("a"), 16384)

    def test_empty_and_unknown(self):
        s = make()
        self.assertIsNone(s.next_frame())
        s.register("a")
        self.assertIsNone(s.next_frame())
        with self.assertRaises(ValueError):
            s.enqueue("nope", 100)
        with self.assertRaises(ValueError):
            s.register("a")
        with self.assertRaises(ValueError):
            s.register("b", weight=0)
        with self.assertRaises(ValueError):
            s.register("b", weight=17)
        with self.assertRaises(ValueError):
            s.enqueue("a", 0)
        with self.assertRaises(ValueError):
            s.enqueue("a", True)

    def test_invalid_config(self):
        with self.assertRaises(ValueError):
            WeightedDeficitScheduler(DrrConfig(
                enabled=True, authenticated_ack=True, quantum_bytes=0))
        with self.assertRaises(ValueError):
            WeightedDeficitScheduler(DrrConfig(
                enabled=True, authenticated_ack=True,
                quantum_bytes=8192, max_deficit_bytes=4096))

    def test_no_starvation_low_weight(self):
        s = make()
        s.register("hi", weight=16)
        s.register("lo", weight=1)
        for _ in range(5000):
            s.enqueue("hi", 1460)
            s.enqueue("lo", 1460)
        for _ in range(1700):
            s.next_frame()
        self.assertGreater(s.stats()["lo"]["sent_frames"], 50)

    def test_model_direction_and_negatives(self):
        r = run_paired_model(trials=200)
        b = r["burst"]
        self.assertLess(b["drr_w4_q8k"]["inter_done_ms_p50"],
                        b["legacy_rr"]["inter_done_ms_p50"])
        # Negatives asserted, not hidden:
        self.assertGreater(b["drr_weight_abuse"]["inter_done_ms_p50"],
                           b["legacy_rr"]["inter_done_ms_p50"])
        self.assertGreater(b["drr_q64k"]["inter_done_ms_p50"],
                           b["drr_w4_q8k"]["inter_done_ms_p50"])
        self.assertGreater(b["drr_q512"]["visits_mean"],
                           b["drr_w4_q8k"]["visits_mean"])
        f = r["fairness_equal_weight"]
        self.assertGreater(f["drr"]["jain_bytes_mean"],
                           f["legacy_rr"]["jain_bytes_mean"])
        self.assertLess(f["drr"]["max_min_share_ratio_mean"], 2.0)
        self.assertGreater(f["legacy_rr"]["max_min_share_ratio_mean"],
                           10.0)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=50),
                         run_paired_model(trials=50))


if __name__ == "__main__":
    unittest.main()
