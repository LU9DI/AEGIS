import random
import unittest

from range_merge_planner import RangeMergePlanner, run_paired_model

KW = dict(authenticated=True, bandwidth_bps=25e6, request_overhead_s=0.08)


def on(**cfg):
    return RangeMergePlanner(enabled=True, authenticated_control=True, **cfg)


class LegacyTest(unittest.TestCase):
    def test_off_is_exact_legacy_order_and_inputs_ignored(self):
        p = RangeMergePlanner(enabled=False, max_gap_bytes="junk",
                              max_waste_ratio=None, max_span_bytes=-1)
        plan = p.plan([(100, 200), (0, 50)], authenticated=False,
                      bandwidth_bps="junk", request_overhead_s=None)
        self.assertEqual(plan.kind, "legacy")
        self.assertEqual(plan.fetches, ((100, 200), (0, 50)))
        self.assertEqual((p.plans, p.refused, p.requests_saved), (0, 0, 0))

    def test_default_is_off(self):
        self.assertEqual(RangeMergePlanner().plan([(0, 1)]).kind, "legacy")


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            RangeMergePlanner(enabled=True)

    def test_unauthenticated_plan_refused_and_counted(self):
        p = on()
        plan = p.plan([(0, 10), (20, 30)], authenticated=False,
                      bandwidth_bps=25e6, request_overhead_s=0.08)
        self.assertEqual((plan.kind, plan.fetches), ("refused", ()))
        self.assertEqual((p.refused, p.plans), (1, 0))

    def test_invalid_config_raises(self):
        for cfg in (dict(max_gap_bytes=-1), dict(max_gap_bytes=True),
                    dict(max_waste_ratio=1.0), dict(max_waste_ratio=-0.1),
                    dict(max_waste_ratio=float("nan")),
                    dict(max_span_bytes=0)):
            with self.assertRaises(ValueError, msg=str(cfg)):
                on(**cfg)

    def test_invalid_ranges_and_estimates_raise(self):
        p = on()
        for bad in ([(10, 10)], [(-1, 5)], [(0.5, 5)], [(True, 5)],
                    [(0,)], ["x"], None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                p.plan(bad, **KW)
        for kw in (dict(bandwidth_bps=0), dict(bandwidth_bps=float("inf")),
                   dict(request_overhead_s=-1), dict(request_overhead_s=None)):
            with self.assertRaises(ValueError, msg=str(kw)):
                p.plan([(0, 1)], **{**KW, **kw})


class PolicyTest(unittest.TestCase):
    def test_overlap_and_adjacent_always_merge(self):
        plan = on().plan([(50, 150), (0, 100), (150, 200)], **KW)
        self.assertEqual(plan.fetches, ((0, 200),))
        self.assertEqual((plan.useful_bytes, plan.gap_bytes), (200, 0))

    def test_small_gap_merges_large_gap_does_not(self):
        plan = on().plan([(0, 65536), (98304, 163840),
                          (10_000_000, 10_065_536)], **KW)
        self.assertEqual(plan.fetches, ((0, 163840), (10_000_000, 10_065_536)))
        self.assertEqual(plan.gap_bytes, 32768)

    def test_threshold_scales_with_bandwidth_times_overhead(self):
        ranges = [(0, 65536), (131072, 196608)]  # 64 KiB gap
        slow = on().plan(ranges, authenticated=True, bandwidth_bps=1e6,
                         request_overhead_s=0.002)  # threshold 2 KB
        self.assertEqual(slow.requests, 2)
        fast = on().plan(ranges, **KW)
        self.assertEqual(fast.requests, 1)

    def test_max_gap_cap_binds_even_on_fast_path(self):
        ranges = [(0, 10**6), (10**6 + 300 * 1024, 2 * 10**6)]
        self.assertEqual(on().plan(ranges, **KW).requests, 2)

    def test_waste_ratio_cap_blocks_gap_heavy_merge(self):
        # gap 100 KiB, useful 2x16 KiB: waste ratio would exceed 0.5
        ranges = [(0, 16384), (118784, 135168)]
        self.assertEqual(on().plan(ranges, **KW).requests, 2)

    def test_max_span_cap_blocks_giant_fetch(self):
        p = on(max_span_bytes=200_000)
        ranges = [(0, 65536), (98304, 163840), (196608, 262144)]
        plan = p.plan(ranges, **KW)
        self.assertTrue(all(e - s <= 200_000 for s, e in plan.fetches))
        self.assertEqual(plan.requests, 2)

    def test_zero_overhead_never_merges_positive_gap(self):
        plan = on().plan([(0, 65536), (65537, 131073)], authenticated=True,
                         bandwidth_bps=25e6, request_overhead_s=0.0)
        self.assertEqual(plan.requests, 2)

    def test_empty_and_single_range(self):
        self.assertEqual(on().plan([], **KW).fetches, ())
        self.assertEqual(on().plan([(5, 9)], **KW).fetches, ((5, 9),))

    def test_counters_and_coverage_invariant_random(self):
        rng = random.Random(7)
        p = on()
        for _ in range(200):
            ranges, pos = [], 0
            for _ in range(rng.randint(0, 40)):
                length = rng.randint(1, 200_000)
                ranges.append((pos, pos + length))
                pos += length + rng.randint(0, 500_000)
            plan = p.plan(ranges, **KW)
            for s, e in ranges:  # every useful byte covered
                self.assertTrue(any(fs <= s and e <= fe
                                    for fs, fe in plan.fetches))
            self.assertLessEqual(plan.requests, max(len(ranges), 0))
            if plan.fetched_bytes:
                self.assertLessEqual(
                    plan.gap_bytes / plan.fetched_bytes, 0.5 + 1e-9)
        self.assertEqual(p.plans, 200)
        self.assertGreater(p.requests_saved, 0)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_clustered_high_rtt_wins(self):
        r = self.r["clustered_high_rtt"]
        self.assertLess(r["fetches"], r["ranges"] // 10)
        self.assertLess(r["ratio"], 0.5)

    def test_negative_stale_estimate_is_slower(self):
        self.assertGreater(self.r["stale_estimate"]["ratio"], 1.3)

    def test_negative_sparse_and_low_rtt_no_win(self):
        self.assertGreaterEqual(self.r["sparse_large_gaps"]["ratio"], 1.0)
        self.assertGreaterEqual(self.r["low_rtt_slow_link"]["ratio"], 1.0)

    def test_quiet_is_noop_and_deterministic(self):
        self.assertEqual(self.r["quiet_few_ranges"]["ratio"], 1.0)
        self.assertEqual(run_paired_model(), self.r)


if __name__ == "__main__":
    unittest.main()
