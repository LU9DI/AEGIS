"""Standalone unittest suite: python3 -m unittest (no pytest needed)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from decompression_bomb_guard import DecompressionBombGuard, run_paired_model

MiB = 1 << 20


def guard(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return DecompressionBombGuard(**kw)


def admit(g, mid="m1", peer="p1", comp=100_000, **kw):
    kw.setdefault("authenticated_peer", True)
    return g.begin(mid, peer, comp, **kw)


class LegacyOff(unittest.TestCase):
    def test_off_admits_everything_and_ignores_inputs(self):
        g = DecompressionBombGuard()  # default off, invalid config ignored
        g2 = DecompressionBombGuard(enabled=False, absolute_cap_bytes=-5,
                                     ratio_cap=0.1)
        for gg in (g, g2):
            self.assertTrue(gg.begin("x", "", -1, declared_expanded_bytes=-9,
                                     nesting_depth=99).allowed)
            self.assertTrue(gg.feed("x", 10**12).allowed)
            self.assertTrue(gg.finish("x").allowed)
            self.assertEqual(gg.counters, {})
            self.assertEqual(gg.global_inflight_bytes_now, 0)


class FailClosed(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            DecompressionBombGuard(enabled=True)

    def test_bad_config_rejected(self):
        for kw in (dict(absolute_cap_bytes=0), dict(ratio_cap=0.5),
                   dict(max_nesting_depth=-1),
                   dict(per_peer_inflight_bytes=64 * MiB)):  # > global
            with self.assertRaises(ValueError, msg=str(kw)):
                guard(**kw)

    def test_unauthenticated_peer_gets_no_budget(self):
        g = guard()
        d = g.begin("m1", "p1", 1000)  # authenticated_peer defaults False
        self.assertEqual(d.action, "deny_unauthenticated")
        self.assertFalse(d.allowed)
        self.assertEqual(g.counters["deny_unauthenticated"], 1)

    def test_malformed_inputs_raise(self):
        g = guard()
        admit(g)
        with self.assertRaises(ValueError):
            admit(g)  # duplicate active id
        with self.assertRaises(ValueError):
            g.begin("", "p1", 10, authenticated_peer=True)
        with self.assertRaises(ValueError):
            g.begin("m2", "p1", -1, authenticated_peer=True)
        with self.assertRaises(ValueError):
            g.begin("m2", "p1", 10, declared_expanded_bytes=True,
                    authenticated_peer=True)
        with self.assertRaises(ValueError):
            g.feed("m1", -1)
        with self.assertRaises(ValueError):
            g.feed("nope", 1)
        with self.assertRaises(ValueError):
            g.finish("nope")


class Policy(unittest.TestCase):
    def test_legit_message_completes_and_releases(self):
        g = guard()
        self.assertTrue(admit(g, comp=10_000).allowed)
        self.assertTrue(g.feed("m1", 40_000).allowed)  # ratio 4
        self.assertEqual(g.global_inflight_bytes_now, 40_000)
        self.assertTrue(g.finish("m1").allowed)
        self.assertEqual(g.global_inflight_bytes_now, 0)

    def test_absolute_cap_aborts_and_frees(self):
        g = guard()
        admit(g, comp=10 * MiB)  # ratio allowance huge, absolute cap binds
        d = g.feed("m1", MiB + 1)
        self.assertEqual(d.action, "abort_absolute_cap")
        self.assertEqual(g.global_inflight_bytes_now, 0)
        with self.assertRaises(ValueError):
            g.feed("m1", 1)  # aborted message is gone

    def test_ratio_cap_aborts_bomb_early(self):
        g = guard()
        admit(g, comp=2_000)  # allowance = 16*2000 + 64KiB slack
        self.assertTrue(g.feed("m1", 90_000).allowed)
        d = g.feed("m1", 10_000)
        self.assertEqual(d.action, "abort_ratio_cap")
        self.assertLess(d.expanded_so_far, 200_000)  # nowhere near full bomb

    def test_slack_lets_small_legit_message_expand(self):
        g = guard()
        admit(g, comp=100)  # tiny compressed, ratio alone would allow 1600
        self.assertTrue(g.feed("m1", 50_000).allowed)  # within slack floor

    def test_streaming_compressed_grows_allowance(self):
        g = guard()
        admit(g, comp=1_000)
        d = g.feed("m1", 200_000, compressed_chunk_bytes=100_000)
        self.assertTrue(d.allowed)  # allowance grew with real input

    def test_declared_over_cap_denied_upfront(self):
        g = guard()
        d = admit(g, declared_expanded_bytes=MiB + 1)
        self.assertEqual(d.action, "deny_declared_over_cap")

    def test_declared_lie_aborts(self):
        g = guard()
        admit(g, comp=100_000, declared_expanded_bytes=50_000)
        d = g.feed("m1", 50_001)
        self.assertEqual(d.action, "abort_declared_lie")

    def test_honest_declaration_within_caps_completes(self):
        g = guard()
        admit(g, comp=100_000, declared_expanded_bytes=300_000)
        self.assertTrue(g.feed("m1", 300_000).allowed)
        self.assertTrue(g.finish("m1").allowed)

    def test_nesting_depth_cap(self):
        g = guard()
        self.assertEqual(admit(g, nesting_depth=3).action, "deny_nesting")
        self.assertTrue(admit(g, mid="m2", nesting_depth=2).allowed)

    def test_per_peer_budget_bounds_concurrency(self):
        g = guard(per_peer_inflight_bytes=MiB, global_inflight_bytes=8 * MiB)
        for i in range(4):
            admit(g, mid=f"m{i}", comp=MiB)
            self.assertTrue(g.feed(f"m{i}", MiB // 4).allowed)
        admit(g, mid="m4", comp=MiB)
        d = g.feed("m4", 1)  # peer already pins full budget
        self.assertEqual(d.action, "abort_peer_budget")
        # A different peer is unaffected by p1's exhaustion.
        admit(g, mid="m5", peer="p2", comp=MiB)
        self.assertTrue(g.feed("m5", MiB // 4).allowed)

    def test_global_budget_is_backstop_across_peers(self):
        g = guard(per_peer_inflight_bytes=MiB, global_inflight_bytes=2 * MiB)
        for i in range(2):
            admit(g, mid=f"m{i}", peer=f"p{i}", comp=MiB)
            self.assertTrue(g.feed(f"m{i}", MiB).allowed)
        admit(g, mid="m2", peer="p2", comp=MiB)
        self.assertEqual(g.feed("m2", 1).action, "abort_global_budget")

    def test_abort_frees_budget_for_next_message(self):
        g = guard(per_peer_inflight_bytes=MiB, global_inflight_bytes=MiB)
        admit(g, comp=MiB)
        self.assertEqual(g.feed("m1", MiB + 1).action, "abort_absolute_cap")
        admit(g, mid="m2", comp=MiB)
        self.assertTrue(g.feed("m2", MiB).allowed)

    def test_counters_track_outcomes(self):
        g = guard()
        admit(g, comp=2_000)
        g.feed("m1", 500_000)
        admit(g, mid="m2", comp=100_000)
        g.feed("m2", 1000)
        g.finish("m2")
        self.assertEqual(g.counters["admit"], 2)
        self.assertEqual(g.counters["abort_ratio_cap"], 1)
        self.assertEqual(g.counters["complete"], 1)


class PairedModel(unittest.TestCase):
    def test_model_direction_and_determinism(self):
        a = run_paired_model(waves=40)
        b = run_paired_model(waves=40)
        self.assertEqual(a, b)
        self.assertEqual(a["bomb_abort_rate"], 1.0)
        self.assertLess(a["guard_peak_median_bytes"],
                        a["legacy_peak_median_bytes"] // 4)
        self.assertGreater(a["legit_completion_rate"], 0.95)
        self.assertLess(a["legit_completion_rate"], 1.0)  # honest false aborts
        self.assertLess(a["processed_ratio_guard_over_legacy"], 0.25)

    def test_no_bombs_no_peak_inflation(self):
        r = run_paired_model(waves=20, bomb_fraction=0.0)
        self.assertEqual(r["bomb_total"], 0)
        self.assertLessEqual(r["guard_peak_max_bytes"],
                             r["legacy_peak_max_bytes"])


if __name__ == "__main__":
    unittest.main()
