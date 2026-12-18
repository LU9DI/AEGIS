import unittest

from zero_window_guard import (
    ZeroWindowConfig,
    ZeroWindowGuard,
    run_paired_model,
)


def enabled(**kw):
    return ZeroWindowGuard(
        ZeroWindowConfig(enabled=True, authenticated_ack=True, **kw)
    )


class TestZeroWindowGuard(unittest.TestCase):
    def test_off_is_legacy_exact(self):
        g = ZeroWindowGuard()
        self.assertEqual(g.observe(0, 100, 5000, 1460).send_bytes, 100)
        d = g.observe(10_000, 0, 5000, 0)
        self.assertEqual((d.kind, d.send_bytes), ("wait", 0))  # never probes
        self.assertEqual(g.observe(20_000, 0, 0, 0).kind, "idle")

    def test_fail_closed_without_authenticated_ack(self):
        with self.assertRaises(ValueError):
            ZeroWindowConfig(enabled=True, authenticated_ack=False)

    def test_invalid_config_and_inputs(self):
        for kw in (dict(mss_bytes=0), dict(initial_probe_ms=0),
                   dict(initial_probe_ms=10, max_probe_ms=5),
                   dict(max_probes=0), dict(max_probes=65)):
            with self.assertRaises(ValueError):
                ZeroWindowConfig(enabled=True, authenticated_ack=True, **kw)
        g = enabled()
        with self.assertRaises(ValueError):
            g.observe(0, -1, 10, 0)
        with self.assertRaises(ValueError):
            g.observe(0, 10.5, 10, 0)  # type: ignore[arg-type]
        g.observe(100, 0, 10, 0)
        with self.assertRaises(ValueError):
            g.observe(99, 0, 10, 0)  # clock regression

    def test_persist_probe_backoff_and_cap(self):
        g = enabled(initial_probe_ms=500, max_probe_ms=2000, max_probes=3)
        d = g.observe(0, 0, 5000, 0)
        self.assertEqual((d.kind, d.next_probe_at_ms), ("wait", 500))
        self.assertEqual(g.observe(499, 0, 5000, 0).kind, "wait")
        d = g.observe(500, 0, 5000, 0)
        self.assertEqual((d.kind, d.send_bytes, d.next_probe_at_ms),
                         ("probe", 1, 1500))
        d = g.observe(1500, 0, 5000, 0)
        self.assertEqual((d.kind, d.next_probe_at_ms), ("probe", 3500))
        d = g.observe(3500, 0, 5000, 0)
        self.assertEqual((d.kind, d.next_probe_at_ms), ("probe", 5500))
        self.assertEqual(g.observe(5500, 0, 5000, 0).kind, "stalled")
        # A delivered reopen update still recovers after the cap.
        self.assertEqual(g.observe(6000, 64 * 1024, 5000, 0).kind, "send")

    def test_reopen_resets_episode(self):
        g = enabled(initial_probe_ms=500)
        g.observe(0, 0, 5000, 0)
        g.observe(500, 0, 5000, 0)
        self.assertEqual(g.probes_sent, 1)
        g.observe(600, 8192, 5000, 0)
        self.assertEqual(g.probes_sent, 0)
        d = g.observe(700, 0, 5000, 0)  # fresh episode, fresh schedule
        self.assertEqual(d.next_probe_at_ms, 1200)

    def test_no_probe_when_nothing_unsent(self):
        g = enabled()
        self.assertEqual(g.observe(0, 0, 0, 0).kind, "idle")
        self.assertEqual(g.observe(10**9, 0, 0, 0).kind, "idle")

    def test_sws_hold_and_releases(self):
        g = enabled(mss_bytes=1460)
        g.observe(0, 64 * 1024, 256 * 1024, 1460)  # max window seen
        # Tiny window + data inflight: hold.
        self.assertEqual(g.observe(10, 200, 256 * 1024, 1460).kind, "wait")
        # Full MSS available: send whole MSS pieces only, no remainder.
        d = g.observe(20, 3000, 256 * 1024, 1460)
        self.assertEqual(d.send_bytes, 2920)
        # Half of max window: releases the hold (MSS flooring still
        # applies above one MSS, so 32768 -> 22*1460).
        d = g.observe(30, 32 * 1024, 256 * 1024, 1460)
        self.assertEqual(d.send_bytes, 22 * 1460)
        # Tiny window but nothing inflight: send (no ACK clock to wait on).
        self.assertEqual(g.observe(40, 200, 256 * 1024, 0).send_bytes, 200)
        # Everything unsent fits: send it all, small tail included.
        self.assertEqual(g.observe(50, 200, 150, 1460).send_bytes, 150)

    def test_paired_model_direction_and_negatives(self):
        r = run_paired_model(trials=60)
        lr = r["lost_reopen"]
        self.assertGreater(lr["legacy"]["stalled_frac"], 0.3)
        self.assertEqual(lr["guard"]["stalled_frac"], 0.0)
        self.assertLess(lr["guard"]["stall_ms"], lr["legacy"]["stall_ms"] / 5)
        sws = r["sws_trickle"]
        self.assertLess(sws["guard"]["segments"], sws["legacy"]["segments"] / 4)
        self.assertEqual(sws["guard"]["tiny_segments"], 0.0)
        # Honest negatives: completion unchanged (receiver-bound), first
        # byte delayed, probes wasted + cap hit on a legit long window.
        self.assertAlmostEqual(sws["guard"]["completion_ms"],
                               sws["legacy"]["completion_ms"], delta=1.0)
        self.assertGreater(sws["guard"]["first_send_ms"],
                           sws["legacy"]["first_send_ms"])
        lz = r["long_zero_window"]
        self.assertEqual(lz["guard"]["probes"], 12.0)
        self.assertEqual(lz["guard"]["stalled_before_reopen_frac"], 1.0)

    def test_paired_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=20),
                         run_paired_model(trials=20))


if __name__ == "__main__":
    unittest.main()
