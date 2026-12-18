import unittest

from blocked_signal_guard import BlockedSignalGuard

CONN = ("conn",)
S1 = ("stream", 1)
S2 = ("stream", 2)


def on(**kw):
    return BlockedSignalGuard(enabled=True, authenticated_control=True, **kw)


def decide(g, scope=CONN, limit=65536, pending=1000, now=0, auth=True):
    return g.decide(scope, limit=limit, pending_bytes=pending, now_ms=now,
                    authenticated_feedback=auth)


class LegacyTest(unittest.TestCase):
    def test_off_emits_every_attempt(self):
        g = BlockedSignalGuard()
        for now in range(0, 100, 5):
            d = decide(g, now=now, auth=False)
            self.assertTrue(d.emit)
            self.assertEqual(d.reason, "legacy")
        self.assertEqual(g.tracked_scopes, 0)
        self.assertTrue(all(v == 0 for v in g.counters.values()))

    def test_off_no_pending_no_emit(self):
        g = BlockedSignalGuard()
        self.assertFalse(decide(g, pending=0, auth=False).emit)

    def test_off_ignores_limit_regression(self):
        g = BlockedSignalGuard()
        self.assertTrue(decide(g, limit=100, now=0, auth=False).emit)
        self.assertTrue(decide(g, limit=50, now=1, auth=False).emit)


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            BlockedSignalGuard(enabled=True)

    def test_unauthenticated_report_raises_state_intact(self):
        g = on()
        decide(g, now=0)
        with self.assertRaises(ValueError):
            decide(g, now=10, auth=False)
        self.assertEqual(g.counters["unauthenticated_rejected"], 1)
        # State intact: still coalesced against the t=0 signal.
        self.assertFalse(decide(g, now=10).emit)

    def test_limit_regression_raises_state_intact(self):
        g = on()
        decide(g, limit=1000, now=0)
        with self.assertRaises(ValueError):
            decide(g, limit=999, now=10)
        self.assertEqual(g.counters["limit_regression_rejected"], 1)
        self.assertFalse(decide(g, limit=1000, now=10).emit)

    def test_clock_regression_raises(self):
        g = on()
        decide(g, now=100)
        with self.assertRaises(ValueError):
            decide(g, now=99)
        self.assertEqual(g.counters["clock_regression_rejected"], 1)

    def test_malformed_input_raises(self):
        g = on()
        for kw in (dict(limit=True), dict(limit=-1), dict(pending=-1),
                   dict(pending=1.5), dict(now=-1)):
            with self.assertRaises(ValueError):
                decide(g, **kw)
        with self.assertRaises(ValueError):
            decide(g, scope=("stream", -1))
        with self.assertRaises(ValueError):
            decide(g, scope=("bogus",))
        self.assertEqual(g.tracked_scopes, 0)

    def test_bad_config_raises(self):
        with self.assertRaises(ValueError):
            on(min_resignal_ms=0)
        with self.assertRaises(ValueError):
            on(min_resignal_ms=500, max_resignal_ms=100)
        with self.assertRaises(ValueError):
            on(max_tracked_scopes=0)

    def test_scope_cap_fail_closed_no_eviction(self):
        g = on(max_tracked_scopes=2)
        decide(g, scope=S1, now=0)
        decide(g, scope=S2, now=0)
        with self.assertRaises(ValueError):
            decide(g, scope=("stream", 3), now=0)
        self.assertEqual(g.counters["scope_cap_rejected"], 1)
        # Existing scopes were not evicted/reset.
        self.assertFalse(decide(g, scope=S1, now=10).emit)


class CoalescingTest(unittest.TestCase):
    def test_first_immediate_then_coalesced(self):
        g = on()
        d = decide(g, now=0)
        self.assertTrue(d.emit)
        self.assertEqual(d.reason, "first")
        d = decide(g, now=5)
        self.assertFalse(d.emit)
        self.assertEqual(d.reason, "coalesced")
        self.assertEqual(d.next_eligible_ms, 200)

    def test_resignal_backoff_schedule(self):
        g = on()  # 200, 400, 800, 1600, 3200, cap 5000
        emits = [now for now in range(0, 20001, 5) if decide(g, now=now).emit]
        self.assertEqual(emits, [0, 200, 600, 1400, 3000, 6200, 11200, 16200])

    def test_new_epoch_emits_immediately(self):
        g = on()
        decide(g, limit=1000, now=0)
        d = decide(g, limit=2000, now=10)  # still blocked at higher limit
        self.assertTrue(d.emit)
        self.assertEqual(d.reason, "new_epoch")
        self.assertEqual(d.signals_in_epoch, 1)
        # And coalescing restarts from the new epoch's first signal.
        self.assertFalse(decide(g, limit=2000, now=20).emit)
        self.assertTrue(decide(g, limit=2000, now=210).emit)

    def test_no_pending_suppresses_and_keeps_rate_limit(self):
        g = on()
        decide(g, now=0)
        d = decide(g, pending=0, now=10)
        self.assertFalse(d.emit)
        self.assertEqual(d.reason, "no_pending")
        # Flapping pending 0 -> >0 does not reset the coalescing clock.
        self.assertFalse(decide(g, now=20).emit)
        self.assertTrue(decide(g, now=200).emit)

    def test_epoch_cap(self):
        g = on(min_resignal_ms=1, max_resignal_ms=1, max_signals_per_epoch=3)
        emits = [now for now in range(10) if decide(g, now=now).emit]
        self.assertEqual(emits, [0, 1, 2])
        self.assertEqual(decide(g, now=10).reason, "epoch_cap")
        # A new epoch lifts the cap.
        self.assertTrue(decide(g, limit=99999, now=11).emit)

    def test_scopes_independent(self):
        g = on()
        self.assertTrue(decide(g, scope=CONN, now=0).emit)
        self.assertTrue(decide(g, scope=S1, now=0).emit)
        self.assertFalse(decide(g, scope=CONN, now=5).emit)
        self.assertFalse(decide(g, scope=S1, now=5).emit)
        self.assertEqual(g.tracked_scopes, 2)

    def test_forget_frees_scope_and_requires_auth(self):
        g = on(max_tracked_scopes=1)
        decide(g, scope=S1, now=0)
        with self.assertRaises(ValueError):
            g.forget(S1)
        self.assertTrue(g.forget(S1, authenticated_feedback=True))
        self.assertFalse(g.forget(S1, authenticated_feedback=True))
        self.assertTrue(decide(g, scope=S2, now=0).emit)

    def test_counters(self):
        g = on()
        decide(g, now=0)
        decide(g, now=5)
        decide(g, now=200)
        decide(g, pending=0, now=300)
        self.assertEqual(g.counters["emitted_first"], 1)
        self.assertEqual(g.counters["emitted_resignal"], 1)
        self.assertEqual(g.counters["suppressed_coalesced"], 1)
        self.assertEqual(g.counters["suppressed_no_pending"], 1)


if __name__ == "__main__":
    unittest.main()
