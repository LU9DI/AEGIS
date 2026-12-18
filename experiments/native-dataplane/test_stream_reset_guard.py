import unittest

from stream_reset_guard import ResetGuardConfig, StreamResetGuard, run_paired_model


def enabled(**kw):
    return StreamResetGuard(
        ResetGuardConfig(enabled=True, authenticated_control=True, **kw))


def wasted(g, now):
    return g.on_stream_reset(now, age_s=0.0, bytes_transferred=0,
                             authenticated=True)


class StreamResetGuardTests(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        g = StreamResetGuard()
        self.assertEqual(g.admit_new_stream(0.0).action, "legacy_passthrough")
        self.assertEqual(wasted(g, 1.0).action, "legacy_passthrough")
        self.assertEqual(g.on_stream_complete(
            2.0, age_s=0.0, bytes_transferred=0,
            authenticated=False).action, "legacy_passthrough")
        self.assertEqual(g.state, "open")
        self.assertIsNone(g.tokens)  # no state kept when off
        self.assertEqual(g.wasted_resets, 0)

    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            ResetGuardConfig(enabled=True, authenticated_control=False)
        with self.assertRaises(ValueError):
            ResetGuardConfig(enabled=True, authenticated_control=True,
                             refill_per_s=0)
        with self.assertRaises(ValueError):
            ResetGuardConfig(enabled=True, authenticated_control=True,
                             completion_credit=2)

    def test_useful_reset_is_free(self):
        g = enabled()
        d = g.on_stream_reset(0.0, age_s=0.1, bytes_transferred=100_000,
                              authenticated=True)
        self.assertEqual(d.action, "reset_free_useful_stream")
        d = g.on_stream_reset(0.1, age_s=5.0, bytes_transferred=0,
                              authenticated=True)
        self.assertEqual(d.action, "reset_free_useful_stream")
        self.assertEqual(g.tokens, 20.0)
        self.assertEqual(g.free_resets, 2)

    def test_wasted_resets_charge_and_throttle(self):
        g = enabled(burst_wasted_resets=3)
        for i in range(3):
            self.assertEqual(wasted(g, i * 0.01).action, "reset_charged")
        d = wasted(g, 0.03)
        self.assertEqual(d.action, "throttle_new_stream")
        self.assertEqual(g.state, "throttled")
        self.assertEqual(g.admit_new_stream(0.04).action,
                         "throttle_new_stream")
        # Cooldown expiry reopens; refill has restored some budget.
        self.assertEqual(g.admit_new_stream(10.0).action, "admit")
        self.assertGreater(g.tokens, 0)

    def test_unauthenticated_reset_never_charged(self):
        g = enabled(burst_wasted_resets=1)
        for i in range(50):
            d = g.on_stream_reset(i * 0.01, age_s=0.0, bytes_transferred=0,
                                  authenticated=False)
            self.assertEqual(d.action, "ignore_unauthenticated_reset")
        self.assertEqual(g.tokens, 1.0)  # capped refill, never spent
        self.assertEqual(g.ignored_unauthenticated, 50)
        self.assertEqual(g.state, "open")

    def test_sustained_abuse_closes_latched(self):
        g = enabled(burst_wasted_resets=1, cooldown_s=1.0,
                    max_throttle_episodes=2, refill_per_s=0.01)
        wasted(g, 0.0)
        self.assertEqual(wasted(g, 0.01).action, "throttle_new_stream")
        g.admit_new_stream(2.0)  # cooldown over
        self.assertEqual(wasted(g, 2.0).action, "close_connection")
        self.assertEqual(g.state, "closed")
        self.assertEqual(g.admit_new_stream(100.0).action, "close_connection")
        self.assertEqual(wasted(g, 100.0).action, "close_connection")

    def test_episodes_outside_window_do_not_close(self):
        g = enabled(burst_wasted_resets=1, cooldown_s=1.0,
                    max_throttle_episodes=2, episode_window_s=10.0,
                    refill_per_s=1.0)
        wasted(g, 0.0)
        wasted(g, 0.01)  # episode 1
        g.admit_new_stream(2.0)
        # Long after the window, a new exhaustion is episode 1 again.
        self.assertEqual(wasted(g, 100.0).action, "reset_charged")
        self.assertEqual(wasted(g, 100.01).action, "throttle_new_stream")
        self.assertNotEqual(g.state, "closed")

    def test_completion_credit_capped(self):
        g = enabled(burst_wasted_resets=2, completion_credit=0.5)
        wasted(g, 0.0)
        self.assertEqual(g.tokens, 1.0)
        for i in range(10):
            g.on_stream_complete(0.01 + i * 0.01, age_s=0.1,
                                 bytes_transferred=8192, authenticated=True)
        self.assertLessEqual(g.tokens, 2.0)
        # Cheap completions earn nothing.
        g2 = enabled(burst_wasted_resets=2)
        wasted(g2, 0.0)
        g2.on_stream_complete(0.01, age_s=0.1, bytes_transferred=10,
                              authenticated=True)
        self.assertAlmostEqual(g2.tokens, 1.0 + 2.0 * 0.01, places=6)

    def test_refill_capped_at_burst(self):
        g = enabled()
        wasted(g, 0.0)
        self.assertEqual(g.admit_new_stream(10_000.0).tokens, 20.0)

    def test_invalid_inputs_fail_closed(self):
        g = enabled()
        with self.assertRaises(ValueError):
            g.on_stream_reset(0.0, age_s=-1, bytes_transferred=0,
                              authenticated=True)
        with self.assertRaises(ValueError):
            g.on_stream_reset(0.0, age_s=0, bytes_transferred=-1,
                              authenticated=True)
        g.admit_new_stream(5.0)
        with self.assertRaises(ValueError):
            g.admit_new_stream(4.0)  # clock regression
        with self.assertRaises(ValueError):
            g.admit_new_stream(float("nan"))

    def test_model_direction_and_negatives(self):
        r = run_paired_model(trials=40)["scenarios"]
        atk = r["rapid_reset_attack"]
        self.assertLess(atk["guard"]["wasted_work_s"],
                        0.05 * atk["legacy"]["wasted_work_s"])
        self.assertLess(atk["guard"]["legit_p95_s"],
                        atk["legacy"]["legit_p95_s"])
        self.assertEqual(atk["guard"]["legit_rejected"], 0)
        clean = r["clean_legit"]
        self.assertAlmostEqual(clean["guard"]["legit_mean_s"],
                               clean["legacy"]["legit_mean_s"], places=9)
        # Honest negatives, asserted so they cannot silently vanish:
        burst = r["legit_burst_cancel"]
        self.assertGreater(burst["guard"]["legit_rejected"], 20)  # false pos
        recon = r["reconnect_churn"]
        self.assertGreater(recon["guard"]["wasted_work_s"],
                           0.5 * recon["legacy"]["wasted_work_s"])  # evades
        drip = r["slow_drip_below_refill"]
        self.assertAlmostEqual(drip["guard"]["wasted_work_s"],
                               drip["legacy"]["wasted_work_s"], places=9)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(trials=5), run_paired_model(trials=5))


if __name__ == "__main__":
    unittest.main()
