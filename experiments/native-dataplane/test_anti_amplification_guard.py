"""Standalone unittest suite for the anti-amplification guard slice."""
import random
import unittest

from anti_amplification_guard import AntiAmplificationGuard, run_paired_model


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return AntiAmplificationGuard(enabled=True, **kw)


class LegacyTests(unittest.TestCase):
    def test_default_off_is_exact_legacy(self):
        g = AntiAmplificationGuard()
        for d in (g.observe_received("p", 100, 0.0),
                  g.authorize_send("p", 10**9, 0.0),
                  g.mark_validated("p", 0.0),
                  g.forget("p", 0.0)):
            self.assertEqual(d.kind, "legacy")
            self.assertIsNone(d.allowed_bytes)
        self.assertEqual((g.decisions, g.refused, g.tracked_peers()),
                         (0, 0, 0))

    def test_off_ignores_malformed_everything(self):
        g = AntiAmplificationGuard(enabled=False, factor="junk",
                                   idle_timeout_s=None,
                                   max_tracked_peers=-1)
        self.assertEqual(g.authorize_send(None, "x", float("nan")).kind,
                         "legacy")
        self.assertEqual(g.observe_received([], -5, -1).kind, "legacy")


class FailClosedTests(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            AntiAmplificationGuard(enabled=True)
        with self.assertRaises(ValueError):
            AntiAmplificationGuard(enabled=True, authenticated_control=1)

    def test_bad_config_rejected(self):
        for kw in ({"factor": 0.5}, {"factor": 10.5}, {"factor": True},
                   {"factor": float("inf")}, {"idle_timeout_s": 0},
                   {"idle_timeout_s": float("nan")},
                   {"max_tracked_peers": 0}, {"max_tracked_peers": 2.5},
                   {"scan_interval_s": -1}):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled(**kw)

    def test_unauthenticated_calls_refused_and_change_nothing(self):
        g = enabled()
        g.observe_received("p", 1200, 0.0, authenticated=True)
        for d in (g.observe_received("p", 10**6, 0.0),
                  g.mark_validated("p", 0.0),
                  g.authorize_send("p", 100, 0.0),
                  g.forget("p", 0.0)):
            self.assertEqual((d.kind, d.allowed_bytes), ("refused", 0))
        self.assertEqual(g.refused, 4)
        # Forged validation/budget did not take: still capped at 3*1200.
        d = g.authorize_send("p", 10**6, 0.0, authenticated=True)
        self.assertEqual(d.allowed_bytes, 3600)

    def test_malformed_inputs_raise_when_enabled(self):
        g = enabled()
        bad = [lambda: g.observe_received("", 1, 0.0, authenticated=True),
               lambda: g.observe_received(None, 1, 0.0, authenticated=True),
               lambda: g.observe_received("p", -1, 0.0, authenticated=True),
               lambda: g.observe_received("p", True, 0.0, authenticated=True),
               lambda: g.authorize_send("p", 1.5, 0.0, authenticated=True),
               lambda: g.authorize_send("p", 1, -0.1, authenticated=True),
               lambda: g.mark_validated("p", float("inf"),
                                        authenticated=True)]
        for fn in bad:
            with self.assertRaises(ValueError):
                fn()

    def test_non_monotonic_time_rejected(self):
        g = enabled()
        g.observe_received("p", 1, 5.0, authenticated=True)
        with self.assertRaises(ValueError):
            g.observe_received("p", 1, 4.0, authenticated=True)


class PolicyTests(unittest.TestCase):
    def test_budget_is_factor_times_received_minus_sent(self):
        g = enabled()
        self.assertEqual(g.authorize_send("p", 100, 0.0,
                                          authenticated=True).allowed_bytes,
                         0)  # nothing received yet
        g.observe_received("p", 200, 0.0, authenticated=True)
        d = g.authorize_send("p", 1000, 0.0, authenticated=True)
        self.assertEqual((d.kind, d.allowed_bytes, d.budget_remaining),
                         ("partial", 600, 0))
        d = g.authorize_send("p", 1, 0.0, authenticated=True)
        self.assertEqual((d.kind, d.allowed_bytes), ("blocked", 0))
        g.observe_received("p", 100, 0.0, authenticated=True)  # +300 budget
        d = g.authorize_send("p", 300, 0.0, authenticated=True)
        self.assertEqual((d.kind, d.allowed_bytes), ("allowed", 300))

    def test_fractional_factor_floors(self):
        g = enabled(factor=2.5)
        g.observe_received("p", 101, 0.0, authenticated=True)
        d = g.authorize_send("p", 1000, 0.0, authenticated=True)
        self.assertEqual(d.allowed_bytes, 252)  # floor(2.5*101)

    def test_peers_have_independent_budgets(self):
        g = enabled()
        g.observe_received("a", 1000, 0.0, authenticated=True)
        self.assertEqual(g.authorize_send("b", 100, 0.0,
                                          authenticated=True).allowed_bytes,
                         0)
        self.assertEqual(g.authorize_send("a", 3000, 0.0,
                                          authenticated=True).allowed_bytes,
                         3000)

    def test_validation_lifts_budget_then_marker_expires(self):
        g = enabled(idle_timeout_s=30.0)
        g.observe_received("p", 100, 0.0, authenticated=True)
        g.mark_validated("p", 1.0, authenticated=True)
        d = g.authorize_send("p", 10**6, 2.0, authenticated=True)
        self.assertEqual((d.kind, d.allowed_bytes), ("validated", 10**6))
        # Sends do not refresh the marker: 31 s after validation it is
        # gone and the peer is unvalidated with a fresh (empty) budget.
        d = g.authorize_send("p", 10, 32.0, authenticated=True)
        self.assertEqual((d.kind, d.allowed_bytes), ("blocked", 0))
        self.assertEqual(g.validations, 1)

    def test_unvalidated_entry_expires_from_last_received(self):
        g = enabled(idle_timeout_s=10.0)
        g.observe_received("p", 1000, 0.0, authenticated=True)
        # Send attempts do not refresh: still expires at t>10.
        g.authorize_send("p", 10, 9.0, authenticated=True)
        d = g.authorize_send("p", 10, 10.5, authenticated=True)
        self.assertEqual(d.allowed_bytes, 0)

    def test_table_full_refuses_new_peer_evicts_nobody(self):
        g = enabled(max_tracked_peers=2, idle_timeout_s=10.0)
        g.observe_received("a", 100, 0.0, authenticated=True)
        g.observe_received("b", 100, 0.0, authenticated=True)
        d = g.observe_received("c", 1200, 1.0, authenticated=True)
        self.assertEqual((d.kind, d.reason), ("refused", "table_full"))
        self.assertEqual(g.table_full, 1)
        # Existing peer keeps its budget.
        self.assertEqual(g.authorize_send("a", 300, 1.0,
                                          authenticated=True).allowed_bytes,
                         300)
        # After expiry a new peer fits again.
        d = g.observe_received("c", 1200, 11.0, authenticated=True)
        self.assertEqual(d.kind, "allowed")

    def test_forget_frees_slot_and_budget(self):
        g = enabled(max_tracked_peers=1)
        g.observe_received("a", 100, 0.0, authenticated=True)
        g.forget("a", 0.0, authenticated=True)
        d = g.observe_received("b", 100, 0.0, authenticated=True)
        self.assertEqual(d.kind, "allowed")
        self.assertEqual(g.tracked_peers(), 1)

    def test_invariant_random_traffic_never_exceeds_factor(self):
        rng = random.Random(20261218)
        g = enabled(factor=3.0)
        received, sent = {}, {}
        for step in range(2000):
            peer = f"p{rng.randint(0, 19)}"
            if rng.random() < 0.5:
                n = rng.randint(0, 1500)
                g.observe_received(peer, n, step * 0.001,
                                   authenticated=True)
                received[peer] = received.get(peer, 0) + n
            else:
                d = g.authorize_send(peer, rng.randint(0, 5000),
                                     step * 0.001, authenticated=True)
                sent[peer] = sent.get(peer, 0) + d.allowed_bytes
            self.assertLessEqual(sent.get(peer, 0),
                                 3 * received.get(peer, 0))


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_spoofed_amplification_bounded_at_factor(self):
        s = self.r["spoofed_small_initial"]
        self.assertEqual(s["guard_amplification"], 3.0)
        self.assertGreater(s["legacy_amplification"], 20)
        self.assertLess(s["reflected_ratio"], 0.15)

    def test_padded_attacker_ratio_bounded_absolute_grows(self):
        s = self.r["spoofed_padded_initial"]
        self.assertLessEqual(s["guard_amplification"], 3.0)
        self.assertGreater(s["guard_reflected"],
                           self.r["spoofed_small_initial"]["guard_reflected"])

    def test_factor_misconfig_scales_bound(self):
        self.assertGreater(self.r["spoofed_factor_10"]["guard_amplification"],
                           9.0)

    def test_legit_delayed_but_completes(self):
        s = self.r["legit_padded_ack_validates"]
        self.assertGreater(s["clients_delayed"], 0)
        self.assertGreater(s["mean_ratio"], 1.0)
        self.assertLess(s["mean_ratio"], 2.0)  # at most ~1 extra RTT

    def test_ack_loss_worse_than_no_loss(self):
        self.assertGreater(self.r["legit_ack_loss_20pct"]["guard_mean_s"],
                           self.r["legit_padded_ack_validates"]["guard_mean_s"])
        self.assertGreater(self.r["legit_ack_loss_20pct"]["guard_p95_s"],
                           self.r["legit_padded_ack_validates"]["guard_p95_s"])

    def test_noops_are_exact(self):
        self.assertEqual(self.r["legit_small_flight"]["mean_ratio"], 1.0)
        self.assertEqual(self.r["legit_small_flight"]["clients_delayed"], 0)
        self.assertEqual(self.r["validated_attacker_noop"]["ratio"], 1.0)

    def test_table_flood_negative_quantified(self):
        s = self.r["table_flood"]
        self.assertEqual(s["legit_admitted_during_flood"], 0)
        self.assertTrue(s["admitted_after_expiry"])

    def test_deterministic(self):
        self.assertEqual(run_paired_model(), self.r)


if __name__ == "__main__":
    unittest.main()
