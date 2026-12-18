import unittest

from path_migration_guard import (MigrationConfig, PathMigrationGuard,
                                  paired_model)

KEY = b"k" * 32


def guard(**kw):
    return PathMigrationGuard("conn-1", "203.0.113.7:5000",
                              MigrationConfig(enabled=True, session_key=KEY, **kw))


class TestPathMigrationGuard(unittest.TestCase):
    def test_default_off_is_legacy_exact(self):
        g = PathMigrationGuard("c", "203.0.113.7:5000")
        self.assertEqual(g.on_packet(address="203.0.113.7:5000", nbytes=100,
                                     now=0.0).action, "deliver")
        out = g.on_packet(address="198.51.100.9:6000", nbytes=100, now=0.1)
        self.assertEqual((out.action, out.challenge_token, out.send_budget_bytes),
                         ("drop", None, 0))
        self.assertFalse(g.record_sent(address="198.51.100.9:6000",
                                       nbytes=1, now=0.2))
        self.assertEqual(g.validated_address, "203.0.113.7:5000")

    def test_enabling_requires_session_key_and_factor_cap(self):
        with self.assertRaises(ValueError):
            PathMigrationGuard("c", "a:1", MigrationConfig(enabled=True))
        with self.assertRaises(ValueError):
            PathMigrationGuard("c", "a:1", MigrationConfig(
                enabled=True, session_key=b"short"))
        with self.assertRaises(ValueError):
            guard(amplification_factor=4)

    def test_port_only_rebinding_retains_cwnd(self):
        g = guard()
        out = g.on_packet(address="203.0.113.7:6000", nbytes=1200, now=0.0)
        self.assertEqual(out.action, "challenge")
        v = g.on_path_response(address="203.0.113.7:6000",
                               token=out.challenge_token, now=0.05,
                               cwnd_segments=48.0)
        self.assertTrue(v.validated)
        self.assertEqual((v.change_kind, v.cwnd_segments, v.reset_rtt_estimator),
                         ("port_only", 48.0, False))
        self.assertEqual(g.validated_address, "203.0.113.7:6000")

    def test_address_change_resets_cwnd_and_rtt(self):
        g = guard()
        out = g.on_packet(address="198.51.100.9:6000", nbytes=1200, now=0.0)
        v = g.on_path_response(address="198.51.100.9:6000",
                               token=out.challenge_token, now=0.05,
                               cwnd_segments=48.0)
        self.assertEqual((v.change_kind, v.cwnd_segments, v.reset_rtt_estimator),
                         ("address", 10.0, True))

    def test_spoof_does_not_interrupt_or_steal_validated_flow(self):
        g = guard()
        g.on_packet(address="198.51.100.9:6000", nbytes=64, now=0.0)
        # Legitimate validated traffic still delivered, unlimited budget.
        out = g.on_packet(address="203.0.113.7:5000", nbytes=64, now=0.01)
        self.assertEqual((out.action, out.send_budget_bytes), ("deliver", None))
        self.assertTrue(g.record_sent(address="203.0.113.7:5000",
                                      nbytes=10 ** 6, now=0.02))
        # Wrong echo / echo from wrong source: no move.
        self.assertFalse(g.on_path_response(
            address="198.51.100.9:6000", token=b"x" * 16, now=0.03,
            cwnd_segments=48.0).validated)
        self.assertEqual(g.validated_address, "203.0.113.7:5000")

    def test_anti_amplification_budget_is_hard_cap(self):
        g = guard()
        out = g.on_packet(address="198.51.100.9:6000", nbytes=100, now=0.0)
        # Budget = 3*100 - 64 (challenge) = 236.
        self.assertEqual(out.send_budget_bytes, 236)
        self.assertTrue(g.record_sent(address="198.51.100.9:6000",
                                      nbytes=236, now=0.01))
        self.assertFalse(g.record_sent(address="198.51.100.9:6000",
                                       nbytes=1, now=0.02))
        # Tiny spoofed packet cannot even cover the challenge: deferred.
        g2 = guard()
        out2 = g2.on_packet(address="198.51.100.9:6000", nbytes=10, now=0.0)
        self.assertEqual((out2.action, out2.send_budget_bytes), ("drop", 30))

    def test_token_single_use_and_expiry(self):
        g = guard()
        out = g.on_packet(address="203.0.113.7:6000", nbytes=1200, now=0.0)
        self.assertTrue(g.on_path_response(
            address="203.0.113.7:6000", token=out.challenge_token, now=0.05,
            cwnd_segments=48.0).validated)
        self.assertFalse(g.on_path_response(
            address="203.0.113.7:6000", token=out.challenge_token, now=0.06,
            cwnd_segments=48.0).validated)  # replay
        g2 = guard()
        out2 = g2.on_packet(address="203.0.113.7:6000", nbytes=1200, now=0.0)
        self.assertFalse(g2.on_path_response(
            address="203.0.113.7:6000", token=out2.challenge_token, now=99.0,
            cwnd_segments=48.0).validated)  # expired
        self.assertEqual(g2.validated_address, "203.0.113.7:5000")

    def test_challenge_rate_limit(self):
        g = guard(min_challenge_interval_s=0.0)
        actions = []
        for i in range(6):  # distinct candidates, same instant
            actions.append(g.on_packet(address=f"198.51.100.{i}:6000",
                                       nbytes=1200, now=float(i)).action)
        self.assertEqual(actions.count("challenge"), 4)  # cap per window
        self.assertEqual(actions.count("drop"), 2)

    def test_clock_regression_and_bad_args(self):
        g = guard()
        g.on_packet(address="203.0.113.7:5000", nbytes=10, now=1.0)
        with self.assertRaises(ValueError):
            g.on_packet(address="203.0.113.7:5000", nbytes=10, now=0.5)
        with self.assertRaises(ValueError):
            g.on_packet(address="203.0.113.7:5000", nbytes=0, now=1.0)
        with self.assertRaises(ValueError):
            g.on_path_response(address="x:1", token=b"t", now=1.0,
                               cwnd_segments=0)

    def test_paired_model_negatives_and_determinism(self):
        r1, r2 = paired_model(trials=2000), paired_model(trials=2000)
        self.assertEqual(r1, r2)
        self.assertTrue(r1["emulation_not_wan"])
        self.assertLess(r1["port_only"]["guard_mean"],
                        r1["port_only"]["legacy_mean"])
        self.assertLess(r1["address"]["guard_mean"],
                        r1["address"]["legacy_mean"])
        # Address change gains less than port-only (cwnd reset, honest).
        self.assertGreater(r1["address"]["mean_delta_pct"],
                           r1["port_only"]["mean_delta_pct"])
        # Spoof victim bytes bounded but NOT zero.
        self.assertGreater(r1["spoof_victim_bytes"]["guard_mean"], 0)
        self.assertLess(r1["spoof_victim_bytes"]["guard_mean"],
                        r1["spoof_victim_bytes"]["legacy_mean"])


if __name__ == "__main__":
    unittest.main()
