"""Standalone unittest suite for timestamp_freshness_guard (no pytest)."""

import math
import unittest

from timestamp_freshness_guard import TimestampFreshnessGuard, run_paired_model

NOW = 1_000_000.0


def enabled(**kwargs):
    return TimestampFreshnessGuard(enabled=True, authenticated_control=True,
                                   **kwargs)


class LegacyOffTest(unittest.TestCase):
    def test_off_admits_everything_and_keeps_no_state(self):
        guard = TimestampFreshnessGuard()  # default off
        for args in [("p", NOW + 10**9, NOW + 10**9 + 1, NOW),
                     ("", float("nan"), -1, NOW),
                     (None, "junk", None, None)]:
            self.assertEqual(guard.check(*args).action, "admit")
        self.assertEqual(guard.counters, {})
        self.assertEqual(guard.peer_skew_estimate("p", NOW), 0.0)

    def test_off_ignores_invalid_config(self):
        guard = TimestampFreshnessGuard(enabled=False, max_age_s=-5,
                                        learn_rate=99)
        self.assertEqual(
            guard.check("p", NOW, NOW + 60, NOW).action, "admit")


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            TimestampFreshnessGuard(enabled=True)
        with self.assertRaises(ValueError):
            TimestampFreshnessGuard(enabled=True, authenticated_control=1)

    def test_invalid_config_rejected(self):
        for kwargs in [dict(max_future_skew_s=0), dict(max_age_s=-1),
                       dict(max_lifetime_s=float("inf")),
                       dict(learn_rate=0), dict(learn_rate=1.5),
                       dict(max_learned_skew_s=121.0),  # > future bound
                       dict(skew_half_life_s=True)]:
            with self.assertRaises(ValueError, msg=str(kwargs)):
                enabled(**kwargs)

    def test_unauthenticated_peer_denied_and_teaches_nothing(self):
        guard = enabled()
        decision = guard.check("p", NOW, NOW + 600, NOW)
        self.assertEqual(decision.action, "deny_unauthenticated")
        self.assertEqual(guard.peer_skew_estimate("p", NOW), 0.0)
        # Same message authenticated admits: the deny left no state behind.
        self.assertEqual(guard.check("p", NOW, NOW + 600, NOW,
                                     authenticated_peer=True).action, "admit")

    def test_malformed_input_raises(self):
        guard = enabled()
        bad = [("", NOW, NOW + 60, NOW), ("p", math.nan, NOW + 60, NOW),
               ("p", NOW, math.inf, NOW), ("p", True, NOW + 60, NOW),
               ("p", NOW + 60, NOW + 60, NOW), ("p", NOW + 61, NOW + 60, NOW),
               ("p", NOW, NOW + 60, "now")]
        for args in bad:
            with self.assertRaises(ValueError, msg=str(args)):
                guard.check(*args, authenticated_peer=True)


class PolicyTest(unittest.TestCase):
    def test_fresh_message_admits(self):
        guard = enabled()
        decision = guard.check("p", NOW - 10, NOW + 590, NOW,
                               authenticated_peer=True)
        self.assertEqual(decision.action, "admit")
        self.assertEqual(decision.effective_expiry, NOW + 590)

    def test_future_dated_denied(self):
        guard = enabled()
        decision = guard.check("p", NOW + 121, NOW + 721, NOW,
                               authenticated_peer=True)
        self.assertEqual(decision.action, "deny_future_dated")

    def test_lifetime_cap_denied_even_with_plausible_issue(self):
        guard = enabled()
        decision = guard.check("p", NOW - 10, NOW + 86400, NOW,
                               authenticated_peer=True)
        self.assertEqual(decision.action, "deny_lifetime_too_long")

    def test_expired_and_stale_denied(self):
        guard = enabled()
        self.assertEqual(guard.check("p", NOW - 700, NOW - 100, NOW,
                                     authenticated_peer=True).action,
                         "deny_expired")
        # Unexpired but older than max_age (lifetime exactly at the cap).
        self.assertEqual(guard.check("q", NOW - 3599, NOW + 1, NOW,
                                     authenticated_peer=True).action,
                         "admit")  # age 3599 <= 3600: boundary admits
        guard2 = enabled(max_age_s=900)
        self.assertEqual(guard2.check("q", NOW - 1000, NOW + 2000, NOW,
                                      authenticated_peer=True).action,
                         "deny_stale")

    def test_learned_skew_stops_validity_gain(self):
        # Peer clock consistently +100 s: first messages admit and teach the
        # estimate (clamped at +90); afterwards its expiry is corrected back
        # toward local time instead of granting the full +100 s.
        guard = enabled()
        for i in range(30):
            now = NOW + i * 60
            decision = guard.check("ahead", now + 90, now + 690, now,
                                   authenticated_peer=True)
            self.assertEqual(decision.action, "admit")
        estimate = guard.peer_skew_estimate("ahead", NOW + 29 * 60)
        self.assertGreater(estimate, 80.0)
        self.assertLessEqual(estimate, 90.0)
        decision = guard.check("ahead", NOW + 1800 + 90, NOW + 1800 + 690,
                               NOW + 1800, authenticated_peer=True)
        self.assertLess(decision.effective_expiry, NOW + 1800 + 620)

    def test_estimate_drag_is_clamped(self):
        # Attacker always at the future bound: estimate saturates at the
        # clamp, never at the bound itself, however many messages it sends.
        guard = enabled()
        for i in range(200):
            now = NOW + i * 60
            guard.check("atk", now + 120, now + 720, now,
                        authenticated_peer=True)
        self.assertLessEqual(guard.peer_skew_estimate("atk", NOW + 199 * 60),
                             90.0)

    def test_denied_messages_teach_nothing(self):
        guard = enabled()
        guard.check("p", NOW + 3600, NOW + 4200, NOW, authenticated_peer=True)
        self.assertEqual(guard.peer_skew_estimate("p", NOW), 0.0)

    def test_estimate_decays_so_ntp_step_is_forgiven(self):
        guard = enabled()
        for i in range(10):
            now = NOW + i * 60
            guard.check("p", now + 90, now + 690, now, authenticated_peer=True)
        before = guard.peer_skew_estimate("p", NOW + 540)
        # Four half-lives of silence: estimate shrinks to ~1/16.
        after = guard.peer_skew_estimate("p", NOW + 540 + 4 * 3600)
        self.assertLess(after, before / 8)

    def test_peer_isolation_and_counters(self):
        guard = enabled()
        guard.check("a", NOW + 90, NOW + 690, NOW, authenticated_peer=True)
        self.assertEqual(guard.peer_skew_estimate("b", NOW), 0.0)
        guard.check("b", NOW + 9999, NOW + 10599, NOW, authenticated_peer=True)
        self.assertEqual(guard.counters.get("admit"), 1)
        self.assertEqual(guard.counters.get("deny_future_dated"), 1)


class PairedModelTest(unittest.TestCase):
    def test_model_direction_and_determinism(self):
        first = run_paired_model()
        second = run_paired_model()
        self.assertEqual(first, second)
        # Legacy admits every attacker; the guard admits only the
        # inside-the-bounds minority and caps the extension it grants.
        self.assertEqual(first["attacker_admit_rate_legacy"], 1.0)
        self.assertLess(first["attacker_admit_rate_guard"], 0.35)
        self.assertLess(first["extension_granted_guard"]["max_s"], 3600)
        self.assertGreater(first["extension_granted_legacy"]["max_s"], 36000)
        # Legit cost is real: the +600 s broken-clock peer that legacy
        # admits is denied by the guard (the -600 s peer both deny).
        self.assertGreater(first["legit_admit_rate_guard"], 0.90)
        self.assertLess(first["legit_admit_rate_guard"],
                        first["legit_admit_rate_legacy"])

    def test_model_no_attackers_no_extension(self):
        result = run_paired_model(attackers_per_wave=0)
        self.assertEqual(result["attacker_total"], 0)
        self.assertEqual(result["extension_granted_guard"]["count"], 0)


if __name__ == "__main__":
    unittest.main()
