"""Standalone unittest suite (no pytest, nothing installed)."""

import unittest

from revocation_freshness_guard import RevocationFreshnessGuard, StatusAssertion

DAY = 86_400.0
NOW = 1_800_000_000.0


def assertion(**kw):
    base = dict(
        issuer_id="issuer-a",
        responder_id="responder-a",
        serial="serial-1",
        status="good",
        this_update=NOW - 3600.0,
        next_update=NOW + 6 * DAY,
    )
    base.update(kw)
    return StatusAssertion(**base)


def guard(**kw):
    base = dict(
        enabled=True,
        authenticated_control=True,
        expected_issuer="issuer-a",
        expected_responder="responder-a",
    )
    base.update(kw)
    return RevocationFreshnessGuard(**base)


class LegacyTest(unittest.TestCase):
    def test_default_off_accepts_everything_unvalidated(self):
        g = RevocationFreshnessGuard()
        self.assertTrue(g.check("serial-1", None, NOW).accept)
        self.assertTrue(g.check("", "garbage", float("nan")).accept)
        self.assertEqual(g.check("s", None, NOW).reason, "legacy_off")

    def test_enable_without_authenticated_control_fails_closed(self):
        with self.assertRaises(ValueError):
            RevocationFreshnessGuard(enabled=True, expected_issuer="issuer-a")

    def test_bad_config_rejected(self):
        with self.assertRaises(ValueError):
            guard(max_age_s=0)
        with self.assertRaises(ValueError):
            guard(max_window_s=10.0)  # < max_age_s
        with self.assertRaises(ValueError):
            guard(expected_issuer="")


class EnabledTest(unittest.TestCase):
    def test_fresh_good_accepted(self):
        d = guard().check("serial-1", assertion(), NOW)
        self.assertTrue(d.accept)
        self.assertEqual(d.reason, "fresh_good")
        self.assertEqual(d.age_s, 3600.0)

    def test_missing_staple_hard_fail_no_soft_fail(self):
        d = guard().check("serial-1", None, NOW)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "missing_staple")

    def test_issuer_responder_serial_mismatch(self):
        g = guard()
        self.assertEqual(
            g.check("serial-1", assertion(issuer_id="evil"), NOW).reason,
            "issuer_mismatch",
        )
        self.assertEqual(
            g.check("serial-1", assertion(responder_id="evil"), NOW).reason,
            "responder_mismatch",
        )
        self.assertEqual(
            g.check("serial-2", assertion(), NOW).reason, "serial_mismatch"
        )

    def test_stale_good_refused_even_before_next_update(self):
        # Pre-revocation staple replayed 2 days later: next_update is
        # still 5 days ahead, but age exceeds the 24 h cap.
        old = assertion(this_update=NOW - 2 * DAY, next_update=NOW + 5 * DAY)
        d = guard().check("serial-1", old, NOW)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "stale")

    def test_expired_and_future_and_overlong(self):
        g = guard()
        self.assertEqual(
            g.check(
                "serial-1",
                assertion(this_update=NOW - 8 * DAY, next_update=NOW - DAY),
                NOW,
            ).reason,
            "expired",
        )
        self.assertEqual(
            g.check(
                "serial-1",
                assertion(this_update=NOW + 3600.0, next_update=NOW + 7 * DAY),
                NOW,
            ).reason,
            "future_assertion",
        )
        self.assertEqual(
            g.check(
                "serial-1",
                assertion(this_update=NOW, next_update=NOW + 30 * DAY),
                NOW,
            ).reason,
            "overlong_window",
        )
        self.assertEqual(
            g.check(
                "serial-1",
                assertion(this_update=NOW, next_update=NOW),
                NOW,
            ).reason,
            "malformed_window",
        )

    def test_small_clock_skew_tolerated(self):
        a = assertion(this_update=NOW + 120.0, next_update=NOW + 6 * DAY)
        self.assertTrue(guard().check("serial-1", a, NOW).accept)

    def test_revoked_latches_and_old_good_cannot_resurrect(self):
        g = guard()
        d = g.check("serial-1", assertion(status="revoked"), NOW)
        self.assertFalse(d.accept)
        self.assertTrue(d.latched)
        # Even a fresh-looking good staple afterwards is refused.
        d2 = g.check(
            "serial-1",
            assertion(this_update=NOW, next_update=NOW + 6 * DAY),
            NOW,
        )
        self.assertFalse(d2.accept)
        self.assertEqual(d2.reason, "revoked_latched")

    def test_unknown_refused_without_latch(self):
        g = guard()
        self.assertEqual(
            g.check("serial-1", assertion(status="unknown"), NOW).reason,
            "unknown_status",
        )
        self.assertTrue(g.check("serial-1", assertion(), NOW).accept)

    def test_replay_older_than_newest_seen_refused(self):
        g = guard()
        fresh = assertion(this_update=NOW - 60.0, next_update=NOW + 6 * DAY)
        self.assertTrue(g.check("serial-1", fresh, NOW).accept)
        older = assertion(this_update=NOW - 3600.0, next_update=NOW + 6 * DAY)
        d = g.check("serial-1", older, NOW)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "replay_old")
        # Idempotent re-presentation of the same assertion is fine.
        self.assertTrue(g.check("serial-1", fresh, NOW).accept)

    def test_nonce_binding(self):
        g = guard(require_nonce=True)
        a = assertion(nonce_echo=b"n1")
        self.assertTrue(g.check("serial-1", a, NOW, nonce=b"n1").accept)
        self.assertEqual(
            g.check("serial-1", a, NOW, nonce=b"n2").reason, "nonce_mismatch"
        )
        self.assertEqual(
            g.check("serial-1", assertion(), NOW, nonce=b"n1").reason,
            "nonce_mismatch",
        )

    def test_storage_cap_fail_closed_never_evicts_latch(self):
        g = guard(max_tracked_serials=1)
        g.check("serial-1", assertion(status="revoked"), NOW)
        d = g.check(
            "serial-2", assertion(serial="serial-2"), NOW
        )
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "storage_full")
        # Latch for serial-1 still enforced.
        self.assertEqual(
            g.check("serial-1", assertion(), NOW).reason, "revoked_latched"
        )

    def test_malformed_input_raises_state_intact(self):
        g = guard()
        with self.assertRaises(ValueError):
            g.check("serial-1", assertion(status="maybe"), NOW)
        with self.assertRaises(ValueError):
            g.check("serial-1", assertion(this_update=float("inf")), NOW)
        with self.assertRaises(ValueError):
            g.check("", assertion(), NOW)
        self.assertTrue(g.check("serial-1", assertion(), NOW).accept)


if __name__ == "__main__":
    unittest.main()
