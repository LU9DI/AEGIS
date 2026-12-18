import math
import unittest

from path_consent_freshness_guard import PathConsentFreshnessGuard


def on(**kw):
    return PathConsentFreshnessGuard(enabled=True, authenticated_control=True, **kw)


def consented(g, t=0.0, tid="tx1"):
    g.record_check_sent(t, tid)
    return g.record_response(t, tid, authenticated_feedback=True, success=True)


class TestLegacyOff(unittest.TestCase):
    def test_off_always_may_send_no_validation_no_state(self):
        g = PathConsentFreshnessGuard()
        self.assertEqual(g.may_send(0).action, "may_send")
        self.assertEqual(g.may_send(float("nan")).reason, "disabled_legacy")
        self.assertEqual(g.check_due(-5).action, "check_not_due")
        self.assertEqual(g.record_check_sent("x", None, 99).action, "may_send")
        self.assertEqual(
            g.record_response("x", None, authenticated_feedback=False,
                              success="no").action, "may_send")
        self.assertEqual(g.counters, {})

    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            PathConsentFreshnessGuard(enabled=True)
        with self.assertRaises(ValueError):
            PathConsentFreshnessGuard(enabled=True, authenticated_control=1)

    def test_bad_config_rejected(self):
        for kw in ({"check_interval_ms": 0}, {"check_interval_ms": float("inf")},
                   {"consent_expiry_ms": True}, {"consent_expiry_ms": "30"},
                   {"check_interval_ms": 30_000, "consent_expiry_ms": 30_000},
                   {"check_interval_ms": 40_000, "consent_expiry_ms": 30_000}):
            with self.assertRaises(ValueError, msg=str(kw)):
                on(**kw)


class TestLease(unittest.TestCase):
    def test_never_consented_must_stop(self):
        d = on().may_send(0)
        self.assertEqual((d.action, d.reason), ("must_stop", "never_consented"))
        self.assertIsNone(d.consent_age_ms)

    def test_fresh_then_expires_at_boundary(self):
        g = on()
        consented(g, t=1_000)
        self.assertEqual(g.may_send(1_000).action, "may_send")
        self.assertEqual(g.may_send(30_999).action, "may_send")   # age 29_999
        d = g.may_send(31_000)                                    # age == expiry
        self.assertEqual((d.action, d.reason), ("must_stop", "consent_expired"))

    def test_reconsent_after_expiry_reopens(self):
        g = on()
        consented(g, t=0)
        self.assertEqual(g.may_send(60_000).action, "must_stop")
        consented(g, t=60_000, tid="tx2")
        self.assertEqual(g.may_send(60_001).action, "may_send")

    def test_check_schedule_and_jitter(self):
        g = on()
        self.assertEqual(g.check_due(0).action, "check_due")
        d = g.record_check_sent(0, "a", jitter_fraction=0.2)
        self.assertEqual(d.next_check_due_ms, 6_000.0)
        self.assertEqual(g.check_due(5_999).action, "check_not_due")
        self.assertEqual(g.check_due(6_000).action, "check_due")
        g.record_check_sent(6_000, "b", jitter_fraction=-0.2)
        self.assertEqual(g.check_due(9_999).action, "check_not_due")
        self.assertEqual(g.check_due(10_000).action, "check_due")

    def test_bad_jitter_rejected_state_intact(self):
        g = on()
        consented(g, t=0)
        for j in (0.21, -0.21, float("nan"), True, "0"):
            with self.assertRaises(ValueError):
                g.record_check_sent(100, "x", jitter_fraction=j)
        self.assertEqual(g.may_send(100).action, "may_send")


class TestResponses(unittest.TestCase):
    def test_unauthenticated_never_refreshes_nor_kills(self):
        g = on()
        consented(g, t=0)
        g.record_check_sent(25_000, "tx2")
        d = g.record_response(25_000, "tx2", authenticated_feedback=False,
                              success=True)
        self.assertEqual((d.action, d.reason), ("refused", "unauthenticated_feedback"))
        # lease still measured from t=0: expires at 30_000 despite the spoof
        self.assertEqual(g.may_send(30_000).action, "must_stop")
        # and an unauthenticated error does not count as failure
        g2 = on()
        consented(g2, t=0)
        g2.record_check_sent(1_000, "t")
        g2.record_response(1_000, "t", authenticated_feedback=False, success=False)
        self.assertEqual(g2.may_send(1_000).consecutive_failures, 0)

    def test_replayed_old_success_ignored(self):
        g = on()
        consented(g, t=0, tid="old")
        g.record_check_sent(20_000, "new")
        d = g.record_response(20_000, "old", authenticated_feedback=True,
                              success=True)
        self.assertEqual((d.action, d.reason), ("ignored", "stale_transaction"))
        self.assertEqual(g.may_send(30_000).action, "must_stop")  # not refreshed

    def test_superseded_check_response_ignored(self):
        g = on()
        g.record_check_sent(0, "a")
        g.record_check_sent(1_000, "b")
        d = g.record_response(1_000, "a", authenticated_feedback=True, success=True)
        self.assertEqual(d.action, "ignored")
        self.assertEqual(g.may_send(1_000).reason, "never_consented")

    def test_authenticated_error_counts_but_does_not_expire_early(self):
        g = on()
        consented(g, t=0)
        for i, t in enumerate((5_000, 10_000, 15_000), start=1):
            g.record_check_sent(t, f"e{i}")
            d = g.record_response(t, f"e{i}", authenticated_feedback=True,
                                  success=False)
            self.assertEqual(d.action, "failure_recorded")
            self.assertEqual(d.consecutive_failures, i)
            self.assertEqual(g.may_send(t).action, "may_send")  # lease intact
        self.assertEqual(g.may_send(30_000).action, "must_stop")  # time expiry

    def test_success_resets_failures_and_duplicate_response_ignored(self):
        g = on()
        g.record_check_sent(0, "a")
        g.record_response(0, "a", authenticated_feedback=True, success=False)
        d = consented(g, t=5_000, tid="b")
        self.assertEqual(d.consecutive_failures, 0)
        dup = g.record_response(5_000, "b", authenticated_feedback=True,
                                success=True)
        self.assertEqual(dup.action, "ignored")  # outstanding already consumed

    def test_response_without_check_ignored(self):
        g = on()
        d = g.record_response(0, "ghost", authenticated_feedback=True, success=True)
        self.assertEqual(d.action, "ignored")
        self.assertEqual(g.may_send(0).reason, "never_consented")


class TestMalformed(unittest.TestCase):
    def test_bad_now_and_clock_regression_state_intact(self):
        g = on()
        consented(g, t=10_000)
        for bad in (-1, float("nan"), float("inf"), True, "0", None):
            with self.assertRaises(ValueError):
                g.may_send(bad)
        with self.assertRaises(ValueError):
            g.may_send(9_999)  # regression
        self.assertEqual(g.may_send(10_000).action, "may_send")

    def test_none_transaction_and_non_bool_success_rejected(self):
        g = on()
        with self.assertRaises(ValueError):
            g.record_check_sent(0, None)
        g.record_check_sent(0, "a")
        with self.assertRaises(ValueError):
            g.record_response(0, "a", authenticated_feedback=True, success=1)
        # outstanding check survives the malformed response
        d = g.record_response(0, "a", authenticated_feedback=True, success=True)
        self.assertEqual(d.action, "consented")

    def test_custom_interval_expiry(self):
        g = on(check_interval_ms=1_000, consent_expiry_ms=2_500)
        consented(g, t=0)
        self.assertEqual(g.may_send(2_499).action, "may_send")
        self.assertEqual(g.may_send(2_500).action, "must_stop")
        self.assertTrue(math.isfinite(g.check_due(2_500).next_check_due_ms))


if __name__ == "__main__":
    unittest.main()
