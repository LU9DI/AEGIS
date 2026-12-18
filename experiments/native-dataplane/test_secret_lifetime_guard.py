import unittest

from secret_lifetime_guard import SecretLifetimeGuard, paired_model

POLICIES = {"ephemeral": (3600.0, 3), "share": (86400.0, 100)}


def enabled():
    return SecretLifetimeGuard(enabled=True, authenticated_control=True,
                               policies=POLICIES)


class LegacyOff(unittest.TestCase):
    def test_off_allows_everything_malformed_included(self):
        g = SecretLifetimeGuard()
        self.assertTrue(g.authorize_use(None, "junk").allowed)
        self.assertTrue(g.register("", object(), -5).allowed)
        self.assertTrue(g.retire(None, None).allowed)
        self.assertTrue(g.confirm_wipe(123, float("nan")).allowed)

    def test_off_keeps_no_state_or_counters(self):
        g = SecretLifetimeGuard(policies={"bad": ("x", -1)})
        g.register("h", "ephemeral", 0)
        g.authorize_use("h", 10**9)
        self.assertEqual(g.counters, {})
        self.assertFalse(g.enabled)


class FailClosed(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            SecretLifetimeGuard(enabled=True, policies=POLICIES)

    def test_enable_requires_valid_policies(self):
        for bad in (None, {}, {"x": (0, 1)}, {"x": (10, 0)},
                    {"x": (10, True)}, {"": (10, 1)}, {"x": (float("inf"), 1)}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                SecretLifetimeGuard(enabled=True, authenticated_control=True,
                                    policies=bad)

    def test_unauthenticated_calls_denied_not_legacy(self):
        g = enabled()
        self.assertFalse(g.register("h", "ephemeral", 0).allowed)
        g.register("h", "ephemeral", 0, authenticated=True)
        self.assertFalse(g.authorize_use("h", 1).allowed)
        self.assertFalse(g.retire("h", 2, wipe_attested=True).allowed)
        self.assertTrue(g.authorize_use("h", 3, authenticated=True).allowed)

    def test_malformed_input_raises_state_intact(self):
        g = enabled()
        g.register("h", "ephemeral", 0, authenticated=True)
        for call in (lambda: g.authorize_use("", 1, authenticated=True),
                     lambda: g.authorize_use("h", -1, authenticated=True),
                     lambda: g.authorize_use("h", float("nan"), authenticated=True),
                     lambda: g.register("x", "nope", 0, authenticated=True)):
            with self.assertRaises(ValueError):
                call()
        d = g.authorize_use("h", 1, authenticated=True)
        self.assertTrue(d.allowed)
        self.assertEqual(d.remaining_uses, 2)


class LifetimePolicy(unittest.TestCase):
    def setUp(self):
        self.g = enabled()
        self.g.register("h", "ephemeral", 100.0, authenticated=True)

    def test_use_cap_latches(self):
        for i in range(3):
            self.assertTrue(self.g.authorize_use(
                "h", 100.0 + i, authenticated=True).allowed)
        d = self.g.authorize_use("h", 200.0, authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "expired_uses")
        self.assertFalse(self.g.authorize_use(
            "h", 201.0, authenticated=True).allowed)

    def test_age_cap(self):
        self.assertTrue(self.g.authorize_use(
            "h", 100.0 + 3600.0, authenticated=True).allowed)
        d = self.g.authorize_use("h", 100.0 + 3600.1, authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "expired_age")

    def test_unknown_and_duplicate_handle_denied(self):
        self.assertEqual(self.g.authorize_use(
            "ghost", 100.0, authenticated=True).reason, "unknown_handle")
        self.assertEqual(self.g.register(
            "h", "share", 100.0, authenticated=True).reason,
            "handle_already_registered")

    def test_clock_regression_denied_and_does_not_extend(self):
        self.assertTrue(self.g.authorize_use("h", 500.0, authenticated=True).allowed)
        d = self.g.authorize_use("h", 499.0, authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "clock_regression")
        # Age is still measured from registration, not the stepped clock.
        self.assertFalse(self.g.authorize_use(
            "h", 100.0 + 3601.0, authenticated=True).allowed)

    def test_classes_have_independent_policies(self):
        self.g.register("s", "share", 100.0, authenticated=True)
        self.assertTrue(self.g.authorize_use(
            "s", 100.0 + 7200.0, authenticated=True).allowed)
        self.assertFalse(self.g.authorize_use(
            "h", 100.0 + 7200.0, authenticated=True).allowed)


class RetirementQuarantine(unittest.TestCase):
    def setUp(self):
        self.g = enabled()
        self.g.register("h", "ephemeral", 0.0, authenticated=True)

    def test_wiped_retire_frees_slot(self):
        d = self.g.retire("h", 10.0, wipe_attested=True, authenticated=True)
        self.assertEqual(d.reason, "retired_wiped")
        self.assertTrue(self.g.register(
            "h", "ephemeral", 11.0, authenticated=True).allowed)

    def test_unwiped_retire_quarantines_slot(self):
        d = self.g.retire("h", 10.0, wipe_attested=False, authenticated=True)
        self.assertEqual(d.reason, "retired_quarantined_unwiped")
        self.assertEqual(self.g.register(
            "h", "ephemeral", 11.0, authenticated=True).reason,
            "slot_quarantined_unwiped")
        self.assertFalse(self.g.authorize_use("h", 11.0, authenticated=True).allowed)

    def test_confirm_wipe_requires_auth_then_frees(self):
        self.g.retire("h", 10.0, authenticated=True)
        self.assertFalse(self.g.confirm_wipe("h", 11.0).allowed)
        self.assertFalse(self.g.register(
            "h", "ephemeral", 11.0, authenticated=True).allowed)
        self.assertTrue(self.g.confirm_wipe(
            "h", 12.0, authenticated=True).allowed)
        self.assertTrue(self.g.register(
            "h", "ephemeral", 13.0, authenticated=True).allowed)

    def test_confirm_wipe_on_active_handle_denied(self):
        self.assertEqual(self.g.confirm_wipe(
            "h", 1.0, authenticated=True).reason, "not_quarantined")
        self.assertTrue(self.g.authorize_use("h", 2.0, authenticated=True).allowed)

    def test_expired_handle_still_needs_wipe_to_reuse(self):
        self.g.authorize_use("h", 99999.0, authenticated=True)
        self.g.retire("h", 100000.0, authenticated=True)
        self.assertFalse(self.g.register(
            "h", "ephemeral", 100001.0, authenticated=True).allowed)

    def test_counters_only_when_enabled(self):
        self.g.authorize_use("h", 1.0, authenticated=True)
        self.g.retire("h", 2.0, authenticated=True)
        c = self.g.counters
        self.assertEqual((c["registered"], c["authorized"], c["quarantined"]),
                         (1, 1, 1))


class PairedModel(unittest.TestCase):
    def test_paired_demand_and_directions(self):
        r = paired_model(handles=200)
        arms = [r["legacy"], *r["arms"].values()]
        self.assertEqual(len({a["attempts"] for a in arms}), 1)
        self.assertGreater(r["legacy"]["stale_allowed"], 0)
        self.assertEqual(r["arms"]["guard_policy"]["stale_allowed"], 0)
        self.assertEqual(r["arms"]["guard_policy"]["benign_denied"], 0)
        self.assertGreater(r["arms"]["guard_tight_policy"]["benign_denied"], 0)
        self.assertGreater(
            r["arms"]["guard_wipe_fail_10pct"]["slots_blocked_of_handles"], 0)
        self.assertGreater(r["arms"]["guard_bypass_20pct"]["stale_allowed"], 0)
        self.assertLess(r["arms"]["guard_bypass_20pct"]["stale_allowed"],
                        r["legacy"]["stale_allowed"])

    def test_deterministic(self):
        self.assertEqual(paired_model(handles=50), paired_model(handles=50))


if __name__ == "__main__":
    unittest.main()
