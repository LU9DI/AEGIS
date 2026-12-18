"""Standalone unittest suite for the capability audience/scope guard."""

import unittest

from capability_audience_guard import (
    CapabilityAudienceGuard, run_paired_model)

BASE = dict(authenticated_subject="peer-a", token_subject="peer-a",
            issuer="aegis-issuer", audiences=("aegis-pir-replica",),
            scopes=("pir:read",), required_scope="pir:read",
            authenticated_peer=True)


def enabled(**overrides):
    config = dict(enabled=True, authenticated_control=True,
                  sensitive_scopes=("pir:admin",))
    config.update(overrides)
    return CapabilityAudienceGuard(**config)


def check(guard, **overrides):
    case = dict(BASE)
    case.update(overrides)
    return guard.check(**case)


class LegacyExactTest(unittest.TestCase):
    def test_off_admits_everything_and_ignores_config_and_input(self):
        guard = CapabilityAudienceGuard(
            enabled=False, service_audience="NOT CANONICAL!!",
            allowed_issuers=(), scope_registry=(), max_scopes=-1)
        decision = guard.check(None, None, None, "junk", 42, None)
        self.assertEqual(decision.action, "admit")
        self.assertEqual(guard.counters, {})


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            CapabilityAudienceGuard(enabled=True)
        with self.assertRaises(ValueError):
            CapabilityAudienceGuard(enabled=True, authenticated_control=1)

    def test_invalid_config_rejected(self):
        for overrides in (
                dict(service_audience="Aegis PIR"),
                dict(allowed_issuers=()),
                dict(allowed_issuers=("Issuer!",)),
                dict(scope_registry=()),
                dict(scope_registry=("pir:*",)),
                dict(sensitive_scopes=("pir:unknown",)),
                dict(max_scopes=0),
                dict(max_audiences=True)):
            with self.assertRaises(ValueError, msg=str(overrides)):
                enabled(**overrides)

    def test_unauthenticated_peer_denied(self):
        guard = enabled()
        self.assertEqual(
            check(guard, authenticated_peer=False).action,
            "deny_unauthenticated")

    def test_malformed_types_raise(self):
        guard = enabled()
        with self.assertRaises(ValueError):
            check(guard, issuer=None)
        with self.assertRaises(ValueError):
            check(guard, audiences="aegis-pir-replica")
        with self.assertRaises(ValueError):
            check(guard, scopes=("pir:read", 7))


class PolicyTest(unittest.TestCase):
    def test_exact_intent_admits(self):
        guard = enabled()
        self.assertEqual(check(guard).action, "admit")
        self.assertEqual(guard.counters, {"admit": 1})

    def test_stolen_token_subject_mismatch(self):
        self.assertEqual(
            check(enabled(), authenticated_subject="peer-b").action,
            "deny_subject_mismatch")

    def test_unknown_issuer_and_wrong_audience(self):
        guard = enabled()
        self.assertEqual(check(guard, issuer="federated-issuer").action,
                         "deny_unknown_issuer")
        self.assertEqual(check(guard, audiences=("aegis-discovery",)).action,
                         "deny_wrong_audience")
        self.assertEqual(check(guard, audiences=("aegis-pir",)).action,
                         "deny_wrong_audience")  # alias is not this service

    def test_wildcards_denied(self):
        guard = enabled()
        self.assertEqual(check(guard, scopes=("*",)).action,
                         "deny_wildcard_scope")
        self.assertEqual(check(guard, scopes=("pir:*",)).action,
                         "deny_wildcard_scope")
        self.assertEqual(check(guard, audiences=("*",)).action,
                         "deny_wildcard_audience")

    def test_no_prefix_implication_either_direction(self):
        guard = enabled()
        self.assertEqual(check(guard, scopes=("pir:read:bulk",)).action,
                         "deny_missing_scope")
        self.assertEqual(
            check(guard, required_scope="pir:read:bulk").action,
            "deny_missing_scope")

    def test_cross_scope_denied(self):
        self.assertEqual(
            check(enabled(), required_scope="share:refresh").action,
            "deny_missing_scope")

    def test_unknown_and_unregistered_scopes(self):
        guard = enabled()
        self.assertEqual(
            check(guard, scopes=("pir:read", "pir:superuser")).action,
            "deny_unknown_scope")
        self.assertEqual(
            check(guard, required_scope="pir:superuser").action,
            "deny_unregistered_required_scope")

    def test_noncanonical_never_normalised(self):
        guard = enabled()
        for scopes in (("PIR:READ",), ("pir:read ",), ("pir::read",),
                       ("pir:read:",), ("pir:réad",)):
            self.assertEqual(check(guard, scopes=scopes).action,
                             "deny_noncanonical", msg=str(scopes))
        self.assertEqual(check(guard, token_subject="Peer-A").action,
                         "deny_noncanonical")

    def test_duplicates_and_caps(self):
        guard = enabled(max_audiences=2, max_scopes=2)
        self.assertEqual(
            check(guard, scopes=("pir:read", "pir:read")).action,
            "deny_duplicate_claim")
        self.assertEqual(
            check(guard, audiences=("aegis-pir-replica", "a", "b")).action,
            "deny_too_many_audiences")
        self.assertEqual(
            check(guard, scopes=("pir:read", "share:refresh",
                                 "pir:read:bulk")).action,
            "deny_too_many_scopes")

    def test_overprivileged_bundle_denied_but_admin_op_admits(self):
        guard = enabled()
        self.assertEqual(
            check(guard, scopes=("pir:read", "pir:admin")).action,
            "deny_overprivileged_token")
        self.assertEqual(
            check(guard, scopes=("pir:admin",),
                  required_scope="pir:admin").action, "admit")

    def test_multi_audience_with_this_service_admits(self):
        self.assertEqual(
            check(enabled(),
                  audiences=("aegis-discovery", "aegis-pir-replica")).action,
            "admit")


class PairedModelTest(unittest.TestCase):
    def test_direction_residual_and_legit_cost(self):
        stats = run_paired_model()
        self.assertEqual(stats["attacker_legacy_admit"],
                         stats["attacker_total"])
        # Misuse mostly denied; insider residual stays admitted (honest).
        self.assertGreater(stats["attacker_guard_admit"], 0)
        self.assertLess(stats["attacker_guard_admit"],
                        0.2 * stats["attacker_total"])
        # Migration debt is a real legit cost, not zero.
        self.assertLess(stats["legit_guard_admit"], stats["legit_total"])
        self.assertGreater(stats["legit_guard_admit"],
                           0.8 * stats["legit_total"])

    def test_deterministic(self):
        self.assertEqual(run_paired_model(), run_paired_model())


if __name__ == "__main__":
    unittest.main()
