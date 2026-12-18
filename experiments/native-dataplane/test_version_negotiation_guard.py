"""Standalone unittest suite (no pytest dependency)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from version_negotiation_guard import (  # noqa: E402
    VersionNegotiationGuard,
    highest_mutual,
    is_grease_version,
    run_paired_model,
)


def guard(**kw):
    kw.setdefault("enabled", True)
    kw.setdefault("authenticated_control", True)
    return VersionNegotiationGuard(**kw)


class TestLegacyExact(unittest.TestCase):
    def test_off_accepts_anything_and_keeps_no_state(self):
        g = VersionNegotiationGuard()  # default off
        for sel in (1, 0, 0x1A2A, 99, "junk", None, True):
            d = g.decide(selected_version=sel)
            self.assertTrue(d.accept)
            self.assertEqual(d.reason, "off")
        self.assertEqual((g.accepted, g.rejected), (0, 0))

    def test_off_ignores_unauthenticated_and_caps(self):
        g = VersionNegotiationGuard(enabled=False)
        d = g.decide(selected_version=1, authenticated_control=False,
                     peer_capabilities="junk")
        self.assertTrue(d.accept)


class TestFailClosed(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            VersionNegotiationGuard(enabled=True)

    def test_decision_requires_authenticated_control(self):
        d = guard().decide(selected_version=3, authenticated_control=False)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "unauthenticated_control")

    def test_malformed_selected_rejected(self):
        g = guard()
        for sel in (True, "3", 3.0, -1, 0x10000, None):
            d = g.decide(selected_version=sel, authenticated_control=True)
            self.assertFalse(d.accept, sel)

    def test_invalid_config_rejected(self):
        for kw in ({"client_supported": ()},
                   {"client_supported": (1, 1)},
                   {"client_supported": (0x1A2A,)},
                   {"client_supported": (1, True)},
                   {"floor_version": 99},
                   {"floor_version": 0x1A2A}):
            with self.assertRaises(ValueError, msg=str(kw)):
                guard(**kw)


class TestPolicy(unittest.TestCase):
    def test_highest_client_version_accepts_without_caps(self):
        d = guard().decide(selected_version=3, authenticated_control=True)
        self.assertTrue(d.accept)
        self.assertEqual(d.reason, "highest_client_version")

    def test_stripped_offer_without_caps_rejected(self):
        # Modern peer, attacker stripped to 1, no authenticated caps:
        # indistinguishable from old peer -> fail closed.
        d = guard().decide(selected_version=1, authenticated_control=True)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "unauthenticated_downgrade_suspect")

    def test_genuinely_old_peer_with_authenticated_caps_accepts(self):
        d = guard().decide(selected_version=1, authenticated_control=True,
                           peer_capabilities=(1, 0x1A2A),
                           peer_capabilities_authenticated=True)
        self.assertTrue(d.accept)
        self.assertEqual(d.reason, "authenticated_highest_mutual")

    def test_downgrade_detected_against_authenticated_caps(self):
        d = guard().decide(selected_version=1, authenticated_control=True,
                           peer_capabilities=(1, 2, 3),
                           peer_capabilities_authenticated=True)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "downgrade_detected")

    def test_unauthenticated_caps_prove_nothing(self):
        d = guard().decide(selected_version=1, authenticated_control=True,
                           peer_capabilities=(1,),
                           peer_capabilities_authenticated=False)
        self.assertFalse(d.accept)

    def test_forged_selection_absent_from_authenticated_caps(self):
        d = guard().decide(selected_version=2, authenticated_control=True,
                           peer_capabilities=(1, 3),
                           peer_capabilities_authenticated=True)
        self.assertFalse(d.accept)
        self.assertEqual(
            d.reason, "selected_not_in_authenticated_capabilities")

    def test_malformed_authenticated_caps_rejected(self):
        for caps in ((), (1, 1), ("x",), (0x1A2A,)):
            d = guard().decide(selected_version=3,
                               authenticated_control=True,
                               peer_capabilities=caps,
                               peer_capabilities_authenticated=True)
            self.assertFalse(d.accept, caps)

    def test_floor_is_absolute_even_with_exception(self):
        g = guard(floor_version=2)
        d = g.decide(selected_version=1, authenticated_control=True,
                     peer_capabilities=(1,),
                     peer_capabilities_authenticated=True,
                     downgrade_exception_reason="interop",
                     downgrade_exception_authenticated=True)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "below_floor")

    def test_authenticated_exception_allowlisted_only(self):
        g = guard()
        ok = g.decide(selected_version=2, authenticated_control=True,
                      peer_capabilities=(1, 2, 3),
                      peer_capabilities_authenticated=True,
                      downgrade_exception_reason="maintenance",
                      downgrade_exception_authenticated=True)
        self.assertTrue(ok.accept)
        for reason, auth in (("because", True), ("interop", False),
                             (None, True)):
            d = g.decide(selected_version=2, authenticated_control=True,
                         peer_capabilities=(1, 2, 3),
                         peer_capabilities_authenticated=True,
                         downgrade_exception_reason=reason,
                         downgrade_exception_authenticated=auth)
            self.assertFalse(d.accept, (reason, auth))

    def test_grease_never_selected_and_ignored_in_offers(self):
        self.assertTrue(is_grease_version(0x1A2A))
        self.assertFalse(is_grease_version(3))
        self.assertFalse(is_grease_version(True))
        d = guard().decide(selected_version=0x1A2A,
                           authenticated_control=True)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "grease_selected")
        self.assertEqual(highest_mutual((1, 2, 0x1A2A), (2, 3)), 2)
        self.assertIsNone(highest_mutual((1,), (2,)))
        self.assertIsNone(highest_mutual("junk", (1,)))

    def test_selected_outside_client_set_rejected(self):
        d = guard().decide(selected_version=7, authenticated_control=True)
        self.assertFalse(d.accept)
        self.assertEqual(d.reason, "selected_not_supported_by_client")

    def test_counters_track_enabled_decisions_only(self):
        g = guard()
        g.decide(selected_version=3, authenticated_control=True)
        g.decide(selected_version=1, authenticated_control=True)
        self.assertEqual((g.accepted, g.rejected), (1, 1))


class TestPairedModel(unittest.TestCase):
    def test_model_shape_and_direction(self):
        r = run_paired_model(n=4000)
        self.assertIn("NOT WAN", r["label"])
        atk = r["active_strip_attack"]
        # Legacy accepts every stripped downgrade; guard accepts ~none.
        self.assertGreater(atk["legacy"]["accepted_downgrade_pct"], 30.0)
        self.assertLess(atk["guard"]["accepted_downgrade_pct"], 1.0)
        # Cost: without an authenticated caps channel, legit old peers fail.
        nocaps = r["no_authenticated_caps_channel"]
        self.assertGreater(nocaps["guard"]["legit_reject_pct"], 10.0)
        self.assertEqual(nocaps["legacy"]["legit_reject_pct"], 0.0)
        # Loose exceptions reopen the hole.
        loose = r["loose_exception_granting"]
        self.assertGreater(loose["guard"]["accepted_downgrade_pct"],
                           atk["guard"]["accepted_downgrade_pct"] + 5.0)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(n=500), run_paired_model(n=500))


if __name__ == "__main__":
    unittest.main()
