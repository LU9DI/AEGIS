"""v0.2 cosmetics: session/mutation logic + real bridge if built."""
import unittest
from unittest import mock

from anonlab import adblock_cosmetic
from anonlab.adblock_bridge import EngineUnavailable
from anonlab.adblock_cosmetic import (
    MUTATION_OBSERVER_JS, CosmeticBlocker)

RULES = [
    "social.example.com##div.sponsored-post",
    "##.generic-banner-ad",
    "@@||quiet.example.com^$generichide",
]


class _FakeNative:
    class Engine:
        def __init__(self, rules):
            self.rules = rules
            self.hidden_calls = []

        def cosmetic_resources(self, url):
            if "quiet" in url:
                return ([], [], True, 0)
            return (["div.sponsored-post"], [".generic-banner-ad.house"],
                    False, 2)

        def hidden_class_id_selectors(self, classes, ids, exceptions):
            self.hidden_calls.append((classes, ids, exceptions))
            out = []
            if "generic-banner-ad" in classes:
                out.append(".generic-banner-ad")
            if any(i.startswith("google_ads") for i in ids):
                out.append("[id^=google_ads]")
            return out


class SessionTests(unittest.TestCase):
    def blocker(self):
        return CosmeticBlocker(RULES, native_module=_FakeNative)

    def test_initial_and_mutation_batches_incremental(self):
        s = self.blocker().session("https://social.example.com/feed")
        self.assertEqual(s.initial_selectors(), ("div.sponsored-post",))
        self.assertEqual(s.initial_selectors(), ())  # idempotent
        self.assertEqual(s.observe(["organic-post"]), ())
        self.assertEqual(s.observe(["generic-banner-ad"]),
                         (".generic-banner-ad",))
        # Same names again: no re-query, no duplicate selectors.
        q = s.queries
        self.assertEqual(s.observe(["generic-banner-ad",
                                    "organic-post"]), ())
        self.assertEqual(s.queries, q)
        self.assertEqual(s.observe(ids=["google_ads_1"]),
                         ("[id^=google_ads]",))
        self.assertIn(".generic-banner-ad", s.applied_selectors)

    def test_generichide_skips_generic_queries(self):
        s = self.blocker().session("https://quiet.example.com/")
        self.assertTrue(s.resources.generichide)
        self.assertEqual(s.observe(["generic-banner-ad"]), ())
        self.assertEqual(s.queries, 0)

    def test_procedural_counted_not_executed(self):
        s = self.blocker().session("https://social.example.com/")
        self.assertEqual(s.resources.procedural_count, 2)

    def test_fail_closed_without_native(self):
        with mock.patch.object(adblock_cosmetic.importlib,
                               "import_module",
                               side_effect=ImportError("absent")):
            with self.assertRaises(EngineUnavailable):
                CosmeticBlocker(RULES)

    def test_observer_js_contract(self):
        self.assertIn("MutationObserver", MUTATION_OBSERVER_JS)
        self.assertIn("requestAnimationFrame", MUTATION_OBSERVER_JS)
        self.assertIn("display:none !important", MUTATION_OBSERVER_JS)
        self.assertNotIn("eval(", MUTATION_OBSERVER_JS)
        self.assertNotIn("innerHTML", MUTATION_OBSERVER_JS)


class RealBridgeTests(unittest.TestCase):
    def test_real_native_cosmetics_when_built(self):
        try:
            import aegis_adblock_rust  # noqa: F401
        except ImportError:
            self.skipTest("native binding not built in this environment")
        b = CosmeticBlocker(RULES)
        s = b.session("https://social.example.com/feed")
        self.assertIn("div.sponsored-post", s.initial_selectors())
        self.assertEqual(s.observe(["generic-banner-ad"]),
                         (".generic-banner-ad",))
        self.assertEqual(s.observe(["organic-post"]), ())
        q = b.session("https://quiet.example.com/")
        self.assertTrue(q.resources.generichide)
        self.assertEqual(q.observe(["generic-banner-ad"]), ())


if __name__ == "__main__":
    unittest.main()
