"""v0.3 adapters: host/route/guard/navigation + health fixture."""
import unittest

from anonlab.adblock_adapters import (
    ADAPTERS, INSTAGRAM, YOUTUBE, AdapterSession, health_check,
    match_adapter)
from anonlab.adblock_cosmetic import CosmeticBlocker


class _FakeNative:
    class Engine:
        def __init__(self, rules):
            self.rules = rules

        def cosmetic_resources(self, url):
            host = url.split("/")[2].removeprefix("www.")
            sels = [r.split("##", 1)[1] for r in self.rules
                    if r.startswith(host + "##")]
            return (sels, [], False, 0)

        def hidden_class_id_selectors(self, classes, ids, exceptions):
            return []


class MatchTests(unittest.TestCase):
    def test_routes(self):
        m = match_adapter("https://www.youtube.com/watch?v=abc&t=9")
        self.assertEqual((m.adapter.name, m.kind, m.key),
                         ("youtube", "watch", "/watch?v=abc"))
        self.assertEqual(match_adapter(
            "https://m.youtube.com/shorts/xyz").kind, "shorts")
        self.assertEqual(match_adapter(
            "https://www.instagram.com/reels/xyz/").kind, "reels")
        self.assertEqual(match_adapter(
            "https://instagram.com/").kind, "feed")

    def test_lookalikes_never_match(self):
        for url in ("https://evil-youtube.com/watch?v=x",
                    "https://youtube.com.evil.example/watch?v=x",
                    "https://youtube.com@evil.example/watch?v=x",
                    "https://notinstagram.com/",
                    "ftp://www.youtube.com/watch?v=x",
                    "https://example.com/"):
            self.assertIsNone(match_adapter(url), url)

    def test_guard_withholds_protected(self):
        allowed, withheld = YOUTUBE.guard([
            ".yt-ad-slot", ".html5-video-player",
            "#movie_player", "div.watch-main-col .yt-ad-slot",
            ".video-stream-ad"])  # look-alike name, not protected
        self.assertEqual(allowed, (".yt-ad-slot", ".video-stream-ad"))
        self.assertEqual(len(withheld), 3)


class SessionTests(unittest.TestCase):
    def session(self, url):
        blocker = CosmeticBlocker(
            list(YOUTUBE.supplemental_rules)
            + ["youtube.com##.html5-video-player"],
            native_module=_FakeNative)
        return AdapterSession(blocker, match_adapter(url))

    def test_protected_selector_withheld_in_session(self):
        s = self.session("https://www.youtube.com/watch?v=a")
        sels = s.initial_selectors()
        self.assertIn(".yt-ad-slot", sels)
        self.assertNotIn(".html5-video-player", sels)
        self.assertEqual(s.withheld, [".html5-video-player"])

    def test_spa_navigation_resets_only_on_new_route_key(self):
        s = self.session("https://www.youtube.com/watch?v=a&t=1")
        s.initial_selectors()
        self.assertFalse(s.navigate(
            "https://www.youtube.com/watch?v=a&t=99#frag"))
        self.assertTrue(s.navigate(
            "https://www.youtube.com/watch?v=b"))
        self.assertEqual(s.match.key, "/watch?v=b")
        self.assertEqual(s.withheld, [])  # state reset
        with self.assertRaises(ValueError):
            s.navigate("https://example.com/")


class HealthTests(unittest.TestCase):
    def test_health_fixture_fake_native(self):
        for adapter in ADAPTERS:
            out = health_check(adapter, native_module=_FakeNative)
            self.assertTrue(out["pass"], out)
            self.assertEqual(out["protected_hidden"], 0)
            self.assertTrue(out["withheld"])  # buggy rule caught

    def test_health_fixture_real_bridge_if_built(self):
        try:
            import aegis_adblock_rust  # noqa: F401
        except ImportError:
            self.skipTest("native bridge not built")
        for adapter in ADAPTERS:
            out = health_check(adapter)
            self.assertEqual(out["engine"], "adblock-rust")
            self.assertTrue(out["pass"], out)


if __name__ == "__main__":
    unittest.main()
