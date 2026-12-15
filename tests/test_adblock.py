"""Local adblock engine + synthetic corpus gate (2026-12-15)."""
import json
import subprocess
import sys
import unittest

from anonlab.adblock import FilterEngine


class AdblockTests(unittest.TestCase):
    def setUp(self):
        self.engine = FilterEngine.from_lines([
            "! comment",
            "||ads.example.net^",
            "||tracker.example.com^$third-party",
            "@@||ads.example.net/house",
            "social.example.com##div.sponsored-post",
            "social.example.com#@#div.sponsored-post",
            "video.example.com##.player-ad-module",
            "video.example.com##+js(set-constant, playerAds, undefined)",
            "||x.example^$unsupported-option",
        ])

    def test_network_block_exception_third_party(self):
        e = self.engine
        self.assertTrue(e.should_block(
            "https://ads.example.net/b.js", page_host="news.example",
            resource_type="script").blocked)
        self.assertFalse(e.should_block(
            "https://ads.example.net/house", page_host="news.example",
            resource_type="script").blocked)
        self.assertFalse(e.should_block(
            "https://tracker.example.com/p", page_host="tracker.example.com",
            resource_type="image").blocked)
        self.assertTrue(e.should_block(
            "https://tracker.example.com/p", page_host="news.example",
            resource_type="image").blocked)
        self.assertFalse(e.should_block(
            "https://ads.example.net.evil.example/b.js",
            page_host="news.example", resource_type="script").blocked)

    def test_cosmetic_exception_and_scriptlet_parse_only(self):
        e = self.engine
        # #@# removes that exact selector: sponsored post not hidden
        self.assertIsNone(e.element_hidden(
            "social.example.com",
            {"tag": "div", "classes": ["sponsored-post"]}))
        self.assertEqual(e.element_hidden(
            "video.example.com",
            {"tag": "div", "classes": ["player-ad-module"]}),
            ".player-ad-module")
        self.assertEqual(
            e.scriptlets("video.example.com"),
            [("set-constant", ("playerAds", "undefined"))])
        self.assertEqual(e.stats["unsupported"], 1)

    def test_corpus_meets_preregistered_bar(self):
        out = subprocess.run(
            [sys.executable, "experiments/adblock_corpus.py", "--json"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        data = json.loads(out.stdout)
        self.assertTrue(all(data["bar"].values()))
        self.assertEqual(data["overall"]["fp"], 0)


if __name__ == "__main__":
    unittest.main()
