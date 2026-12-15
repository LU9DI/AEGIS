"""Local adblock engine + synthetic corpus gate (2026-12-15)."""
import json
import subprocess
import sys
import unittest

from anonlab.adblock import FilterEngine
from anonlab.adblock_semantic import score_element
from anonlab.adblock_lists import (
    ListRejected, LocalFakePirServer, chunk_blocks, fetch_list_via_pir,
    hmac_signer, hmac_verifier, sign_list, verify_list)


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


class DnsTrackerPaidTests(unittest.TestCase):
    def setUp(self):
        self.e = FilterEngine.from_lines([
            "0.0.0.0 dns-ads.example.net",
            "||tracker.example^$tracker,third-party",
            "@@||tracker.example^",
            "||ads.example.net^",
            "video.example.com##+js(evil-code, x)",
            "video.example.com##+js(set-constant, playerAds, undefined)",
            "social.example.com##div:has-text(Sponsored)",
        ])

    def test_dns_sinkhole(self):
        self.assertTrue(self.e.dns_decision("cdn.dns-ads.example.net").blocked)
        self.assertTrue(self.e.dns_decision("ads.example.net").blocked)
        self.assertFalse(self.e.dns_decision("example.com").blocked)

    def test_paid_never_escapes_tracker(self):
        paid = ("tracker.example", "ads.example.net")
        d = self.e.should_block("https://tracker.example/c",
                                page_host="news.example",
                                permitted_ad_hosts=paid)
        self.assertTrue(d.blocked); self.assertEqual(d.kind, "tracker")
        d = self.e.should_block("https://ads.example.net/b.js",
                                page_host="news.example",
                                permitted_ad_hosts=paid)
        self.assertFalse(d.blocked); self.assertEqual(d.kind, "permitted-paid")

    def test_unvetted_scriptlet_withheld_and_has_text(self):
        self.assertEqual([n for n, _ in self.e.scriptlets("video.example.com")],
                         ["set-constant"])
        self.assertEqual(self.e.stats["scriptlets_unvetted"], 1)
        self.assertIsNotNone(self.e.element_hidden(
            "social.example.com", {"tag": "div", "text": "Sponsored"}))
        self.assertIsNone(self.e.element_hidden(
            "social.example.com", {"tag": "div", "text": "organic"}))


class SignedListPirTests(unittest.TestCase):
    KEY = b"local-test-key"
    RULES = ["||ads.example.net^", "social.example.com##.sponsored"]

    def _text(self, version=2, expires=9_999_999_999, rules=None):
        return sign_list("aegis-base", version, expires,
                         rules or self.RULES, hmac_signer(self.KEY))

    def test_verify_ok_and_fail_closed(self):
        v = hmac_verifier(self.KEY)
        got = verify_list(self._text(), v, now=1, min_version=1)
        self.assertEqual(got.rules, tuple(self.RULES))
        for bad, kw in [(self._text(rules=["||evil.example^"]), {}),
                        (self._text(expires=10), {"now": 11}),
                        (self._text(version=1), {"min_version": 1})]:
            # tampered body: re-sign mismatch via wrong key check below
            with self.assertRaises(ListRejected):
                verify_list(bad, hmac_verifier(b"wrong") if not kw else v,
                            now=kw.get("now", 1),
                            min_version=kw.get("min_version", 0))

    def test_pir_batch_fetch_local_fake(self):
        text = self._text()
        blocks = chunk_blocks(text, block_size=64)
        server = LocalFakePirServer(blocks)
        got = fetch_list_via_pir(server, total_blocks=len(blocks),
                                 batch_size=4,
                                 verifier=hmac_verifier(self.KEY), now=1)
        self.assertEqual(got.name, "aegis-base")
        self.assertTrue(all(len(b) == 4 for b in server.seen_batches))


class SemanticTests(unittest.TestCase):
    def test_block_review_allow_bands(self):
        d = score_element({"text": "Sponsored · Brand",
                           "href": "https://x.example/ads/click?utm_source=s"},
                          page_host="social.example.com")
        self.assertEqual(d.action, "block")
        d = score_element({"text": "Promoted", "traits": {}})
        self.assertEqual(d.action, "review")  # ambiguous band, not silent
        d = score_element({"text": "Friend posted a photo",
                           "href": "https://social.example.com/post/1"},
                          page_host="social.example.com")
        self.assertEqual(d.action, "allow"); self.assertEqual(d.score, 0.0)


if __name__ == "__main__":
    unittest.main()
