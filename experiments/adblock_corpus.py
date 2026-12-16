#!/usr/bin/env python3
"""Synthetic adblock corpus: sponsored social feed + video-player ads.

Labeled synthetic cases only (example hosts, invented class names
modeled on common patterns) -- measures the engine in
src/anonlab/adblock.py, NOT real YouTube/social blocking rates
(SSAI/obfuscated DOM are out of scope; see
docs/ADBLOCK-SPEC-2026-12-15.md). Pre-registered bar: recall >= 90%
and false-positive rate <= 5% on this corpus.

Run: PYTHONPATH=src python3 experiments/adblock_corpus.py [--json]
"""
from __future__ import annotations
import argparse, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from anonlab.adblock import FilterEngine  # noqa: E402

RULES = [
    "! synthetic corpus rules (not a real filter list)",
    "||ads.example.net^",
    "||tracker.example.com^$third-party",
    "||video.example.com/api/ads/",
    "||video.example.com/ptracking^",
    "/adserver/*$script",
    "||social.example.com/sponsored/*",
    "@@||social.example.com/sponsored/house-promo",
    "||metrics.example.org^$domain=social.example.com|video.example.com",
    "social.example.com##div.sponsored-post",
    "social.example.com##[data-testid*=sponsored]",
    "social.example.com#@#div.sponsored-post.house",
    "video.example.com##.player-ad-module",
    "video.example.com##div.ad-overlay",
    "##.generic-banner-ad",
    "video.example.com##+js(set-constant, playerAds, undefined)",
    "||unsupported.example^$csp=script-src 'none'",
]

# (url, page_host, resource_type, expected_blocked)
NETWORK = [
    ("https://ads.example.net/banner.js", "news.example", "script", True),
    ("https://cdn.ads.example.net/x.png", "news.example", "image", True),
    ("https://tracker.example.com/pixel", "news.example", "image", True),
    ("https://tracker.example.com/pixel", "tracker.example.com", "image", False),
    ("https://video.example.com/api/ads/midroll?x=1", "video.example.com", "xmlhttprequest", True),
    ("https://video.example.com/ptracking?ad=1", "video.example.com", "xmlhttprequest", True),
    ("https://video.example.com/watch?v=abc", "video.example.com", "document", False),
    ("https://video.example.com/segment42.ts", "video.example.com", "media", False),
    ("https://cdn.example/adserver/serve.js", "news.example", "script", True),
    ("https://cdn.example/adserver/logo.png", "news.example", "image", False),
    ("https://social.example.com/sponsored/post/9", "social.example.com", "xmlhttprequest", True),
    ("https://social.example.com/sponsored/house-promo", "social.example.com", "xmlhttprequest", False),
    ("https://social.example.com/feed/post/9", "social.example.com", "xmlhttprequest", False),
    ("https://metrics.example.org/collect", "social.example.com", "xmlhttprequest", True),
    ("https://metrics.example.org/collect", "blog.example", "xmlhttprequest", False),
    ("https://news.example/article/ads-in-media", "news.example", "document", False),
    ("https://ads.example.net.evil.example/banner.js", "news.example", "script", False),
    ("https://example.com/styles.css", "example.com", "stylesheet", False),
]

# (host, element descriptor, expected_hidden) -- social feed + player
COSMETIC = [
    ("social.example.com", {"tag": "div", "classes": ["sponsored-post"]}, True),
    ("social.example.com", {"tag": "div", "classes": ["sponsored-post", "house"]}, True),
    ("social.example.com", {"tag": "article", "attrs": {"data-testid": "sponsored-card-3"}}, True),
    ("social.example.com", {"tag": "div", "classes": ["organic-post"]}, False),
    ("social.example.com", {"tag": "div", "classes": ["generic-banner-ad"]}, True),
    ("video.example.com", {"tag": "div", "classes": ["player-ad-module"]}, True),
    ("video.example.com", {"tag": "div", "classes": ["ad-overlay"]}, True),
    ("video.example.com", {"tag": "div", "classes": ["player-controls"]}, False),
    ("video.example.com", {"tag": "video", "classes": ["main-video"]}, False),
    ("blog.example", {"tag": "div", "classes": ["sponsored-post"]}, False),
    ("blog.example", {"tag": "aside", "classes": ["generic-banner-ad"]}, True),
    ("blog.example", {"tag": "article", "classes": ["post"]}, False),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    engine = FilterEngine.from_lines(RULES)
    cases = []
    for url, page, rtype, expected in NETWORK:
        got = engine.should_block(url, page_host=page,
                                  resource_type=rtype).blocked
        cases.append(("network", expected, got))
    for host, element, expected in COSMETIC:
        got = engine.element_hidden(host, element) is not None
        cases.append(("cosmetic", expected, got))
    # Note: sponsored-post.house case expects True only via the plain
    # selector; the #@# exception removes the more specific selector
    # from the list, it does not unhide what another rule hides.
    def metrics(rows):
        tp = sum(1 for e, g in rows if e and g)
        fn = sum(1 for e, g in rows if e and not g)
        fp = sum(1 for e, g in rows if not e and g)
        tn = sum(1 for e, g in rows if not e and not g)
        return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                "false_positive_rate": round(fp / (fp + tn), 4)
                if fp + tn else None}
    out = {
        "corpus": "synthetic (example hosts); not a real-world rate",
        "rules_stats": engine.stats,
        "network": metrics([(e, g) for k, e, g in cases if k == "network"]),
        "cosmetic": metrics([(e, g) for k, e, g in cases if k == "cosmetic"]),
        "overall": metrics([(e, g) for _, e, g in cases]),
        "scriptlets_video": engine.scriptlets("video.example.com"),
    }
    out["bar"] = {"recall>=0.90": out["overall"]["recall"] >= 0.90,
                  "fpr<=0.05": out["overall"]["false_positive_rate"] <= 0.05}
    print(json.dumps(out, indent=2, default=str) if args.json else out)
    return 0 if all(out["bar"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
