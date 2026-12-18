#!/usr/bin/env python3
"""Synthetic v0.2 cosmetic corpus through the REAL adblock-rust
bridge (not the legacy parser). Pages/elements are invented
(example hosts, modeled class names); this measures the
pipeline -- specific rules, generic rules via mutation batches,
#@# exceptions, $generichide -- NOT a real-world blocking rate
for YouTube/social (obfuscated DOM/SSAI out of scope).

Elements arrive in mutation batches like an infinite-scroll
feed / player overlay; recall/FP counted per element after all
batches. Pre-registered bar: recall >= 0.90, FPR <= 0.05.
Procedural/scriptlet rules are counted, never executed, so an
element only a scriptlet could remove is an expected FN and is
labelled as such, not hidden.

Needs the native binding built (crates/aegis-adblock-bridge);
without it exits 2 and claims nothing.
Run: PYTHONPATH=src:/tmp python3 experiments/adblock_cosmetic_corpus.py [--json]
"""
from __future__ import annotations
import argparse, json, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from anonlab.adblock_bridge import EngineUnavailable  # noqa: E402
from anonlab.adblock_cosmetic import CosmeticBlocker  # noqa: E402

RULES = [
    "social.example.com##div.sponsored-post",
    "social.example.com##[data-testid*=sponsored]",
    "social.example.com#@#.generic-banner-ad.house",
    "video.example.com##.player-ad-module",
    "video.example.com##div.ad-overlay",
    "video.example.com##[class^=ad-slot]",
    "news.example##aside.promo-box",
    "##.generic-banner-ad",
    "##.ad-container",
    "##[id^=google_ads]",
    "@@||quiet.example.com^$generichide",
    "video.example.com##+js(set-constant, playerAds, undefined)",
]

# page -> batches of (element, expected_hidden). Ground truth is
# what the RULES should do: $generichide elements are expected
# visible (correct exception behaviour), an ad shape with no
# matching rule is expected hidden and counts as FN.
def el(tag="div", classes=(), id="", attrs=None):
    return {"tag": tag, "classes": list(classes), "id": id,
            "attrs": attrs or {}}

PAGES = {
    "https://social.example.com/feed": [
        [(el(classes=["sponsored-post"]), True),
         (el(classes=["organic-post"]), False),
         (el("article", attrs={"data-testid": "sponsored-card-1"}), True),
         (el("article", attrs={"data-testid": "friend-card"}), False)],
        [(el(classes=["generic-banner-ad"]), True),          # generic
         (el(classes=["generic-banner-ad", "house"]), True),  # excepted
         # compound, but plain generic rule still hides it:
         (el(classes=["ad-container"]), True),
         (el(classes=["post", "photo"]), False),
         (el(classes=["sponsored-post", "pinned"]), True)],
    ],
    "https://video.example.com/watch": [
        [(el(classes=["player-ad-module"]), True),
         (el(classes=["ad-overlay"]), True),
         (el("video", ["main-video"]), False),
         (el(classes=["player-controls"]), False)],
        [(el(attrs={"class": "ad-slot-2"}), True),
         (el(attrs={"class": "slot-2"}), False),
         (el(id="google_ads_iframe_1"), True),
         (el(classes=["ytp-ad-module"]), True)],  # no rule: honest FN
    ],
    "https://news.example/article": [
        [(el("aside", ["promo-box"]), True),
         (el("aside", ["related-links"]), False),
         (el(classes=["generic-banner-ad"]), True),
         (el("article", ["story"]), False),
         (el(classes=["sponsored-post"]), False)],  # wrong host
    ],
    "https://quiet.example.com/": [  # $generichide: generic off
        [(el(classes=["generic-banner-ad"]), False),  # generichide
         (el(classes=["ad-container"]), False),       # generichide
         (el(classes=["content"]), False)],
    ],
}
_TOKEN = re.compile(r"([.#][\w-]+|\[[^\]]+\]|^[\w-]+|\*)")

def matches(selector, element):
    """Compound-selector subset; returns None if unsupported."""
    pos, ok = 0, True
    for tok in _TOKEN.findall(selector):
        pos += len(tok)
        if tok == "*":
            continue
        if tok.startswith("."):
            ok &= tok[1:] in element["classes"]
        elif tok.startswith("#"):
            ok &= element["id"] == tok[1:]
        elif tok.startswith("["):
            m = re.fullmatch(
                r"\[([\w-]+)(?:([*^$]?=)\"?([^\]\"]*)\"?)?\]", tok)
            if not m:
                return None
            name, op, val = m.groups()
            actual = element["attrs"].get(
                name, " ".join(element["classes"]) if name == "class"
                else element["id"] if name == "id" else None)
            if actual is None:
                ok = False
            elif op == "=":
                ok &= actual == val
            elif op == "*=":
                ok &= val in actual
            elif op == "^=":
                ok &= actual.startswith(val)
            elif op == "$=":
                ok &= actual.endswith(val)
        else:
            ok &= element["tag"] == tok
    if pos != len(selector):
        return None  # combinators/pseudo: unsupported in corpus
    return ok

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    try:
        blocker = CosmeticBlocker(RULES)
    except EngineUnavailable as exc:
        print(f"native binding unavailable, no claim: {exc}")
        return 2
    tp = fn = fp = tn = unsupported = queries = names = 0
    per_page = {}
    for url, batches in PAGES.items():
        session = blocker.session(url)
        session.initial_selectors()
        elements = []
        for batch in batches:
            classes = [c for e, _ in batch for c in e["classes"]]
            ids = [e["id"] for e, _ in batch if e["id"]]
            session.observe(classes, ids)
            elements += batch
        queries += session.queries
        names += session.names_queried
        page = [0, 0, 0, 0]
        for element, expected in elements:
            hidden = False
            for sel in session.applied_selectors:
                m = matches(sel, element)
                if m is None:
                    unsupported += 1
                elif m:
                    hidden = True
            idx = (0 if expected and hidden else 1 if expected else
                   2 if hidden else 3)
            page[idx] += 1
        per_page[url] = dict(zip(("tp", "fn", "fp", "tn"), page),
                             generichide=session.resources.generichide,
                             procedural=session.resources.procedural_count,
                             selectors=list(session.applied_selectors))
        tp, fn, fp, tn = (a + b for a, b in zip((tp, fn, fp, tn), page))
    out = {
        "corpus": "synthetic DOM via adblock-rust bridge; "
                  "not a real-world rate",
        "engine": blocker.engine_name,
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "recall": round(tp / (tp + fn), 4),
        "false_positive_rate": round(fp / (fp + tn), 4),
        "unsupported_selector_evals": unsupported,
        "mutation_queries": queries, "names_queried": names,
        "per_page": per_page,
    }
    out["bar"] = {"recall>=0.90": out["recall"] >= 0.90,
                  "fpr<=0.05": out["false_positive_rate"] <= 0.05}
    print(json.dumps(out, indent=2) if args.json else out)
    return 0 if all(out["bar"].values()) else 1

if __name__ == "__main__":
    raise SystemExit(main())
