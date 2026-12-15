"""v0.3 limited site adapters (ADR-0001): YouTube + Instagram.

Thin host adapters over the v0.2 cosmetic session -- NOT a second
rules engine, NOT in-stream/SSAI handling, NOT scriptlet execution,
and NOT a real-world blocking-rate claim for either site. Real
upstream lists are still not vendored/fetched (inventory/licensing
open); supplemental rules here are invented fixtures shaped like
player/feed ad slots, to be replaced by inventoried list rules.

What an adapter adds over generic cosmetics:
- strict host matching (exact/subdomain, http(s) only; lookalike
  and userinfo-trick hosts never match),
- route classification + SPA navigation: a new route key (incl.
  the watch video id) starts a fresh cosmetic session,
- breakage guard: selectors referencing protected player/feed
  container classes/ids are withheld and counted, never applied,
  even if a buggy/hostile list supplies them,
- a versioned synthetic health-check fixture per adapter.
Monetization disabled; payment never creates an exception.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import parse_qs, urlsplit

from .adblock_cosmetic import CosmeticBlocker

ADAPTER_VERSION = "0.3.0-fixture1"
_TOKEN = re.compile(r"([.#])([A-Za-z_][\w-]*)")


@dataclass(frozen=True)
class SiteAdapter:
    name: str
    hosts: tuple          # registrable hosts; subdomains allowed
    routes: tuple         # ((path_prefix, kind), ...) longest first
    protected_classes: frozenset
    protected_ids: frozenset
    supplemental_rules: tuple  # invented fixtures, not upstream lists
    version: str = ADAPTER_VERSION

    def match(self, url: str) -> Optional["RouteMatch"]:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return None
        host = (parts.hostname or "").lower().rstrip(".")
        if not any(host == h or host.endswith("." + h)
                   for h in self.hosts):
            return None
        path = parts.path or "/"
        kind = "other"
        for prefix, route_kind in self.routes:
            if path == prefix or path.startswith(prefix.rstrip("/") + "/") \
                    or (prefix.endswith("/") and path.startswith(prefix)):
                kind = route_kind
                break
        # SPA route key: watch pages key on the video id so moving
        # video-to-video resets the session; others key on path.
        key = path
        if kind == "watch":
            vid = parse_qs(parts.query).get("v", [""])[0]
            key = f"/watch?v={vid}"
        return RouteMatch(adapter=self, host=host, kind=kind, key=key)

    def guard(self, selectors: Iterable[str]):
        """Split selectors into (allowed, withheld-protected)."""
        allowed, withheld = [], []
        for sel in selectors:
            bad = any(
                (mark == "." and name in self.protected_classes) or
                (mark == "#" and name in self.protected_ids)
                for mark, name in _TOKEN.findall(sel))
            (withheld if bad else allowed).append(sel)
        return tuple(allowed), tuple(withheld)


@dataclass(frozen=True)
class RouteMatch:
    adapter: SiteAdapter
    host: str
    kind: str
    key: str


YOUTUBE = SiteAdapter(
    name="youtube",
    hosts=("youtube.com",),
    routes=(("/watch", "watch"), ("/shorts/", "shorts"),
            ("/results", "search"), ("/", "home")),
    protected_classes=frozenset({
        "html5-video-player", "video-stream", "player-container",
        "watch-main-col", "feed-main"}),
    protected_ids=frozenset({"movie_player", "player", "content"}),
    supplemental_rules=(
        "youtube.com##.yt-ad-slot",
        "youtube.com##.yt-masthead-ad",
        "youtube.com##.yt-companion-ad",
        "youtube.com##.yt-overlay-ad",
        "youtube.com##.yt-shorts-ad-card",
        "youtube.com##.yt-feed-ad-card",
        "youtube.com##.yt-search-ad-card",
        "youtube.com##.yt-banner-ad",
        "youtube.com##.yt-infeed-ad",
        "youtube.com##.yt-merch-shelf-ad",
    ),
)

INSTAGRAM = SiteAdapter(
    name="instagram",
    hosts=("instagram.com",),
    routes=(("/reels/", "reels"), ("/explore/", "explore"),
            ("/p/", "post"), ("/", "feed")),
    protected_classes=frozenset({
        "ig-feed-main", "ig-post-media", "ig-video-player",
        "ig-story-viewer"}),
    protected_ids=frozenset({"ig-root", "ig-main"}),
    supplemental_rules=(
        "instagram.com##.ig-sponsored-card",
        "instagram.com##.ig-feed-ad",
        "instagram.com##.ig-reels-ad",
        "instagram.com##.ig-explore-ad-tile",
        "instagram.com##.ig-story-ad",
        "instagram.com##.ig-shop-ad-card",
        "instagram.com##.ig-profile-ad",
        "instagram.com##.ig-banner-ad",
        "instagram.com##.ig-infeed-promo-ad",
        "instagram.com##.ig-suggested-ad-card",
    ),
)

ADAPTERS = (YOUTUBE, INSTAGRAM)


def match_adapter(url: str) -> Optional[RouteMatch]:
    for adapter in ADAPTERS:
        m = adapter.match(url)
        if m is not None:
            return m
    return None


@dataclass
class AdapterSession:
    """One page/video; navigate() to a new route key resets it."""
    blocker: CosmeticBlocker
    match: RouteMatch
    _session: object = field(default=None, repr=False)
    withheld: list = field(default_factory=list)

    def __post_init__(self):
        self._session = self.blocker.session(
            f"https://{self.match.host}{self.match.key}")

    def _guarded(self, selectors):
        allowed, withheld = self.match.adapter.guard(selectors)
        self.withheld.extend(withheld)
        return allowed

    def initial_selectors(self) -> tuple:
        return self._guarded(self._session.initial_selectors())

    def observe(self, classes=(), ids=()) -> tuple:
        return self._guarded(self._session.observe(classes, ids))

    def navigate(self, url: str) -> bool:
        """True if a fresh session started (new adapter/route key);
        False if same page (e.g. timestamp/fragment change)."""
        m = match_adapter(url)
        if m is None:
            raise ValueError(f"no adapter matches {url!r}")
        if m.adapter.name == self.match.adapter.name \
                and m.key == self.match.key:
            return False
        self.match = m
        self.withheld = []
        self._session = self.blocker.session(
            f"https://{m.host}{m.key}")
        return True

    @property
    def queries(self) -> int:
        return self._session.queries


def health_check(adapter: SiteAdapter, *, native_module=None,
                 extra_rules: Iterable[str] = ()) -> dict:
    """Run the adapter's synthetic fixture through the real engine.

    Fixture elements are derived from the supplemental rules (ad)
    plus protected/benign look-alikes; a buggy rule targeting a
    protected container is injected to prove the guard. Synthetic
    only -- drift detection, not a site blocking rate.
    """
    buggy = [f"{adapter.hosts[0]}##.{c}"
             for c in sorted(adapter.protected_classes)[:1]]
    blocker = CosmeticBlocker(
        list(adapter.supplemental_rules) + buggy + list(extra_rules),
        native_module=native_module)
    url = f"https://www.{adapter.hosts[0]}/"
    sess = AdapterSession(blocker, adapter.match(url))
    applied = set(sess.initial_selectors())
    ad_classes = [r.split("##.", 1)[1] for r in
                  adapter.supplemental_rules if "##." in r]
    # One ad-shaped element with NO rule: an honest FN, so the
    # fixture cannot report a self-fulfilling recall of 1.0.
    ad_classes.append(f"{adapter.name}-unruled-ad")
    benign = [f"{adapter.name}-organic-{i}" for i in range(10)] + \
        sorted(adapter.protected_classes)
    # Mutation batches of 5, like an infinite-scroll feed/player.
    names = ad_classes + benign
    for i in range(0, len(names), 5):
        applied.update(sess.observe(names[i:i + 5]))
    tp = sum(1 for c in ad_classes if f".{c}" in applied)
    fp = sum(1 for c in benign if f".{c}" in applied)
    protected_hidden = sum(
        1 for c in adapter.protected_classes if f".{c}" in applied)
    recall = tp / len(ad_classes) if ad_classes else 0.0
    fpr = fp / len(benign) if benign else 0.0
    return {
        "adapter": adapter.name, "version": adapter.version,
        "engine": blocker.engine_name, "synthetic": True,
        "tp": tp, "fn": len(ad_classes) - tp, "fp": fp,
        "tn": len(benign) - fp, "recall": round(recall, 4),
        "fpr": round(fpr, 4), "protected_hidden": protected_hidden,
        "withheld": sorted(set(sess.withheld)),
        "pass": recall >= 0.90 and fpr <= 0.05
                and protected_hidden == 0,
    }
