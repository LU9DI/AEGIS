"""LATER-RESEARCH layer (ADR-0001): semantic scoring is post-v0.3,
only with a real labelled corpus. Not part of v0.1 network blocking.

Local semantic ad scoring (A1 first slice, 2026-12-15).

Small, explainable, on-device scorer for native/disguised ads that
network+cosmetic rules miss. Features come from the element
descriptor the DOM layer already has (text, attrs, link, traits);
nothing leaves the device. Output is a calibrated score with two
thresholds: >= BLOCK hides, [REVIEW, BLOCK) is the ambiguous band
(policy decides: hide-or-ask, never silent breakage), < REVIEW
allows. Weights/thresholds are hand-set priors, NOT trained or
calibrated on real data yet -- calibration requires the real
per-platform corpus (see docs/ADBLOCK-UNIVERSAL-FILTERING-*.md).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

BLOCK_THRESHOLD = 0.75
REVIEW_THRESHOLD = 0.45

_LABELS = ("sponsored", "promoted", "advertisement", "patrocinado",
           "publicidade", "anúncio", "ad ·", "paid partnership")
_TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign",
                    "gclid", "fbclid", "msclkid", "ttclid"}
_AD_PATH = re.compile(r"/(ads?|sponsored|promo|affiliate|click)/", re.I)


@dataclass(frozen=True)
class SemanticDecision:
    score: float
    action: str            # block | review | allow
    reasons: tuple[str, ...]


def score_element(element: dict, *, page_host: str = "") -> SemanticDecision:
    """element: {text, attrs, href, traits:{overlay,autoplay,fixed,
    close_button,external_link}} -- all optional."""
    score, reasons = 0.0, []
    text = element.get("text", "").lower()
    attrs = element.get("attrs", {})
    href = element.get("href", "")
    traits = element.get("traits", {})

    if any(label in text for label in _LABELS):
        score += 0.55; reasons.append("sponsored-label")
    blob = " ".join([attrs.get("class", ""), attrs.get("id", ""),
                     attrs.get("data-testid", "")]).lower()
    if re.search(r"\b(ad|ads|sponsored|promo|banner)[-_]", blob):
        score += 0.30; reasons.append("ad-like-attrs")
    if href:
        parts = urlsplit(href)
        if _AD_PATH.search(parts.path):
            score += 0.30; reasons.append("ad-link-path")
        if _TRACKING_PARAMS & set(parse_qs(parts.query)):
            score += 0.20; reasons.append("tracking-params")
        if page_host and parts.hostname and \
                not parts.hostname.endswith(page_host):
            score += 0.10; reasons.append("external-link")
    if traits.get("overlay") or traits.get("fixed"):
        score += 0.15; reasons.append("overlay/fixed")
    if traits.get("autoplay"):
        score += 0.10; reasons.append("autoplay")
    if traits.get("close_button"):
        score += 0.10; reasons.append("close-button")

    score = min(score, 1.0)
    action = ("block" if score >= BLOCK_THRESHOLD else
              "review" if score >= REVIEW_THRESHOLD else "allow")
    return SemanticDecision(round(score, 3), action, tuple(reasons))
