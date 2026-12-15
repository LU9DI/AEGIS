"""v0.1 network-blocking bridge to adblock-rust (ADR-0001 reconciliation).

ADR-0001 (merged, PR #159) is authoritative: Brave ``adblock-rust``
(crate ``adblock = 0.13.7``, MPL-2.0) is THE filtering engine; the
Python parser in ``adblock.py`` is legacy/smoke only and must not grow
into a second engine. This module is the thin host adapter boundary:

- ``NetworkBlocker`` wraps an in-process native binding module
  (``aegis_adblock_rust``, built from ``crates/aegis-adblock-bridge``)
  exposing ``Engine(rules)`` + ``check_network_urls(url, source_url,
  resource_type) -> (matched, important, redirect, exception)``,
  mirroring ``adblock::Engine::check_network_urls``.
- If the native binding is unavailable the bridge FAILS CLOSED
  (``EngineUnavailable``). It never silently falls back to the legacy
  Python parser: callers must pass ``allow_legacy_smoke_fallback=True``
  explicitly, and every such decision is labelled
  ``engine="legacy-python-smoke"`` so it can never be reported as
  adblock-rust coverage.
- Filter lists are inventoried (source/version/SHA-256/license/
  attribution) before use; real upstream lists are NOT vendored here.
  Only the small synthetic fixture in ``tests/fixtures/`` ships.
- Sponsored-placement policy (ADR-0002 + proposed ADR-0003/#174/#175):
  monetization is DISABLED until a public advertiser policy exists;
  payment never creates a blocker exception; Free opt-out is zero-ads;
  Pro (optional B2C) suppresses AEGIS-sponsored placements absolutely
  and adds capacity/controls -- it never sells privacy or removes ads
  that Free cannot already remove. Independent of the PIR track.
"""
from __future__ import annotations

import hashlib
import importlib
import re
import warnings
from dataclasses import dataclass
from typing import Iterable, Optional, Protocol
from urllib.parse import urlsplit

CRATE_NAME = "adblock"
CRATE_VERSION = "0.13.7"  # pinned by ADR-0001; bump only with checks
CRATE_LICENSE = "MPL-2.0"
NATIVE_MODULE = "aegis_adblock_rust"
MONETIZATION_ENABLED = False  # until public policy (ADR-0002 prerequisites)


class EngineUnavailable(RuntimeError):
    """Native adblock-rust binding missing; no silent fallback."""


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class BridgeDecision:
    blocked: bool
    engine: str  # "adblock-rust" | "legacy-python-smoke"
    matched_rule: Optional[str] = None
    important: bool = False
    redirect: Optional[str] = None
    exception: Optional[str] = None


class _NativeEngine(Protocol):
    def check_network_urls(self, url: str, source_url: str,
                           resource_type: str) -> tuple: ...


class NetworkBlocker:
    """v0.1 network decisions only (cosmetics v0.2, adapters v0.3)."""

    def __init__(self, rules: Iterable[str], *,
                 native_module=None,
                 allow_legacy_smoke_fallback: bool = False):
        self._rules = [r for r in rules if r.strip()]
        self._native: Optional[_NativeEngine] = None
        self._legacy = None
        module = native_module
        if module is None:
            try:
                module = importlib.import_module(NATIVE_MODULE)
            except ImportError:
                module = None
        if module is not None:
            self._native = module.Engine(self._rules)
        elif allow_legacy_smoke_fallback:
            from .adblock import FilterEngine  # legacy smoke, labelled
            warnings.warn("adblock-rust binding unavailable; using "
                          "legacy Python smoke parser (NOT coverage)",
                          RuntimeWarning, stacklevel=2)
            self._legacy = FilterEngine.from_lines(self._rules)
        else:
            raise EngineUnavailable(
                f"{NATIVE_MODULE} (adblock-rust {CRATE_VERSION}) not "
                "available; build crates/aegis-adblock-bridge or pass "
                "allow_legacy_smoke_fallback=True for smoke tests only")

    @property
    def engine_name(self) -> str:
        return "adblock-rust" if self._native else "legacy-python-smoke"

    def check(self, url: str, *, source_url: str = "",
              resource_type: str = "other") -> BridgeDecision:
        if self._native is not None:
            matched, important, redirect, exception = \
                self._native.check_network_urls(url, source_url,
                                                resource_type)
            return BridgeDecision(bool(matched), "adblock-rust",
                                  important=bool(important),
                                  redirect=redirect, exception=exception)
        page_host = urlsplit(source_url).hostname or ""
        d = self._legacy.should_block(url, page_host=page_host,
                                      resource_type=resource_type)
        return BridgeDecision(d.blocked, "legacy-python-smoke",
                              matched_rule=d.rule)


# --- Filter-list inventory (ADR-0001: no vendoring without it) ---

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ListInventoryEntry:
    name: str
    source_url: str       # canonical upstream URL (or fixture path)
    revision: str         # upstream revision/date, or "synthetic-fixture"
    sha256: str
    license: str
    attribution: str
    vendored: bool = False

    def validate(self) -> "ListInventoryEntry":
        if not _SHA256.match(self.sha256):
            raise InventoryError(f"{self.name}: sha256 must be 64 hex")
        if not self.license.strip() or not self.attribution.strip():
            raise InventoryError(f"{self.name}: license/attribution req.")
        if self.vendored and not self.source_url.startswith("https://"):
            raise InventoryError(f"{self.name}: vendored lists need "
                                 "canonical https source + inventory")
        return self

    def verify_bytes(self, data: bytes) -> bool:
        return hashlib.sha256(data).hexdigest() == self.sha256


# --- Sponsored-placement policy (ADR-0002; #174/#175 proposals) ---

def blocker_exception_for_payment(*, advertiser_paid: bool,
                                  pro_subscriber: bool = False) -> bool:
    """Payment (B2B or Pro) NEVER unblocks tracker/ad rules."""
    return False


def sponsored_placement_allowed(*, tier: str, free_opted_in: bool,
                                advertiser_paid: bool,
                                monetization_enabled: bool =
                                MONETIZATION_ENABLED,
                                public_policy_published: bool = False
                                ) -> bool:
    """AEGIS-owned sponsored inventory only; blocker is separate.

    Free: zero ads unless explicit opt-in. Pro: absolute suppression,
    even if previously opted in / advertiser paid. Anyone: nothing
    while monetization is disabled or policy is not public. The
    advertiser paying (% of ad value or company subscription) buys
    eligibility in this inventory only -- never tracking, never a
    blocker exception, never visibility to Pro/opted-out users.
    """
    if not (monetization_enabled and public_policy_published):
        return False
    if tier == "pro":
        return False
    if tier != "free":
        raise ValueError(f"unknown tier: {tier!r}")
    return bool(free_opted_in and advertiser_paid)
