"""Opt-in version-negotiation downgrade guard with GREASE tolerance.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc/handshake, no wire format, no I/O, no cryptography: the caller
supplies booleans asserting what it already authenticated (e.g. a capability
list carried in a signed directory entry / authenticated transcript). This
module only decides accept/reject for a *selected* version.

Default ``enabled=False`` is exact legacy: the selected version is accepted
as-is, every other input is ignored, and no state is kept. That legacy path
is precisely the vulnerability: an on-path attacker who strips the high
versions from the client's offer (or forges a low selection) makes two
modern peers settle on an old version, and neither side can tell that apart
from a genuinely old peer -- unless the peer's capabilities are known over
an authenticated channel.

Enabled policy (fail-closed):
- Construction and every decision require ``authenticated_control=True``:
  the caller verified the peer identity and the provenance of any capability
  list it passes. Without it the decision is a rejection, never a fallback
  to legacy acceptance.
- A hard floor: ``selected < floor_version`` is always rejected, even with
  an authenticated exception. The floor is how a broken version is retired.
- GREASE values (reserved pattern ``0x?A?A`` in the low 16 bits, cf. QUIC
  version greasing) in an offer are ignored; a GREASE/unknown value can
  never be the selected version. Unknown non-GREASE versions in the peer's
  authenticated list are ignored for mutual computation (forward compat),
  but a selection outside the client's own supported set is rejected.
- ``selected == highest client-supported`` accepts with no capability list:
  nothing was stripped below what the client itself can do.
- ``selected < highest client-supported`` is suspect. It accepts only if an
  *authenticated* peer capability list proves the selected version is the
  highest mutual one (genuinely old peer), or an authenticated, allowlisted
  downgrade exception is presented (interop/maintenance) and the floor
  holds. An unauthenticated capability list proves nothing and is treated
  as absent. A forged selection absent from the authenticated list is
  rejected outright.
- Malformed input (empty/duplicate/non-int/bool versions, out-of-range)
  is rejected when enabled; it is never silently normalised into acceptance.

Known cost, modelled below: a genuinely old peer whose capabilities cannot
be authenticated is rejected (fail-closed trades interop for downgrade
resistance). The exception path reopens exactly the hole it papers over if
it is granted loosely; it is allowlisted and floor-bound for that reason.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass

__all__ = [
    "VersionNegotiationGuard",
    "NegotiationDecision",
    "is_grease_version",
    "highest_mutual",
    "run_paired_model",
]

MAX_VERSION = 0xFFFF
_EXCEPTION_REASONS = frozenset({"interop", "maintenance"})


def is_grease_version(version: object) -> bool:
    """Reserved GREASE pattern: low 16 bits are 0x?A?A (e.g. 0x1A2A)."""
    return (
        isinstance(version, int)
        and not isinstance(version, bool)
        and 0 <= version <= MAX_VERSION
        and (version & 0x0F0F) == 0x0A0A
    )


def _clean_versions(values: object) -> tuple[int, ...] | None:
    """Return sorted unique non-GREASE versions, or None if malformed."""
    if not isinstance(values, (list, tuple)) or not values:
        return None
    seen: set[int] = set()
    out: list[int] = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, int):
            return None
        if not 0 <= v <= MAX_VERSION:
            return None
        if v in seen:
            return None  # duplicates: malformed offer, do not normalise
        seen.add(v)
        if not is_grease_version(v):
            out.append(v)
    if not out:
        return None  # offer of pure GREASE negotiates nothing
    return tuple(sorted(out))


def highest_mutual(a: object, b: object) -> int | None:
    """Highest non-GREASE version present in both lists, else None."""
    ca, cb = _clean_versions(a), _clean_versions(b)
    if ca is None or cb is None:
        return None
    common = set(ca) & set(cb)
    return max(common) if common else None


@dataclass(frozen=True)
class NegotiationDecision:
    accept: bool
    reason: str  # machine-readable; "off" is the exact-legacy path
    selected_version: int | None = None


class VersionNegotiationGuard:
    """Decide whether a selected protocol version may be accepted."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        client_supported: tuple[int, ...] = (1, 2, 3),
        floor_version: int | None = None,
    ) -> None:
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling the version-negotiation guard requires "
                "authenticated_control=True (verified peer identity + "
                "authenticated capability provenance)"
            )
        cleaned = _clean_versions(client_supported)
        if cleaned is None:
            raise ValueError("client_supported must be non-empty unique "
                             "non-GREASE versions in [0, 65535]")
        floor = cleaned[0] if floor_version is None else floor_version
        if isinstance(floor, bool) or not isinstance(floor, int) \
                or not 0 <= floor <= cleaned[-1]:
            raise ValueError("floor_version must be in [0, max supported]")
        if is_grease_version(floor):
            raise ValueError("floor_version must not be a GREASE value")
        self.enabled = enabled
        self.client_supported = cleaned
        self.floor_version = floor
        self.accepted = 0
        self.rejected = 0

    def decide(
        self,
        *,
        selected_version: object,
        authenticated_control: bool = False,
        peer_capabilities: object = None,
        peer_capabilities_authenticated: bool = False,
        downgrade_exception_reason: str | None = None,
        downgrade_exception_authenticated: bool = False,
    ) -> NegotiationDecision:
        if not self.enabled:
            # Exact legacy: accept the selection as-is, ignore everything,
            # keep no state (counters included).
            sel = selected_version if isinstance(selected_version, int) \
                and not isinstance(selected_version, bool) else None
            return NegotiationDecision(True, "off", sel)

        def reject(reason: str) -> NegotiationDecision:
            self.rejected += 1
            return NegotiationDecision(False, reason, None)

        if not authenticated_control:
            return reject("unauthenticated_control")
        if isinstance(selected_version, bool) \
                or not isinstance(selected_version, int) \
                or not 0 <= selected_version <= MAX_VERSION:
            return reject("malformed_selected_version")
        selected = selected_version
        if is_grease_version(selected):
            return reject("grease_selected")
        if selected < self.floor_version:
            return reject("below_floor")
        if selected not in self.client_supported:
            return reject("selected_not_supported_by_client")

        peer = None
        if peer_capabilities is not None:
            if not peer_capabilities_authenticated:
                peer = None  # unauthenticated list proves nothing
            else:
                peer = _clean_versions(peer_capabilities)
                if peer is None:
                    return reject("malformed_authenticated_capabilities")
                if selected not in peer:
                    return reject("selected_not_in_authenticated_capabilities")

        if selected == self.client_supported[-1]:
            self.accepted += 1
            return NegotiationDecision(True, "highest_client_version", selected)

        # Below the client's best: suspect until proven genuinely old.
        if peer is not None:
            mutual = highest_mutual(self.client_supported, peer)
            if mutual == selected:
                self.accepted += 1
                return NegotiationDecision(
                    True, "authenticated_highest_mutual", selected)
            # Authenticated list proves a higher mutual version existed.
            if downgrade_exception_authenticated \
                    and downgrade_exception_reason in _EXCEPTION_REASONS:
                self.accepted += 1
                return NegotiationDecision(
                    True, "authenticated_downgrade_exception", selected)
            return reject("downgrade_detected")

        if downgrade_exception_authenticated \
                and downgrade_exception_reason in _EXCEPTION_REASONS:
            self.accepted += 1
            return NegotiationDecision(
                True, "authenticated_downgrade_exception", selected)
        return reject("unauthenticated_downgrade_suspect")


# ---------------------------------------------------------------------------
# Paired seeded model. EMULATION ONLY -- labelled, not WAN, no claim.
# Same handshake draws in every arm. Client supports (1,2,3), floor 1.
# Each draw: peer is modern (1,2,3) or old (1 only); an on-path attacker may
# strip the offer to (1,) / forge selection 1; the peer capability list may
# be available authenticated. Legacy accepts any selection. Guard applies
# the policy above. Metrics: accepted %, accepted-downgrade % (modern peer
# settled below 3), legit-reject % (no attack, handshake refused).
# ---------------------------------------------------------------------------

def run_paired_model(seed: int = 20261218, n: int = 20000) -> dict:
    def scenario(*, modern_frac: float, attack_frac: float,
                 auth_caps_frac: float, exception_frac: float = 0.0) -> dict:
        rng = random.Random(seed)
        draws = [(rng.random(), rng.random(), rng.random(), rng.random())
                 for _ in range(n)]

        def arm(guard_on: bool) -> dict:
            guard = VersionNegotiationGuard(
                enabled=guard_on, authenticated_control=True,
                client_supported=(1, 2, 3), floor_version=1)
            accepted = downgraded = legit_rejected = legit_total = 0
            for u_modern, u_attack, u_caps, u_exc in draws:
                modern = u_modern < modern_frac
                attack = u_attack < attack_frac
                peer_caps = (1, 2, 3) if modern else (1,)
                # Selection the client is presented with: attacker forces 1;
                # otherwise highest mutual (3 modern, 1 old).
                selected = 1 if attack else (3 if modern else 1)
                has_caps = u_caps < auth_caps_frac
                exception = u_exc < exception_frac
                d = guard.decide(
                    selected_version=selected,
                    authenticated_control=True,
                    peer_capabilities=peer_caps if has_caps else None,
                    peer_capabilities_authenticated=has_caps,
                    downgrade_exception_reason="interop" if exception else None,
                    downgrade_exception_authenticated=exception,
                )
                if d.accept:
                    accepted += 1
                    if modern and selected < 3:
                        downgraded += 1
                if not attack:
                    legit_total += 1
                    if not d.accept:
                        legit_rejected += 1
            return {
                "accepted_pct": round(100.0 * accepted / n, 2),
                "accepted_downgrade_pct": round(100.0 * downgraded / n, 2),
                "legit_reject_pct": round(
                    100.0 * legit_rejected / max(1, legit_total), 2),
            }

        return {"legacy": arm(False), "guard": arm(True)}

    return {
        "label": "seeded paired emulation, NOT WAN",
        "seed": seed,
        "n": n,
        "client_supported": [1, 2, 3],
        "floor_version": 1,
        # 80% modern peers, no attacker, caps authenticated 90% of the time:
        # guard cost = old peers in the unauthenticated 10% get refused.
        "no_attack_mixed_peers": scenario(
            modern_frac=0.8, attack_frac=0.0, auth_caps_frac=0.9),
        # Attacker strips half of all handshakes; caps mostly authenticated.
        "active_strip_attack": scenario(
            modern_frac=0.8, attack_frac=0.5, auth_caps_frac=0.9),
        # No authenticated capability channel at all: guard refuses every
        # sub-maximal selection, including every genuinely old peer.
        "no_authenticated_caps_channel": scenario(
            modern_frac=0.8, attack_frac=0.5, auth_caps_frac=0.0),
        # Loose exception granting (authenticated interop exception on 30%
        # of handshakes) reopens the downgrade hole proportionally.
        "loose_exception_granting": scenario(
            modern_frac=0.8, attack_frac=0.5, auth_caps_frac=0.9,
            exception_frac=0.3),
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
