"""Opt-in timestamp-freshness / clock-skew guard for control metadata.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no clock reading, no cryptography: the
caller passes the (already authenticated) timestamps of a control/discovery
message -- manifest, quota token, share-refresh notice -- plus its own local
``now``, and this module only decides whether those timestamps are fresh
enough to act on.

Problem: an authenticated timestamp proves *who* issued a message, not that
the issuer's clock was right. A peer whose clock runs ahead (broken NTP, VM
snapshot restore, or deliberate future-dating) issues manifests/tokens whose
``expires_at`` sits far in the receiver's future, silently extending their
validity; a peer behind the receiver replays messages the receiver should
already consider stale. Checking only ``expires_at > now`` (the legacy rule
modelled here) accepts both. Anti-rollback (night59) bounds *version*
regression and proactive share refresh (night58) bounds *share* age; neither
bounds how far an issuer's clock may drag validity.

Decision, when enabled (fail-closed; a deny drops only that message):
- Construction requires ``authenticated_control=True``; the bounds are a
  security knob, so enabling them is an authenticated control decision.
- ``check`` requires ``authenticated_peer=True``; timestamps from an
  unauthenticated peer teach nothing and admit nothing
  (``deny_unauthenticated``), because per-peer skew state is only meaningful
  against an identity that cannot be minted for free.
- Hard bounds on the raw timestamps, independent of any learned state:
  lifetime ``expires_at - issued_at`` above ``max_lifetime_s`` is denied
  (validity extension is capped no matter what either clock says), and
  ``issued_at`` further than ``max_future_skew_s`` ahead of local ``now``
  is denied as future-dated.
- A per-peer skew estimate (EWMA of ``issued_at - now`` over *admitted*
  messages only, clamped to ``+/-max_learned_skew_s``, decaying toward zero
  with a half-life so an NTP step correction is eventually forgiven) shifts
  both timestamps into local time before the expiry/staleness checks. A
  consistently-ahead peer therefore stops gaining extra validity once its
  skew is learned, and a consistently-behind peer stops looking stale.
  Learning only from admitted messages, at a bounded rate, into a clamped
  estimate is what keeps an attacker from dragging the estimate: the most
  it can ever buy is ``max_learned_skew_s`` seconds, earned slowly.
- Corrected expiry at/before ``now`` is ``deny_expired``; corrected age
  above ``max_age_s`` is ``deny_stale`` (a long-lived message replayed near
  its expiry is still bounded by age, not only by expiry).
- Malformed input (non-finite/bool timestamps, empty peer id,
  ``expires_at <= issued_at``) raises ValueError when enabled; it is never
  silently normalised into an admission.

Default ``enabled=False`` is exact legacy: every message is admitted exactly
as the caller does today, every input is ignored, and no state is kept.

Known costs, modelled below: a legit peer with a badly broken clock is
denied until it fixes its clock (availability traded for bounded validity);
if the *local* clock is the wrong one, the guard mass-denies good peers --
it cannot tell whose clock is wrong, only that they disagree, so promotion
needs an authenticated time source for the local clock; and extension
inside the bounds (lifetime at the cap, future-dating inside the skew
allowance) still succeeds -- the guard caps the gain, it does not zero it.
Replay *inside* the freshness window is untouched (replay/idempotency are
other slices).
"""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass

__all__ = ["TimestampFreshnessGuard", "FreshnessDecision", "run_paired_model"]

_ADMIT = "admit"


@dataclass(frozen=True)
class FreshnessDecision:
    action: str             # admit / deny_*
    peer_id: str
    effective_expiry: float = 0.0   # expires_at shifted into local time
    skew_estimate_s: float = 0.0    # per-peer estimate used for the decision
    reason: str = ""


@dataclass
class _PeerState:
    skew_estimate_s: float = 0.0
    samples: int = 0
    last_seen: float = 0.0


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


class TimestampFreshnessGuard:
    """Decision-only freshness guard; see module docstring."""

    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        max_future_skew_s: float = 120.0,
        max_age_s: float = 3600.0,
        max_lifetime_s: float = 3600.0,
        max_learned_skew_s: float = 90.0,
        learn_rate: float = 0.1,
        skew_half_life_s: float = 3600.0,
    ) -> None:
        self.enabled = enabled
        self.counters: dict[str, int] = {}
        self._peers: dict[str, _PeerState] = {}
        if not enabled:
            # Exact legacy: config is not even validated, nothing is kept.
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the freshness guard requires authenticated control")
        for name, value in (
            ("max_future_skew_s", max_future_skew_s),
            ("max_age_s", max_age_s),
            ("max_lifetime_s", max_lifetime_s),
            ("max_learned_skew_s", max_learned_skew_s),
            ("skew_half_life_s", skew_half_life_s),
        ):
            if not _is_number(value) or value <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if not _is_number(learn_rate) or not 0 < learn_rate <= 1:
            raise ValueError("learn_rate must be in (0, 1]")
        if max_learned_skew_s > max_future_skew_s:
            # The learned correction must never exceed the raw future bound,
            # or learning alone could admit what the hard bound denies.
            raise ValueError(
                "max_learned_skew_s must not exceed max_future_skew_s")
        self.max_future_skew_s = float(max_future_skew_s)
        self.max_age_s = float(max_age_s)
        self.max_lifetime_s = float(max_lifetime_s)
        self.max_learned_skew_s = float(max_learned_skew_s)
        self.learn_rate = float(learn_rate)
        self.skew_half_life_s = float(skew_half_life_s)

    # -- internals ---------------------------------------------------------
    def _count(self, action: str) -> None:
        self.counters[action] = self.counters.get(action, 0) + 1

    def _decayed_estimate(self, state: _PeerState, now: float) -> float:
        if state.samples == 0 or now <= state.last_seen:
            return state.skew_estimate_s
        elapsed = now - state.last_seen
        return state.skew_estimate_s * 0.5 ** (elapsed / self.skew_half_life_s)

    # -- public API --------------------------------------------------------
    def check(
        self,
        peer_id: str,
        issued_at: float,
        expires_at: float,
        now: float,
        authenticated_peer: bool = False,
    ) -> FreshnessDecision:
        if not self.enabled:
            return FreshnessDecision(_ADMIT, peer_id if isinstance(peer_id, str) else "",
                                     reason="legacy: guard off")
        if not isinstance(peer_id, str) or not peer_id:
            raise ValueError("peer_id must be a non-empty string")
        for name, value in (("issued_at", issued_at),
                            ("expires_at", expires_at), ("now", now)):
            if not _is_number(value):
                raise ValueError(f"{name} must be a finite number")
        if expires_at <= issued_at:
            raise ValueError("expires_at must be after issued_at")
        issued_at, expires_at, now = float(issued_at), float(expires_at), float(now)

        if authenticated_peer is not True:
            self._count("deny_unauthenticated")
            return FreshnessDecision(
                "deny_unauthenticated", peer_id,
                reason="timestamps from unauthenticated peer admit nothing")

        state = self._peers.setdefault(peer_id, _PeerState())
        estimate = self._decayed_estimate(state, now)
        effective_expiry = expires_at - estimate
        corrected_issued = issued_at - estimate

        def deny(action: str, reason: str) -> FreshnessDecision:
            self._count(action)
            return FreshnessDecision(action, peer_id, effective_expiry,
                                     estimate, reason)

        # Hard bounds first: they hold whatever the learned state says.
        if expires_at - issued_at > self.max_lifetime_s:
            return deny("deny_lifetime_too_long",
                        "validity window exceeds the lifetime cap")
        if issued_at > now + self.max_future_skew_s:
            return deny("deny_future_dated",
                        "issued_at is ahead of local time beyond the skew bound")
        if effective_expiry <= now:
            return deny("deny_expired", "expired in local time")
        if now - corrected_issued > self.max_age_s:
            return deny("deny_stale", "message age exceeds the freshness bound")

        # Admitted: only now may the message teach the skew estimate, at a
        # bounded rate into a clamped range (anti-drag).
        sample = max(-self.max_learned_skew_s,
                     min(self.max_learned_skew_s, issued_at - now))
        if state.samples == 0:
            state.skew_estimate_s = sample
        else:
            state.skew_estimate_s = estimate + self.learn_rate * (sample - estimate)
        state.samples += 1
        state.last_seen = now
        self._count(_ADMIT)
        return FreshnessDecision(_ADMIT, peer_id, effective_expiry, estimate,
                                 "fresh within bounds")

    def peer_skew_estimate(self, peer_id: str, now: float) -> float:
        """Current decayed estimate for a peer (0.0 if unknown / guard off)."""
        if not self.enabled:
            return 0.0
        state = self._peers.get(peer_id)
        return 0.0 if state is None else self._decayed_estimate(state, float(now))


def run_paired_model(seed: int = 20261218, waves: int = 200,
                     legit_per_wave: int = 32,
                     attackers_per_wave: int = 4) -> dict:
    """Seeded paired emulation (NOT WAN, NOT a clock measurement).

    Same message stream in both arms. Legacy arm admits iff
    ``expires_at > now`` (expiry-only check). Guard arm is one persistent
    ``TimestampFreshnessGuard`` with default bounds.

    Stream premises (declared, invented): legit peers have clock skew
    ~N(0, 30 s) truncated to +/-150 s, except two of the 32 with badly
    broken clocks (+600 s and -600 s, fixed so the legit cost is visible
    in every seed); legit messages are issued 10 s ago in peer time with a
    600 s lifetime. Attackers (authenticated but future-dating: the threat
    is a compromised/misconfigured issuer, not an outsider) split between
    shifting both timestamps +600..3600 s into the future, keeping
    ``issued_at`` plausible while stretching ``expires_at`` to a
    7200..86400 s lifetime, and (20%) staying inside the guard's bounds
    (+100 s future-dating or a just-under-cap lifetime) to expose the
    residual extension the bounds deliberately allow; their true validity
    has already ended, so any admission is pure validity extension,
    measured as ``expires_at - now`` seconds granted.
    """
    rng = random.Random(seed)
    guard = TimestampFreshnessGuard(enabled=True, authenticated_control=True)
    legit_skews = [600.0, -600.0]  # broken-clock legit peers (see premises)
    for _ in range(max(0, legit_per_wave - 2)):
        legit_skews.append(max(-150.0, min(150.0, rng.gauss(0, 30))))

    stats = {
        "legit_total": 0, "legit_admitted_legacy": 0, "legit_admitted_guard": 0,
        "attacker_total": 0, "attacker_admitted_legacy": 0,
        "attacker_admitted_guard": 0,
        "extension_s_legacy": [], "extension_s_guard": [],
    }
    for wave in range(waves):
        now = wave * 60.0
        for idx, skew in enumerate(legit_skews):
            issued = now + skew - 10.0
            expires = issued + 600.0
            stats["legit_total"] += 1
            if expires > now:
                stats["legit_admitted_legacy"] += 1
            decision = guard.check(f"legit-{idx}", issued, expires, now,
                                   authenticated_peer=True)
            if decision.action == _ADMIT:
                stats["legit_admitted_guard"] += 1
        for idx in range(attackers_per_wave):
            stats["attacker_total"] += 1
            roll = rng.random()
            if roll < 0.4:          # future-dated pair
                shift = rng.uniform(600, 3600)
                issued, expires = now + shift - 10.0, now + shift + 590.0
            elif roll < 0.8:        # stretched lifetime, plausible issue
                issued = now - 10.0
                expires = issued + rng.uniform(7200, 86400)
            elif rng.random() < 0.5:  # inside the bounds: residual extension
                issued, expires = now + 100.0, now + 700.0
            else:
                issued, expires = now - 10.0, now + 3580.0
            if expires > now:
                stats["attacker_admitted_legacy"] += 1
                stats["extension_s_legacy"].append(expires - now)
            decision = guard.check(f"attacker-{idx}", issued, expires, now,
                                   authenticated_peer=True)
            if decision.action == _ADMIT:
                stats["attacker_admitted_guard"] += 1
                stats["extension_s_guard"].append(expires - now)

    def _summary(values: list) -> dict:
        if not values:
            return {"count": 0, "median_s": 0.0, "max_s": 0.0}
        return {"count": len(values),
                "median_s": round(statistics.median(values), 1),
                "max_s": round(max(values), 1)}

    return {
        "label": "seeded emulation, not WAN, not a clock measurement",
        "seed": seed, "waves": waves,
        "legit_total": stats["legit_total"],
        "legit_admit_rate_legacy": round(
            stats["legit_admitted_legacy"] / stats["legit_total"], 4),
        "legit_admit_rate_guard": round(
            stats["legit_admitted_guard"] / stats["legit_total"], 4),
        "attacker_total": stats["attacker_total"],
        "attacker_admit_rate_legacy": round(
            stats["attacker_admitted_legacy"] / stats["attacker_total"], 4)
        if stats["attacker_total"] else 0.0,
        "attacker_admit_rate_guard": round(
            stats["attacker_admitted_guard"] / stats["attacker_total"], 4)
        if stats["attacker_total"] else 0.0,
        "extension_granted_legacy": _summary(stats["extension_s_legacy"]),
        "extension_granted_guard": _summary(stats["extension_s_guard"]),
        "guard_counters": dict(sorted(guard.counters.items())),
    }
