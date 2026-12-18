"""Opt-in secret-lifetime / zeroization-lease guard (decision only).

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no cryptography, and -- critically -- no actual memory
wiping: the caller owns the secret bytes and attests that it wiped them.
This module only decides whether a registered secret *handle* may still be
used, and whether its slot may be reused after retirement.

Why: main already notes (ntor benchmark/docs) that Python cannot guarantee
zeroization of ephemeral key objects and secure erasure is not proven.
Nothing in the queue bounds how long, or for how many uses, a secret handle
(share, ticket key, capability key, ephemeral private key) stays usable, nor
blocks slot reuse before a wipe is attested. Neighbours are distinct:
AEAD key-update rotates traffic keys by volume, fork/snapshot reseed detects
duplicated RNG state, entropy health judges source quality -- none caps the
exposure window of an individual secret handle.

Default ``enabled=False`` is exact legacy behaviour: every call is allowed,
inputs are not validated, and no state or counters are kept. Enabling
requires ``authenticated_control=True`` (fail-closed); every mutating or
authorizing call while enabled likewise requires an authenticated caller,
otherwise it is denied -- never a silent legacy fallback.

Policy per secret class: ``max_age_s`` and ``max_uses``. A handle that
exceeds either is latched expired and denied until retired. Retirement
without a wipe attestation quarantines the slot: the same handle id cannot
be re-registered until an authenticated wipe confirmation arrives. Clock
regression denies use (it must never extend a lifetime). Malformed input
while enabled raises ``ValueError`` with state untouched.

Not thread-safe: the caller must serialize authorize+use, or a race can
spend the last use twice. The guard cannot detect a caller that simply
never asks, nor verify that an attested wipe really happened.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

__all__ = ["Decision", "SecretLifetimeGuard", "paired_model"]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    remaining_uses: int | None = None
    age_s: float | None = None


@dataclass
class _Handle:
    secret_class: str
    registered_at: float
    last_seen_at: float
    uses: int = 0
    expired: bool = False
    quarantined: bool = False  # retired without wipe attestation


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


class SecretLifetimeGuard:
    """Bound age/uses of secret handles; quarantine un-wiped slots."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        policies: dict[str, tuple[float, int]] | None = None,
    ) -> None:
        self._enabled = bool(enabled)
        self._policies: dict[str, tuple[float, int]] = {}
        self._handles: dict[str, _Handle] = {}
        self._counters = {
            "registered": 0, "authorized": 0, "denied": 0,
            "expired": 0, "retired": 0, "quarantined": 0, "wipe_confirmed": 0,
        }
        if not self._enabled:
            return  # legacy exact: config not even validated
        if authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        if not policies:
            raise ValueError("enabled guard requires at least one class policy")
        for name, policy in policies.items():
            if not isinstance(name, str) or not name:
                raise ValueError("policy class name must be a non-empty string")
            try:
                max_age_s, max_uses = policy
            except (TypeError, ValueError) as exc:
                raise ValueError(f"policy for {name!r} must be (max_age_s, max_uses)") from exc
            if not _is_number(max_age_s) or max_age_s <= 0:
                raise ValueError(f"max_age_s for {name!r} must be a positive number")
            if not isinstance(max_uses, int) or isinstance(max_uses, bool) or max_uses < 1:
                raise ValueError(f"max_uses for {name!r} must be a positive int")
            self._policies[name] = (float(max_age_s), max_uses)

    # -- introspection -------------------------------------------------
    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def counters(self) -> dict[str, int]:
        return dict(self._counters) if self._enabled else {}

    def _validate_call(self, handle_id: object, now: object) -> None:
        if not isinstance(handle_id, str) or not handle_id:
            raise ValueError("handle_id must be a non-empty string")
        if not _is_number(now) or now < 0:
            raise ValueError("now must be a finite non-negative number")

    def _deny(self, reason: str, handle: _Handle | None = None,
              now: float | None = None) -> Decision:
        self._counters["denied"] += 1
        remaining = age = None
        if handle is not None:
            _, max_uses = self._policies[handle.secret_class]
            remaining = max(0, max_uses - handle.uses)
            if now is not None:
                age = max(0.0, now - handle.registered_at)
        return Decision(False, reason, remaining, age)

    # -- lifecycle ------------------------------------------------------
    def register(self, handle_id, secret_class, now, *, authenticated=False) -> Decision:
        if not self._enabled:
            return Decision(True, "legacy_off")
        self._validate_call(handle_id, now)
        if not isinstance(secret_class, str) or secret_class not in self._policies:
            raise ValueError(f"unknown secret class: {secret_class!r}")
        if authenticated is not True:
            return self._deny("unauthenticated_control")
        existing = self._handles.get(handle_id)
        if existing is not None:
            if existing.quarantined:
                return self._deny("slot_quarantined_unwiped", existing, now)
            return self._deny("handle_already_registered", existing, now)
        self._handles[handle_id] = _Handle(secret_class, float(now), float(now))
        self._counters["registered"] += 1
        _, max_uses = self._policies[secret_class]
        return Decision(True, "registered", max_uses, 0.0)

    def authorize_use(self, handle_id, now, *, authenticated=False) -> Decision:
        if not self._enabled:
            return Decision(True, "legacy_off")
        self._validate_call(handle_id, now)
        if authenticated is not True:
            return self._deny("unauthenticated_control")
        handle = self._handles.get(handle_id)
        if handle is None:
            return self._deny("unknown_handle")
        if handle.quarantined:
            return self._deny("slot_quarantined_unwiped", handle, now)
        if now < handle.last_seen_at:
            # A backwards clock must never extend a lifetime.
            return self._deny("clock_regression", handle, now)
        handle.last_seen_at = float(now)
        max_age_s, max_uses = self._policies[handle.secret_class]
        age = now - handle.registered_at
        if handle.expired or age > max_age_s or handle.uses >= max_uses:
            if not handle.expired:
                handle.expired = True
                self._counters["expired"] += 1
            reason = "expired_age" if age > max_age_s else "expired_uses"
            return self._deny(reason, handle, now)
        handle.uses += 1
        self._counters["authorized"] += 1
        return Decision(True, "authorized", max_uses - handle.uses, age)

    def retire(self, handle_id, now, *, wipe_attested=False,
               authenticated=False) -> Decision:
        if not self._enabled:
            return Decision(True, "legacy_off")
        self._validate_call(handle_id, now)
        if authenticated is not True:
            return self._deny("unauthenticated_control")
        handle = self._handles.get(handle_id)
        if handle is None:
            return self._deny("unknown_handle")
        if handle.quarantined:
            return self._deny("slot_quarantined_unwiped", handle, now)
        self._counters["retired"] += 1
        if wipe_attested is True:
            del self._handles[handle_id]
            return Decision(True, "retired_wiped")
        handle.quarantined = True
        handle.expired = True
        self._counters["quarantined"] += 1
        return Decision(True, "retired_quarantined_unwiped")

    def confirm_wipe(self, handle_id, now, *, authenticated=False) -> Decision:
        if not self._enabled:
            return Decision(True, "legacy_off")
        self._validate_call(handle_id, now)
        if authenticated is not True:
            return self._deny("unauthenticated_control")
        handle = self._handles.get(handle_id)
        if handle is None:
            return self._deny("unknown_handle")
        if not handle.quarantined:
            return self._deny("not_quarantined", handle, now)
        del self._handles[handle_id]
        self._counters["wipe_confirmed"] += 1
        return Decision(True, "wipe_confirmed_slot_freed")


def paired_model(seed: int = 20261218, handles: int = 4000) -> dict:
    """Seeded paired emulation of the decision rule. NOT a WAN measurement.

    Demand (attempt times) and per-attempt uniforms are pre-generated once
    and replayed identically in every arm (paired). Each handle registers
    at t=0, policy max_age=3600s / max_uses=100, benign attempts over 4h
    (mean inter-arrival 90s). A "stale use" is an attempt beyond the policy
    bound. Legacy never asks, so every stale attempt is allowed.
    """
    rng = random.Random(seed)
    max_age_s, max_uses, window_s = 3600.0, 100, 4 * 3600.0
    demand = []
    for _ in range(handles):
        times, t = [], 0.0
        while True:
            t += rng.expovariate(1.0 / 90.0)
            if t > window_s:
                break
            times.append(t)
        demand.append((times, [rng.random() for _ in times],
                       [rng.random() for _ in times], rng.random()))

    def run(*, age_cap=max_age_s, use_cap=max_uses, wipe_fail_p=0.0,
            clock_step_p=0.0, bypass_p=0.0) -> dict:
        stale_allowed = benign_denied = attempts = stale_attempts = 0
        slots_blocked = 0
        for times, bypass_u, clock_u, wipe_u in demand:
            guard = SecretLifetimeGuard(
                enabled=True, authenticated_control=True,
                policies={"ephemeral": (age_cap, use_cap)})
            guard.register("h", "ephemeral", 0.0, authenticated=True)
            uses = 0
            for t, bu, cu in zip(times, bypass_u, clock_u):
                attempts += 1
                stale = t > max_age_s or uses >= max_uses
                stale_attempts += stale
                if bu < bypass_p:
                    stale_allowed += stale
                    uses += 1
                    continue
                seen_t = max(0.0, t - 600.0) if cu < clock_step_p else t
                if guard.authorize_use("h", seen_t, authenticated=True).allowed:
                    uses += 1
                    stale_allowed += stale
                elif not stale:
                    benign_denied += 1
            guard.retire("h", window_s, wipe_attested=wipe_u >= wipe_fail_p,
                         authenticated=True)
            if not guard.register("h", "ephemeral", window_s,
                                  authenticated=True).allowed:
                slots_blocked += 1
        return {"attempts": attempts, "stale_attempts": stale_attempts,
                "stale_allowed": stale_allowed,
                "benign_denied": benign_denied,
                "slots_blocked_of_handles": slots_blocked}

    legacy = run(bypass_p=1.0)  # never asks == legacy exposure
    return {
        "seed": seed, "handles": handles,
        "policy": {"max_age_s": max_age_s, "max_uses": max_uses,
                   "window_s": window_s, "mean_inter_arrival_s": 90.0},
        "legacy": legacy,
        "arms": {
            "guard_policy": run(),
            "guard_tight_policy": run(age_cap=1800.0, use_cap=40),
            "guard_wipe_fail_10pct": run(wipe_fail_p=0.10),
            "guard_clock_step_1pct": run(clock_step_p=0.01),
            "guard_bypass_20pct": run(bypass_p=0.20),
        },
        "note": "seeded emulation of the decision rule; not WAN, not a "
                "zeroization proof; parameters invented and declared",
    }


if __name__ == "__main__":  # pragma: no cover
    import json
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
