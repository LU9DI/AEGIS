"""Opt-in connection-ID rotation gate (metadata unlinkability), standalone.

Gap: path migration (night20) changes the client address, and PIR cover
(night9) hides query timing, but a *static* flow/connection identifier on
the 1-hop bulk path lets a passive observer (or a logging relay) link the
flow across migrations and across time with certainty, defeating the
address change.  Nothing in the queue rotates the identifier.

This module is a pure decision/state machine in the spirit of QUIC
NEW_CONNECTION_ID / RETIRE_CONNECTION_ID (RFC 9000 sec. 5.1), clean-room
and simplified; it is not QUIC and sends nothing:

* The peer pre-issues a pool of opaque IDs over the authenticated control
  channel.  The sender rotates to a fresh, never-used ID on path
  migration (mandatory by default policy), periodically, or after a byte
  budget, whichever fires first.
* The retired ID stays acceptable for a grace window (in-flight packets)
  and is then dead forever: IDs are never reused, duplicates from the
  peer are rejected, and pool exhaustion refuses rotation instead of
  reusing an ID (fail-closed).  If policy requires rotation on migration
  and the pool is empty, the verdict is ``do_not_migrate`` -- the
  availability/privacy tradeoff is explicit, never silent.
* Default ``enabled=False`` is exact legacy: one static ID forever,
  rotation requests are no-ops, no pool is consumed.
* Enabling requires ``authenticated_control=True``: an unauthenticated
  peer/attacker who can inject IDs or force retirements gets a linking
  oracle (issue a known ID, watch for it) and a DoS lever.  Intended
  source is the authenticated channel already merged (ACK HMAC / TLS).

Honest limits (see docs/CID-ROTATION-GATE.md): rotation removes the
*identifier* link only.  Timing/volume correlation still links flows,
especially with few concurrent flows or a distinctive rate fingerprint;
the paired model measures exactly that residual.  No anonymity claim.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

MIN_ID_BYTES = 8
MAX_ID_BYTES = 20


@dataclass(frozen=True)
class CidRotationConfig:
    enabled: bool = False
    authenticated_control: bool = False
    rotate_interval_ms: float = 60_000.0   # periodic rotation
    rotate_after_bytes: int = 16 * 1024 * 1024
    grace_ms: float = 3_000.0              # retired ID acceptable this long
    low_watermark: int = 2                 # signal refill at/below this pool size
    require_rotation_on_migration: bool = True
    max_pool: int = 32

    def validate(self) -> None:
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "cid rotation requires authenticated_control=True "
                "(unauthenticated ID issuance is a linking oracle)")
        if not (math.isfinite(self.rotate_interval_ms)
                and self.rotate_interval_ms > 0):
            raise ValueError("rotate_interval_ms must be finite and > 0")
        if not isinstance(self.rotate_after_bytes, int) \
                or isinstance(self.rotate_after_bytes, bool) \
                or self.rotate_after_bytes <= 0:
            raise ValueError("rotate_after_bytes must be a positive int")
        if not (math.isfinite(self.grace_ms) and self.grace_ms >= 0):
            raise ValueError("grace_ms must be finite and >= 0")
        if not isinstance(self.low_watermark, int) or self.low_watermark < 0:
            raise ValueError("low_watermark must be an int >= 0")
        if not isinstance(self.max_pool, int) or self.max_pool < 1:
            raise ValueError("max_pool must be an int >= 1")
        if self.low_watermark > self.max_pool:
            raise ValueError("low_watermark must be <= max_pool")


@dataclass
class RotationDecision:
    action: str            # keep | rotate | do_not_migrate | pool_exhausted
    active_id: bytes
    retired_id: bytes | None = None
    reason: str = ""
    pool_size: int = 0
    refill_needed: bool = False


def _check_id(cid: bytes) -> bytes:
    if not isinstance(cid, (bytes, bytearray)):
        raise ValueError("connection id must be bytes")
    cid = bytes(cid)
    if not (MIN_ID_BYTES <= len(cid) <= MAX_ID_BYTES):
        raise ValueError(
            f"connection id length must be {MIN_ID_BYTES}..{MAX_ID_BYTES} bytes")
    return cid


class CidRotator:
    """Sender-side rotation state.  Pure: caller owns the wire."""

    def __init__(self, initial_id: bytes,
                 config: CidRotationConfig | None = None,
                 now_ms: float = 0.0):
        self.config = config or CidRotationConfig()
        self.config.validate()
        self._active = _check_id(initial_id)
        self._seen: set[bytes] = {self._active}     # every ID ever held
        self._pool: list[bytes] = []                # pre-issued, unused
        self._retiring: dict[bytes, float] = {}     # id -> grace deadline ms
        self._last_rotate_ms = self._check_clock(now_ms)
        self._bytes_since_rotate = 0
        self.rotations = 0
        self.refused_rotations = 0

    # -- helpers ---------------------------------------------------------
    def _check_clock(self, now_ms: float) -> float:
        if not (isinstance(now_ms, (int, float))
                and math.isfinite(now_ms) and now_ms >= 0):
            raise ValueError("now_ms must be finite and >= 0")
        return float(now_ms)

    @property
    def active_id(self) -> bytes:
        return self._active

    @property
    def pool_size(self) -> int:
        return len(self._pool)

    def _decision(self, action: str, reason: str,
                  retired: bytes | None = None) -> RotationDecision:
        return RotationDecision(
            action=action, active_id=self._active, retired_id=retired,
            reason=reason, pool_size=len(self._pool),
            refill_needed=self.config.enabled
            and len(self._pool) <= self.config.low_watermark)

    # -- pool management -------------------------------------------------
    def add_issued_ids(self, ids) -> int:
        """Accept peer-issued IDs.  Duplicates/ever-seen IDs are rejected
        (reuse would re-link epochs); returns how many were accepted."""
        if not self.config.enabled:
            return 0  # legacy: no pool, nothing consumed
        accepted = 0
        for cid in ids:
            cid = _check_id(cid)
            if cid in self._seen:
                raise ValueError("peer re-issued a previously seen id (reuse)")
            if len(self._pool) >= self.config.max_pool:
                raise ValueError("pool exceeds max_pool")
            self._seen.add(cid)
            self._pool.append(cid)
            accepted += 1
        return accepted

    def acceptable_ids(self, now_ms: float) -> set[bytes]:
        """IDs the receiver side should still accept: active + in-grace."""
        now_ms = self._check_clock(now_ms)
        live = {cid for cid, dl in self._retiring.items() if now_ms <= dl}
        return live | {self._active}

    def is_acceptable(self, cid: bytes, now_ms: float) -> bool:
        return _check_id(cid) in self.acceptable_ids(now_ms)

    # -- rotation --------------------------------------------------------
    def _rotate(self, now_ms: float, reason: str) -> RotationDecision:
        if not self._pool:
            self.refused_rotations += 1
            if reason == "migration" \
                    and self.config.require_rotation_on_migration:
                return self._decision(
                    "do_not_migrate",
                    "pool empty and policy requires fresh id on migration")
            return self._decision(
                "pool_exhausted",
                "pool empty; keeping current id, never reusing a retired id")
        old = self._active
        self._active = self._pool.pop(0)
        self._retiring[old] = now_ms + self.config.grace_ms
        # prune dead retirements so state stays bounded
        self._retiring = {c: d for c, d in self._retiring.items()
                          if d >= now_ms}
        self._last_rotate_ms = now_ms
        self._bytes_since_rotate = 0
        self.rotations += 1
        return self._decision("rotate", reason, retired=old)

    def on_migration(self, now_ms: float) -> RotationDecision:
        now_ms = self._check_clock(now_ms)
        if now_ms < self._last_rotate_ms:
            raise ValueError("clock regression")
        if not self.config.enabled:
            return self._decision("keep", "legacy static id")
        return self._rotate(now_ms, "migration")

    def on_bytes_sent(self, nbytes: int, now_ms: float) -> RotationDecision:
        now_ms = self._check_clock(now_ms)
        if now_ms < self._last_rotate_ms:
            raise ValueError("clock regression")
        if not isinstance(nbytes, int) or isinstance(nbytes, bool) \
                or nbytes < 0:
            raise ValueError("nbytes must be an int >= 0")
        if not self.config.enabled:
            return self._decision("keep", "legacy static id")
        self._bytes_since_rotate += nbytes
        if self._bytes_since_rotate >= self.config.rotate_after_bytes:
            return self._rotate(now_ms, "byte_budget")
        if now_ms - self._last_rotate_ms >= self.config.rotate_interval_ms:
            return self._rotate(now_ms, "periodic")
        return self._decision("keep", "within interval and byte budget")


# ---------------------------------------------------------------------------
# Paired seeded emulation (labelled model, NOT WAN / NOT an anonymity proof)
# ---------------------------------------------------------------------------

def paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    """Observer linkage across one migration/epoch boundary.

    ``concurrency`` other flows rotate/migrate in the same window.  With a
    static ID the observer links with probability 1.  With rotation the ID
    gives nothing, so the observer matches on a rate/timing fingerprint:
    each flow has a lognormal rate; the observer sees the pre-epoch rate
    with noise and picks the post-epoch flow with closest log-rate.
    ``fingerprint_spread`` = sigma of log-rates across flows (0 = all
    flows identical -> pure guessing 1/(concurrency+1)); larger spread =
    more distinctive flows = easier correlation.  Same draws both arms.
    Also: cost of rotation (pool issuance bytes, grace state) and packet
    loss if grace < RTT (in-flight packets on the retired ID dropped).
    """
    rng = random.Random(seed)
    out: dict = {"seed": seed, "trials": trials, "regimes": {}}
    for name, concurrency, spread, noise in [
        ("crowded_identical", 99, 0.0, 0.30),
        ("crowded_distinctive", 99, 1.0, 0.30),
        ("sparse_identical", 3, 0.0, 0.30),
        ("sparse_distinctive", 3, 1.0, 0.30),
        ("alone", 0, 1.0, 0.30),
    ]:
        linked_static = linked_rotating = 0
        for _ in range(trials):
            rates = [rng.gauss(0.0, spread) for _ in range(concurrency + 1)]
            target = 0
            observed_pre = rates[target] + rng.gauss(0.0, noise)
            # static ID: exact link regardless of fingerprint
            linked_static += 1
            # rotating: nearest log-rate match among post-epoch flows
            best = min(range(concurrency + 1),
                       key=lambda i: abs(rates[i] + rng.gauss(0.0, noise)
                                         - observed_pre))
            linked_rotating += int(best == target)
        out["regimes"][name] = {
            "concurrency_other_flows": concurrency,
            "fingerprint_spread_sigma": spread,
            "link_prob_static_id": linked_static / trials,
            "link_prob_rotating_id": round(linked_rotating / trials, 4),
            "pure_guess_floor": round(1.0 / (concurrency + 1), 4),
        }
    # Cost arithmetic (deterministic, labelled assumptions).
    id_bytes, frame_overhead = 8, 16  # issued-ID control frame assumption
    rotations_per_hour = 3600_000 / 60_000  # default 60 s interval
    out["cost"] = {
        "assumed_id_bytes": id_bytes,
        "assumed_control_frame_bytes": id_bytes + frame_overhead,
        "rotations_per_hour_at_default_interval": rotations_per_hour,
        "control_bytes_per_hour": rotations_per_hour * (id_bytes + frame_overhead),
        "grace_state_entries_at_default": 1,  # one retiring ID per rotation
    }
    # Grace vs RTT: fraction of a flight sent on the old ID that arrives
    # after grace expiry (uniform send times over the last RTT pre-rotation).
    out["grace_loss"] = {}
    for grace_over_rtt in (0.0, 0.5, 1.0, 2.0):
        # packets sent in [rotate-RTT, rotate] arrive in [rotate, rotate+RTT];
        # dropped if arrival > rotate+grace -> fraction max(0, 1-grace/RTT)
        out["grace_loss"][f"grace={grace_over_rtt}xRTT"] = round(
            max(0.0, 1.0 - grace_over_rtt), 4)
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
