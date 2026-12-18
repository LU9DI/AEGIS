"""Opt-in anti-rollback guard for replica manifests (experiment, clean-room).

Problem: a signed replica manifest can be *replayed* after it is superseded.
Signature validity does not imply freshness: an attacker (or a stale mirror /
captive portal / compromised CDN edge) can serve last month's manifest, which
may list a since-removed replica, an old key, or a since-revoked endpoint,
and a client that only checks the signature accepts it.  Certificate
rotation and guard pinning (main) do not address this; neither does the
4-replica manifest slice (night ~4), which defines the manifest, not its
freshness across time.

This module is a standalone policy object.  It defines no wire format, does
no I/O, verifies no signatures itself, and is not wired into sender / RACK /
TLP / framing / pir_rpc.  The caller must verify the manifest signature over
(epoch, digest, prev_digest) *before* calling observe(); enabling the guard
therefore requires authenticated_control=True, asserted by the caller, and
construction fails closed without it.

Default off = legacy exact: every record is accepted, no state is kept, and
rollback replays behave exactly as today.

Enabled semantics:
  * First record ever seen: accepted, flagged tofu=True (trust on first use;
    a fresh/reset client has no anchor -- see negatives in the doc).
  * epoch < highest seen: rejected (rollback replay).
  * epoch == highest, same digest: accepted (idempotent re-fetch).
  * epoch == highest, different digest: rejected (equivocation/fork at the
    same epoch; detection only works if this client sees both versions).
  * epoch == highest + 1: accepted only if prev_digest == stored digest
    (hash chain); otherwise rejected (chain break).
  * epoch > highest + 1 (gap, e.g. client offline): rejected by default
    (fail-closed, intermediates unverifiable) unless allow_epoch_gap=True,
    in which case accepted and flagged gap=True.  Under an authentic
    signature a forward jump is not itself a rollback risk; the gap flag
    exists so the loss of chain auditability is explicit, not silent.
  * Rejection never mutates state (no partial advance).

State export/import is provided so the anchor can persist across restarts;
losing it silently returns the client to TOFU, which the paired model
quantifies instead of hiding.
"""
from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass

DIGEST_LEN = 32
MAX_EPOCH = 2**63 - 1


def _check_digest(name: str, value) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != DIGEST_LEN:
        raise ValueError(f"{name} must be {DIGEST_LEN} bytes")
    return bytes(value)


def _check_epoch(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("epoch must be an int")
    if not 0 <= value <= MAX_EPOCH:
        raise ValueError("epoch out of range")
    return value


@dataclass(frozen=True)
class ManifestRecord:
    epoch: int
    digest: bytes
    prev_digest: bytes | None = None

    def __post_init__(self):
        object.__setattr__(self, "epoch", _check_epoch(self.epoch))
        object.__setattr__(self, "digest", _check_digest("digest", self.digest))
        if self.prev_digest is not None:
            object.__setattr__(
                self, "prev_digest", _check_digest("prev_digest", self.prev_digest)
            )
        if self.epoch == 0 and self.prev_digest is not None:
            raise ValueError("genesis record (epoch 0) must have no prev_digest")
        if self.epoch > 0 and self.prev_digest is None:
            raise ValueError("non-genesis record must carry prev_digest")


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: str
    tofu: bool = False
    gap: bool = False
    highest_epoch: int | None = None


class ManifestAntiRollbackGuard:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        allow_epoch_gap: bool = False,
    ):
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling anti-rollback requires authenticated_control=True "
                "(caller verified the manifest signature); refusing fail-open"
            )
        self.enabled = bool(enabled)
        self.allow_epoch_gap = bool(allow_epoch_gap)
        self._epoch: int | None = None
        self._digest: bytes | None = None
        self.counts = {
            "accepted": 0, "tofu": 0, "idempotent": 0, "gap_accepted": 0,
            "rollback_rejected": 0, "fork_rejected": 0,
            "chain_break_rejected": 0, "gap_rejected": 0,
        }

    @property
    def highest_epoch(self) -> int | None:
        return self._epoch

    def observe(self, record: ManifestRecord) -> Decision:
        if not isinstance(record, ManifestRecord):
            raise ValueError("record must be a ManifestRecord")
        if not self.enabled:
            return Decision(True, "legacy_off", highest_epoch=None)
        if self._epoch is None:
            self._epoch, self._digest = record.epoch, record.digest
            self.counts["accepted"] += 1
            self.counts["tofu"] += 1
            return Decision(True, "tofu_first_seen", tofu=True,
                            highest_epoch=self._epoch)
        if record.epoch < self._epoch:
            self.counts["rollback_rejected"] += 1
            return Decision(False, "rollback", highest_epoch=self._epoch)
        if record.epoch == self._epoch:
            if record.digest == self._digest:
                self.counts["accepted"] += 1
                self.counts["idempotent"] += 1
                return Decision(True, "idempotent_refetch",
                                highest_epoch=self._epoch)
            self.counts["fork_rejected"] += 1
            return Decision(False, "same_epoch_fork",
                            highest_epoch=self._epoch)
        if record.epoch == self._epoch + 1:
            if record.prev_digest != self._digest:
                self.counts["chain_break_rejected"] += 1
                return Decision(False, "chain_break",
                                highest_epoch=self._epoch)
            self._epoch, self._digest = record.epoch, record.digest
            self.counts["accepted"] += 1
            return Decision(True, "advance", highest_epoch=self._epoch)
        # record.epoch > self._epoch + 1 : gap
        if not self.allow_epoch_gap:
            self.counts["gap_rejected"] += 1
            return Decision(False, "epoch_gap", highest_epoch=self._epoch)
        self._epoch, self._digest = record.epoch, record.digest
        self.counts["accepted"] += 1
        self.counts["gap_accepted"] += 1
        return Decision(True, "advance_with_gap", gap=True,
                        highest_epoch=self._epoch)

    def export_state(self) -> bytes:
        """Serialize the anchor. Caller owns durable, tamper-evident storage."""
        if not self.enabled or self._epoch is None:
            return b""
        return json.dumps(
            {"epoch": self._epoch, "digest": self._digest.hex()},
            separators=(",", ":"), sort_keys=True,
        ).encode()

    @classmethod
    def from_state(cls, blob: bytes, authenticated_control: bool = False,
                   allow_epoch_gap: bool = False):
        guard = cls(enabled=True, authenticated_control=authenticated_control,
                    allow_epoch_gap=allow_epoch_gap)
        if blob == b"":
            return guard  # no anchor: next record is TOFU, by design visible
        try:
            data = json.loads(blob.decode())
            epoch = _check_epoch(data["epoch"])
            digest = _check_digest("digest", bytes.fromhex(data["digest"]))
            if set(data) != {"epoch", "digest"}:
                raise ValueError("unexpected state fields")
        except Exception as exc:
            raise ValueError(f"corrupt anti-rollback state: {exc}") from exc
        guard._epoch, guard._digest = epoch, digest
        return guard


def _digest(epoch: int) -> bytes:
    return hashlib.sha256(f"manifest-{epoch}".encode()).digest()


def _record(epoch: int) -> ManifestRecord:
    return ManifestRecord(epoch, _digest(epoch),
                          None if epoch == 0 else _digest(epoch - 1))


def run_paired_model(seed: int = 20261218, trials: int = 20000) -> dict:
    """Seeded emulation of the acceptance rule. NOT WAN, NOT measured rates.

    52 weekly epochs. Each week the client syncs w.p. 0.8; when it syncs an
    attacker/stale mirror offers a replay of epoch max(0, current-4) (listing
    a since-removed replica) w.p. 0.10 instead of the current manifest.
    Breach = client accepts a stale manifest at least once after epoch 4.
    Same random draws feed every arm (paired).

    Arms: legacy (off), guard (strict chain, persistent state),
    guard_state_loss (anchor wiped w.p. 0.02/week -> TOFU that week),
    guard_fresh (no anchor ever persisted: every sync is TOFU),
    guard_allow_gap (gap accepted; availability arm).
    Availability harm: strict guard rejects the legit current manifest when
    the client missed >=1 epoch (gap) and stays stuck on the old epoch until
    an intermediate is fetched -- counted as stuck_syncs.  That lag also
    reopens a stale-acceptance window: a replayed manifest that is old
    relative to the world but still ahead of the stuck anchor advances it.
    Anti-rollback is therefore not freshness; expiry/trusted time is a
    separate mechanism, deliberately not claimed here.
    """
    rng = random.Random(seed)
    arms = ["legacy", "guard", "guard_state_loss", "guard_fresh",
            "guard_allow_gap"]
    breach = {a: 0 for a in arms}
    stuck = {"guard": 0, "guard_allow_gap": 0, "legacy": 0}
    syncs = 0
    for _ in range(trials):
        draws = [(rng.random() < 0.8, rng.random() < 0.10,
                  rng.random() < 0.02) for _ in range(52)]
        guards = {
            "legacy": ManifestAntiRollbackGuard(enabled=False),
            "guard": ManifestAntiRollbackGuard(True, True),
            "guard_state_loss": ManifestAntiRollbackGuard(True, True),
            "guard_allow_gap": ManifestAntiRollbackGuard(True, True, True),
        }
        hit = {a: False for a in arms}
        for epoch, (sync, stale_offer, wipe) in enumerate(draws):
            if not sync:
                continue
            syncs += 1
            offered = _record(max(0, epoch - 4)) if stale_offer else _record(epoch)
            is_stale = stale_offer and epoch > 4
            for name, guard in guards.items():
                if name == "guard_state_loss" and wipe:
                    guard._epoch, guard._digest = None, None
                dec = guard.observe(offered)
                if dec.accepted and is_stale:
                    hit[name] = True
                if not stale_offer and not dec.accepted and name in stuck:
                    stuck[name] += 1
            # fresh arm: new guard (no anchor) at every sync
            fresh = ManifestAntiRollbackGuard(True, True)
            if fresh.observe(offered).accepted and is_stale:
                hit["guard_fresh"] = True
        for a in arms:
            breach[a] += hit[a]
    return {
        "label": "seeded emulation of acceptance rule; not WAN; rates invented",
        "seed": seed, "trials": trials, "weeks": 52, "syncs": syncs,
        "breach_rate": {a: round(breach[a] / trials, 4) for a in arms},
        "stuck_legit_syncs_per_trial": {
            a: round(stuck[a] / trials, 3) for a in stuck},
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
