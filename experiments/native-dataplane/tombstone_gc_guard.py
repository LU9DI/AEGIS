"""Opt-in tombstone GC guard -- decision/accounting only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no storage, no clock: the caller owns the dataset,
the deletion records (tombstones), replica sync and the actual purge,
and asks this guard whether a tombstone may be forgotten yet.

Why: a tombstone is the only thing stopping a lagging replica from
resurrecting a deleted record. Purging tombstones by a fixed TTL (the
legacy rule) is a guess about replica lag: any replica that has not yet
applied the deletion when the TTL expires still holds the live record,
and its next sync/anti-entropy round re-introduces it as if the deletion
never happened. Keeping tombstones forever is safe but unbounded. The
missing piece is a purge condition based on evidence: forget a deletion
only once every known replica has authenticated-acknowledged applying
an epoch at or past the deletion, plus a grace period.

Legacy behaviour (``enabled=False``, the default) is exact: purge iff
``now - deleted_at >= legacy_ttl_s``, registrations/acks/membership are
no-ops, any replica is admitted, inputs are not validated, no state.

Enabling requires ``authenticated_control=True`` at construction and a
non-empty replica set (fail-closed). Every state-changing call must
itself be authenticated: an unauthenticated "replica X applied epoch N"
ack is exactly the spoof that purges tombstones early and resurrects
deleted records, and an unauthenticated membership removal is how a
lagging replica is made invisible to the purge condition. Unauthenticated
calls are counted and ignored -- never a fallback to legacy TTL.

Enabled rules:
  * ``register(id, epoch, deleted_at)`` records a tombstone. Duplicate
    registration with identical fields is idempotent; conflicting fields
    raise. At ``max_tombstones`` capacity new registrations are refused
    and counted -- an unpurged tombstone is never evicted to make room,
    because eviction is exactly the resurrection this guard prevents.
    A tombstone at or below the purge watermark is refused as late: the
    deletion already propagated everywhere it needed to.
  * ``ack(replica, epoch)`` advances that replica's applied-epoch
    watermark. Acks never regress: a lower epoch is counted and ignored
    (rollback of an ack is not evidence). Unknown replicas raise.
  * ``purge_decision(id, deleted_at, now)`` is True iff every replica in
    the set has acked >= the tombstone epoch and ``grace_s`` has elapsed
    since deletion. A replica that has never acked blocks purge. An
    unknown tombstone id is denied (fail-closed), never TTL-purged.
  * ``collect(now)`` removes and returns all purgeable ids and advances
    the monotonic purge watermark to the highest epoch purged.
  * ``remove_replica`` (authenticated, never the last replica -- an
    empty set would make purge vacuously true) is the operator's escape
    hatch for a permanently dead replica. ``admit_replica(id,
    snapshot_epoch)`` fences rejoin: a replica whose snapshot predates
    the purge watermark is refused (it must full-resync first), because
    it may still hold records whose tombstones are already gone. An
    admitted replica's ack starts at its snapshot epoch, so it blocks
    purge of anything newer until it catches up.

Honest limits: a dead-but-not-removed replica blocks all purge past its
ack and tombstones accumulate without bound (capacity refusal then
blocks new deletions from being recorded -- loud, not silent). Epoch
acks are a contiguous-prefix watermark, so one stuck epoch head-of-line
blocks purge of later tombstones even if those deletions applied.
Membership is only as honest as the authenticated control channel: an
operator who removes a live lagging replica and re-admits it with a
forged snapshot epoch defeats the guard by construction. See the doc.
"""

import math

_MAX_ID_LEN = 128


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value):
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


class TombstoneGcGuard:
    def __init__(
        self,
        enabled=False,
        authenticated_control=False,
        replica_ids=(),
        legacy_ttl_s=86400.0,
        grace_s=3600.0,
        max_tombstones=100000,
        max_replicas=64,
    ):
        self._enabled = enabled is True
        self._legacy_ttl_s = legacy_ttl_s
        self._tombstones = {}  # id -> (epoch, deleted_at)
        self._acks = {}  # replica_id -> epoch or None (never acked)
        self._purge_watermark = -1
        self._counters = {
            "unauthenticated_ignored": 0,
            "ack_regressions_ignored": 0,
            "overflow_refused": 0,
            "late_refused": 0,
            "unknown_decisions_denied": 0,
            "fenced_rejoins": 0,
            "last_replica_refused": 0,
            "purged_total": 0,
        }
        if not self._enabled:
            return  # legacy exact: no validation, no state
        if authenticated_control is not True:
            raise ValueError(
                "enabling tombstone GC requires authenticated_control=True"
            )
        if not _is_num(legacy_ttl_s) or legacy_ttl_s <= 0:
            raise ValueError("legacy_ttl_s must be a positive finite number")
        if not _is_num(grace_s) or grace_s < 0:
            raise ValueError("grace_s must be a non-negative finite number")
        if not _is_int(max_tombstones) or max_tombstones < 1:
            raise ValueError("max_tombstones must be a positive int")
        if not _is_int(max_replicas) or max_replicas < 1:
            raise ValueError("max_replicas must be a positive int")
        if isinstance(replica_ids, (str, bytes)):
            raise ValueError("replica_ids must be an iterable of ids")
        try:
            replicas = list(replica_ids)
        except TypeError:
            raise ValueError("replica_ids must be an iterable of ids") from None
        if not replicas:
            raise ValueError("replica set must be non-empty (fail-closed)")
        if len(replicas) > max_replicas:
            raise ValueError("replica set exceeds max_replicas")
        for replica in replicas:
            self._validate_id(replica, "replica_id")
        if len(set(replicas)) != len(replicas):
            raise ValueError("replica_ids must be unique")
        self._grace_s = float(grace_s)
        self._max_tombstones = max_tombstones
        self._max_replicas = max_replicas
        self._acks = {replica: None for replica in replicas}

    # -- validation helpers (enabled path only) -------------------------
    @staticmethod
    def _validate_id(value, name):
        if not isinstance(value, str) or not value or len(value) > _MAX_ID_LEN:
            raise ValueError(f"{name} must be a non-empty str <= {_MAX_ID_LEN}")

    @staticmethod
    def _validate_epoch(value, name="epoch"):
        if not _is_int(value) or value < 0:
            raise ValueError(f"{name} must be a non-negative int")

    @staticmethod
    def _validate_time(value, name):
        if not _is_num(value) or value < 0:
            raise ValueError(f"{name} must be a non-negative finite number")

    def _unauthenticated(self, authenticated):
        if authenticated is True:
            return False
        self._counters["unauthenticated_ignored"] += 1
        return True

    # -- state-changing calls -------------------------------------------
    def register(self, tombstone_id, epoch, deleted_at, *, authenticated=False):
        if not self._enabled:
            return True  # legacy: caller TTLs it, nothing recorded
        if self._unauthenticated(authenticated):
            return False
        self._validate_id(tombstone_id, "tombstone_id")
        self._validate_epoch(epoch)
        self._validate_time(deleted_at, "deleted_at")
        existing = self._tombstones.get(tombstone_id)
        if existing is not None:
            if existing == (epoch, float(deleted_at)):
                return True
            raise ValueError("conflicting re-registration of tombstone id")
        if epoch <= self._purge_watermark:
            self._counters["late_refused"] += 1
            return False
        if len(self._tombstones) >= self._max_tombstones:
            self._counters["overflow_refused"] += 1
            return False  # never evict an unpurged tombstone to make room
        self._tombstones[tombstone_id] = (epoch, float(deleted_at))
        return True

    def ack(self, replica_id, epoch, *, authenticated=False):
        if not self._enabled:
            return True
        if self._unauthenticated(authenticated):
            return False
        self._validate_id(replica_id, "replica_id")
        self._validate_epoch(epoch)
        if replica_id not in self._acks:
            raise ValueError("ack from replica not in the set")
        current = self._acks[replica_id]
        if current is not None and epoch < current:
            self._counters["ack_regressions_ignored"] += 1
            return False  # acks never regress
        self._acks[replica_id] = epoch
        return True

    def remove_replica(self, replica_id, *, authenticated=False):
        if not self._enabled:
            return True
        if self._unauthenticated(authenticated):
            return False
        self._validate_id(replica_id, "replica_id")
        if replica_id not in self._acks:
            raise ValueError("removing replica not in the set")
        if len(self._acks) == 1:
            self._counters["last_replica_refused"] += 1
            return False  # empty set would make purge vacuously true
        del self._acks[replica_id]
        return True

    def admit_replica(self, replica_id, snapshot_epoch, *, authenticated=False):
        if not self._enabled:
            return True  # legacy admits anyone, snapshot unchecked
        if self._unauthenticated(authenticated):
            return False
        self._validate_id(replica_id, "replica_id")
        self._validate_epoch(snapshot_epoch, "snapshot_epoch")
        if replica_id in self._acks:
            return True
        if len(self._acks) >= self._max_replicas:
            self._counters["overflow_refused"] += 1
            return False
        if snapshot_epoch < self._purge_watermark:
            # Snapshot may hold records whose tombstones are already
            # purged: refuse until it full-resyncs past the watermark.
            self._counters["fenced_rejoins"] += 1
            return False
        self._acks[replica_id] = snapshot_epoch
        return True

    # -- decisions --------------------------------------------------------
    def _purgeable(self, epoch, deleted_at, now):
        if now < deleted_at + self._grace_s:
            return False
        return all(
            ack is not None and ack >= epoch for ack in self._acks.values()
        )

    def purge_decision(self, tombstone_id, deleted_at, now):
        if not self._enabled:
            return (now - deleted_at) >= self._legacy_ttl_s  # legacy exact
        self._validate_id(tombstone_id, "tombstone_id")
        self._validate_time(deleted_at, "deleted_at")
        self._validate_time(now, "now")
        record = self._tombstones.get(tombstone_id)
        if record is None:
            self._counters["unknown_decisions_denied"] += 1
            return False  # fail-closed: never TTL-purge the unknown
        epoch, registered_deleted_at = record
        if float(deleted_at) != registered_deleted_at:
            raise ValueError("deleted_at does not match registered tombstone")
        return self._purgeable(epoch, registered_deleted_at, float(now))

    def collect(self, now):
        if not self._enabled:
            return ()  # legacy caller purges by TTL itself; no state here
        self._validate_time(now, "now")
        ready = sorted(
            (
                (epoch, tombstone_id)
                for tombstone_id, (epoch, deleted_at) in self._tombstones.items()
                if self._purgeable(epoch, deleted_at, float(now))
            )
        )
        for epoch, tombstone_id in ready:
            del self._tombstones[tombstone_id]
            if epoch > self._purge_watermark:
                self._purge_watermark = epoch
        self._counters["purged_total"] += len(ready)
        return tuple(tombstone_id for _, tombstone_id in ready)

    # -- introspection ----------------------------------------------------
    @property
    def purge_watermark(self):
        return self._purge_watermark

    @property
    def retained_count(self):
        return len(self._tombstones)

    @property
    def min_ack_epoch(self):
        if not self._acks or any(ack is None for ack in self._acks.values()):
            return None
        return min(self._acks.values())

    def stats(self):
        result = dict(self._counters)
        result["retained"] = len(self._tombstones)
        result["purge_watermark"] = self._purge_watermark
        result["replicas"] = len(self._acks)
        result["min_ack_epoch"] = self.min_ack_epoch
        return result
