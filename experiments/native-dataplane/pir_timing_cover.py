#!/usr/bin/env python3
"""Opt-in PIR query timing quantization + dummy-slot cover (model only).

Context: PIR is the control plane (private discovery); bulk goes 1 hop.
Prior slices covered payload size (buckets), TLS resumption linkability,
mTLS admission, blind quota and threshold answers.  The remaining named
leak is *when* and *how many* PIR queries a client emits: an observer of
the replica link (or the replica itself) sees inter-arrival times and
counts even when every payload is padded to the same size.

This module is an isolated, default-off experiment.  It is NOT wired into
``pir_rpc`` and changes no default behaviour.

Design
------
A scheduler emits exactly ``batch`` fixed-size frames per ``slot_seconds``
slot, on slot boundaries only:

- real queries queue FIFO and leave at the next slot boundary;
- slots with fewer than ``batch`` real queries are filled with dummy
  frames whose wire form is identical in length and header layout (the
  real/dummy distinction exists only in local bookkeeping, never on the
  wire);
- a full queue rejects new real queries (fail-closed) instead of
  bursting, because a burst would re-open the timing channel;
- clock regression is refused (fail-closed) rather than emitting early.

Modes: ``off`` (default; emit immediately, current behaviour),
``active`` (cover only while the queue is non-empty -- cheaper, but the
start/stop of cover still leaks activity), ``always`` (cover for the
whole observation window -- emission trace independent of workload).

Honest limits: this models only the emission time/count channel.  It
says nothing about IP endpoints, TLS fingerprints, response timing at
the replica, or correlation with the subsequent bulk flow.  Dummy
frames here are opaque fixed-size bytes; making a dummy PIR query
indistinguishable *to the replica* (valid share, quota token, replay
state) is unsolved and out of scope.  No WAN/95%/ZK/anonymity claim.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
from dataclasses import dataclass
from enum import Enum

MAGIC = b"AEG9"
VERSION = 1
HEADER_LEN = 4 + 1 + 8  # magic, version, slot index (uint64 BE)
TAG_LEN = 32  # HMAC-SHA256, binds header+payload; same for real/dummy
MIN_KEY_LEN = 32
DEFAULT_FRAME_LEN = 1024


class CoverError(ValueError):
    """Fail-closed refusal: emitting would leak or break invariants."""


class Mode(Enum):
    OFF = "off"
    ACTIVE = "active"
    ALWAYS = "always"


@dataclass(frozen=True)
class CoverPolicy:
    mode: Mode = Mode.OFF  # default: unchanged behaviour
    slot_seconds: float = 1.0
    batch: int = 2
    frame_len: int = DEFAULT_FRAME_LEN
    max_queue: int = 64

    def __post_init__(self) -> None:
        if not isinstance(self.mode, Mode):
            raise CoverError("mode must be a Mode")
        if not (math.isfinite(self.slot_seconds) and self.slot_seconds > 0):
            raise CoverError("slot_seconds must be positive and finite")
        if self.batch < 1:
            raise CoverError("batch must be >= 1")
        if self.frame_len < HEADER_LEN + TAG_LEN + 1:
            raise CoverError("frame_len too small for header+tag+payload")
        if self.max_queue < self.batch:
            raise CoverError("max_queue must hold at least one batch")


@dataclass
class _Queued:
    payload: bytes
    enqueued_at: float


@dataclass
class Emission:
    """One wire frame plus local-only bookkeeping (never serialized)."""

    slot: int
    emit_at: float
    frame: bytes
    is_dummy: bool  # local only; absent from ``frame``
    real_latency: float | None  # local only; None for dummies


class TimingCoverScheduler:
    """Deterministic slot scheduler; time is injected, never read."""

    def __init__(self, policy: CoverPolicy, key: bytes,
                 rng=secrets.token_bytes) -> None:
        if len(key) < MIN_KEY_LEN:
            raise CoverError("key too short")
        self.policy = policy
        self._key = key
        self._rng = rng
        self._queue: list[_Queued] = []
        self._last_now: float | None = None
        self._next_slot: int | None = None

    # -- wire form -----------------------------------------------------
    def _frame(self, slot: int, payload: bytes) -> bytes:
        body_len = self.policy.frame_len - HEADER_LEN - TAG_LEN
        if len(payload) > body_len:
            raise CoverError("payload exceeds frame body; pad/fragment upstream")
        body = payload + self._rng(body_len - len(payload))
        header = MAGIC + bytes([VERSION]) + slot.to_bytes(8, "big")
        tag = hmac.new(self._key, header + body, hashlib.sha256).digest()
        return header + body + tag

    def verify_frame(self, frame: bytes) -> int:
        """Return slot index; raise CoverError on any tampering."""
        if len(frame) != self.policy.frame_len:
            raise CoverError("frame length mismatch")
        header, body, tag = (frame[:HEADER_LEN],
                             frame[HEADER_LEN:-TAG_LEN], frame[-TAG_LEN:])
        if header[:4] != MAGIC or header[4] != VERSION:
            raise CoverError("bad magic/version")
        expect = hmac.new(self._key, header + body, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise CoverError("tag mismatch")
        return int.from_bytes(header[5:], "big")

    # -- scheduling ----------------------------------------------------
    def _check_clock(self, now: float) -> None:
        if not math.isfinite(now) or now < 0:
            raise CoverError("invalid clock reading")
        if self._last_now is not None and now < self._last_now:
            raise CoverError("clock regression; refusing to emit early")
        self._last_now = now

    def submit(self, payload: bytes, now: float) -> list[Emission]:
        """Queue a real query.  In OFF mode, emit immediately (1 frame)."""
        self._check_clock(now)
        if self.policy.mode is Mode.OFF:
            slot = int(now // self.policy.slot_seconds)
            return [Emission(slot, now, self._frame(slot, payload),
                             False, 0.0)]
        if len(self._queue) >= self.policy.max_queue:
            raise CoverError("queue full; refusing burst (fail-closed)")
        body_len = self.policy.frame_len - HEADER_LEN - TAG_LEN
        if len(payload) > body_len:
            raise CoverError("payload exceeds frame body")
        self._queue.append(_Queued(payload, now))
        if self._next_slot is None:
            # ALWAYS covers from slot 0 of the window, even before the
            # first real query, or cover start would leak first activity.
            self._next_slot = (0 if self.policy.mode is Mode.ALWAYS
                               else int(now // self.policy.slot_seconds))
        return []

    def advance(self, now: float, window_end: float | None = None
                ) -> list[Emission]:
        """Emit every slot due up to ``now`` (ALWAYS: up to window_end)."""
        self._check_clock(now)
        if self.policy.mode is Mode.OFF:
            return []
        horizon = now if window_end is None else max(now, window_end)
        if self._next_slot is None:
            if self.policy.mode is Mode.ALWAYS and window_end is not None:
                self._next_slot = 0
            else:
                return []
        out: list[Emission] = []
        slot_len = self.policy.slot_seconds
        while (self._next_slot + 1) * slot_len <= horizon + 1e-9:
            slot = self._next_slot
            emit_at = (slot + 1) * slot_len
            # Only queries enqueued before this slot boundary may leave
            # in it; later arrivals must not be back-dated into cover
            # slots that precede them.
            eligible = 0
            while (eligible < len(self._queue)
                   and eligible < self.policy.batch
                   and self._queue[eligible].enqueued_at < emit_at):
                eligible += 1
            if self.policy.mode is Mode.ACTIVE and eligible == 0:
                # Cover stops when no real work is due: this stop itself
                # is the leak the paired model measures; do not emit
                # dummy-only slots.  Resume at the head query's own slot.
                self._next_slot = (
                    int(self._queue[0].enqueued_at // slot_len)
                    if self._queue else None)
                break
            take = self._queue[:eligible]
            del self._queue[:eligible]
            for q in take:
                out.append(Emission(slot, emit_at,
                                    self._frame(slot, q.payload),
                                    False, emit_at - q.enqueued_at))
            for _ in range(self.policy.batch - len(take)):
                dummy = self._rng(16)
                out.append(Emission(slot, emit_at,
                                    self._frame(slot, dummy), True, None))
            self._next_slot = slot + 1
            if self.policy.mode is Mode.ACTIVE and not self._queue:
                self._next_slot = None
                break
        return out

    @property
    def queued(self) -> int:
        return len(self._queue)


# ----------------------------------------------------------------------
# Paired model: exact enumeration over labelled workload classes.
# Observer sees only (emit_at, count) trace.  Accuracy = best possible
# classifier under uniform prior = sum over traces of max class mass.
# ----------------------------------------------------------------------
WORKLOADS: dict[str, list[float]] = {
    "idle": [],
    "sparse": [3.2, 17.7, 29.1, 41.9, 52.3, 58.8],
    "bursty": [10.1 + 0.01 * i for i in range(12)],
    "steady": [2.0 * i + 0.5 for i in range(30)],
}
WINDOW = 60.0
_KEY = b"k" * 32  # model only; never a production key


def _trace(mode: Mode, arrivals: list[float]) -> tuple[list, dict]:
    policy = CoverPolicy(mode=mode, slot_seconds=1.0, batch=2)
    sched = TimingCoverScheduler(policy, _KEY,
                                 rng=lambda n: b"\x00" * n)
    emissions: list[Emission] = []
    for t in arrivals:
        emissions += sched.submit(b"q" * 32, t)
        emissions += sched.advance(t)
    emissions += sched.advance(WINDOW, window_end=WINDOW)
    trace = sorted((round(e.emit_at, 6)) for e in emissions)
    lat = [e.real_latency for e in emissions if not e.is_dummy]
    stats = {
        "real": len(arrivals),
        "emitted": len(emissions),
        "dummy": sum(e.is_dummy for e in emissions),
        "mean_added_latency_s": (sum(lat) / len(lat)) if lat else None,
        "max_added_latency_s": max(lat) if lat else None,
    }
    return trace, stats


def paired_model() -> dict:
    result: dict = {"window_s": WINDOW, "slot_s": 1.0, "batch": 2,
                    "prior": "uniform over 4 labelled classes",
                    "observer": "emission times/count only", "modes": {}}
    for mode in Mode:
        traces, per_class = {}, {}
        for name, arrivals in WORKLOADS.items():
            trace, stats = _trace(mode, arrivals)
            traces[name] = tuple(trace)
            per_class[name] = stats
        # Exact Bayes accuracy: group classes by identical trace.
        groups: dict[tuple, int] = {}
        for trace in traces.values():
            groups[trace] = groups.get(trace, 0) + 1
        accuracy = sum(1 for _ in groups) / len(WORKLOADS)
        result["modes"][mode.value] = {
            "identification_accuracy": accuracy,
            "distinct_traces": len(groups),
            "per_class": per_class,
        }
    result["non_claims"] = [
        "emission time/count channel only; endpoints, TLS fingerprint, "
        "response timing and bulk-flow correlation not modelled",
        "dummy indistinguishability to the replica (valid PIR share, "
        "quota, replay state) unsolved and out of scope",
        "no WAN, 95%-of-surface, ZK or anonymity claim",
    ]
    return result


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2))
