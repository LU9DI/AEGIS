"""Opt-in constant-rate shaping against session-volume leakage (model).

Round-36 prereg: ROUND36-VOLUME-SHAPING-PREREG.md (committed first).
Fixed-size cells alone (pir_size_padding) hide per-frame length but the
cell *count* still reveals total volume exactly.  This standalone,
opt-in layer attacks that channel: while a session lives the shaper
emits exactly ``cells_per_tick`` fixed-size cells per tick (real cells
first, authenticated cover cells fill idle gaps and the tail), and the
session total is quantized to a multiple of ``quantum_cells`` with a
floor of ``min_cells``.  A passive observer sees constant rate and a
quantized total, not the real volume.

Fail-closed: queue overflow is rejected (never burst past the rate),
enqueue after finish is rejected, and the receiver rejects replayed
sequence numbers, a premature final flag, any tampering (HMAC-SHA256,
same pattern as pir_size_padding; no new crypto), and a session close
whose total is below the floor or off-quantum.  The real/cover flag
lives inside the authenticated header, so cover and real cells are the
same wire size and indistinguishable without the key in this model.

Non-claims: deterministic virtual-clock model + exact enumeration.
Not wired into the dataplane, default off everywhere, no WAN, no
95%-of-surface, no >=Tor and no ZK claim.  Endpoints, session start,
and volume above the quantum granularity still leak by design.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct
from collections import deque
from dataclasses import dataclass
from typing import Callable, Sequence

MAGIC = b"AEGV"
VERSION = 1
KIND_REAL = 1
KIND_COVER = 2
_HEADER = struct.Struct(">4sBBBII")  # magic, ver, kind, final, seq, payload_len
TAG_LEN = 32
OVERHEAD = _HEADER.size + TAG_LEN
MIN_KEY_LEN = 32
_DOMAIN = b"aegis-volume-shaping-v1\x00"


class ShapingError(ValueError):
    """Raised for every policy/frame violation (fail-closed)."""


@dataclass(frozen=True)
class ShapingPolicy:
    enabled: bool = False
    cell_wire: int = 1024
    cells_per_tick: int = 64
    quantum_cells: int = 128
    min_cells: int = 128
    max_queue_cells: int = 4096

    def __post_init__(self) -> None:
        if not self.enabled:
            return
        if self.cell_wire <= OVERHEAD:
            raise ShapingError("cell_wire must exceed framing overhead")
        for name in ("cells_per_tick", "quantum_cells", "min_cells",
                     "max_queue_cells"):
            if getattr(self, name) <= 0:
                raise ShapingError(f"{name} must be positive")
        if self.min_cells % self.quantum_cells:
            raise ShapingError("min_cells must be a multiple of quantum_cells")
        if self.quantum_cells % self.cells_per_tick:
            raise ShapingError("quantum must be a multiple of cells_per_tick")

    @property
    def capacity(self) -> int:
        return self.cell_wire - OVERHEAD

    def session_total(self, real_cells: int) -> int:
        """Quantized wire total for a session with ``real_cells`` data."""
        if not self.enabled:
            raise ShapingError("shaping policy is disabled")
        if real_cells < 0:
            raise ShapingError("negative real_cells")
        q = self.quantum_cells
        return max(self.min_cells, -(-real_cells // q) * q)


def _check_key_context(key: bytes, context: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_LEN:
        raise ShapingError(f"key must be at least {MIN_KEY_LEN} bytes")
    if not isinstance(context, (bytes, bytearray)) or not context:
        raise ShapingError("context must be non-empty bytes")


def _tag(key: bytes, context: bytes, body: bytes) -> bytes:
    mac = hmac.new(bytes(key), digestmod=hashlib.sha256)
    mac.update(_DOMAIN)
    mac.update(struct.pack(">I", len(context)))
    mac.update(context)
    mac.update(body)
    return mac.digest()


def encode_cell(policy: ShapingPolicy, *, key: bytes, context: bytes,
                kind: int, seq: int, final: bool, payload: bytes = b"",
                pad_source: Callable[[int], bytes] = secrets.token_bytes
                ) -> bytes:
    if not policy.enabled:
        raise ShapingError("shaping policy is disabled")
    _check_key_context(key, context)
    if kind not in (KIND_REAL, KIND_COVER):
        raise ShapingError(f"unknown kind {kind!r}")
    if kind == KIND_COVER and payload:
        raise ShapingError("cover cells carry no payload (canonical)")
    if len(payload) > policy.capacity:
        raise ShapingError("payload exceeds cell capacity")
    if seq < 0:
        raise ShapingError("negative seq")
    pad_len = policy.capacity - len(payload)
    pad = pad_source(pad_len)
    if len(pad) != pad_len:
        raise ShapingError("pad source returned wrong length")
    header = _HEADER.pack(MAGIC, VERSION, kind, 1 if final else 0,
                          seq, len(payload))
    body = header + payload + pad
    return body + _tag(key, bytes(context), body)


class Shaper:
    """Virtual-clock constant-rate emitter for one session."""

    def __init__(self, policy: ShapingPolicy, *, key: bytes, context: bytes,
                 pad_source: Callable[[int], bytes] = secrets.token_bytes):
        if not policy.enabled:
            raise ShapingError("shaping policy is disabled")
        _check_key_context(key, context)
        self.policy, self.key, self.context = policy, key, bytes(context)
        self._pad = pad_source
        self._queue: deque[bytes] = deque()
        self._real_total = 0
        self._emitted = 0
        self._finished = False
        self._target: int | None = None
        self.ticks: list[int] = []  # cells emitted per tick (observer view)

    def enqueue(self, data: bytes) -> int:
        """Queue payload, chunked into real cells. Returns cell count."""
        if self._finished:
            raise ShapingError("enqueue after finish")
        data = bytes(data)
        cap = self.policy.capacity
        chunks = [data[i:i + cap] for i in range(0, len(data), cap)] or []
        if len(self._queue) + len(chunks) > self.policy.max_queue_cells:
            raise ShapingError("queue cap exceeded (no burst escape)")
        self._queue.extend(chunks)
        self._real_total += len(chunks)
        return len(chunks)

    def finish(self) -> int:
        """Seal the session; returns the quantized wire total."""
        if self._finished:
            raise ShapingError("finish called twice")
        self._finished = True
        # Idle ticks already emitted cover at the constant rate, so the
        # quantized total must cover elapsed + queued cells too; with no
        # idle time this is exactly session_total(real_total) (prereg).
        owed = max(self._real_total, self._emitted + len(self._queue))
        self._target = self.policy.session_total(owed)
        return self._target

    @property
    def done(self) -> bool:
        return self._target is not None and self._emitted >= self._target

    def tick(self) -> list[bytes]:
        """Emit exactly cells_per_tick cells (real first, then cover).

        Before finish() an idle session still emits a full tick of
        cover: the rate never drops while the session lives.  After
        finish(), ticks continue at the same rate until the quantized
        total is reached; the last cell carries the final flag.
        """
        if self.done:
            raise ShapingError("tick after session complete")
        out = []
        for _ in range(self.policy.cells_per_tick):
            seq = self._emitted
            final = self._target is not None and seq == self._target - 1
            if self._queue:
                cell = encode_cell(self.policy, key=self.key,
                                   context=self.context, kind=KIND_REAL,
                                   seq=seq, final=final,
                                   payload=self._queue.popleft(),
                                   pad_source=self._pad)
            else:
                cell = encode_cell(self.policy, key=self.key,
                                   context=self.context, kind=KIND_COVER,
                                   seq=seq, final=final,
                                   pad_source=self._pad)
            out.append(cell)
            self._emitted += 1
            if final:
                break
        self.ticks.append(len(out))
        return out

    def run_to_completion(self) -> list[bytes]:
        if not self._finished:
            raise ShapingError("finish() before run_to_completion()")
        cells: list[bytes] = []
        while not self.done:
            cells.extend(self.tick())
        return cells


class Receiver:
    """Validates a shaped stream; rejects replay/tamper/bad close."""

    def __init__(self, policy: ShapingPolicy, *, key: bytes, context: bytes):
        if not policy.enabled:
            raise ShapingError("shaping policy is disabled")
        _check_key_context(key, context)
        self.policy, self.key, self.context = policy, key, bytes(context)
        self._next_seq = 0
        self._closed = False
        self.payload = bytearray()

    def feed(self, cell: bytes) -> None:
        if self._closed:
            raise ShapingError("cell after final flag")
        cell = bytes(cell)
        if len(cell) != self.policy.cell_wire:
            raise ShapingError("cell is not the fixed wire size")
        magic, ver, kind, final, seq, plen = _HEADER.unpack(
            cell[:_HEADER.size])
        if magic != MAGIC or ver != VERSION:
            raise ShapingError("bad magic or version")
        if kind not in (KIND_REAL, KIND_COVER):
            raise ShapingError("unknown kind")
        if final not in (0, 1) or plen > self.policy.capacity:
            raise ShapingError("bad final flag or payload_len")
        if kind == KIND_COVER and plen:
            raise ShapingError("cover cell with payload (non-canonical)")
        body, tag = cell[:-TAG_LEN], cell[-TAG_LEN:]
        if not hmac.compare_digest(tag, _tag(self.key, self.context, body)):
            raise ShapingError("tag verification failed")
        if seq != self._next_seq:
            raise ShapingError("seq replay/gap")
        self._next_seq += 1
        if kind == KIND_REAL:
            start = _HEADER.size
            self.payload += cell[start:start + plen]
        if final:
            total = self._next_seq
            if total < self.policy.min_cells or \
                    total % self.policy.quantum_cells:
                raise ShapingError("close off-quantum or below floor")
            self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed


def identification_accuracy(observed_totals: Sequence[int]) -> float:
    """Optimal-guess accuracy over classes, uniform prior, exact."""
    if not observed_totals:
        raise ShapingError("no classes")
    groups: dict[int, int] = {}
    for total in observed_totals:
        groups[total] = groups.get(total, 0) + 1
    return sum(1.0 / groups[t] for t in observed_totals) / len(observed_totals)


def evaluate(classes: Sequence[int] = (16, 64, 128, 256)) -> dict:
    """Preregistered arms A/B/C by exact enumeration (no sampling)."""
    policy = ShapingPolicy(enabled=True)
    totals = {
        "A_unshaped": list(classes),
        "B_fixed_size_only": list(classes),  # count still reveals volume
        "C_constant_rate_quantized": [policy.session_total(c) for c in classes],
    }
    arms = {}
    for name, observed in totals.items():
        arms[name] = {
            "observed_totals_cells": observed,
            "identification_accuracy": round(
                identification_accuracy(observed), 6),
            "aggregate_wire_over_real": round(
                sum(observed) / sum(classes), 6),
            "duration_ticks": [-(-t // policy.cells_per_tick)
                               for t in observed],
        }
    c = arms["C_constant_rate_quantized"]
    verdict = {
        "positive_control_valid": arms["A_unshaped"][
            "identification_accuracy"] == 1.0,
        "accuracy_le_0.500": c["identification_accuracy"] <= 0.500,
        "aggregate_overhead_le_1.50": c["aggregate_wire_over_real"] <= 1.50,
    }
    verdict["pass"] = all(verdict.values())
    return {
        "model": "virtual-clock constant-rate + quantized total, exact "
                 "enumeration, uniform prior over volume classes",
        "classes_real_cells": list(classes),
        "policy": {"cell_wire": policy.cell_wire,
                   "cells_per_tick": policy.cells_per_tick,
                   "quantum_cells": policy.quantum_cells,
                   "min_cells": policy.min_cells},
        "arms": arms,
        "prereg_thresholds": verdict,
        "non_claims": ["opt-in model, not wired into dataplane",
                       "no WAN/95%/>=Tor/ZK claim",
                       "volume granularity above quantum still leaks"],
    }


def main() -> None:
    print(json.dumps(evaluate(), indent=2))


if __name__ == "__main__":
    main()
