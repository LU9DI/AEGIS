"""Opt-in guard for pre-auth handshake (CRYPTO-style) reassembly buffering.

Clean-room decision/accounting only: no wire format, no I/O, no crypto, no
wiring into sender/RACK/TLP/framing/pir_rpc/handshake. The caller reports
each received handshake fragment as ``(offset, length)`` for ONE connection
(one instance per handshake) and acts on the accept/reject decision itself;
it must only buffer fragments this guard accepts.

Why: handshake bytes arrive before the peer is authenticated and, unlike
stream data, are not bounded by flow-control credit. A naive reassembler
buffers out-of-order fragments until the gap fills, so an unauthenticated
peer controls retained memory with two cheap tricks: a fragment at a huge
offset (sparse span / gap that will never fill) and many tiny fragments at
a stride (interval/bookkeeping explosion). Multiplied by concurrent
half-open handshakes, that is pre-auth memory exhaustion. This guard caps,
per handshake, the out-of-order buffered bytes, the gap ahead of the
contiguous watermark, the total handshake span, and the number of disjoint
buffered intervals. Exceeding the total-span cap latches a terminal
``exceeded`` state (offset beyond any legitimate handshake = protocol
violation; the caller closes, CRYPTO_BUFFER_EXCEEDED-style). Exceeding the
buffered/gap/fragment caps instead drops just that fragment, counted, with
state intact: memory stays bounded under attack, and a legitimate large
flight that merely arrived badly reordered recovers when loss recovery
retransmits the dropped fragments after the gap fills.

Default ``off`` is the exact legacy behaviour: accept every fragment, no
state, no counters, no authentication requirement. Enabling requires
``authenticated_control=True`` at construction (operator control plane;
the fragments themselves are untrusted peer input -- that is the point),
fail-closed: enabling without it raises, never a silent legacy fallback.
Contiguous bytes are assumed consumed by the caller immediately, so the
watermark advances over them and they stop counting as buffered.
Overlapping/duplicate bytes are trimmed and never double-counted (content
conflicts inside an overlap cannot be detected from offset/length alone).
Malformed input raises ``ValueError``, counted, state intact; nothing is
clamped. Not thread-safe; the caller serializes per connection.
"""

from __future__ import annotations

from dataclasses import dataclass


def _check_int(name: str, value: object, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Decision:
    accept: bool
    reason: str  # ok|duplicate|legacy|exceeded|buffered_cap|gap_cap|total_cap|fragment_cap
    deliverable: int  # new contiguous bytes the caller may consume now
    buffered_bytes: int  # out-of-order bytes retained after this offer
    watermark: int  # contiguous bytes delivered so far


class HandshakeReassemblyGuard:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        max_buffered_bytes: int = 65536,
        max_gap_bytes: int = 65536,
        max_total_bytes: int = 262144,
        max_intervals: int = 128,
    ) -> None:
        self.enabled = bool(enabled)
        if self.enabled and authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        self.max_buffered_bytes = _check_int("max_buffered_bytes", max_buffered_bytes, minimum=1)
        self.max_gap_bytes = _check_int("max_gap_bytes", max_gap_bytes, minimum=0)
        self.max_total_bytes = _check_int("max_total_bytes", max_total_bytes, minimum=1)
        self.max_intervals = _check_int("max_intervals", max_intervals, minimum=1)
        self._watermark = 0
        self._intervals: list[list[int]] = []  # sorted disjoint [start, end), start > watermark
        self._buffered = 0
        self._exceeded = False
        self.counters = {
            "offered": 0, "accepted": 0, "duplicates": 0, "rejected": 0,
            "malformed": 0, "exceeded_latch": 0,
        }

    @property
    def exceeded(self) -> bool:
        return self._exceeded

    @property
    def buffered_bytes(self) -> int:
        return self._buffered

    @property
    def watermark(self) -> int:
        return self._watermark

    def _reject(self, reason: str, *, latch: bool = False) -> Decision:
        self.counters["rejected"] += 1
        if latch and not self._exceeded:
            self._exceeded = True
            self.counters["exceeded_latch"] += 1
        return Decision(False, reason, 0, self._buffered, self._watermark)

    def offer(self, offset: object, length: object) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy", 0, 0, 0)
        try:
            offset = _check_int("offset", offset)
            length = _check_int("length", length, minimum=1)
        except ValueError:
            self.counters["malformed"] += 1
            raise
        self.counters["offered"] += 1
        if self._exceeded:
            return self._reject("exceeded")
        end = offset + length
        if end > self.max_total_bytes:
            return self._reject("total_cap", latch=True)
        if end <= self._watermark:
            self.counters["duplicates"] += 1
            self.counters["accepted"] += 1
            return Decision(True, "duplicate", 0, self._buffered, self._watermark)
        start = max(offset, self._watermark)
        # Trim parts already buffered; collect the genuinely new sub-spans.
        new_spans: list[list[int]] = []
        cursor = start
        for s, e in self._intervals:
            if e <= cursor:
                continue
            if s >= end:
                break
            if s > cursor:
                new_spans.append([cursor, min(s, end)])
            cursor = max(cursor, e)
            if cursor >= end:
                break
        if cursor < end:
            new_spans.append([cursor, end])
        if not new_spans:
            self.counters["duplicates"] += 1
            self.counters["accepted"] += 1
            return Decision(True, "duplicate", 0, self._buffered, self._watermark)
        # Caps are checked on the post-merge state, before mutating anything.
        merged = sorted(self._intervals + new_spans)
        coalesced: list[list[int]] = []
        for s, e in merged:
            if coalesced and s <= coalesced[-1][1]:
                coalesced[-1][1] = max(coalesced[-1][1], e)
            else:
                coalesced.append([s, e])
        # Simulate watermark advance over contiguous head interval.
        wm, rest = self._watermark, list(coalesced)
        if rest and rest[0][0] <= wm:
            wm = max(wm, rest[0][1])
            rest = rest[1:]
        buffered_after = sum(e - s for s, e in rest)
        if rest and rest[0][0] - wm > self.max_gap_bytes:
            return self._reject("gap_cap")
        if buffered_after > self.max_buffered_bytes:
            return self._reject("buffered_cap")
        if len(rest) > self.max_intervals:
            return self._reject("fragment_cap")
        deliverable = wm - self._watermark
        self._watermark, self._intervals, self._buffered = wm, rest, buffered_after
        self.counters["accepted"] += 1
        return Decision(True, "ok", deliverable, self._buffered, self._watermark)
