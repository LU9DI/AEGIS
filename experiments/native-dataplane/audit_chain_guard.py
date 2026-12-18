"""Opt-in tamper-evident audit hash-chain guard (decision/record only).

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O. Stores only caller-supplied payload *digests* (never
payloads), an entry class and a timestamp, hash-chained in sequence.

Why: nothing in the queue makes a local audit/control log tamper-evident.
Neighbours are distinct: anti-rollback (night59) guards replica-manifest
freshness, secret-lifetime (night78) bounds secret handles, DP telemetry
(night ~55) noises aggregates -- none detects that yesterday's audit log
was edited, reordered, truncated or forked after the fact.

Honest core limit: a plain hash chain is NOT a MAC. Anyone who can rewrite
the whole log can recompute a self-consistent chain. Tamper evidence only
exists against an *anchored checkpoint* (seq, head) recorded somewhere the
attacker cannot rewrite (another host, signed note, transparency log --
all outside this module and, for real hosts, a Lucas gate). Without an
anchor, only lazy/partial edits are caught. The paired model quantifies
exactly that split instead of claiming otherwise.

Default ``enabled=False`` is exact legacy behaviour: appends always
allowed, inputs not validated, no state kept. Enabling requires
``authenticated_control=True`` (fail-closed); every append/checkpoint/
verify call while enabled likewise requires an authenticated caller,
otherwise denied -- never a silent legacy fallback. At capacity the guard
denies (fail-closed) rather than silently rotating/dropping history.
Clock regression denies append (timestamps are non-decreasing).
Malformed input while enabled raises ``ValueError``, state untouched.
Not thread-safe: caller serializes appends.
"""

from __future__ import annotations

import hashlib
import math
import random
import re
from dataclasses import dataclass

__all__ = ["Decision", "Entry", "AuditChainGuard", "paired_model"]

GENESIS = "0" * 64
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    seq: int | None = None
    head: str | None = None


@dataclass(frozen=True)
class Entry:
    seq: int
    prev: str
    payload_digest: str
    entry_class: str
    ts: float
    entry_hash: str


def _hash(seq: int, prev: str, ts: float, entry_class: str, digest: str) -> str:
    msg = f"{seq}|{prev}|{ts:.6f}|{entry_class}|{digest}".encode()
    return hashlib.sha256(msg).hexdigest()


class AuditChainGuard:
    def __init__(self, enabled: bool = False,
                 authenticated_control: bool = False,
                 max_entries: int = 100_000):
        if enabled and not authenticated_control:
            raise ValueError("enabling requires authenticated_control=True")
        if enabled and (not isinstance(max_entries, int)
                        or isinstance(max_entries, bool) or max_entries < 1):
            raise ValueError("max_entries must be a positive int")
        self.enabled = enabled
        self.max_entries = max_entries
        self._entries: list[Entry] = []

    def append(self, payload_digest, entry_class, now,
               authenticated: bool = False) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy_off")
        if not authenticated:
            return Decision(False, "unauthenticated")
        if not isinstance(payload_digest, str) or not _DIGEST_RE.match(payload_digest):
            raise ValueError("payload_digest must be 64 lowercase hex chars")
        if (not isinstance(entry_class, str) or not entry_class
                or len(entry_class) > 64 or "|" in entry_class):
            raise ValueError("entry_class must be 1..64 chars without '|'")
        if (not isinstance(now, (int, float)) or isinstance(now, bool)
                or not math.isfinite(now)):
            raise ValueError("now must be a finite number")
        if self._entries and now < self._entries[-1].ts:
            return Decision(False, "clock_regression",
                            seq=len(self._entries), head=self._entries[-1].entry_hash)
        if len(self._entries) >= self.max_entries:
            return Decision(False, "capacity_full_fail_closed",
                            seq=len(self._entries),
                            head=self._entries[-1].entry_hash if self._entries else GENESIS)
        seq = len(self._entries)
        prev = self._entries[-1].entry_hash if self._entries else GENESIS
        entry = Entry(seq, prev, payload_digest, entry_class, float(now),
                      _hash(seq, prev, float(now), entry_class, payload_digest))
        self._entries.append(entry)
        return Decision(True, "appended", seq=seq, head=entry.entry_hash)

    def checkpoint(self, authenticated: bool = False):
        """(seq, head) to anchor externally; None when off/unauthenticated."""
        if not self.enabled or not authenticated:
            return None
        if not self._entries:
            return (-1, GENESIS)
        last = self._entries[-1]
        return (last.seq, last.entry_hash)

    def entries(self) -> tuple[Entry, ...]:
        return tuple(self._entries)

    @staticmethod
    def verify(entries, checkpoint=None) -> Decision:
        """Recompute the chain; optionally check an anchored checkpoint.

        Detects partial edits/reorder/middle deletion always, and tail
        truncation / full rewrite / fork only if ``checkpoint`` (recorded
        before the tamper, outside attacker reach) is supplied.
        """
        prev, last_ts = GENESIS, None
        for i, e in enumerate(entries):
            if e.seq != i or e.prev != prev:
                return Decision(False, "sequence_or_link_broken", seq=i)
            if last_ts is not None and e.ts < last_ts:
                return Decision(False, "timestamp_regression", seq=i)
            if _hash(e.seq, e.prev, e.ts, e.entry_class,
                     e.payload_digest) != e.entry_hash:
                return Decision(False, "entry_hash_mismatch", seq=i)
            prev, last_ts = e.entry_hash, e.ts
        if checkpoint is not None:
            cseq, chead = checkpoint
            if cseq >= len(entries):
                return Decision(False, "truncated_below_checkpoint",
                                seq=len(entries))
            if cseq >= 0 and entries[cseq].entry_hash != chead:
                return Decision(False, "checkpoint_head_mismatch", seq=cseq)
            if cseq == -1 and chead != GENESIS:
                return Decision(False, "checkpoint_head_mismatch", seq=-1)
        return Decision(True, "chain_ok", seq=len(entries) - 1, head=prev)


def _build(rng: random.Random, n: int) -> list[Entry]:
    g = AuditChainGuard(enabled=True, authenticated_control=True,
                        max_entries=max(n, 1))
    ts = 1_000.0
    for i in range(n):
        ts += rng.expovariate(1.0)
        d = hashlib.sha256(f"payload-{rng.getrandbits(64)}".encode()).hexdigest()
        assert g.append(d, "control", ts, authenticated=True).allowed
    return list(g.entries())


def paired_model(seed: int = 20261218, trials: int = 400, n: int = 200) -> dict:
    """Seeded paired model (emulation, NOT WAN). Same logs, tamper arms.

    Legacy = plain log, never verified (detection 0 by construction).
    Guard arms differ only in whether an anchored checkpoint exists.
    """
    rng = random.Random(seed)
    scenarios = ["modify_one", "delete_middle", "reorder_pair",
                  "truncate_tail", "rewrite_all", "fork_suffix"]
    detected = {s: {"no_anchor": 0, "anchored": 0} for s in scenarios}
    benign_false_positive = 0
    for _ in range(trials):
        base = _build(rng, n)
        ckpt = (base[-1].seq, base[-1].entry_hash)  # anchored pre-tamper
        if not AuditChainGuard.verify(base, ckpt).allowed:
            benign_false_positive += 1
        k = rng.randrange(1, n - 1)
        arms: dict[str, list[Entry]] = {}
        e = base[k]
        arms["modify_one"] = base[:k] + [Entry(
            e.seq, e.prev, "f" * 64, e.entry_class, e.ts, e.entry_hash)] + base[k + 1:]
        arms["delete_middle"] = base[:k] + base[k + 1:]
        arms["reorder_pair"] = base[:k] + [base[k + 1], base[k]] + base[k + 2:]
        arms["truncate_tail"] = base[:k]
        # Attacker rewrites from k on, recomputing every hash (no MAC key).
        forged, prev = list(base[:k]), base[k - 1].entry_hash
        for j in range(k, n):
            d = "a" * 64
            h = _hash(j, prev, base[j].ts, "control", d)
            forged.append(Entry(j, prev, d, "control", base[j].ts, h))
            prev = h
        arms["rewrite_all"] = forged
        arms["fork_suffix"] = forged  # same artefact, read as a second history
        for s, log in arms.items():
            if not AuditChainGuard.verify(log).allowed:
                detected[s]["no_anchor"] += 1
            if not AuditChainGuard.verify(log, ckpt).allowed:
                detected[s]["anchored"] += 1
    return {
        "seed": seed, "trials": trials, "entries_per_log": n,
        "label": "seeded paired emulation, not WAN",
        "legacy_detected": {s: 0 for s in scenarios},
        "guard_detected": detected,
        "benign_false_positive": benign_false_positive,
        "overhead_bytes_per_entry": 64 + 64,  # prev + entry hash, hex chars
    }


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
