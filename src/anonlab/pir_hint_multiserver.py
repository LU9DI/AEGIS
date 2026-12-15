"""IT multi-server parity-hint PIR (2026-12-15, Lucas-approved path).

Construction: DB split into C chunks; client offline stores H hint
parities (XOR of one uniform record per chunk), hint indices, and a
secret replacement pool of known records per chunk. Online the query
vector (hint indices, target chunk coordinate replaced by a uniform
pool draw) is partitioned by chunk group across 4 servers; each
returns the XOR of its records; client recovers the target and
self-refreshes: the burned hint's new parity is XOR(answers) (it now
contains the replacement), and the retrieved record replenishes the
pool. Epoch ends only on coverage drift (HintMiss -> native fallback
or rebuild, caller's decision, never hidden).

Privacy scope: single-query view of any subset of servers is
distribution-independent of the target IF hint choice is uniform
among containing hints, the replacement is uniform from a secret
pool, and history is ignored. Multi-query leakage is PROVEN
BROKEN for self-refresh reuse (passive link+diff recovers exact
target ~89% all-4 view, ~22% single-server at Q=10H; pool/miss/
delta leaks also quantified) in
experiments/AEGIS-PIR-HINT-LEAKAGE-ZK-2026-12-15.md; do not claim
multi-query privacy for this construction. ZK parity proof over hint answers is designed
in experiments/AEGIS-PIR-95-ALTERNATIVES-DEEP-2026-12-15.md, not
implemented; no verifiability or 95%-surface claim is made.
"""
from __future__ import annotations

import random
import secrets
from dataclasses import dataclass
from typing import Sequence


class HintMiss(Exception):
    """Target is in no hint (coverage drift); caller falls back."""


def _xor(*parts: bytes) -> bytes:
    acc = 0
    for p in parts:
        acc ^= int.from_bytes(p, "little")
    return acc.to_bytes(len(parts[0]), "little")


@dataclass
class PendingQuery:
    target: int
    hint_id: int
    replacement: int          # global index drawn from pool
    replacement_record: bytes
    vector: tuple[int, ...]   # chunk-local index per chunk


class MultiServerHintClient:
    def __init__(self, records: Sequence[bytes], *, chunks: int,
                 hints: int, pool_per_chunk: int, servers: int = 4,
                 rng: random.Random | random.SystemRandom | None = None,
                 allow_insecure_rng_for_testing: bool = False):
        if rng is not None and type(rng) is not random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError(
                "rng must be an exact SystemRandom; seeded/predictable "
                "RNGs leak hint/pool composition (pass "
                "allow_insecure_rng_for_testing=True only in tests)")
        n = len(records)
        if chunks < servers or chunks % servers or n % chunks:
            raise ValueError("need servers | chunks | n")
        if hints < 1 or pool_per_chunk < 1:
            raise ValueError("hints and pool_per_chunk must be >= 1")
        rec_len = len(records[0])
        if rec_len == 0 or any(len(r) != rec_len for r in records):
            raise ValueError("records must be non-empty, equal length")
        self.n, self.chunks, self.servers = n, chunks, servers
        self.chunk_size = n // chunks
        if pool_per_chunk > self.chunk_size:
            raise ValueError("pool_per_chunk exceeds chunk size")
        self.rec_len = rec_len
        chooser = rng if rng is not None else secrets.SystemRandom()
        self._rng = chooser
        m = self.chunk_size
        self.hint_idx: list[list[int]] = []
        self.parity: list[bytes] = []
        self.pos: list[set[int]] = [set() for _ in range(n)]
        for h in range(hints):
            idx = [chooser.randrange(m) for _ in range(chunks)]
            self.hint_idx.append(idx)
            self.parity.append(_xor(*(
                records[c * m + idx[c]] for c in range(chunks))))
            for c in range(chunks):
                self.pos[c * m + idx[c]].add(h)
        self.pool: list[list[tuple[int, bytes]]] = []
        for c in range(chunks):
            drawn = chooser.sample(range(m), pool_per_chunk)
            self.pool.append([(c * m + j, records[c * m + j])
                              for j in drawn])
        self.misses = 0
        self.queries = 0

    def coverage(self) -> float:
        return sum(bool(s) for s in self.pos) / self.n

    def state_bytes(self) -> int:
        hints = len(self.parity)
        return (hints * self.rec_len                      # parities
                + hints * self.chunks * 4                 # indices u32
                + sum(len(p) for p in self.pool)
                * (self.rec_len + 4))                     # pool

    def begin_query(self, target: int) -> PendingQuery:
        if not 0 <= target < self.n:
            raise ValueError("target out of range")
        containing = self.pos[target]
        if not containing:
            self.misses += 1
            raise HintMiss(f"target {target} in no hint")
        hint_id = self._rng.choice(sorted(containing))
        cx = target // self.chunk_size
        pool = self.pool[cx]
        repl, repl_rec = pool.pop(self._rng.randrange(len(pool)))
        vector = list(self.hint_idx[hint_id])
        vector[cx] = repl - cx * self.chunk_size
        return PendingQuery(target, hint_id, repl, repl_rec,
                            tuple(vector))

    def server_vectors(self, pending: PendingQuery
                       ) -> list[tuple[int, ...]]:
        """Chunk-local index slice per server (contiguous groups)."""
        per = self.chunks // self.servers
        return [pending.vector[s * per:(s + 1) * per]
                for s in range(self.servers)]

    def finish_query(self, pending: PendingQuery,
                     answers: Sequence[bytes]) -> bytes:
        if len(answers) != self.servers or any(
                len(a) != self.rec_len for a in answers):
            raise ValueError("need one record-length answer per server")
        total = _xor(*answers)
        record = _xor(total, self.parity[pending.hint_id],
                      pending.replacement_record)
        # Self-refresh: hint now contains replacement, parity = total;
        # retrieved target replenishes the pool of its chunk.
        cx = pending.target // self.chunk_size
        self.hint_idx[pending.hint_id][cx] = (
            pending.replacement - cx * self.chunk_size)
        self.parity[pending.hint_id] = total
        self.pos[pending.target].discard(pending.hint_id)
        self.pos[pending.replacement].add(pending.hint_id)
        self.pool[cx].append((pending.target, record))
        self.queries += 1
        return record

    def apply_update(self, index: int, old: bytes, new: bytes) -> int:
        """Apply a DB record update from its delta; returns #hints hit.

        Caller must obtain (old, new) authentically; broadcasting
        deltas leaks update contents/timing (open cost, see doc).
        """
        if len(old) != self.rec_len or len(new) != self.rec_len:
            raise ValueError("record length mismatch")
        delta = _xor(old, new)
        touched = 0
        for h in self.pos[index]:
            self.parity[h] = _xor(self.parity[h], delta)
            touched += 1
        cx = index // self.chunk_size
        self.pool[cx] = [(i, new if i == index else rec)
                          for i, rec in self.pool[cx]]
        return touched


def hint_server_answer(records: Sequence[bytes], *, chunk_size: int,
                       first_chunk: int,
                       vector: Sequence[int]) -> bytes:
    """One server's answer: XOR of its group's queried records."""
    return _xor(*(records[(first_chunk + i) * chunk_size + j]
                  for i, j in enumerate(vector)))
