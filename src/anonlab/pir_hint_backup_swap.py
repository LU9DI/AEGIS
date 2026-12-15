"""Backup-swap IT multi-server hint PIR prototype (2026-12-15).

Fix candidate for the proven multi-query leakage of self-refresh
reuse (experiments/AEGIS-PIR-HINT-LEAKAGE-ZK-2026-12-15.md):
regular hints cover a random C/2+1 chunk subset (one coord each);
a query burns its hint forever and promotes a precomputed backup
(complementary C/2/C/2 subset parities): the side not containing
the target chunk XOR the retrieved record becomes a fresh hint
whose coordinates were never sent. Query vector = real coords
(hint minus target chunk) + uniform junk coords (remaining
chunks, incl. target chunk); chunks split into two C/2 buckets,
partitioned across 4 servers; each server returns both bucket
XORs for its group. Unlabeled bucket order (secret per server)
hides which bucket is junk at down=8 records/query; labeled
variant (down=4, real bucket only) leaks target chunk in junk
half and exists only to price that leak. No replacement pool.
Epoch Q <= backups; exhaustion/miss are explicit errors.

Privacy scope: measured attacks only (see
experiments/AEGIS-PIR-HINT-BACKUP-SWAP-2026-12-15.md); promoted
hint contains previous target, joint multi-query distribution is
NOT proven IT here. No 95%/ZK-parity claim.
"""
from __future__ import annotations

import array
import bisect
import hashlib
import hmac
import math
import random
import secrets
from dataclasses import dataclass
from typing import Sequence


class HintMiss(Exception):
    """Target in no regular hint; caller falls back explicitly."""


class EpochExhausted(Exception):
    """No backups left; rebuild epoch explicitly."""


class AnswerAuthenticityError(Exception):
    """Recovered record fails its stored hash; no state was
    mutated (hint not burned, backup not promoted). Fail
    closed / fall back explicitly; do not silently retry."""


_RECORD_HASH_DOMAIN = b"aegis-pir-record-v1\0"


def _coord_array(coords, chunk_size):
    """Packed backup coords (representation only; see
    experiments/AEGIS-PIR-PACKED-BACKUP-STORAGE-2026-12-15.md)."""
    code = "H" if chunk_size <= 0x10000 else \
        "I" if chunk_size <= 0x100000000 else "Q"
    return array.array(code, coords)


def _bitmap(subset) -> int:
    bits = 0
    for ch in subset:
        bits |= 1 << ch
    return bits


def _batched_randbelow(rng, m: int, k: int) -> list[int]:
    """k iid uniform values in [0, m) from batched getrandbits
    draws with per-value rejection: exactly the distribution of
    k randrange(m) calls, far fewer RNG calls (production
    SystemRandom pays os.urandom per call)."""
    if m == 1:
        return [0] * k
    if m <= 256:
        limit = (256 // m) * m
        out = []
        while len(out) < k:
            need = k - len(out)
            raw = rng.getrandbits(8 * (need + need // 2 + 1)) \
                .to_bytes(need + need // 2 + 1, "little")
            for v in raw:
                if v < limit:
                    out.append(v % m)
                    if len(out) == k:
                        break
        return out
    bits = m.bit_length()
    mask = (1 << bits) - 1
    out: list[int] = []
    while len(out) < k:
        need = k - len(out)
        draw = rng.getrandbits(bits * (need + need // 2 + 1))
        while draw and len(out) < k:
            v = draw & mask
            draw >>= bits
            if v < m:
                out.append(v)
    return out


def record_hash(index: int, record: bytes) -> bytes:
    return hashlib.sha256(_RECORD_HASH_DOMAIN
                          + index.to_bytes(8, "big")
                          + record).digest()


@dataclass
class PendingQuery:
    target: int
    hint_id: int
    vector: tuple[int, ...]      # chunk-local coord per chunk
    real: frozenset[int]         # chunks in real bucket (secret)
    bucket_flip: tuple[bool, ...]  # per-server bucket order secret


class BackupSwapHintClient:
    def __init__(self, records: Sequence[bytes], *, chunks: int,
                 hints: int, backups: int, servers: int = 4,
                 rng=None, allow_insecure_rng_for_testing: bool = False,
                 single_sided: bool = False,
                 authenticate_answers: bool = False,
                 fast_client_layout: bool = False):
        if rng is not None and type(rng) is not random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError("rng must be exact SystemRandom")
        if fast_client_layout and chunks > 256:
            raise ValueError("fast_client_layout needs chunks<=256")
        self.fast_client_layout = fast_client_layout
        n = len(records)
        if chunks % 2 or chunks < servers or chunks % servers \
                or n % chunks:
            raise ValueError("need even chunks, servers|chunks|n")
        if hints < 1 or backups < 0:
            raise ValueError("hints>=1, backups>=0")
        rec_len = len(records[0])
        if rec_len == 0 or any(len(r) != rec_len for r in records):
            raise ValueError("records non-empty, equal length")
        self.n, self.chunks, self.servers = n, chunks, servers
        self.single_sided = single_sided
        self.chunk_size = n // chunks
        self.rec_len = rec_len
        self._rng = rng if rng is not None else secrets.SystemRandom()
        m, c = self.chunk_size, chunks
        ints = [int.from_bytes(r, "little") for r in records]
        # Regular hints: subset size c/2+1.
        self.hint_chunks: list[list[int]] = []
        self.hint_coord: list[dict[int, int]] = []
        self.parity: list[int] = []
        self.pos = [[] for _ in range(n)] if fast_client_layout \
            else [set() for _ in range(n)]
        for h in range(hints):
            subset = sorted(self._rng.sample(range(c), c // 2 + 1))
            coord = {ch: self._rng.randrange(m) for ch in subset}
            p = 0
            for ch in subset:
                p ^= ints[ch * m + coord[ch]]
                (self.pos[ch * m + coord[ch]].append(h)
                 if fast_client_layout else
                 self.pos[ch * m + coord[ch]].add(h))
            self.hint_chunks.append(subset)
            self.hint_coord.append(coord)
            self.parity.append(p)
        # Backups: subset A size c/2, coords all chunks, both parities.
        # Packed: (A-side bitmap int, array coords, pa, pac).
        self.backups: list[tuple[int, array.array, int, int]] = []
        for _ in range(backups):
            a = _bitmap(self._rng.sample(range(c), c // 2))
            coords = [self._rng.randrange(m) for _ in range(c)]
            pa = pac = 0
            for ch in range(c):
                if (a >> ch) & 1:
                    pa ^= ints[ch * m + coords[ch]]
                elif not single_sided:
                    pac ^= ints[ch * m + coords[ch]]
            # single-sided: pac=None, eligible only when cx not in a
            self.backups.append((a, _coord_array(coords, m), pa,
                                 None if single_sided else pac))
        self.misses = 0
        self.queries = 0
        # Opt-in verifiable retrieval (NOT ZK parity): hash
        # list priced 32 B/record in state_bytes. Records
        # must carry in-payload salt/entropy; the list
        # confirms guesses for low-entropy records.
        self._record_hashes = [record_hash(i, r) for i, r
                               in enumerate(records)] \
            if authenticate_answers else None
        # Lazy backup deltas: index -> accumulated XOR delta since
        # epoch start, applied to a backup side only at promotion.
        # One entry per distinct updated record (disclosed state,
        # not in state_bytes packed formula).
        self._delta_by_record: dict[int, int] = {}
        # eligible[cx] = backups whose A-side excludes cx (O(1)
        # single-sided eligibility instead of scanning backups).
        self._eligible = [0] * c
        for a, *_ in self.backups:
            for ch in range(c):
                if not (a >> ch) & 1:
                    self._eligible[ch] += 1
        self._backup_sides = self._make_sides() \
            if fast_client_layout else None

    def _make_sides(self):
        # (A-side bytes, complement bytes) per backup, aligned
        # with self.backups; representation only, opt-in.
        c = self.chunks
        return [(bytes(ch for ch in range(c) if (a >> ch) & 1),
                 bytes(ch for ch in range(c)
                       if not (a >> ch) & 1))
                for a, *_ in self.backups]

    @classmethod
    def from_stream(cls, record_iter, *, n: int, rec_len: int,
                    chunks: int, hints: int, backups: int,
                    servers: int = 4, rng=None,
                    allow_insecure_rng_for_testing: bool = False,
                    single_sided: bool = False,
                    authenticate_answers: bool = False,
                    fast_client_layout: bool = False):
        """Streaming epoch build: one pass over the DB, coords
        chosen client-side first (never sent), parities and
        record hashes accumulated per streamed record. Same
        rng order/state as __init__ for the same seed. Fail
        closed on short/extra stream or wrong record length;
        no client is returned on error. See experiments/
        AEGIS-PIR-STREAMING-EPOCH-TOTAL-COST-2026-12-15.md."""
        if rng is not None and type(rng) is not random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError("rng must be exact SystemRandom")
        if chunks % 2 or chunks < servers or chunks % servers \
                or n % chunks or n < 1:
            raise ValueError("need even chunks, servers|chunks|n")
        if hints < 1 or backups < 0 or rec_len < 1:
            raise ValueError("hints>=1, backups>=0, rec_len>=1")
        if fast_client_layout and chunks > 256:
            raise ValueError("fast_client_layout needs chunks<=256")
        self = cls.__new__(cls)
        self.fast_client_layout = fast_client_layout
        self.n, self.chunks, self.servers = n, chunks, servers
        self.single_sided = single_sided
        self.chunk_size = n // chunks
        self.rec_len = rec_len
        self._rng = rng if rng is not None else secrets.SystemRandom()
        m, c = self.chunk_size, chunks
        self.hint_chunks, self.hint_coord = [], []
        self.parity = [0] * hints
        self.pos = [[] for _ in range(n)] if fast_client_layout \
            else [set() for _ in range(n)]
        for h in range(hints):
            subset = sorted(self._rng.sample(range(c), c // 2 + 1))
            coord = {ch: self._rng.randrange(m) for ch in subset}
            for ch in subset:
                (self.pos[ch * m + coord[ch]].append(h)
                 if fast_client_layout else
                 self.pos[ch * m + coord[ch]].add(h))
            self.hint_chunks.append(subset)
            self.hint_coord.append(coord)
        backup_a, backup_coords = [], []
        pa_list, pac_list = [0] * backups, [0] * backups
        for b in range(backups):
            a = _bitmap(self._rng.sample(range(c), c // 2))
            coords = [self._rng.randrange(m) for _ in range(c)]
            backup_a.append(a)
            backup_coords.append(_coord_array(coords, m))
        self._record_hashes = [b""] * n \
            if authenticate_answers else None
        # Chunk-buffered pass (iter2): no per-record reverse
        # index; buffer one chunk, scan hint/backup structures
        # for refs into it. XOR accumulation is order-free, so
        # state matches __init__ exactly for the same seed.
        count = 0
        chunk_buf: list[bytes] = []
        def flush(ch, buf):
            ints = [int.from_bytes(r, "little") for r in buf]
            for h in range(hints):
                coord = self.hint_coord[h].get(ch)
                if coord is not None:
                    self.parity[h] ^= ints[coord]
            for b in range(backups):
                if (backup_a[b] >> ch) & 1:
                    pa_list[b] ^= ints[backup_coords[b][ch]]
                elif not single_sided:
                    pac_list[b] ^= ints[backup_coords[b][ch]]
        for record in record_iter:
            if count >= n:
                raise ValueError("stream longer than n records")
            if len(record) != rec_len:
                raise ValueError("record length mismatch in stream")
            if self._record_hashes is not None:
                self._record_hashes[count] = record_hash(count, record)
            chunk_buf.append(record)
            count += 1
            if len(chunk_buf) == m:
                flush(count // m - 1, chunk_buf)
                chunk_buf = []
        if count != n:
            raise ValueError("stream shorter than n records")
        self.backups = [(backup_a[b], backup_coords[b], pa_list[b],
                         None if single_sided else pac_list[b])
                        for b in range(backups)]
        self.misses = 0
        self.queries = 0
        self._delta_by_record = {}
        self._eligible = [0] * c
        for a, *_ in self.backups:
            for ch in range(c):
                if not (a >> ch) & 1:
                    self._eligible[ch] += 1
        self._backup_sides = self._make_sides() \
            if fast_client_layout else None
        return self

    def state_bytes(self) -> int:
        # Packed accounting, same formula both variants: coord =
        # ceil(log2(chunk_size)) bits, subset = chunks-bit bitmap.
        c = self.chunks
        coord_b = math.ceil(c * max(1, math.ceil(
            math.log2(self.chunk_size))) / 8) if self.chunk_size > 1 else 0
        bitmap_b = math.ceil(c / 8)
        regular = len(self.parity) * (self.rec_len + bitmap_b
                                      + math.ceil((c // 2 + 1) * max(
                                          1, math.ceil(math.log2(
                                              self.chunk_size))) / 8))
        sides = 1 if self.single_sided else 2
        backup = len(self.backups) * (sides * self.rec_len
                                      + bitmap_b + coord_b)
        auth = 32 * self.n if self._record_hashes else 0
        return regular + backup + auth

    def begin_query(self, target: int) -> PendingQuery:
        if not 0 <= target < self.n:
            raise ValueError("target out of range")
        if not self.backups:
            raise EpochExhausted("no backups left; rebuild epoch")
        if self.single_sided and not self._eligible[
                target // self.chunk_size]:
            raise EpochExhausted(
                "no eligible single-sided backup; rebuild epoch")
        containing = self.pos[target]
        if not containing:
            self.misses += 1
            raise HintMiss(f"target {target} in no hint")
        cx = target // self.chunk_size
        if self.fast_client_layout:
            # Uniform index into containing list: exactly the
            # uniform-over-containing distribution, no sort.
            hint_id = containing[
                self._rng.randrange(len(containing))]
            return self._begin_fast(target, hint_id, cx)
        hint_id = self._rng.choice(sorted(containing))
        real = frozenset(ch for ch in self.hint_chunks[hint_id]
                         if ch != cx)
        m = self.chunk_size
        vector = tuple(
            self.hint_coord[hint_id][ch] if ch in real
            else self._rng.randrange(m)
            for ch in range(self.chunks))
        flip = tuple(bool(self._rng.getrandbits(1))
                     for _ in range(self.servers))
        return PendingQuery(target, hint_id, vector, real, flip)

    def _begin_fast(self, target: int, hint_id: int,
                    cx: int) -> PendingQuery:
        # Same distributions as begin_query: junk coords iid
        # uniform, flips iid fair bits; fewer RNG calls.
        coord = self.hint_coord[hint_id]
        real = frozenset(ch for ch in coord if ch != cx)
        vector: list = [None] * self.chunks
        for ch in real:
            vector[ch] = coord[ch]
        junk = _batched_randbelow(
            self._rng, self.chunk_size,
            self.chunks - len(real))
        it = iter(junk)
        vector = tuple(next(it) if v is None else v
                       for v in vector)
        bits = self._rng.getrandbits(self.servers)
        flip = tuple(bool((bits >> s) & 1)
                     for s in range(self.servers))
        return PendingQuery(target, hint_id, vector, real, flip)

    def server_buckets(self, pending: PendingQuery):
        """Per server: two (chunk, coord) lists, order secret-flipped."""
        per = self.chunks // self.servers
        out = []
        for s in range(self.servers):
            group = range(s * per, (s + 1) * per)
            real = [(ch, pending.vector[ch]) for ch in group
                    if ch in pending.real]
            junk = [(ch, pending.vector[ch]) for ch in group
                    if ch not in pending.real]
            out.append((junk, real) if pending.bucket_flip[s]
                       else (real, junk))
        return out

    def finish_query(self, pending: PendingQuery,
                     answers: Sequence[Sequence[bytes]]) -> bytes:
        """answers[s] = (bucket0, bucket1) XORs as sent order."""
        if len(answers) != self.servers or any(
                len(a) != 2 for a in answers):
            raise ValueError("need 2 bucket answers per server")
        real_xor = 0
        for s in range(self.servers):
            real_xor ^= int.from_bytes(
                answers[s][1 if pending.bucket_flip[s] else 0],
                "little")
        record_int = real_xor ^ self.parity[pending.hint_id]
        record = record_int.to_bytes(self.rec_len, "little")
        if self._record_hashes is not None and not \
                hmac.compare_digest(
                    record_hash(pending.target, record),
                    self._record_hashes[pending.target]):
            # Before burn/promote: zero state mutation.
            raise AnswerAuthenticityError(
                "record hash mismatch; answer not trusted")
        # Burn used hint; promote backup side not containing cx.
        cx = pending.target // self.chunk_size
        m = self.chunk_size
        fast = self.fast_client_layout
        if fast:
            pos = self.pos
            for ch, co in self.hint_coord[pending.hint_id].items():
                pos[ch * m + co].remove(pending.hint_id)
        else:
            for ch in self.hint_chunks[pending.hint_id]:
                self.pos[ch * m
                         + self.hint_coord[pending.hint_id][ch]] \
                    .discard(pending.hint_id)
        if self.single_sided:
            idx = next(i for i in range(len(self.backups) - 1, -1, -1)
                       if not (self.backups[i][0] >> cx) & 1)
            a, coords, pa, pac = self.backups.pop(idx)
        else:
            idx = len(self.backups) - 1
            a, coords, pa, pac = self.backups.pop()
        cx_in_a = bool((a >> cx) & 1)
        if fast:
            side_a, side_c = self._backup_sides.pop(idx)
            for ch in side_c:
                self._eligible[ch] -= 1
            side = side_c if cx_in_a else side_a
            # side = A if cx not in A else complement; cx absent
            new_chunks = list(side)
            bisect.insort(new_chunks, cx)
        else:
            for ch in range(self.chunks):
                if not (a >> ch) & 1:
                    self._eligible[ch] -= 1
            side = [ch for ch in range(self.chunks)
                    if bool((a >> ch) & 1) == (not cx_in_a)]
            new_chunks = sorted(side + [cx])
        new_coord = {ch: coords[ch] for ch in side}
        new_coord[cx] = pending.target - cx * m
        self.hint_chunks[pending.hint_id] = new_chunks
        self.hint_coord[pending.hint_id] = new_coord
        side_parity = pac if cx_in_a else pa
        if self._delta_by_record:
            for ch in side:  # lazy deltas for side coordinates
                d = self._delta_by_record.get(ch * m + coords[ch])
                if d:
                    side_parity ^= d
        self.parity[pending.hint_id] = side_parity ^ record_int
        if fast:
            for ch, co in new_coord.items():
                pos[ch * m + co].append(pending.hint_id)
        else:
            for ch in new_chunks:
                self.pos[ch * m + new_coord[ch]].add(pending.hint_id)
        self.queries += 1
        return record

    def apply_update(self, index: int, old: bytes, new: bytes) -> int:
        """Delta update: eager for hints, lazy for backups.

        Returns hints touched. Backups are not scanned (was O(B));
        the accumulated delta is applied at promotion. See
        experiments/AEGIS-PIR-HINT-LAZY-DELTA-2026-12-15.md.
        """
        if len(old) != self.rec_len or len(new) != self.rec_len:
            raise ValueError("record length mismatch")
        if not 0 <= index < self.n:
            raise ValueError("index out of range")
        if self._record_hashes is not None and not \
                hmac.compare_digest(record_hash(index, old),
                                    self._record_hashes[index]):
            raise AnswerAuthenticityError(
                "update old-record hash mismatch")
        delta = int.from_bytes(old, "little") \
            ^ int.from_bytes(new, "little")
        if self._record_hashes is not None:
            self._record_hashes[index] = record_hash(index, new)
        if not delta:
            return 0
        touched = 0
        for h in self.pos[index]:
            self.parity[h] ^= delta
            touched += 1
        acc = self._delta_by_record.get(index, 0) ^ delta
        if acc:
            self._delta_by_record[index] = acc
        else:
            self._delta_by_record.pop(index, None)
        return touched

def bucket_answer(records: Sequence[bytes], *, chunk_size: int,
                  bucket: Sequence[tuple[int, int]]) -> bytes:
    acc = 0
    for ch, local in bucket:
        acc ^= int.from_bytes(records[ch * chunk_size + local],
                              "little")
    return acc.to_bytes(len(records[0]), "little")
