"""mPPRS puncture hint PIR prototype (2026-12-15, PR #156).

Adaptation of Zelda (ePrint 2025/1340) multi-way privately
puncturable random set with variable block lengths ell, exact
refresh via unconditional backups (no partially-broken hints,
no silent errors). Pre-registered in
experiments/AEGIS-PIR-MPPRS-PUNCTURE-2026-12-15.md (d3a3a0d).

Privacy scope: threshold-1 IT per online server (Zelda Sec.4.4
proof structure); any two online servers colluding recover the
target exactly -- priced in the experiment doc, worse than the
standing backup-swap hints. Nothing adopted; flag-off research
prototype. No 95%/ZK-parity claim.
"""
from __future__ import annotations

import itertools
import math
import random
import secrets
from dataclasses import dataclass
from typing import Sequence


class HintMiss(Exception):
    """Target in no hint; caller falls back explicitly."""


class EpochExhausted(Exception):
    """No backups left; rebuild epoch explicitly."""


@dataclass
class PendingQuery:
    target: int
    hint_id: int
    ys: tuple[int, ...]
    sks: tuple[tuple[tuple[int, ...], ...], ...]  # per online s=1..


class MpprsHintClient:
    """ell=(0,1,1,1): S=4 rows, rlen=(1,2,2,2), 3 online servers.

    Records padded with zero records to next power of two.
    Hint = (msk, v0=parity(Set(msk))); consumed hint replaced
    by next unconditional backup (table stays iid).
    """

    def __init__(self, records: Sequence[bytes], *,
                 ell: Sequence[int], hints: int, backups: int,
                 rng=None, allow_insecure_rng_for_testing=False,
                 promotion: str = "unconditional"):
        if rng is not None and type(rng) is not random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError("rng must be exact SystemRandom")
        n = len(records)
        rec_len = len(records[0])
        if rec_len == 0 or any(len(r) != rec_len for r in records):
            raise ValueError("records non-empty, equal length")
        self.n, self.rec_len = n, rec_len
        self.ell = tuple(ell)
        self.servers = len(ell)          # rows; online = servers-1
        self.rlen = tuple(1 << e for e in ell)
        self.n_pad = 1 << max(1, (n - 1).bit_length())
        self.bits = self.n_pad.bit_length() - 1
        self.tail = self.bits - sum(ell)
        if self.tail < 1 or hints < 1 or backups < 0:
            raise ValueError("need tail>=1, hints>=1, backups>=0")
        # bit offset of block i (block 0 just above tail)
        self.offset = []
        acc = self.tail
        for e in ell:
            self.offset.append(acc)
            acc += e
        self._rng = rng if rng is not None else secrets.SystemRandom()
        self.ints = [int.from_bytes(r, "little") for r in records]
        self.ints += [0] * (self.n_pad - n)
        self.hints = [self._new_hint() for _ in range(hints)]
        self.backups = [self._new_hint() for _ in range(backups)]
        self.pos: list[set[int]] = [set() for _ in range(n)]
        for h, (_, _, s) in enumerate(self.hints):
            for idx in s:
                if idx < n:
                    self.pos[idx].add(h)
        self.backup_pos: list[set[int]] = [set() for _ in range(n)]
        for b, (_, _, st) in enumerate(self.backups):
            for idx in st:
                if idx < n:
                    self.backup_pos[idx].add(b)
        if promotion not in ("unconditional", "conditioned",
                             "greedy", "greedy_consume"):
            raise ValueError("unknown promotion policy")
        self.promotion = promotion
        self.misses = 0
        self.queries = 0
        self.promotions = 0
        self.fallbacks = 0
        # hint slot -> target whose query caused its conditioned
        # promotion (audit hook; empty under unconditional)
        self.hint_origin: dict[int, int] = {}

    # -- mPPRS primitives -------------------------------------
    def _gen_entry(self, i: int, x: int) -> int:
        return (x << self.offset[i]) | \
            self._rng.getrandbits(self.offset[i])

    def _gen_msk(self):
        return tuple(tuple(self._gen_entry(i, x)
                           for x in range(self.rlen[i]))
                     for i in range(self.servers))

    def set_of(self, msk) -> tuple[int, ...]:
        out = []
        for combo in itertools.product(
                *(range(len(row)) for row in msk)):
            v = 0
            for i, x in enumerate(combo):
                v ^= msk[i][x]
            out.append(v)
        return tuple(out)

    def get_index(self, msk, idx: int):
        """Return (ys, residual); member iff residual == 0."""
        ys = [0] * self.servers
        cur = idx
        for i in range(self.servers - 1, -1, -1):
            if self.ell[i]:
                ys[i] = (cur >> self.offset[i]) & (self.rlen[i] - 1)
            cur ^= msk[i][ys[i]]
        return tuple(ys), cur

    def _new_hint(self):
        msk = self._gen_msk()
        s = self.set_of(msk)
        v0 = 0
        for idx in s:
            v0 ^= self.ints[idx]
        return (msk, v0, s)

    def puncture(self, msk, ys):
        sks = []
        for s in range(1, self.servers):
            rows = []
            for i in range(self.servers):
                if i < s:
                    rows.append((msk[i][ys[i]],))
                elif i == s:
                    row = list(msk[i])
                    row[ys[i]] = self._gen_entry(i, ys[i])
                    rows.append(tuple(row))
                else:
                    rows.append(tuple(msk[i]))
            sks.append(tuple(rows))
        return tuple(sks)

    def subsets(self, s: int, sk):
        """Lists_s[y]: sets server s must parity, y in [rlen_s]."""
        lists = []
        for y in range(self.rlen[s]):
            rows = []
            for i in range(self.servers):
                if i == s:
                    rows.append(tuple(v for x, v in enumerate(sk[i])
                                      if x != y))
                else:
                    rows.append(sk[i])
            if any(len(r) == 0 for r in rows):
                lists.append(())
            else:
                lists.append(self.set_of(rows))
        return lists

    # -- accounting -------------------------------------------
    def state_bytes(self) -> int:
        entries = sum(self.rlen)
        per = self.rec_len + math.ceil(entries * self.bits / 8)
        return (len(self.hints) + len(self.backups)) * per

    def download_records(self) -> int:
        return sum(self.rlen[1:])

    def upload_bytes(self) -> int:
        entries = sum(1 if i < s else self.rlen[i]
                      for s in range(1, self.servers)
                      for i in range(self.servers))
        return math.ceil(entries * self.bits / 8)

    def server_xors(self) -> int:
        # sum of list sizes, s=1..: (rlen_s-1)*prod_{i>s} rlen_i
        # per list, rlen_s lists
        total = 0
        for s in range(1, self.servers):
            prod = 1
            for i in range(s + 1, self.servers):
                prod *= self.rlen[i]
            total += self.rlen[s] * (self.rlen[s] - 1) * prod \
                if s > 0 else 0
            # rows <s are singletons: list size as above; but if
            # rlen_s==1 the single list is empty (0 xors)
        return total

    # -- query -------------------------------------------------
    def begin_query(self, target: int) -> PendingQuery:
        if not 0 <= target < self.n:
            raise ValueError("target out of range")
        if not self.backups:
            raise EpochExhausted("no backups left; rebuild epoch")
        containing = self.pos[target]
        if not containing:
            self.misses += 1
            raise HintMiss(f"target {target} in no hint")
        if self.promotion in ("greedy", "greedy_consume"):
            # sacrifice the hint whose other members are best
            # covered elsewhere (coverage = len(pos[idx]))
            hint_id = max(
                sorted(containing),
                key=lambda h: sum(
                    len(self.pos[i]) for i in self.hints[h][2]
                    if i < self.n and i != target))
        else:
            hint_id = self._rng.choice(sorted(containing))
        msk, _, _ = self.hints[hint_id]
        ys, residual = self.get_index(msk, target)
        assert residual == 0
        return PendingQuery(target, hint_id, ys,
                            self.puncture(msk, ys))

    def finish_query(self, pending: PendingQuery,
                     answers: Sequence[Sequence[bytes]]) -> bytes:
        """answers[s-1][y] = parity of Lists_s[y], s=1.."""
        if len(answers) != self.servers - 1 or any(
                len(a) != self.rlen[s + 1]
                for s, a in enumerate(answers)):
            raise ValueError("need rlen_s answers per online server")
        _, v0, old_set = self.hints[pending.hint_id]
        acc = v0
        for s in range(1, self.servers):
            acc ^= int.from_bytes(answers[s - 1][pending.ys[s]],
                                  "little")
        record = acc.to_bytes(self.rec_len, "little")
        for idx in old_set:
            if idx < self.n:
                self.pos[idx].discard(pending.hint_id)
        b, conditioned = self._pick_backup(pending.target)
        self.promotions += 1
        last = len(self.backups) - 1
        new_hint = self.backups[b]
        if b != last:
            moved = self.backups[last]
            self.backups[b] = moved
            for idx in moved[2]:
                if idx < self.n:
                    self.backup_pos[idx].discard(last)
                    self.backup_pos[idx].add(b)
        self.backups.pop()
        for idx in new_hint[2]:
            if idx < self.n:
                self.backup_pos[idx].discard(b)
        if conditioned:
            self.hint_origin[pending.hint_id] = pending.target
        else:
            self.hint_origin.pop(pending.hint_id, None)
        self.hints[pending.hint_id] = new_hint
        for idx in new_hint[2]:
            if idx < self.n:
                self.pos[idx].add(pending.hint_id)
        self.queries += 1
        return record

    def _pick_backup(self, target: int):
        """Return (backup index, conditioned?) per policy.
        Conditioned/greedy pick from backups containing target;
        empty pool = starvation fallback to unconditional."""
        if self.promotion in ("unconditional", "greedy_consume"):
            return len(self.backups) - 1, False
        pool = self.backup_pos[target]
        if not pool:
            self.fallbacks += 1
            return len(self.backups) - 1, False
        if self.promotion == "conditioned":
            return self._rng.choice(sorted(pool)), True
        # greedy: maximize sum of 1/(1+coverage) over set
        return max(
            sorted(pool),
            key=lambda b: sum(
                1.0 / (1 + len(self.pos[i]))
                for i in self.backups[b][2] if i < self.n)), True

    def apply_update(self, index: int, old: bytes, new: bytes) -> int:
        delta = int.from_bytes(old, "little") \
            ^ int.from_bytes(new, "little")
        self.ints[index] ^= delta
        touched = 0
        for h in self.pos[index]:
            msk, v0, s = self.hints[h]
            self.hints[h] = (msk, v0 ^ delta, s)
            touched += 1
        for b in self.backup_pos[index]:
            msk, v0, s = self.backups[b]
            self.backups[b] = (msk, v0 ^ delta, s)
            touched += 1
        return touched


def mpprs_server_answers(client: MpprsHintClient, s: int, sk):
    """Server s (1-based row) parities for punctured key sk."""
    out = []
    for lst in client.subsets(s, sk):
        acc = 0
        for idx in lst:
            acc ^= client.ints[idx]
        out.append(acc.to_bytes(client.rec_len, "little"))
    return out
