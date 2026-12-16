"""Answer-cache + uniform-dummy wrapper for hint PIR clients.

Correction candidate for the Zipf-target failure
(experiments/AEGIS-PIR-MPPRS-ZIPF-2026-12-15.md), pre-registered
in experiments/AEGIS-PIR-MPPRS-ZIPF-CACHE-2026-12-15.md;
transferred to the standing single-sided backup-swap client
(experiments/AEGIS-PIR-DOWN8-ZIPF-CACHE-2026-12-15.md) and
hardened as a first-class wrapper in
experiments/AEGIS-PIR-CACHE-STANDING-INTEGRATION-2026-12-15.md.
Client-side memoization only: PIR protocol, hint generation,
promotion and threshold scope unchanged. Every request slot
issues exactly one PIR query -- real on cache miss, dummy
(uniform over currently covered records, result discarded, not
cached) on cache hit -- so a hit is not observable as query
absence. HintMiss on a real query propagates unchanged.
Slots are sequential: begin while a slot is pending, or
finishing any pending but the outstanding one, fails closed.
DB updates must go through apply_update() (delegates to the
client, invalidates the cached copy) or invalidate()/clear();
either during a pending slot marks it stale -- a dummy finish
then raises CacheStale after burning its query, a real finish
returns its record without caching it.
Flag-off research prototype; nothing adopted, no 95% claim,
no joint-IT claim.
"""
from __future__ import annotations

import random
import secrets
from collections import OrderedDict

from .pir_hint_mpprs import EpochExhausted


class CacheStale(Exception):
    """Cached record invalidated while its dummy slot was
    pending; the slot's query was spent, re-issue next slot."""


class CachedHintClient:
    """Wrap any hint client exposing pos/n/rec_len/begin_query/
    finish_query/state_bytes (mPPRS, backup-swap standing)."""

    def __init__(self, client, *, capacity: int = 2048, rng=None,
                 allow_insecure_rng_for_testing=False):
        if rng is not None and type(rng) is not random.SystemRandom \
                and not allow_insecure_rng_for_testing:
            raise ValueError("rng must be exact SystemRandom")
        if capacity < 1:
            raise ValueError("capacity >= 1")
        self.client = client
        self.capacity = capacity
        self._rng = rng if rng is not None else secrets.SystemRandom()
        self.cache: OrderedDict[int, bytes] = OrderedDict()
        self.hits = 0
        self.real_queries = 0
        self.dummy_queries = 0
        self.dummy_tries = 0
        self.last_kind: str | None = None  # "real" | "dummy"
        self._pending_obj = None
        self._pending_target: int | None = None
        self._pending_cached: bytes | None = None
        self._pending_stale = False

    def state_bytes(self) -> int:
        # cache priced at capacity, not current occupancy
        return self.client.state_bytes() \
            + self.capacity * self.client.rec_len

    def invalidate(self, index: int) -> None:
        self.cache.pop(index, None)
        if self._pending_obj is not None \
                and self._pending_target == index:
            self._pending_stale = True

    def clear(self) -> None:
        self.cache.clear()
        if self._pending_obj is not None:
            self._pending_stale = True

    def apply_update(self, index: int, old: bytes, new: bytes) -> int:
        """Delegate the DB delta to the client and drop any
        cached copy, so a later hit cannot serve pre-update
        bytes. Returns hints touched (client's count)."""
        touched = self.client.apply_update(index, old, new)
        self.invalidate(index)
        return touched

    def _dummy_target(self) -> int:
        pos, n = self.client.pos, self.client.n
        for _ in range(10_000):
            self.dummy_tries += 1
            idx = self._rng.randrange(n)
            if pos[idx]:
                return idx
        raise EpochExhausted("no covered record for dummy query")

    def begin_request(self, target: int):
        """Return PendingQuery for this slot's single PIR query.
        On cache hit the pending query is a dummy; the cached
        record is returned by finish_request."""
        if self._pending_obj is not None:
            raise RuntimeError(
                "previous slot still pending; finish it first")
        if not 0 <= target < self.client.n:
            raise ValueError("target out of range")
        if target in self.cache:
            pending = self.client.begin_query(self._dummy_target())
            self.cache.move_to_end(target)
            self._pending_cached = self.cache[target]
            kind = "dummy"
            self.dummy_queries += 1
            self.hits += 1
        else:
            # HintMiss/EpochExhausted propagate, no pending left
            pending = self.client.begin_query(target)
            self._pending_cached = None
            kind = "real"
            self.real_queries += 1
        self._pending_obj = pending
        self._pending_target = target
        self._pending_stale = False
        self.last_kind = kind
        return pending

    def finish_request(self, pending, answers) -> bytes:
        if pending is not self._pending_obj:
            raise RuntimeError(
                "pending is not the outstanding slot")
        try:
            record = self.client.finish_query(pending, answers)
        except Exception:
            # Slot is spent; never wedge the wrapper or
            # cache/serve on a failed finish.
            self._pending_obj = None
            self._pending_target = None
            self._pending_cached = None
            self._pending_stale = False
            raise
        kind, target = self.last_kind, self._pending_target
        cached, stale = self._pending_cached, self._pending_stale
        self._pending_obj = None
        self._pending_target = None
        self._pending_cached = None
        self._pending_stale = False
        if kind == "dummy":
            if stale:
                raise CacheStale(
                    "cached record invalidated mid-slot; "
                    "re-issue next slot")
            return cached
        if not stale:
            self.cache[target] = record
            self.cache.move_to_end(target)
            while len(self.cache) > self.capacity:
                self.cache.popitem(last=False)
        return record


# Original name; benches/tests import this.
CachedMpprsClient = CachedHintClient
