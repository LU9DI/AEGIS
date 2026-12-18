"""Opt-in jittered-TTL + negative-caching guard for replica-directory lookups.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc or any resolver, no wire format, no I/O, no cryptography: the caller
performs the directory query itself and asks this module only whether a
previous *authenticated* answer may be reused, and for how long.

Problem: replica discovery answers are cached with a fixed TTL. After a
restart or a manifest publish, many entries are stored in the same instant,
so they also expire in the same instant -- a synchronized-expiry thundering
herd against the directory (and, downstream, the PIR replicas it lists).
Separately, lookups for replicas that do not exist are usually not cached at
all, so a client (buggy or hostile) asking for the same nonexistent replica
in a loop turns every lookup into a directory query: lookup amplification
with no back-pressure. Neighbours bound other things: prefetch admission
(night62) decides fetching *before* demand, idempotency (night56) dedupes
*in-flight* work, TinyLFU/cache admission decides what to keep *after* a
fetch, manifest anti-rollback and timestamp freshness (night65) bound the
freshness of content. None schedules cache expiry or caches authenticated
negative answers. Grep of the night1-68 manifests for
``thundering|negative cach|jitter.*ttl|ttl.*jitter|directory cache`` = 0
slices (the single ``cache.*expir`` hit is night62's prefetch dedupe TTL).

Decision, when enabled (fail-closed):
- Construction requires ``authenticated_directory=True``. Caching an
  unauthenticated negative answer would let anyone hide a real replica
  (cache poisoning as denial of service); caching an unauthenticated
  positive answer would pin a stale/forged endpoint. Enabling the cache is
  therefore an authenticated-control decision, and every stored answer must
  additionally carry ``authenticated=True`` or it is refused, never stored.
- Positive answers live ``base_ttl_s`` shortened by a per-entry jitter:
  ``ttl * (1 - jitter_fraction * u)`` with ``u`` in [0, 1) derived from
  SHA-256(key, store counter). Jitter only ever *shortens* life, so an entry
  is never served past the authoritative TTL; synchronized stores expire
  spread over the jitter window instead of in one tick. Re-storing the same
  key re-jitters (the counter changes), so expiry does not re-synchronize.
- Negative (authenticated "no such replica") answers are cached too, but
  with a hard-capped short TTL (``negative_ttl_s <= 60`` and ``< base_ttl``),
  also jitter-shortened. The cap bounds how long a newly created replica
  can stay hidden behind a cached negative answer.
- Capacity is a hard bound (``max_entries``): expired entries are purged
  first, then a store of a *new* key at capacity is refused and counted --
  no silent eviction policy is invented here. Replacement of an existing
  key is always allowed.
- Malformed types, invalid config, and clock regression raise ValueError
  when enabled; unauthenticated answers and capacity overflow return deny
  decisions instead of raising.

Default ``enabled=False`` is exact legacy: nothing is cached, every lookup
is a miss that goes to the directory exactly as today, every input is
ignored, and no counters are kept.

Known costs, modelled below: jitter shortening means entries refresh
earlier than the authoritative TTL, so total positive refresh queries rise
versus a fixed-TTL cache (the herd is traded for volume); negative caching
delays discovery of a replica created inside the negative TTL window; and
an authenticated directory answering for many distinct nonexistent keys
can fill the bounded cache, after which legitimate new stores are refused
until entries expire. Authentication gates poisoning, it does not make the
directory benign. Eviction policy, stale-if-error serving, and directory
rate limiting remain separate slices.
"""

from __future__ import annotations

import bisect
import hashlib
import random
from collections import Counter
from dataclasses import dataclass, field

__all__ = ["DirectoryCacheGuard", "StoreDecision", "run_paired_model"]


@dataclass(frozen=True)
class StoreDecision:
    stored: bool
    reason: str  # "stored" or a deny_* reason
    expires_at: float | None = None


def _is_number(x: object) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


@dataclass
class DirectoryCacheGuard:
    enabled: bool = False
    authenticated_directory: bool = False
    base_ttl_s: float = 300.0
    jitter_fraction: float = 0.25
    negative_ttl_s: float = 30.0
    max_entries: int = 4096

    _entries: dict = field(default_factory=dict, repr=False)  # key -> (present, expires_at)
    _store_counter: int = field(default=0, repr=False)
    _last_now: float | None = field(default=None, repr=False)
    counters: Counter = field(default_factory=Counter, repr=False)

    def __post_init__(self) -> None:
        if not self.enabled:
            return  # legacy: config ignored entirely
        if self.authenticated_directory is not True:
            raise ValueError("enabling requires authenticated_directory=True")
        if not _is_number(self.base_ttl_s) or not 10.0 <= self.base_ttl_s <= 86_400.0:
            raise ValueError("base_ttl_s out of range [10, 86400]")
        if not _is_number(self.jitter_fraction) or not 0.0 < self.jitter_fraction <= 0.5:
            raise ValueError("jitter_fraction out of range (0, 0.5]")
        if not _is_number(self.negative_ttl_s) or not 1.0 <= self.negative_ttl_s <= 60.0:
            raise ValueError("negative_ttl_s out of range [1, 60]")
        if self.negative_ttl_s >= self.base_ttl_s:
            raise ValueError("negative_ttl_s must be < base_ttl_s")
        if not isinstance(self.max_entries, int) or isinstance(self.max_entries, bool) \
                or not 16 <= self.max_entries <= 1_000_000:
            raise ValueError("max_entries out of range [16, 1000000]")

    def _check_clock(self, now: object) -> float:
        if not _is_number(now):
            raise ValueError("now must be a number")
        now = float(now)
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now
        return now

    def _jittered_ttl(self, key: str, ttl: float) -> float:
        digest = hashlib.sha256(f"{key}\0{self._store_counter}".encode()).digest()
        u = int.from_bytes(digest[:8], "big") / 2**64
        return ttl * (1.0 - self.jitter_fraction * u)

    def store(self, key, present, authenticated, now) -> StoreDecision:
        if not self.enabled:
            return StoreDecision(False, "legacy_no_cache")
        if not isinstance(key, str) or not key:
            raise ValueError("key must be a non-empty str")
        if not isinstance(present, bool) or not isinstance(authenticated, bool):
            raise ValueError("present/authenticated must be bool")
        now = self._check_clock(now)
        if not authenticated:
            self.counters["deny_unauthenticated"] += 1
            return StoreDecision(False, "deny_unauthenticated")
        if key not in self._entries and len(self._entries) >= self.max_entries:
            # Purge expired before enforcing capacity.
            expired = [k for k, (_, exp) in self._entries.items() if exp <= now]
            for k in expired:
                del self._entries[k]
        if key not in self._entries and len(self._entries) >= self.max_entries:
            self.counters["deny_capacity"] += 1
            return StoreDecision(False, "deny_capacity")
        ttl = self.base_ttl_s if present else self.negative_ttl_s
        expires_at = now + self._jittered_ttl(key, ttl)
        self._store_counter += 1
        self._entries[key] = (present, expires_at)
        self.counters["stored_positive" if present else "stored_negative"] += 1
        return StoreDecision(True, "stored", expires_at)

    def lookup(self, key, now) -> str:
        if not self.enabled:
            return "miss_legacy"
        if not isinstance(key, str) or not key:
            raise ValueError("key must be a non-empty str")
        now = self._check_clock(now)
        entry = self._entries.get(key)
        if entry is None:
            self.counters["miss_absent"] += 1
            return "miss_absent"
        present, expires_at = entry
        if expires_at <= now:
            del self._entries[key]
            self.counters["miss_expired"] += 1
            return "miss_expired"
        self.counters["hit_positive" if present else "hit_negative"] += 1
        return "hit_positive" if present else "hit_negative"


def _peak_window(query_ticks: list[int], window: int) -> int:
    """Max queries in any [t, t+window) interval (ticks are 1 s)."""
    counts = Counter(query_ticks)
    if not counts:
        return 0
    peak = running = 0
    for start in range(min(counts), max(counts) + 1):
        running += counts.get(start + window - 1, 0) - counts.get(start - 1, 0) \
            if start > min(counts) else sum(
                counts.get(start + i, 0) for i in range(window))
        peak = max(peak, running)
    return peak


def run_paired_model(seed: int = 20261218) -> dict:
    """Seeded paired emulation of the lookup policy. NOT WAN, NOT a measurement.

    Same pre-generated lookup stream for every arm. 500 positive replica keys
    (Zipf s=1 popularity) are warmed into both cache arms at t=0 (restart /
    manifest publish: synchronized store). 100 nonexistent keys draw 15% of
    lookups; 20 of them are created at t=1800. Arms: legacy (no cache, every
    lookup queries the directory), naive (fixed 300 s TTL, no negative
    caching -- declared hypothetical baseline, not legacy), guard (this
    module: jitter 0.25, negative TTL 30 s). Directory answers are
    authenticated in the main stream; poisoning and capacity-fill are
    separate deterministic sub-scenarios.
    """
    rng = random.Random(seed)
    duration, per_tick = 3600, 40
    n_pos, n_neg, created_at, n_created = 500, 100, 1800, 20
    cum, total = [], 0.0
    for i in range(n_pos):
        total += 1.0 / (i + 1)
        cum.append(total)
    events = []  # (tick, key, is_negative_key)
    for tick in range(duration):
        for _ in range(per_tick):
            if rng.random() < 0.15:
                events.append((tick, f"neg-{rng.randrange(n_neg)}", True))
            else:
                key = bisect.bisect_left(cum, rng.random() * total)
                events.append((tick, f"pos-{key}", False))

    def present_at(key: str, tick: int) -> bool:
        if key.startswith("pos-"):
            return True
        return tick >= created_at and int(key[4:]) < n_created

    def run_arm(arm: str) -> dict:
        guard = DirectoryCacheGuard(
            enabled=True, authenticated_directory=True,
            base_ttl_s=300.0, jitter_fraction=0.25, negative_ttl_s=30.0,
        ) if arm == "guard" else None
        naive: dict[str, float] = {}  # key -> expires_at, positive only
        if arm == "guard":
            for i in range(n_pos):
                guard.store(f"pos-{i}", True, True, 0.0)
        elif arm == "naive":
            naive = {f"pos-{i}": 300.0 for i in range(n_pos)}
        queries_pos, queries_neg, query_ticks = 0, 0, []
        stale_negative = 0
        first_seen_created: dict[str, int] = {}
        for tick, key, is_neg in events:
            if arm == "legacy":
                hit = False
            elif arm == "naive":
                hit = naive.get(key, -1.0) > tick
            else:
                result = guard.lookup(key, float(tick))
                hit = result.startswith("hit")
                if result == "hit_negative" and present_at(key, tick):
                    stale_negative += 1
            if hit:
                continue
            # Miss -> directory query, then cache the authenticated answer.
            query_ticks.append(tick)
            if is_neg:
                queries_neg += 1
            else:
                queries_pos += 1
            present = present_at(key, tick)
            if present and key.startswith("neg-"):
                first_seen_created.setdefault(key, tick)
            if arm == "naive" and present:
                naive[key] = tick + 300.0
            elif arm == "guard":
                guard.store(key, present, True, float(tick))
        delays = [first_seen_created[f"neg-{i}"] - created_at
                  for i in range(n_created) if f"neg-{i}" in first_seen_created]
        return {
            "lookups": len(events),
            "directory_queries": queries_pos + queries_neg,
            "queries_positive_keys": queries_pos,
            "queries_negative_keys": queries_neg,
            "peak_queries_1s": _peak_window(query_ticks, 1),
            "peak_queries_10s": _peak_window(query_ticks, 10),
            "stale_negative_lookups_after_creation": stale_negative,
            "created_keys_discovered": len(delays),
            "max_discovery_delay_s": max(delays) if delays else None,
        }

    arms = {arm: run_arm(arm) for arm in ("legacy", "naive", "guard")}

    # Sub-scenario A: unauthenticated poisoning attempts against the guard.
    guard = DirectoryCacheGuard(enabled=True, authenticated_directory=True)
    poison_stored = sum(
        guard.store(f"pos-{i}", False, False, 0.0).stored for i in range(500)
    )

    # Sub-scenario B: authenticated negative fill vs bounded capacity.
    guard = DirectoryCacheGuard(enabled=True, authenticated_directory=True,
                                max_entries=4096)
    fill_stored = sum(
        guard.store(f"ghost-{i}", False, True, 0.0).stored for i in range(5000)
    )
    legit_refused = sum(
        not guard.store(f"real-{i}", True, True, 1.0).stored for i in range(100)
    )

    return {
        "seed": seed,
        "model": "seeded paired policy emulation, not WAN, not a measurement",
        "duration_s": duration, "lookups_per_s": per_tick,
        "positive_keys": n_pos, "negative_keys": n_neg,
        "created_at_s": created_at, "created_keys": n_created,
        "arms": arms,
        "poisoning": {"unauthenticated_negative_attempts": 500,
                      "stored": poison_stored},
        "capacity_fill": {"distinct_ghost_keys": 5000, "stored": fill_stored,
                          "legit_stores_attempted_after_fill": 100,
                          "legit_stores_refused": legit_refused},
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
