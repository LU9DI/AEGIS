# Directory cache guard — jittered TTL + negative caching (opt-in, experiment)

Status: standalone policy experiment. No wiring into sender/RACK/TLP/framing/
`pir_rpc` or any resolver, no wire format, no I/O, no cryptography. Default
`enabled=False` is exact legacy: nothing is cached, every replica-directory
lookup goes to the directory as today, inputs are ignored, no counters.

## Problem

Replica-discovery answers cached with a fixed TTL expire in the same instant
they were stored together (restart, manifest publish): a synchronized-expiry
thundering herd against the directory and, downstream, the PIR replicas it
lists. Lookups for nonexistent replicas are typically not cached at all, so a
buggy or hostile client repeating the same nonexistent lookup turns every
lookup into a directory query — lookup amplification with no back-pressure.

Neighbours bound other things: prefetch admission decides fetching *before*
demand, idempotency dedupes *in-flight* work, cache admission (TinyLFU)
decides what to keep *after* a fetch, manifest anti-rollback / timestamp
freshness bound content freshness. None schedules cache expiry or caches
authenticated negative answers.

## Policy (enabled, fail-closed)

- Construction requires `authenticated_directory=True`; every stored answer
  must carry `authenticated=True` or it is refused, never stored. An
  unauthenticated negative answer would let anyone hide a real replica
  (poisoning as DoS); an unauthenticated positive would pin a forged/stale
  endpoint.
- Positive TTL `base_ttl_s` (default 300) is shortened per entry by
  `ttl * (1 - jitter_fraction * u)`, `jitter_fraction` in (0, 0.5],
  `u` from SHA-256(key, store counter). Jitter only shortens: an entry is
  never served past the authoritative TTL. Re-storing re-jitters, so expiry
  does not re-synchronize.
- Negative (authenticated "no such replica") answers are cached with
  `negative_ttl_s` hard-capped at 60 s and `< base_ttl_s`, also
  jitter-shortened — bounding how long a newly created replica can stay
  hidden behind a cached negative.
- Capacity `max_entries` is a hard bound: expired entries purge first, then
  a new key at capacity is refused and counted. No eviction policy is
  invented here; replacement of an existing key is always allowed.
- Malformed types, invalid config, clock regression → `ValueError` when
  enabled. Unauthenticated answers / capacity overflow → deny decisions.

## Seeded paired model (policy emulation, NOT WAN, NOT a measurement)

Seed 20261218, same pre-generated stream in every arm: 144,000 lookups over
3,600 s (40/s), 500 positive keys (Zipf s=1) warmed synchronously at t=0 in
both cache arms, 100 nonexistent keys drawing 15% of lookups, 20 of them
created at t=1800. Arms: legacy (no cache), naive (fixed 300 s TTL, no
negative caching — declared hypothetical baseline, not legacy), guard
(jitter 0.25, negative TTL 30 s).

| arm | directory queries | peak 1 s | peak 10 s | positive-key queries | negative-key queries |
|---|---:|---:|---:|---:|---:|
| legacy | 144,000 | 40 | 400 | 122,556 | 21,444 |
| naive | 24,412 | 27 | 198 | 4,940 | 19,472 |
| guard | 13,297 | 14 | 84 | 5,589 | 7,708 |

Guard vs naive: peak 10 s −57.6%, peak 1 s −48.1%, negative-key queries
−60.4%, total queries −45.5%. Sub-scenarios: 500 unauthenticated negative
poisoning attempts stored 0; 5,000 distinct authenticated ghost keys filled
the 4,096-entry cap (4,096 stored) and the next 100 legitimate stores were
all refused until expiry.

## Negatives / limits (quantified, not hidden)

1. Jitter is not free: positive refresh queries rise +13.1% vs naive
   (5,589 vs 4,940) because entries refresh before the authoritative TTL.
   The herd peak is traded for volume; jitter fraction is the knob.
2. Negative caching delays discovery: 16 lookups after t=1800 were answered
   `hit_negative` for already-created replicas; max observed discovery
   delay 98 s vs 52 s in legacy/naive (the baseline itself waits for the
   next sparse lookup of that key; the guard adds at most the negative TTL
   on top of that wait). All 20 created keys were eventually discovered.
3. Bounded capacity is fillable: an authenticated directory answering for
   many distinct nonexistent keys fills the cache and legitimate new stores
   are refused (100/100 in the sub-scenario) until entries expire.
   Authentication gates poisoning; it does not make the directory benign.
4. Premises (Zipf popularity, 15% negative share, synchronized warm-up,
   40 lookups/s) are invented and declared; numbers are policy evidence,
   not measurement. No claim of WAN, 95% speed, ZK, anonymity, or privacy.

## Promotion gates

Real directory lookup distributions and TTLs from the discovery path, a
chosen eviction policy if capacity fill matters in practice, stale-if-error
semantics decided explicitly (not assumed here), and measurement on real
hosts — hosts/cost and ZK backend remain Lucas's gates. PIR stays
control/discovery and bulk one-hop, unchanged.
