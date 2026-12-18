# Tombstone GC guard (opt-in experiment)

Status: experiment only. Not wired into sender/RACK/TLP/framing/`pir_rpc`,
no wire format, no storage, no I/O, no clock. Default `off` is the legacy
rule exactly. Enabling requires an authenticated control channel
(fail-closed). Nothing here is a WAN measurement or a claim about
anonymity, ZK, or the 95% goal.

## Problem

When a record is deleted from a replicated dataset, a tombstone is what
stops a lagging replica — one that has not applied the deletion yet —
from re-introducing the live record on its next sync. Purging tombstones
by fixed TTL is a guess about replica lag:

- TTL shorter than some replica's lag ⇒ the tombstone is forgotten while
  that replica still holds the record ⇒ **resurrection**: the deleted
  record comes back as if the deletion never happened.
- TTL long enough to be safe ⇒ tombstones accumulate for the whole TTL
  even when every replica applied the deletion within the hour.
- Keeping tombstones forever is safe but unbounded.

The purge condition should be evidence, not a timer guess: forget a
deletion only once **every known replica has authenticated-acknowledged
applying an epoch at or past the deletion**, plus a grace period.

## Rule (enabled)

`experiments/native-dataplane/tombstone_gc_guard.py`, decision/accounting
only; the caller owns the dataset, sync, and the actual purge.

- Construction: `enabled=True` requires `authenticated_control=True` and
  a non-empty, unique, bounded replica set; anything else raises.
- `register(id, epoch, deleted_at, authenticated=True)` records a
  tombstone. Identical re-registration is idempotent; conflicting fields
  raise. At capacity (`max_tombstones`) new registrations are refused
  and counted — an unpurged tombstone is **never evicted to make room**,
  because eviction is the resurrection being prevented. A tombstone at
  or below the purge watermark is refused as late.
- `ack(replica, epoch, authenticated=True)` advances that replica's
  applied-epoch watermark. Acks never regress (counted, ignored).
  Unknown replicas raise.
- `purge_decision(id, deleted_at, now)`: true iff all replicas acked
  ≥ the tombstone epoch and `grace_s` elapsed since deletion. A replica
  that never acked blocks purge. Unknown id ⇒ denied, never TTL-purged.
- `collect(now)` removes/returns purgeable ids and advances the monotonic
  purge watermark.
- `remove_replica` (authenticated, never the last replica — an empty set
  would make purge vacuously true) is the operator escape hatch for a
  permanently dead replica. `admit_replica(id, snapshot_epoch)` fences
  rejoin: a snapshot older than the purge watermark is refused until the
  replica full-resyncs, because it may hold records whose tombstones are
  already gone. An admitted replica blocks purge of newer tombstones
  until it catches up.
- Every state-changing call must be authenticated. An unauthenticated
  ack is exactly the spoof that purges early; an unauthenticated removal
  is how a lagging replica is hidden from the purge condition. Both are
  counted and ignored — never a fallback to legacy TTL.

## Legacy (default off)

Exact: purge iff `now - deleted_at >= legacy_ttl_s`; register/ack/
membership are no-ops; any replica is admitted with an unchecked
snapshot; inputs unvalidated; no state recorded.

## Seeded paired model (emulation, not WAN)

Seed 20261218, 50 trials/scenario, 4 replicas, ~995 deletions/trial
(Poisson 50/day, 20-day horizon), per-replica in-order sync lag lognormal
(median 1 h, σ=0.8 — invented), legacy TTL 24 h, grace 1 h. Same draws
in every arm; the guard arm is driven through the real guard. A
resurrection = tombstone purged before some replica applied the
deletion. Means per trial:

| scenario | arm | resurrections | peak retained | retained @ horizon | mean purge delay |
|---|---|---:|---:|---:|---:|
| normal lag | legacy TTL | 0.84 | 68.5 | 49.8 | 24 h |
| | guard | 0 | 43.0 | 11.0 | 5.0 h |
| partition 7 d (1 replica, first half) | legacy TTL | 799.6 | 68.5 | 49.8 | 24 h |
| | guard | 0 | 383.6 | 11.0 | 117.2 h |
| dead replica (never acks) | legacy TTL | 995.5 at risk* | 68.5 | 49.8 | 24 h |
| | guard | 0 | 995.5 | 995.5 | — (nothing purged) |
| spoofed acks | guard + spoof | 0 (bit-identical) | 43.0 | 11.0 | 5.0 h |
| | naive trusts spoof | 993.5 | 8.9 | 1.8 | 1 h |

\* Dead-replica legacy count = tombstones purged before the dead replica
applied them; they resurrect if it rejoins with its old snapshot, which
legacy admission does not check. The guard fences that rejoin by
watermark, but only after an operator removes the dead replica.

## Honest limits

1. **A dead-but-not-removed replica blocks all purge.** Retained grows
   without bound (995/995 at horizon above); at capacity, new tombstone
   registrations are refused — loud failure, but deletions then cannot
   be recorded at all until an operator removes the replica. There is
   no automatic dead-replica detection in this slice.
2. **Partition safety is paid in retention.** 0 resurrections under a
   7-day partition costs 5.6× the legacy peak retention and a 117 h mean
   purge delay. If tombstone storage is the scarce resource, the TTL
   guess is cheaper — it just silently resurrects ~80% of deletions
   made during the partition.
3. **Normal-case win depends on the TTL being conservative.** The guard
   beats a 24 h TTL on both axes only because real lag (median 1 h) is
   far below it; a TTL tuned to ~5 h would match the guard's retention
   while resurrecting more. The guard's advantage is that it does not
   need the lag distribution to be known or stationary.
4. **Contiguous-epoch acks head-of-line block.** One stuck epoch blocks
   purge of every later tombstone, even ones all replicas applied. A
   per-tombstone ack bitmap would avoid this at more state/complexity;
   not in this slice.
5. **Membership honesty is assumed.** An operator (or compromised
   control channel) that removes a live lagging replica and re-admits it
   with a forged snapshot epoch defeats the guard by construction. The
   guard makes that an explicit authenticated act, not an accident.
6. Model assumptions are invented: Poisson deletions, lognormal lag,
   instant catch-up after partition, resurrection counted on first
   re-sync. No host, dataset, or WAN path was measured.

## Next step (separate decision)

Re-dedupe against current main and the queued slices, land as new files
with default `off`, CI green. Any wiring — where tombstones live, how
replica ack epochs are authenticated on the wire, membership change
policy, interaction with manifest anti-rollback and Merkle anti-entropy
already in the tree — is a separate decision; hosts/cost remain gated.
