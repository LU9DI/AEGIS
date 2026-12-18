# Work-stealing scheduler (opt-in, experiment)

Status: experiment, default **off** = exact legacy (static partition, an
idle worker stays idle, inputs ignored, no counters). No wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O. PIR stays
control/discovery only; this rebalances parallel workers on the one-hop
bulk path (e.g. chunk fetch/verify).

## Problem
Static partitioning is only as balanced as the cost estimates at assignment
time. Chunk costs vary (size, cache state, replica speed), so one worker
can hold most remaining work while peers idle — the tail decides the
makespan. Neighbours do not cover this: DRR (night34) / urgency (night44)
order dispatch from a shared queue, P2C (night51) chooses at dispatch time,
adaptive concurrency (night49) / bulkhead (night71) bound concurrency,
hedged requests (night60) duplicate a slow request, straggler first-k
(night10) completes PIR queries. None rebalances work already assigned to
a per-worker queue after costs turn out skewed.

## Policy (enabled, fail-closed)
- Construction requires `authenticated_control=True`; every `decide()` call
  requires `authenticated=True` plus the queue snapshot (remaining
  not-yet-started task costs per worker). Unauthenticated calls are refused
  and counted, stealing nothing — forged feedback must not manufacture
  steals (thrash / queue stripping).
- Only an idle thief steals, only a tail suffix of a victim queue, never
  the victim's last queued task, count chosen to balance stolen vs
  remaining cost. Gain gate: `victim_total - max(remaining, stolen +
  overhead) >= min_gain_factor * steal_overhead_s` (defaults 5 ms, 2x).
  Per-thief cooldown (default 20 ms) bounds steal frequency. Deterministic
  tie-breaks. Malformed snapshot/config/time raises `ValueError`.

## Evidence (seeded paired model, labelled emulation, not WAN)
Seed 20261218, identical pre-generated tasks in both arms, 8 workers,
static contiguous partition, FIFO non-preemptive, steal pays 5 ms overhead
unless stated. See `paired-results.json`.

| scenario | legacy | stealing | ratio |
|---|---:|---:|---:|
| skewed lognormal, random order (400 tasks) | 1.339 s | **1.148 s**, 6 steals | 0.857 |
| skewed sorted descending (adversarial partition) | 4.750 s | 1.189 s, 8 steals | 0.250 |
| skewed sorted, stale snapshot | 4.750 s | 2.480 s, 7 steals | 0.522 |
| tiny tasks, overhead underestimated 50x | 0.102 s | 0.125 s, 6 steals | 1.225 |
| uniform costs (400 tasks) | 0.504 s | 0.504 s, 0 steals | 1.000 |
| single huge tail task (2 s, unsplittable) | 2.000 s | 2.000 s, 0 steals | 1.000 |
| quiet balanced (16 tasks) | 0.020 s | 0.020 s, 0 steals | 1.000 |

## Negatives / limits
1. **Estimate quality is the mechanism**: overhead underestimated 50x
   (told 0.1 ms, true 5 ms) on tiny tasks makes stealing **22% slower**
   than legacy. Promotion requires measured, authenticated overhead/cost
   feedback — not constants here.
2. **Stale snapshots halve the win**: deciding from the initial queues
   degrades the sorted case 0.250 -> 0.522 (wrong counts, repeated
   attempts). Snapshot freshness must be bounded by the caller.
3. **Cannot split or preempt**: one huge queued/running task is an exact
   no-op (ratio 1.000); that tail needs chunk splitting or hedging, not
   stealing. No win on uniform/quiet workloads either — gain gate keeps
   it neutral there, it does not create throughput.
4. **The 0.250 is an adversarial bound**, not the expectation: sorted
   descending costs with contiguous partition is the worst static
   assignment; random-order skew (the plausible case) is 0.857.
5. Locality loss of stolen tasks (cache/replica affinity), arrival
   dynamics, and interaction with adaptive concurrency/bulkhead/hedged
   are not modelled; task-cost distributions are invented and declared.

## Non-claims
Seeded emulation of a decision policy only. No WAN, 95%, ZK, anonymity or
privacy claim. Hosts/cost for real WAN measurement and any ZK backend
remain Lucas's gates. One hop remains mandatory where policy requires IP
anonymity.
