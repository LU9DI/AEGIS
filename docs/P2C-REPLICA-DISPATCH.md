# Power-of-two-choices replica dispatch (opt-in, experiment)

Status: experiment, **default off, no wiring**. Decision logic only in
`experiments/native-dataplane/p2c_replica_dispatch.py`; nothing in
sender/RACK/TLP/framing/`pir_rpc` calls it, and there is no wire format.

## Gap

Nothing in the queue chooses *which* replica receives a request based
on load. Straggler detection reacts after dispatch and completes
first-k; a circuit breaker ejects a dead replica; adaptive concurrency
bounds in-flight count per downstream; guard pinning / route selection
pins a confirmed guard with diversity for the bulk path. Uniform-random
dispatch (the legacy behaviour modelled here) sends the same share to a
replica that is much slower or already queued as to an idle one, so
tail latency is set by the worst replica a request happens to land on.

## Mechanism

Power of two choices (Mitzenmacher, clean-room): sample two distinct
replicas uniformly, dispatch to the lower score, where

```text
score = EWMA(authenticated reported queue length)
      + local_inflight_weight * locally observed in-flight
```

Sampling only two — instead of global least-loaded /
join-shortest-queue — bounds both the feedback needed and the herd:
every dispatcher seeing the same "idle" replica still only sends it
the requests for which it was sampled. Scores within `tie_epsilon`
are broken by coin flip for the same anti-herding reason. This decides
dispatch of one request to one replica (e.g. a discovery/metadata
replica); it does not change the 1-hop bulk path, threshold k-of-N
query fan-out, or guard pinning. PIR remains discovery/metadata only,
bulk stays encrypted on the data plane.

## Fail-closed rules

- `enabled=False` (default) is exact legacy uniform-random choice:
  feedback ignored, no state, no authentication required.
- Enabling requires `authenticated_feedback=True` at construction and
  at least two replicas.
- An unauthenticated load report is counted and ignored: a forged
  "queue = 0" would attract requests, a forged huge queue would
  starve a replica.
- A candidate whose report is missing or older than
  `max_report_age_ms` is ineligible; if neither sampled candidate is
  eligible the verdict is `replica=None` (counted), never a guess.
  If exactly one is fresh it is chosen (`single_fresh`) — note this
  biases toward replicas that keep reporting.
- Authentication binds a report to a replica; it does **not** make
  the replica honest about its own load (see negatives).
- Invalid config/inputs, completion without a matching choice, and
  clock regression raise `ValueError`.

## Evidence (seeded paired emulation, not WAN)

Seed 20261218, 20 trials, identical pre-generated arrival/service
specs per arm; one dispatcher, 4 single-server FIFO replicas, demand
lognormal (median 40 ms, sigma 0.5), reports every 100 ms unless
stated. Medians:

| Scenario | Mean legacy → P2C | p95 legacy → P2C | P2C shares |
|---|---|---|---|
| Heterogeneous (factors 0.7/1.0/1.3/2.0, 40 req/s) | 150.0 → 72.8 ms | 590.5 → 185.2 ms | .319/.271/.235/.178 |
| Homogeneous light (30 req/s) | 59.0 → 53.9 ms | 135.4 → 116.1 ms | ~.25 each |
| Lying slowest (reports queue 0) | 150.0 → 109.4 ms | 590.5 → 366.0 ms | .291/.243/.212/.257 |
| Stale reports (2 s interval) | 150.0 → 77.0 ms | 590.5 → 203.0 ms | .317/.277/.222/.171 |
| All overloaded (130 req/s) | 4860.8 → 4845.9 ms | 9450.4 → 9131.6 ms | ~.25 each |

## Honest negatives

1. **A lying replica attracts traffic.** The slowest replica
   reporting queue 0 (authenticated, dishonest) raises its share
   from 0.178 (honest) to 0.257 — above the legacy 0.25 — and eats
   about half the mean-latency gain (109.4 vs 72.8 ms). For PIR
   discovery this is also an observation-concentration risk: load
   feedback is a lever a replica can pull to see more queries.
   Sampling two bounds the attraction (it only wins when sampled,
   and local in-flight penalises it), but does not eliminate it.
   Cross-checking reported load against locally observed latency,
   or capping per-replica share, is a separate design.
2. **Load-aware dispatch concentrates observation even when honest.**
   The fastest replica's share rises to 0.319 from 0.25. Any
   privacy analysis must price in that dispatch is no longer
   uniform; this experiment makes no anonymity claim.
3. **Dispatch cannot create capacity.** All-overloaded: mean
   4845.9 vs 4860.8 ms legacy — no meaningful help. Admission /
   concurrency / deadline shedding (earlier slices) are the tools
   there, and their interaction with P2C is not modelled.
4. **Stale feedback degrades toward (but not below) legacy here:**
   77.0 vs 72.8 ms fresh. With many independent dispatchers the
   herd on a stale "idle" report is worse than this
   single-dispatcher model shows; that case is not modelled.
5. **Fail-closed has an availability price:** if feedback stops,
   dispatch returns `None` instead of guessing. A deployment needs
   a deliberate fallback policy (and must not silently fall back to
   trusting unauthenticated reports).
6. Parameters are invented (factors, 40 req/s, 100 ms reports,
   EWMA alpha 0.3, in-flight weight 0.25, tie epsilon 0.5);
   feedback-channel cost/leakage (load reports reveal replica
   activity timing) is not modelled.

## Non-claims

Seeded discrete-event emulation with one dispatcher only. No WAN,
95%, ZK, or anonymity claim, and no privacy percentage. Promotion
requires a designed authenticated feedback channel, a lying-replica
mitigation, a many-dispatcher herd study, and two-host measurement
(hosts/cost remain Lucas's gate).
