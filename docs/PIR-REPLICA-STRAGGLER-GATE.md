# PIR replica straggler detection + first-k completion (opt-in model)

Status: experiment, default OFF, no wiring into `pir_rpc`. Seeded simulation
only — not WAN evidence, no anonymity/ZK/95% claim. Hosts/cost and any ZK
backend remain operator gates.

## Gap

The PIR RPC client queries replicas with `asyncio.gather` under one fixed
timeout (5 s default) and has no notion of a slow replica: in a 2-of-2 XOR
query the slowest replica sets completion time and can force aborts. With a
k-of-N threshold client, completion can stop at the first k answers — but
selecting by speed has an adversarial cost this experiment measures instead
of hiding.

## Mechanism (`experiments/native-dataplane/pir_replica_straggler.py`)

- EWMA latency tracker per replica; a replica is flagged slow when its EWMA
  exceeds `slow_factor` (default 3x) the **lower-quartile** peer EWMA after
  `min_samples` observations, with cooldown hysteresis before unflagging.
  Lower quartile, not median (a slow majority would make the reference slow
  and flag nobody) and not minimum (one fast Byzantine replica would flag
  every honest replica — reference poisoning; covered by test).
- Fail-closed candidate floor: exclusion never drops below `k + margin`
  candidates; the least-slow flagged replicas are kept instead. The used
  set is never silently shrunk below the configured floor.
- Disabled policy = exactly today's wait-all behaviour.

## Paired model (seed 20261218, 4000 trials, labelled simulation)

N=7, k=3, honest median 0.30 s lognormal (sigma 0.5), one honest-but-slow
replica at 3.0 s median, one fast Byzantine at 0.06 s median, deadline 5 s.

| Policy | p50 | p95 | Abort | Byzantine share of used slots | Avg queried |
|---|---|---|---|---|---|
| wait-all (today) | 2.694 s | 4.612 s | 16.1% | 0.143 (= uniform 1/7) | 7.0 |
| first-k | 0.235 s | 0.368 s | 0% | **0.333** | 7.0 |
| first-k + exclude slow | 0.236 s | 0.368 s | 0% | **0.333** | 6.0 |

## Honest negatives

- **Selection bias is the price**: first-k more than doubles the fast
  Byzantine replica's share of used answer slots (0.143 -> 0.333). Any
  promotion must budget Byzantine tolerance against the *selected* set,
  not the nominal replica set, or add randomised selection among fast
  responders. Speed-based completion is not a free latency win.
- **Exclusion adds no latency benefit over first-k** (p95 identical); it
  only saves queries sent to the slow replica (7.0 -> 6.0 avg) at the cost
  of concentrating load and shrinking the queried set. Justify it as load
  shedding, not latency.
- Reference robustness assumes roughly a quarter of peers are honest-speed;
  beyond that only the candidate floor protects the set size.
- Latencies are simulated lognormal draws, not measured replicas; real
  distributions, correlated slowness and adaptive adversaries (fast until
  trusted, then slow/wrong) are unmodelled.

## Promotion criteria

1. Threshold k-of-N client wired (separate slice) with Byzantine budget
   computed on the selected set, or randomised-among-fast selection.
2. Operator decision on `k`, `margin`, `slow_factor` with a real latency
   distribution from deployed replicas (host/cost gate).
3. Adaptive-adversary probe (fast-then-slow / fast-then-wrong) before any
   default-on consideration. Default stays OFF until then.
