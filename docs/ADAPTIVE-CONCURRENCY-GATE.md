# Adaptive concurrency limit gate (opt-in, experiment)

Status: experiment, **default off, no wiring**. Decision logic only in
`experiments/native-dataplane/adaptive_concurrency.py`; nothing in
sender/RACK/TLP/framing/`pir_rpc` calls it, and there is no wire format.

## Gap

The relay/RPC path has per-packet congestion control and, in the queued
experiment slices, a per-replica circuit breaker (ejects a dead replica
between requests) and a retry budget (caps retry amplification). Nothing
limits how many requests are concurrently in flight to one downstream.
Against a downstream that is merely slow, unbounded concurrency turns
client queueing into server queueing: every request is admitted, waits
behind hundreds of others, times out, and the server still spends its
service on requests nobody is waiting for. The main-branch fairness
report already notes "do not immediately raise concurrency limits" —
there is no mechanism behind that note.

## Mechanism (clean-room, gradient-style)

Per downstream, a float `limit` (initial 20, floor 1, cap 1000) bounds
in-flight requests; excess requests wait in the caller's local queue,
where they can be shed by a local queue budget without consuming server
service. On each authenticated completion:

```
gradient = clamp(1 + 0.2 * (1 - rtt_ema / rtt_min), 0.5, 1.0)
target   = limit * gradient + max(1, 0.05 * limit)   # queue allowance
limit   += (target - limit) / limit                   # ~1 step per RTT
```

`rtt_min` tracks the fastest observed completion (fast down, slow up,
so a permanent base-RTT shift does not pin the gradient at its floor
forever). A drop/timeout multiplies the limit by 0.9. This is
re-derived in the spirit of gradient concurrency algorithms (cf.
Netflix concurrency-limits); it is not a port.

## Fail-closed rules

- `enabled=False` (default) is exact legacy: unbounded admission, no
  state, no authentication required.
- Enabling requires `authenticated_feedback=True` at construction; a
  forged fast RTT would inflate the limit and re-open the flood, a
  forged slow RTT would strangle a healthy downstream.
- An unauthenticated completion frees its in-flight slot (the request
  did finish; leaking it would deadlock the limiter) but never moves
  the limit or `rtt_min`, and is counted.
- Invalid config/inputs and clock regression raise `ValueError`; a
  release without a matching acquire is refused.

## Evidence (seeded paired model, labelled emulation — not WAN)

Seed 20261218, 20 trials, identical pre-generated arrival/service specs
per arm; one downstream, 4 workers, mean service 40 ms, 80 req/s,
1 s send deadline, 250 ms local queue budget. Medians:

| Scenario | Success legacy → adaptive | Wasted service | Mean latency of successes |
|---|---|---|---|
| Healthy | 1.000 → 1.000 | 0 → 0 s | 57 → 57 ms (identical) |
| Service ×4 for 10 s | 0.267 → **0.663** | 141.5 → **0.0 s** | 93 → 177 ms (worse: survivorship) |
| High-variance service (lognormal σ=1.5) | 0.998 → **0.944** | 4.2 → 3.6 s | 94 → 87 ms |
| Degrade, 10 uncoordinated clients | 0.267 → 0.502 | 141.5 → 42.5 s | 93 → 108 ms |

## Honest negatives

1. **High-variance service loses success** (0.944 vs 0.998): `rtt_min`
   sits far below the typical RTT, the gradient stays near its floor,
   and the limiter sheds requests the legacy arm completes. Gradient
   laws assume RTT inflation means queueing; with heavy-tailed service
   it mostly means variance.
2. **No coordination across clients**: 10 independent limiters keep
   only part of the benefit (0.502 vs 0.663 single-client); aggregate
   in-flight is the sum of limits. A shared/downstream-advertised limit
   is a different design.
3. **Latency of successes gets worse while success improves**
   (177 vs 93 ms in degrade): legacy successes are the early/lucky
   ones; adaptive successes include requests that waited locally.
   Success rate and wasted service are the honest metrics here.
4. **Invented parameters**: initial limit 20, gradient slope 0.2,
   queue allowance 5%, drop backoff 0.9, queue budget 250 ms, deadline
   1 s, 4 workers — none measured from a real downstream. Interaction
   with the circuit breaker, retry budget, hedge/straggler and
   threshold k-of-N slices is not modelled (a shed request that the
   caller retries spends retry budget; that accounting is undecided).

## Non-claims

Seeded discrete-event emulation of one downstream. No WAN, 95%,
zero-knowledge or anonymity claim, and no privacy percentage. Promotion
needs per-downstream RTT/service-variance measurements to calibrate the
gradient, a decision on retry/hedge accounting, and two-host
measurement (Lucas's hosts/cost gate).
