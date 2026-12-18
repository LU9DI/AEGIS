# Replica circuit breaker (outlier ejection) — gate note

Status: experiment, opt-in, default off, no wiring. This note records what
the slice in `experiments/native-dataplane/replica_circuit_breaker.py`
does, what the seeded model does and does not show, and what promotion
would require. It is not a WAN, anonymity, ZK or 95%-of-surface claim;
the 95% goal (speed vs surface on real paired WAN) remains unproven and
unclaimed, and hosts/cost for WAN measurement plus any ZK backend remain
owner gates.

## Problem

Straggler hedging (first-k) bounds the cost of *one* slow replica inside
a single request. It does nothing across requests: once a PIR replica or
downstream relay is down, every following request still pays the full RPC
timeout (`RPC_READ_TIMEOUT_SECONDS = 5.0` in `pir_rpc.py`) against the
dead replica before falling back, and hedge/retry load keeps landing on
the replica least able to absorb it. That is the classic cascading-failure
shape: a dead downstream taxes every caller at timeout latency and
receives maximum load while dead.

## Mechanism (decision logic only, no wire format, no wiring)

Per-replica breaker, clean-room, in the spirit of Envoy outlier ejection:

- `enabled=False` (default) is legacy exactly: all attempts admitted,
  outcomes ignored, no authentication demanded.
- Enabling requires `authenticated_feedback=True` at construction and
  `authenticated=True` on every recorded outcome; unauthenticated
  feedback is refused, counted, and leaves state intact (fail-closed —
  otherwise one spoofed failure report could eject a healthy replica).
- Opens on failure evidence only: `failure_threshold` consecutive
  failures, or failure ratio >= `failure_rate` over the last
  `window_size` outcomes once `min_samples` exist (ratio evaluated on
  failure; a success never ejects and resets the consecutive counter).
- While open, attempts are denied for `cooldown_s`; then half-open admits
  at most `probe_budget` concurrent probes. Probe success closes and
  resets the cooldown; probe failure reopens with cooldown multiplied by
  `cooldown_multiplier`, capped at `max_cooldown_s`. A probe that never
  reports loses its slot after `probe_lease_s`.
- Outcomes from attempts admitted before ejection are stale: counted, but
  they neither close an open breaker nor extend its cooldown.
- `ReplicaBreakerPool` panic guard: at most `max_open_fraction` of the
  pool (floor of one) open at once; further openings are suppressed,
  counted, and must re-earn the threshold. When everything is failing,
  still trying one replica beats fast-failing everything.
- Caller-supplied monotonic time; regressions refused. Invalid config,
  duplicate/unknown replica: refused.

Deliberately out of scope: latency-based ejection (slow-but-succeeding
replicas never open — see negative 3), active health-check traffic
(probes are real attempts, so a probe is indistinguishable from load but
also only happens when a caller arrives), and any interaction with
sender/RACK/TLP/`pir_rpc` wiring. The 1-hop requirement and PIR as
discovery/metadata only, with bulk ciphertext on the data plane, are
unchanged.

## Seeded paired model (emulation, not WAN)

Identical pre-generated request specs (arrivals, service times, failure
rolls) replayed through legacy / breaker / oracle arms in discrete-event
time; breaker decisions only see completed outcomes, so in-flight
requests to a dying replica are not retroactively saved. Seed 20261218,
40 trials, medians; primary A 20 ms, fallback B 80 ms, model timeout
1 s (the code default is 5 s — the model is conservative), 20 req/s
unless stated.

- Sustained outage (A down 10 s of 20 s): mean latency **136.1 ms vs
  549.8 legacy** (oracle 49.8); attempts to dead A **26 vs 200**. But p95
  barely moves (1071.2 vs 1092.7 ms): the detection lag alone puts more
  than 5% of requests into the timeout, so the tail is not fixed.
- Partial failure (A fails 50% indefinitely): **182.4 vs 544.1 ms** via
  the window-ratio path; success stays 1.0 through fallback.
- All down: **967.2 vs 1798.5 ms** at identical success (0.102, only
  pre-outage requests); the panic guard keeps B attempted for every
  request (360 attempts in both arms), so half the timeout tax remains
  by design.
- Healthy: identical to legacy (20.0 ms mean, no fallback attempts).

## Honest negatives

1. **Transient blip is worse than legacy.** A down for 1 s — long enough
   to open, short against the 5 s cooldown — gives **87.7 vs 72.9 ms**
   mean (+20%) and 120 vs 20 fallback attempts: the cooldown keeps
   skipping a recovered primary for the 4x slower fallback. Shorter
   cooldowns or success-based early close trade directly against
   sustained-outage protection; not tuned here.
2. **Low traffic gets nothing and pays a little.** At 0.5 req/s with a
   10 s outage, the threshold is reached only as the outage ends:
   attempts to dead A identical (5 = 5), mean **196.3 vs 191.3 ms**
   (cooldown then penalises recovery), oracle 29.7 ms. Failure-count
   evidence is rate-dependent; a time-based or smaller threshold would
   open on noise at high rate.
3. **Slow-but-succeeding is invisible.** A at 400 ms always succeeding
   vs B at 20 ms: breaker identical to legacy (399.5 ms), zero fallback
   attempts. Latency ejection needs its own design (and its own false-
   ejection analysis under congestion); this slice does not claim it.
4. **Parameters are invented.** Threshold 5, window 20/min 10/rate 0.5,
   cooldown 5 s doubling to 30 s, probe budget 1, panic fraction 0.5 —
   none measured from a real relay/replica. Interaction with straggler
   hedging (hedge attempts also feeding the breaker), threshold k-of-N
   PIR, and retry policy is unmodelled; two replicas only; fallback is
   assumed independent, which shared-host replicas would violate.

## Promotion requirements

Real per-replica outcome traces (failure clustering, blip duration
distribution) to set threshold/cooldown; a decision on whether hedge
attempts count as breaker evidence; latency-ejection design or an
explicit decision to exclude it; then two-host measurement under the
owner's hosts/cost gate. Until then: default off, no wiring.
