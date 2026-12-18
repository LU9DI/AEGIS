# Prefetch admission guard (opt-in, experiment)

Status: standalone policy model, **default off, no wiring** into
sender/RACK/TLP/framing/`pir_rpc`. It fetches nothing; it only decides
admit/deny for one speculative prefetch of a predicted next object.
Emulation numbers below are seeded simulation, **not WAN**, and support no
WAN/95%/ZK/anonymity claim.

## Why

The roadmap (`docs/architecture/PRIVACY-PERFORMANCE-ROADMAP.md` §6, issue
#14) requires defining cache/prefetch leakage policy before enabling
prefetch: a prefetch reveals interest to the exit/origin earlier than the
demand fetch would; an unused prefetch reveals interest that never
materialised; an unauthenticated hint lets an attacker steer the victim's
apparent interest profile and burn its bandwidth. This slice is that
admission policy. It is distinct from hedged requests (duplicate of the
*same* request), timing cover (dummy traffic), FEC, and cache admission
(what to keep after a fetch): this decides whether to fetch *before* any
demand exists.

## Policy

Default `enabled=False` is exact legacy: nothing is prefetched, inputs are
ignored, no state is kept. Enabled is fail-closed and requires
`authenticated_control=True` at construction; the caller supplies booleans
for what it already authenticated (hint provenance, session scope). A
denial never touches the demand path.

A hint is admitted only if all hold, checked in this order:
authenticated hint → session-scope match → class in allowlist (default
`bulk`/`discovery`; sensitive classes are never speculated on) →
confidence ≥ `min_confidence` (default 0.65) → hint age ≤ 30 s → no
demand in flight (idle only) → not already cached → not admitted within
the 300 s dedupe TTL (bounded tracking, fail-closed at capacity) →
object fits the byte bucket → count ratio cap (burst 4 + 1.0 ×
authenticated demands noted) → byte token bucket (8 MiB per 60 s).
Malformed input and clock regression raise `ValueError`; unauthenticated
demand notes mint no allowance.

## Seeded paired model (emulation, not WAN)

Seed 20261218, n=20000, identical draws in every arm: calibrated predictor
(confidence uniform, correct with probability = confidence), object
lognormal median 64 KiB, demand latency lognormal median 120 ms, 20%
busy, 10% sensitive class, used prefetch serves in 5 ms.

| arm | mean ms | p95 ms | hit | unused | wasted KiB/demand | sensitive/demand |
|---|---|---|---|---|---|---|
| legacy (no prefetch) | 130.10 | 234.17 | 0 | 0 | 0 | 0 |
| naive always-prefetch | 67.16 | 200.46 | 0.503 | 0.497 | 37.93 | 0.1019 |
| guard 0.50 | 96.11 | 218.50 | 0.271 | 0.086 | 6.54 | 0 |
| guard 0.65 | 104.20 | 222.81 | 0.207 | 0.042 | 3.28 | 0 |
| guard 0.80 | 114.24 | 228.14 | 0.126 | 0.014 | 1.10 | 0 |

Hint injection (one unauthenticated 0.99-confidence hint per demand):
naive wastes an extra 64.00 KiB/demand; guard 0.65 wastes 0 and its
legitimate numbers are unchanged.

## Negatives / limits

1. The guard buys mean latency (−20% at 0.65) but barely moves p95
   (234→223 ms): the tail is misses, and idle-only + confidence floor
   discard real hits by design. Naive is far faster on mean precisely
   because it pays 11× the waste and speculates on sensitive classes.
2. Even a *used* prefetch reveals interest earlier than demand would;
   the model counts only unused prefetches as leak, so the privacy cost
   here is a floor, not the total.
3. Predictor calibration, sizes, latency, busy/sensitive rates are
   invented. A miscalibrated predictor (confidence ≫ true accuracy)
   defeats the floor; nothing here measures or recalibrates it.
4. The caps bind hardest in bursty-locality regimes where prefetch helps
   most; burst/ratio/bucket defaults are unvalidated against real demand
   traces. Dedupe capacity failing closed can deny all prefetch under
   object-id churn.
5. The guard authenticates nothing itself — it consumes caller booleans.
   Without a real authenticated hint channel and class labelling it is
   only policy. Interaction with timing cover/padding (a prefetch is a
   timing signal) is not modelled.

## Promotion requirements

Real authenticated hint provenance + class labels, predictor calibration
measured on real traces, cap sizing from demand burst data, composition
review with timing cover, and measurement on real hosts (hosts/cost gate)
before any wiring. Default stays off until then.
