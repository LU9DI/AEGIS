# Hedged requests with budget + loser cancellation (opt-in, experiment)

Status: standalone policy module, **not wired** into sender/RACK/TLP/framing/
`pir_rpc`, no wire format. Default off = exact legacy (never hedge, no state).

## Mechanism

For a single idempotent, non-sensitive request (manifest/directory fetch
class): wait until the primary attempt is already in the tail (default:
observed p95 of authenticated primary latencies, clamped), then issue ONE
duplicate to a distinct replica. First completion wins; the caller cancels
the loser (`HedgeRace` names it; late completions are counted and ignored).
A token bucket caps hedges at a configured fraction of primary completions
(default 10%, burst 4), so extra load is hard-bounded even in a straggler
storm. Budget exhaustion = wait for the primary (legacy), never queue.

Distinct from neighbours: straggler first-k fans out to all N immediately for
a k-of-N threshold read; the retry budget acts only after failure/timeout;
circuit breaker ejects between requests. None issues a delayed, budgeted
duplicate of a still-running single request.

## Fail-closed rails

- Enabling requires `authenticated_control=True` (verified replica identities
  + authenticated latency feedback); otherwise construction is refused.
  Poisoned feedback could otherwise force hedges (amplification) or hide tails.
- `sensitive=True` is refused unconditionally: a PIR share query must never
  be duplicated to an extra replica (linkable material, erodes k-of-N).
- Non-idempotent requests are never hedged; at most one hedge per request;
  target must be a distinct replica; no hedge if the deadline cannot fit it.
- Hedge completions feed neither the quantile window nor the budget (they
  are tail-selected; feedback would self-trigger).

## Evidence (seeded paired emulation, NOT WAN)

Seed 20261218, 20,000 requests/arm, same draws; lognormal median 100 ms
σ=0.6 + 5% straggler ×8; hedge delay = observed p95 (437 ms); extra attempts
charged as queueing load (×(1+0.5·extra-fraction)) on all latencies.

| Scenario | Arm | mean | p50 | p95 | p99 | extra |
|---|---|---|---|---|---|---|
| independent tail | legacy | 162.8 | 104.6 | 437.0 | 1308.6 | 0% |
| | hedge budget 10% | 143.9 | 107.2 | 447.9 | 610.8 | 5.0% |
| correlated slowdown | legacy | 240.6 | 108.5 | 784.8 | 2176.7 | 0% |
| | hedge budget 10% | 207.4 | 113.6 | 673.4 | 1272.3 | 9.4% |
| straggler storm (40%) | legacy | 624.9 | 198.2 | 1920.3 | 6652.8 | 0% |
| | hedge budget 10% | 561.5 | 208.1 | 1693.9 | 5471.1 | 10.0% |
| | hedge unlimited | 351.8 | 235.0 | 752.7 | 1024.2 | 37.2% |
| calm service, delay mis-set at p50 | legacy | 101.1 | 100.1 | 127.9 | 141.0 | 0% |
| | hedge budget 10% | 106.2 | 105.1 | 134.3 | 148.1 | 10.0% |
| | hedge unlimited | 126.4 | 125.1 | 159.8 | 176.3 | 50.0% |

(ms throughout.)

## Honest negatives

1. **Median and p95 pay for the p99**: independent tail, p50 104.6→107.2 and
   p95 437.0→447.9 ms worsen under the load charge while p99 halves. If the
   objective is p95, this configuration loses.
2. **Mis-set delay on a calm service loses outright**: delay at p50 hedges
   50% of requests unlimited (mean +25%); even the 10% budget loses mean
   101.1→106.2 ms. The quantile must come from measured tails, not a guess.
3. **Budget starves exactly when hedges are wanted most**: 40% stragglers,
   budget-10% p99 is 5471 ms vs 1024 ms unlimited — the cap that protects the
   downstream also caps the rescue. Fraction is a bet on the straggler rate.
4. **Correlated slowdown halves the win** (p99 gain 53% independent vs 42%
   correlated, at ~2× the extra load) because the hedge replica is slow too;
   failure-domain-aware target choice (night57) is not modelled here.
5. Cancellation is bookkeeping: if the transport cannot cancel the loser,
   its server work is spent anyway — bounded by the budget, not eliminated.
6. Parameters invented (σ, straggler rate, load coefficient 0.5, fraction
   10%); no real replica trace, no interaction modelled with circuit breaker
   (night47), retry budget (night48 — does a hedge spend retry budget?) or
   adaptive concurrency (night49).

## Non-claims / promotion gates

Seeded emulation only: no WAN, 95%, ZK or anonymity claim, no privacy
percentage. Promotion requires measured per-replica latency tails, a real
cancellation path in the transport, an accounting decision vs retry budget,
and two-host measurement (hosts/cost = Lucas's gate).
