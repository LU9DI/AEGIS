# Deadline-budget admission gate (opt-in, experiment)

Status: experiment, **default off, no wiring**. Decision logic only in
`experiments/native-dataplane/deadline_budget_admission.py`; nothing in
sender/RACK/TLP/framing/`pir_rpc` calls it, and there is no wire format.

## Gap

Partial reliability abandons a request locally and cancellation
propagates after the client gives up, but neither stops a downstream
from spending expensive service (PIR compute is the motivating case)
on queued requests whose deadline has already passed or cannot be
met. The queued slices bound other things: a client-side concurrency
limit bounds in-flight count, a circuit breaker ejects a dead
replica, a retry budget caps retry amplification, and CoDel drops on
queue delay alone, blind to per-request remaining budget versus
service cost. Nothing propagates the *remaining* budget so the
downstream can shed doomed work before paying for it.

## Mechanism

The client attaches a remaining-budget **duration** (never an absolute
deadline, so no clock synchronisation is assumed) bound to the request
by authenticated control. At admission/dequeue the gate sheds when

```
queue_wait_estimate + margin * service_estimate > effective_budget
effective_budget = min(claimed_budget, max_budget_ms)   # policy cap
```

The service estimate is an EMA of authenticated completion service
times (a per-request estimate may override it). The cap matters:
authentication binds a claim to a client, it does not make the claim
honest, so an inflated claim buys at most `max_budget_ms`.

## Fail-closed rules

- `enabled=False` (default) is exact legacy pass-through: everything
  admitted, no state, no authentication required.
- Enabling requires `authenticated_control=True` at construction.
- When enabled, an unauthenticated budget is shed and counted: a
  forged tiny budget could kill a victim's request, a forged huge one
  could bypass shedding. Deployments must therefore authenticate the
  budget of every client before enabling.
- Only authenticated completions move the service estimate.
- Invalid config/inputs and clock regression raise `ValueError`.

The 1-hop bulk path and PIR-as-discovery-only split are untouched:
this gate decides admission of a request at one downstream, it does
not add relays or change routing.

## Evidence (seeded paired emulation, not WAN)

Seed 20261218, 20 trials, identical pre-generated specs per arm; one
downstream, 4 FIFO workers, mean service 40 ms, 80 req/s, 1 s client
deadline, gate estimate EMA learned at completion. Medians:

| Scenario | Success legacy → gate | Wasted service legacy → gate | Shed |
|---|---|---|---|
| Healthy | 1.000 → 1.000 (identical) | 0.0 → 0.0 s | 0.0% |
| Service ×4 for 10 s | 0.264 → 0.611 | 140.1 → 21.5 s | 33.5% |
| Heavy tail σ=1.5 + degrade | 0.274 → 0.611 | 138.1 → 36.9 s | 34.6% |
| 30% liars (true deadline 200 ms, claim at cap) + degrade | 0.259 → 0.514 | 142.0 → 31.7 s | 33.5% |
| 10% long class (service ×5) + degrade | 0.244 → 0.523 | 202.8 → 30.8 s | 42.8% |

## Honest negatives

- **Conditional latency gets worse while success improves**
  (degrade: mean success latency 94 → 364 ms). Survivorship bias:
  legacy successes are the early/lucky ones. Success and wasted
  service are the honest metrics here, not conditional latency.
- **Authentication does not make claims honest.** 30% liars claiming
  the cap with a 5× tighter true deadline cut gate success
  0.611 → 0.514 and raise waste 21.5 → 31.7 s. The cap bounds the
  damage; it cannot detect a claim inside the cap. Per-client claim
  auditing/reputation would be a separate design.
- **Long-service classes are shed disproportionately.** With a 10%
  class at 5× service, gate success is 0.324 (long) vs 0.542
  (short), a ratio of 0.60, versus legacy 0.215/0.247 = 0.87. The
  gate improves both classes absolutely but widens relative
  disparity; per-class budgets/estimates are a policy decision, not
  modelled here.
- **Estimate error under heavy tails.** σ=1.5 service leaves gate
  waste at 36.9 s vs 21.5 s for σ=0.5: a mean-based estimate sheds
  some viable requests and admits some doomed ones.
- Parameters are invented (4 workers, 40 ms service, 1 s deadline,
  margin 1.0, EMA α=0.05, degrade ×4). Interaction with the queued
  concurrency limit, retry budget (a shed request the caller retries
  spends budget and may re-queue), circuit breaker and threshold
  PIR is not modelled. Shed responses also need a distinguishable,
  authenticated signal so callers do not retry blindly; that wire
  design is out of scope here.

## Non-claims

Seeded discrete-event emulation of one downstream only. No WAN, 95%,
ZK or anonymity claim, and no privacy percentage. Promotion requires:
an authenticated budget binding design, a shed signal callers can
act on, per-class fairness policy, calibration from real service-time
distributions, and two-host measurement (hosts/cost gate is Lucas's).
