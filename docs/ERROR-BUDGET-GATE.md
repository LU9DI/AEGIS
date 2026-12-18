# Error-budget (burn-rate) gate — opt-in experiment

Status: standalone policy module, **default off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format. Seeded emulation only —
not WAN, not a measurement, no anonymity/ZK/95% claim. Hosts/cost for any
real measurement and the ZK backend remain Lucas's gates.

## Problem

During a downstream degradation, optional work (prefetch, hedges,
speculative refresh) keeps consuming the capacity critical work needs, so
the error rate stays high long after the trigger: optional load turns a dip
into an outage. Neighbours bound other things — circuit breaker ejects a
dead replica, retry budget caps retry amplification, adaptive concurrency
caps total in-flight, deadline admission sheds work that cannot finish in
time, prefetch admission gates one optional class on its own signals. None
watches the service-level error budget over two windows and sheds *all*
optional classes while it burns.

## Policy (`experiments/native-dataplane/error_budget_gate.py`)

- Caller classifies work `critical` / `optional` and feeds back outcomes.
  Critical work is always admitted; unknown classes raise when enabled (a
  misclassification must surface, not silently become either class).
- Burn rate = critical error ratio / budget ratio (`1 - slo_target`).
  Optional outcomes never count toward the burn — shedding them must not
  improve the metric by construction.
- Enter shedding only when **both** short and long windows burn at or above
  `burn_threshold` and the short window holds at least `min_samples`
  critical outcomes (multi-window AND + sample floor).
- Exit only when short-window burn falls below `recovery_burn`
  (< threshold: hysteresis against flapping), or the short window drains
  below the floor with zero errors.
- Fail-closed: enabling requires `authenticated_control=True`; every
  outcome requires `authenticated=True`. Forged errors would shed optional
  work at will; forged successes would mask a real burn. Refused feedback
  is counted, state intact.
- Bounded memory: outcomes older than the long window are pruned; more than
  `max_events` inside the window sheds optional work until it drains —
  error evidence is never silently dropped.
- `enabled=False` is exact legacy: everything admitted, inputs ignored, no
  counters.

Defaults (SLO 99%, windows 30 s/120 s, burn ≥ 2, recovery < 1,
`min_samples=100`) are placeholders, not measurements.

## Seeded paired model (emulation, not WAN)

Seed 20261218, identical pre-generated arrivals in both arms, one FIFO
server, exponential service (mean 10 ms at full capacity), 2 s deadline,
late completion = error with service wasted (no cancellation assumed).
Critical 40/s + optional 40/s unless stated. Full output:
`paired-results.json` beside the slice.

| scenario | arm | critical success | optional ok/arrived | optional shed |
|---|---|---:|---:|---:|
| incident: capacity ×0.55, t∈[60,180) | legacy | 0.207 | 0.210 | 0 |
| | gate | **0.895** | 0.578 | 4.794 |
| transient: 5% critical errors t∈[60,120), capacity ample | legacy | 0.991 | 1.000 | 0 |
| | gate | 0.991 | 0.896 | 1.244 |
| low traffic: critical 2/s + optional 60/s, same dip | legacy | 0.590 | 0.569 | 0 |
| | gate | 0.590 | 0.569 | 0 |

## Negatives / limits

1. **Detection is not instant.** First shed at t≈67 s, ~7 s into the
   incident (both windows must burn); critical success is 0.895, not ~1 —
   the queue built during detection still has to drain.
2. **Hysteresis costs recovery capacity.** After capacity returns at
   t=180, only 4.125 of 4.968 optional arrivals succeed; the rest are shed
   while the burn decays. That is the anti-flap price.
3. **Transient bursts shed for nothing.** With ample capacity and load-
   independent 5% errors, the gate sheds 1.244 optional jobs and critical
   success is identical (0.991): pure cost, and detection there took until
   t≈112 s because the long window dilutes.
4. **Sample floor blinds low traffic.** At critical 2/s the short window
   never reaches 100 samples, so the gate never fires through a real burn
   (critical 0.590, identical to legacy). Lowering the floor trades this
   against false sheds on tiny samples; the right floor is per-service.
5. **FIFO, no priority assumed.** If critical work already had strict
   queue priority, optional load would harm it far less and this gate's
   value would shrink; interaction with priority scheduling, circuit
   breaker, retry budget (does a shed optional job get retried into the
   critical class?), and hedged requests is not modelled.
6. **Invented parameters.** SLO, windows, thresholds, rates, dip depth and
   duration are declared assumptions. Promotion requires a measured error
   budget and error taxonomy per downstream, a classification audit
   (what is truly optional), and measurement on real hosts (Lucas's gate).

## Tests

19 standalone `unittest` tests: exact legacy off (incl. malformed inputs,
no counters), fail-closed enable/feedback/config/clock, both-windows AND,
sample floor, optional outcomes ignored, hysteresis band, window-expiry
recovery, event-overflow fail-closed, and the model's direction + all
three negatives asserted, determinism.
