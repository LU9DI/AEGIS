# Retry budget gate (opt-in, default off)

Status: experiment, decision logic only. No wiring into `pir_rpc`, the
sender, RACK/TLP or framing; no wire format. One hop stays mandatory
and PIR stays discovery/metadata with bulk encrypted on the data plane.

## Problem

Packet retransmission exists in the data plane, and the per-replica
circuit breaker ejects a dead downstream between requests. Neither
bounds *request-level* retry amplification against a downstream that
is merely slow: every client retrying up to N times multiplies load
on the downstream least able to absorb it, and attempts abandoned on
client timeout still consume server work (no cancellation assumed).
That is the classic retry storm.

## Mechanism

`experiments/native-dataplane/retry_budget.py`, clean-room in the
spirit of Finagle's retry budget:

- `enabled=False` (default) is the legacy behaviour exactly: every
  retry admitted, zero imposed delay, originals not counted,
  idempotency not checked, no authentication asked.
- Enabling requires `authenticated_feedback=True` at construction and
  `authenticated=True` on every recorded original and retry request.
  Forged originals would inflate the budget and re-enable a storm, so
  unauthenticated feedback is refused, counted, and leaves state
  untouched (fail-closed).
- Per downstream, retries admitted in the sliding `window_s` (10 s)
  window are at most `max(min_retries=10, retry_ratio=0.2 *
  originals_in_window)`.
- A retry also requires: idempotent request, attempt below
  `max_retries_per_request=3`, retryable failure kind (`timeout`,
  `conn_reset`, `unavailable`, `overloaded`; unknown kinds are
  non-retryable, fail-closed). `overloaded` honours the caller's
  `retry_after_s` hint in the returned delay.
- Admitted retries carry exponential backoff with full jitter,
  `uniform(0, min(2 s, 50 ms * 2**attempt))`, from a seeded RNG.
- Downstream state is bounded (`max_downstreams=256`); beyond the
  bound, fail-closed. Caller-supplied monotonic time; regressions
  refused.

## Seeded paired model (emulation, not WAN)

Identical pre-generated specs, legacy / budget / no-retry arms,
single FIFO server, 10 ms mean exponential service, 200 ms client
timeout, abandoned attempts still consume service. Seed 20261218,
20 trials, medians. Full numbers in the local `paired-results.json`
artifact of the staging slice.

- Degradation storm (50 req/s, service x6 for 5 s): success
  0.497 budget vs 0.251 legacy, attempts/original 1.11 vs 3.25,
  wasted service 10.3 s vs 34.2 s. But no-retry still wins
  (0.604): the budget mitigates the storm, it does not make
  retrying a degraded downstream good.
- Transient independent failure 10%: success 1.000 in both arms
  (needed retries ~11% < 20% budget); budget pays +2.0 ms mean
  latency from jittered backoff.
- Transient failure 30%: success 0.826 budget vs 0.990 legacy —
  needed retries (~43%) exceed the budget. The ratio is a bet on
  the failure regime; set it from measured downstream data.
- Low traffic (1 req/s, service x30 for 20 s): the `min_retries`
  floor dominates (allowance 10/window vs 2 by ratio), attempts/
  original 1.43, i.e. 43% extra load against a 20% target. The
  floor trades storm protection for retryability at low rate.
- Healthy: identical to legacy.

## Non-claims and gates

Seeded emulation with one downstream and invented parameters
(ratio 0.2, window 10 s, floor 10, backoff 50 ms-2 s); no claim of
WAN performance, no 95% claim, no ZK or anonymity claim, no privacy
percentage. Interaction with the circuit breaker, straggler hedging
(does a hedge spend budget?) and threshold k-of-N is not modelled.
Promotion requires measured retry/original ratios per downstream to
calibrate the ratio and floor, a decision on hedge accounting, and
two-host measurement (hosts/cost gate stays with Lucas).
