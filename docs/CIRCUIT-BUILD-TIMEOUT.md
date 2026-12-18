# Adaptive circuit-build timeout (CBT) — opt-in experiment

Status: experiment, default **off**, no wiring. Decision/accounting only:
no sender/RACK/TLP/framing/`pir_rpc` changes, no wire format, no I/O, no
clock. The caller measures build durations locally and asks for the
current abandon deadline.

## Problem

A fixed circuit-build timeout is a bad compromise: long enough for slow
legitimate paths means every hung/black-holed build costs the full fixed
wait before retry; short enough to fail fast abandons legitimate slow
circuits and churns guards/relays. The main tree has circuit idle timeout
and maximum lifetime, but nothing that learns the build-time distribution.

## Rule (enabled)

- Enabling requires `authenticated_control=True` at construction
  (fail-closed). Outcomes must come from the client's own authenticated
  build machinery; peer-supplied feedback could poison the quantile in
  either direction (inflate = restore hang cost, deflate = abandon churn).
- Only completed builds are sampled. Abandons are counted, never inserted
  at the deadline value (censored data; inserting it self-reinforces a
  shrinking timeout).
- Samples winsorized to `[0.01 s, 60 s]`, bounded FIFO window (1000).
- Below 20 samples: deadline = fixed legacy timeout (cold start = legacy).
- Else deadline = `clamp(1.5 * Q85(window), 0.5 s, 30 s)`, moving at most
  ×1.25 per recomputation (burst-poisoning brake, not a proof).
- After 3 consecutive abandons with no success, deadline widens to at
  least the fixed timeout until the next success (regime-shift fail-safe).

Default off = legacy exact: always the fixed timeout, outcomes ignored.

## Evidence

Seeded paired emulation only (`paired-results.json` in the slice folder,
seed 20261218, 2000 trials/scenario, invented lognormal parameters):
normal+10% hang mean time-to-usable-circuit 1.21 s vs 1.94 s legacy,
p95 3.18 s vs 10.80 s. This is **not WAN evidence** and supports no
WAN/95%/ZK/anonymity claim.

## Honest negatives

- More attempts everywhere: mean builds/circuit 1.19 vs 1.10 normal,
  1.37 vs 1.10 under fast-poisoned warmup — extra guard/relay load and
  circuit churn is the price, and churn itself is observable.
- Regime shift ×6 slower after learning: guard is *worse* than legacy
  (mean 7.52 s vs 7.23 s, p95 20.19 s vs 19.17 s) despite widening;
  relearning lags the shift.
- Slow-poisoned warmup (×5 samples) starts with a 10.87 s deadline —
  worse than the 10 s legacy — and only recovers as the window refills;
  the step limit slows both poisoning and recovery.
- Q85×1.5 abandons a slice of legitimate tail builds by construction;
  quantile/margin are unmeasured knobs, and per-guard/per-path
  distributions (not one global window) are not modelled.

## Promotion requirements

Separate decision: wiring into the real circuit builder, authenticated
outcome plumbing, per-guard windows, persistence policy across restarts
(a persisted window is a fingerprinting/poisoning surface), and paired
measurement on real hosts (hosts/cost = Lucas's gate).
