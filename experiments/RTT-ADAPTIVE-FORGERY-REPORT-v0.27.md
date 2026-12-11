# Adaptive RTT forgery vs geometric-floor validation (v0.27)

Roadmap item 1 follow-up. Harness: `experiments/rtt_adaptive_forgery.py`;
raw output: `experiments/rtt-adaptive-forgery-v0.27.json`.
Base revision: `42c90ec` (main after PR #45). Seed 20261211, 20 synthetic
topologies x 25 clients, same generator/config as the route-selection
stress harness. Attacker = farthest middle + farthest exit forging every
incident link RTT. Capture = share of selections including an attacker
middle/exit hop. Baseline (no forgery) attacker share median: **0.04**.

Command:
`PYTHONPATH=src python experiments/rtt_adaptive_forgery.py --output experiments/rtt-adaptive-forgery-v0.27.json`

## Results (capture median / mean, 0 failures everywhere)

| Strategy | off | penalize | drop |
|---|---|---|---|
| naive (0.1 ms) | 1.00 / 0.994 | 0.04 / 0.050 | 0.00 / 0.016 |
| at_threshold (floor - max(2 ms, 15%) + 0.01) | 0.40 / 0.458 | 0.40 / 0.458 | 0.40 / 0.458 |
| at_floor | 0.34 / 0.386 | 0.34 / 0.386 | 0.34 / 0.386 |
| floor x1.05 | 0.32 / 0.370 | 0.32 / 0.370 | 0.32 / 0.370 |
| floor x1.3 | 0.24 / 0.264 | 0.24 / 0.264 | 0.24 / 0.264 |

## Hypotheses

- H1 confirmed: `penalize`/`drop` neutralize the naive forger (median
  1.00 -> 0.04/0.00) and change nothing for at/above-threshold forgery,
  which is never flagged.
- H2 refuted in magnitude, confirmed in direction: at-threshold capture
  is median 0.40, not >0.50 — but still 10x the 0.04 baseline. Floor
  validation raises the attacker's advertised RTT from ~0 to ~85% of
  floor; it does not stop a tolerance-aware attacker.
- H3 confirmed: capture decreases monotonically toward the honest range,
  yet even floor x1.3 (the honest model's low end) captures median 0.24,
  6x baseline, because honest links average floor x~1.75.
- H4 confirmed: no selection failures in any mode/strategy.

## Interpretation

Geometric-floor validation is a bound on lying, not a defense against
plausible-but-false metrics. Tightening the tolerance cannot fix this:
at-floor and x1.05/x1.3 values are physically plausible and tightening
would flag honest coordinate error. The remaining remedy is measured or
signed directory metrics (roadmap items 2/8 territory), plus keeping
`rtt_floor_mode` opt-in until an operator policy decision. No `src/`
change is proposed from this experiment. Synthetic data only; no
anonymity or live-network claim.
