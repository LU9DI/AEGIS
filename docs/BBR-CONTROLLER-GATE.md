# BBR-style model-based congestion controller — gate

Status: experiment, opt-in, default off, no wiring in sender/RACK/TLP/
`pir_rpc`. Spirit of draft-ietf-ccwg-bbr (BBRv1); clean-room
simplification, not a port of Linux `tcp_bbr`.

## Problem

- A loss-based (AIMD) sender reads random/WAN loss and shallow-buffer
  drops as congestion and collapses far below the path rate (Mathis
  bound: mean cwnd ~ sqrt(3/(2p)) segments). On a lossy WAN path that
  alone can put bulk throughput nowhere near surface speed.
- The repo already has the pieces around a controller — pacing,
  in-flight/BDP cap (merged), delivery-rate estimator (night22 queue) —
  but nothing that *decides* pacing rate/cwnd from a bandwidth+delay
  model. BBR previously appeared only as a kernel `TCP_CONGESTION`
  attempt (night21 dedupe), with no controller of our own.

## Design (`experiments/native-dataplane/bbr_controller.py`)

Pure state machine over ACK-derived samples
`(now_s, round_id, delivery_rate_bps, rtt_ms, inflight_segments,
app_limited)`; sends nothing itself.

- Estimates: bottleneck bw = max delivery rate over the last 10 rounds;
  propagation delay = windowed min RTT (10 s window). App-limited
  samples may raise, never lower, the bw estimate.
- STARTUP pacing gain 2.89, cwnd gain 2.0; exit on bw plateau
  (3 rounds growing < 25%) → DRAIN gain 1/2.89 until inflight ≤ BDP →
  PROBE_BW gain cycle [1.25, 0.75, 1×6], one round each.
- PROBE_RTT when min-RTT goes stale: cwnd capped at 4 segments for
  ≥ 200 ms and one full round, then the floor is refreshed.
- No loss/ECN response at all (that is BBRv2/v3 territory; see
  negatives). Round = caller-supplied monotonic id, one per RTT.
- Default off = labelled legacy exact: caller cwnd/pacing pass through,
  no state kept. (AIMD legacy is a model assumption, not verified wire
  behaviour.)
- Fail-closed: enabling requires `authenticated_ack=True` — forged ACKs
  inflate the bw estimate into a flood amplifier and poison min_rtt;
  intended source is the merged ACK HMAC + night22 estimator. Invalid
  config/inputs, round/clock regression → `ValueError`, no silent clamp.

## Evidence (paired seeded emulation, not WAN)

Fluid round-based bottleneck, capacity 100 seg/round, base RTT 50 ms,
40 trials × 400 rounds, warm-up 100 rounds excluded, identical draws
per arm; legacy = AIMD (+1/round, halve on any loss event, unpaced).
Delivered seg/round, loss rate, mean queue in base-RTT units:

| Scenario | AIMD | BBR-style |
|---|---|---|
| Clean, deep buffer (200) | 89.7 / 0.19% / 0.32 | **98.1 / 0.00% / 0.04** |
| Random loss 1% | 12.7 / 0.99% / 0.00 | **97.0 / 1.01% / 0.04** |
| Shallow buffer (10) | 77.6 / 0.02% / 0.00 | 96.3 / **1.88%** / 0.01 |
| Capacity 100→40 halfway (buf 50) | 51.6 / 0.47% / 0.19 | 59.5 / **0.83% / 0.68** |

## Honest negatives / non-claims

- Shallow buffers: no loss response means the 1.25 probe round drops
  ~90× more than AIMD (1.88% vs 0.02%). Retransmission cost and harm to
  coexisting loss-based flows are real; fairness vs AIMD/CUBIC is not
  modelled here and BBRv1 is known to grab share from loss-based flows.
- Capacity drops: the 10-round bw max-filter overestimates after a
  route/capacity change → standing queue 0.68 RTT vs AIMD 0.19 until
  the filter expires.
- PROBE_RTT periodically caps cwnd at 4 segments: a throughput dip
  every min-RTT window on paths where RTT samples never refresh.
- Fluid single-flow model: no ACK compression/aggregation, no
  competing flows, no policers, no real pacing granularity. The AIMD
  baseline is a labelled assumption. Nothing here is WAN evidence and
  nothing claims 95% of surface, ZK, or anonymity.
- Promotion requires: wiring opt-in in the real sender over
  authenticated ACKs (night22 rate estimator as input), arbitration
  with RACK/TLP/RTO and the merged in-flight cap, a shared-bottleneck
  fairness model, and two-host WAN measurement (Lucas gate: hosts/cost).
