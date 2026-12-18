# CUBIC-style loss-based controller — gate

Status: experiment, opt-in, default off, no wiring in sender/RACK/TLP/
`pir_rpc`. Spirit of RFC 9438; clean-room simplification, not a port of
Linux `tcp_cubic`.

## Problem

- The queue has a model-based controller (BBRv1-style, night24), a
  scavenger (LEDBAT, night21) and sender pieces (pacing, in-flight/BDP
  cap, ABC night17, PRR night16, HyStart++ night14), but the only
  loss-based window rule anywhere is the labelled legacy AIMD
  (+1 segment/RTT, halve on loss). On a high-BDP 1-hop bulk path AIMD
  needs O(BDP) round trips to recover from one loss event.
- CUBIC previously appeared only as an unmodelled fairness caveat
  (night24: "fairness vs AIMD/CUBIC is not modelled") and as a kernel
  `TCP_CONGESTION` option that was not applied. There is no CUBIC
  controller of our own, and no loss-based coexistence baseline against
  which a BBR-style promotion could be judged.
- This slice is a *fallback/baseline*, not a competitor claim: if the
  BBR-style controller is promoted, CUBIC's role is the loss-based
  coexistence reference and the option for paths where a model-based
  controller is not trusted. Promoting both as defaults would be a
  policy decision, not an engineering default.

## Design (`experiments/native-dataplane/cubic_controller.py`)

Pure state machine over authenticated ACK/loss events; sends nothing.

- Congestion avoidance: `W_cubic(t) = C*(t-K)^3 + W_max`,
  `K = cbrt(W_max*(1-beta)/C)`, `C = 0.4`, `beta = 0.7` (RFC 9438
  defaults). Growth is a function of time since the loss epoch, not of
  RTT count — that is the whole point at high BDP.
- TCP-friendly region: Reno-equivalent estimate `W_est` grows by
  `alpha * acked/cwnd`, `alpha = 3*(1-beta)/(1+beta)`; cwnd never grows
  slower than `W_est`, keeping small-BDP behaviour AIMD-like.
- Fast convergence: loss below the previous `W_max` sets
  `W_max = cwnd*(2-beta)/2`, releasing share to a newcomer faster.
- One multiplicative decrease per loss epoch: loss/ECN signals within
  one RTT of the previous epoch are counted and ignored, never stacked.
- App-limited ACK batches freeze growth and shift the epoch clock, so
  idle time cannot manufacture a convex-region jump on resume
  (restart-window policy itself is night13's, not this slice's).
- Slow start is plain exponential on purpose; exit policy is
  HyStart++ (night14). Timeout collapses to 1 segment and clears the
  fast-convergence plateau (declared simplification vs RFC 9438 §4.8).
- Default off = exact legacy pass-through: cwnd untouched, no state.
  (AIMD legacy in the model is a labelled assumption, not verified
  wire behaviour.)
- Fail-closed: enabling requires `authenticated_ack=True` — forged ACKs
  grow cwnd, forged loss/ECN shrinks it; intended source is the merged
  ACK HMAC channel. `acked > inflight` (ACK inflation), invalid
  config/inputs and clock regression raise `ValueError`; only the
  declared `max_cwnd_segments` ceiling and 1-segment floor clamp.

## Evidence (paired seeded emulation, not WAN)

Fluid round-based bottleneck, seed 20261218, 40 trials × 600 rounds,
warm-up 200 excluded, identical draws per arm; legacy = labelled AIMD
(+1/round, halve on any loss event). Round = one base RTT; queueing
delay is reported as mean queue, not folded into controller RTT.

| Scenario | AIMD util / loss / queue | CUBIC util / loss / queue |
|---|---|---|
| High BDP (cap 400 seg/round, RTT 100 ms, buffer 400) | 0.791 / 0.009% / 21.5 | **0.897** / 0.076% / 33.2 |
| High BDP, shallow buffer (20) | 0.757 / 0.002% / 0.28 | **0.824** / 0.032% / 0.53 |
| High BDP, random loss 0.1%/segment | 0.102 / 0.100% / 0 | 0.104 / 0.100% / 0 |
| Low BDP (cap 20, RTT 20 ms, buffer 20) | 0.971 / 0.360% / 5.4 | **1.000** / 0.033% / 11.4 |

Two-flow RTT fairness (4:1, cap 200/tick, deterministic): Jain
0.561 (AIMD) → 0.587 (CUBIC); short/long share ratio 16.4 → 11.4.

## Honest negatives / non-claims

- **Random loss still collapses it.** At 0.1%/segment both arms sit at
  ~10% utilisation (Mathis bound); CUBIC buys +0.2 pp over AIMD, versus
  the BBR-style arm's ~97% under 1% random loss in night24's model.
  CUBIC is not a lossy-WAN answer and must not be sold as one.
- **It queues and drops more where it wins.** Deep buffer: mean queue
  33.2 vs 21.5 segments, loss rate ~8× AIMD; shallow buffer loss ~19×
  AIMD. Convex probing is paid for by whoever shares the queue.
- **RTT fairness is poor in absolute terms** (Jain 0.587, ratio 11.4:1
  for a 4:1 RTT ratio in this fluid model). Time-based growth improves
  on AIMD here; it does not deliver fairness. The fluid drop-attribution
  model is crude — treat the ratio as "unfair", not as a precise value.
- Low BDP: full utilisation but double AIMD's mean queue (11.4 vs 5.4
  of a 20-segment buffer) — bufferbloat at small scale.
- No WAN, no 95%-of-surface, no ZK, no anonymity claim; 95% remains
  speed-vs-surface, unproven on WAN. PIR stays control/discovery only,
  bulk 1-hop unchanged. Model has no pacing granularity, ACK
  compression, policers, AQM (CoDel/FQ-CoDel interaction unmodelled) or
  real queue discipline.
- Promotion requires: an explicit either/or policy vs the BBR-style
  controller (night24), wiring opt-in on the authenticated ACK channel
  with arbitration against RACK/TLP/RTO/PRR/ABC/HyStart++, a shared-
  bottleneck model with AQM and a CUBIC-vs-BBR coexistence run, and
  two-host WAN measurement (Lucas gate: hosts/cost). Backend ZK remains
  a Lucas gate, untouched.
