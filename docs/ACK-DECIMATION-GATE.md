# Adaptive ACK decimation gate (experiment, not wired)

Status: opt-in model only. Nothing in the sender, receiver, SACK codec or
`pir_rpc` imports `experiments/native-dataplane/ack_decimation.py`.
Default `enabled=False` is pass-through (ACK per segment event). That
baseline is a labelled model assumption, not a verified description of
current wire behaviour: merged aggregated/range/report-window SACK slices
shrink each ACK, but nothing merged or locally queued thins how *often*
ACKs are emitted (`ack_thin|ack_decim|delayed_ack` = 0 occurrences in
src/docs/experiments at base `87ac3b7`).

## Policy

Decimation factor = `clamp(cwnd_segments // min_acks_per_rtt, 1,
max_segments_per_ack)` (defaults: at least 4 ACKs per window, at most 8
segments per ACK), hard-capped by a 10 ms timer from the first pending
segment. Hole, ECN, duplicate and end-of-flight segments ACK
immediately. Unknown/non-positive/non-finite window estimate fails safe
to factor 1 (ack-per-segment), never to the maximum. Invalid config and
clock regression raise (fail-closed).

Rationale: a fixed delayed-ACK factor is wrong at both ends — with a
small window it starves the ACK clock (<1 ACK/RTT) and releases the
sender in window-sized bursts; with sparse traffic it adds the full
timer to every exchange; delaying the first hole report delays loss
detection (RACK/TLP timing).

## Paired emulation (seed 20261218, labelled model, not WAN)

Identical seeded arrival streams per arm; ACK = 64 B assumed; arrivals
spaced RTT/cwnd with jitter (sparse: every 20 ms); 2% ACK loss delays
sender release of covered segments until the next surviving ACK.

| Regime | Arm | ACKs | Reverse B | Max burst | ACK delay ms | Hole detect ms | Release delay ms (ACK loss) |
|---|---|---:|---:|---:|---:|---:|---:|
| bulk cwnd200, 20k seg | legacy | 20000 | 1280000 | 1 | 0 | – | 0.005 |
| | fixed-8/25 ms | 2500 | 160000 | 8 | 0.875 | – | 0.046 |
| | adaptive | 2500 | 160000 | 8 | 0.875 | – | 0.046 |
| small cwnd12, 12k seg | legacy | 12000 | 768000 | 1 | 0 | – | 0.086 |
| | fixed-8/25 ms | 1840 | 117760 | 8 | 13.503 | – | 0.599 |
| | adaptive | 4000 | 256000 | 3 | 4.165 | – | 0.289 |
| lossy cwnd100, 1% holes | legacy | 20000 | 1280000 | 1 | 0 | 0 | 0.010 |
| | fixed-8/25 ms | 2500 | 160000 | 8 | 1.750 | 1.855 | 0.091 |
| | adaptive | 2596 | 166144 | 8 | 1.724 | 0 | 0.089 |
| sparse, 1 seg/20 ms | legacy | 2000 | 128000 | 1 | 0 | – | 0.464 |
| | fixed-8/25 ms | 1000 | 64000 | 2 | 14.960 | – | 0.932 |
| | adaptive | 2000 | 128000 | 1 | 10.000 | – | 0.464 |

## Honest negatives

- Sparse/interactive: adaptive saves **zero** ACKs and adds the full
  10 ms timer to every exchange. Decimation must be suppressed when the
  flow is not bulk (e.g. app-limited / flight-size signal) before wiring;
  the model has no such signal, so this is a promotion blocker, not a
  tuning detail.
- Bulk: release burst grows 1 → 8 segments per ACK. Pacing may absorb
  this, but that interaction is unmodelled; without pacing it is a
  queueing cost imposed on the bottleneck.
- ACK loss hurts decimated arms ~9× more in mean release delay
  (bulk 0.005 → 0.046 ms; small window 0.086 → 0.289 ms adaptive,
  0.599 ms fixed). Absolute values are small at 50 ms RTT; the ratio is
  the warning for higher-RTT/lossier paths.
- Small window: preserving ≥4 ACKs/RTT deliberately forgoes most of the
  fixed-factor saving (4000 vs 1840 ACKs). That is the price of the ACK
  clock, stated, not hidden.
- Lossy: immediate-on-hole costs +96 ACKs (+3.8%) over fixed to keep
  hole detection at 0 ms instead of 1.855 ms mean.

## Non-claims and promotion criteria

No WAN, 95%-of-surface, ZK or anonymity claim. ACK size, spacing and
ACK-loss behaviour are assumptions. Promotion requires, in order:
(1) verified legacy ACK emission frequency on the real receiver;
(2) an app-limited/sparse suppression signal; (3) joint arbitration
with pacing, RACK reorder window, TLP/PTO and DSACK undo over who owns
ACK timing; (4) decimation carried on the authenticated ACK channel
(ACK HMAC, merged) so a forged window estimate cannot thin ACKs;
(5) real reverse-path asymmetry data (hosts/cost = Lucas's gate).
