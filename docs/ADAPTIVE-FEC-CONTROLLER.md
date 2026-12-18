# Adaptive FEC parity controller (opt-in, default off, not WAN)

## Gap

`docs/PROFILE-1GB-FEC-95.md` / `experiments/native-dataplane/fec_hop_loss_sim.py`
evaluated only **fixed** parity (r=1/2/4 per k=32 block), found always-on FEC
worsens the share of direct speed in nearly every cell, and named the surviving
niche: *"adaptive r=1 when measured loss+RTT high"*. Nothing in the tree decides
r from measured loss/RTT. This slice is that decision only — a controller that
emits a parity count r per block. It does not encode/decode, pace, or wire into
sender/RACK/TLP/framing/`pir_rpc`.

## Semantics

- Default `enabled=False` = exact legacy: r=0 always (retransmit only),
  feedback validated then ignored, no estimator state kept.
- Enabling requires `authenticated_feedback=True` (loss/RTT counts from the
  authenticated ACK/control path); otherwise construction raises. Unauthenticated
  per-epoch feedback is ignored and counted — forged loss cannot make the sender
  burn bandwidth/CPU on parity, forged clean reports cannot strip parity.
- Control law per feedback epoch (EWMA of authenticated loss rate and RTT):
  r≥1 only if EWMA loss ≥ 1% **and** EWMA RTT ≥ 50 ms (parity pays only when
  retransmission is both likely and expensive); r=2 only at EWMA loss ≥ 4%.
  Hysteresis on the way down (r→0 below 0.3% loss or 25 ms RTT; r=2→1 below
  2.5%), at most one step per 2-epoch cooldown, hard caps r≤2 and r/k≤10%.
- Epochs with <200 authenticated packets do not move the EWMA. Stale feedback
  (>4 ticks without a usable epoch) decays r to 0 — parity is never kept on old
  evidence (fail-closed toward legacy). Invalid config/inputs raise `ValueError`.

## Seeded paired model (emulation, NOT WAN)

Seed 20261218, 10 trials/scenario, 2,000 blocks of k=32, epoch = 25 blocks.
Loss draws (data + parity + retransmission positions) are pre-generated per
trial and shared identically by legacy r=0 / always r=1 / always r=2 / adaptive;
the adaptive arm receives authenticated epoch feedback applied from the next
epoch, so adaptation lag is inside the measurement. A block completes in 1 RTT
if parity recovers its losses, else +1 RTT per retransmission round.

| Scenario | Arm | Mean lat (RTT) | p95 | Wire overhead | Retx blocks | Mean r |
|---|---|---|---|---|---|---|
| low loss 0.1%, RTT 120 ms | legacy / adaptive | 1.031 / 1.031 | 1.0 | 0.10% / 0.10% | 3.11% | 0 |
| | always r=1 / r=2 | 1.001 / 1.000 | 1.0 | 3.13% / 6.25% | 0.07% / 0% | 1 / 2 |
| high loss 3%, RTT 120 ms | legacy | 1.656 | 2.0 | 3.11% | 62.62% | 0 |
| | adaptive | 1.278 | 2.0 | 4.27% | 26.60% | 0.988 |
| | always r=2 | 1.086 | 2.0 | 6.59% | 8.19% | 2 |
| very high loss 8%, RTT 120 ms | legacy | 2.113 | 3.0 | 8.63% | 92.89% | 0 |
| | adaptive | 1.610 | 3.0 | 9.65% | 53.17% | 1.950 |
| burst loss (Gilbert), RTT 120 ms | legacy | 1.303 | 2.0 | 2.65% | 28.12% | 0 |
| | adaptive | 1.201 | 2.0 | 5.02% | 18.27% | 1.034 |
| spike 5% → clean 0.1% | adaptive | 1.109 | 2.0 | 2.69% | 10.17% | 0.700 |
| | always r=1 | 1.159 | 2.0 | 3.94% | 14.68% | 1 |
| oscillating 3% / 0.1% | adaptive | 1.169 | 2.0 | 3.34% | 16.18% | 0.836 |
| | always r=1 | 1.140 | 2.0 | 3.71% | 13.38% | 1 |
| high loss 3%, RTT 20 ms | adaptive = legacy | 1.653 | 2.0 | 3.10% | 62.39% | 0 |

## Honest negatives

1. **p95 barely moves.** Except at low loss, p95 stays 2.0 RTT (3.0 at 8% loss)
   in every arm — parity cuts the *mean* and retx-block share, not the tail
   block that still needs retransmission.
2. **Threshold choice leaves gain on the table.** At 3% loss the controller
   holds r=1 (r=2 needs ≥4%), so always-r=2 is much faster in mean latency
   (1.086 vs 1.278 RTT) for +2.3 pp wire overhead. Whether that trade is worth
   it is a policy/capacity question the model cannot answer.
3. **Burst loss defeats small r.** Parity is lost inside the same burst or the
   burst exceeds r: adaptive ≈ always-r=1, 18.27% of blocks still retransmit,
   overhead nearly doubles vs legacy (5.02% vs 2.65%).
4. **Oscillation punishes adaptation lag.** Adaptive is *worse* than always-r=1
   in mean latency (1.169 vs 1.140) while saving only 0.37 pp overhead —
   hysteresis/cooldown keep parity into clean phases and arrive late to dirty
   ones.
5. **The RTT gate is a bet.** At 3% loss / 20 ms RTT adaptive is exactly legacy
   and forgoes the latency gain; a latency-sensitive workload on a short path
   would want parity the gate refuses.
6. **Unmodelled costs can erase the gain.** GF encode CPU (in-repo measurement:
   ~14% of a core at 1 Gb/s for naive scalar r=2), block-completion wait, and
   congestion response are not in the model. At a saturated bottleneck the wire
   overhead above is a direct goodput tax against the 95%-of-direct goal.

## Non-claims and gates

Seeded emulation of one flow's block completion only. No WAN, 95%, ZK, or
anonymity claim; no codec, no wiring. Promotion requires: an actual FEC codec
with CPU measurement (SIMD GF or equivalent) at target rate, authenticated
loss/RTT feedback plumbing from the ACK path, a capacity policy for the
overhead-vs-latency trade (item 2), burst-loss measurement on a real path to
size r/interleaving, and two-host measurement (hosts/cost = Lucas's gate).
Backend ZK remains a separate gate, untouched.
