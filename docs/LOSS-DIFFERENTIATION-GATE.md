# Loss differentiation gate (experiment, opt-in, default off, not WAN)

## Gap

Every loss response already in the tree or the local queue treats a loss
epoch the same way: halve (legacy AIMD/CUBIC-style beta), follow a model
(BBR), a delay gradient (LEDBAT/inflight-cap), or an ECN alpha
(AccECN/DCTCP). Nothing *classifies the cause of a loss epoch* before
choosing the response. On a path whose losses are mostly non-congestion
(last-hop radio, policer, corruption) halving per loss epoch caps
throughput at the Mathis bound even with an empty bottleneck queue; on a
congested path a mild response instead keeps the queue full and steals
share from legacy flows. This slice is the classification decision only:
one authenticated feedback epoch in, a cwnd multiplier (beta) out. It does
not send, pace, retransmit, or wire into sender/RACK/TLP/framing/`pir_rpc`.

## Semantics

- Default `enabled=False` = exact legacy: loss epoch beta 0.5, clean epoch
  1.0, feedback validated then ignored, no classifier state kept.
- Enabling requires `authenticated_feedback=True` at construction (loss /
  ECN / RTT / BDP counts from the authenticated ACK/control path);
  otherwise construction raises — a forged "no queue, no ECN" report would
  be an oracle for ignoring congestion. Unauthenticated, stale
  (>4-tick gap), too-small (<8 packets), or BDP-estimate-missing epochs
  fail closed to beta 0.5 and are counted; they never earn a mild response.
- A loss epoch is congestion (beta 0.5) if **any** signal fires: ECN marks
  ≥2 and ≥1% of sent; queue delay (rtt − min_rtt) ≥ max(10 ms, 25% of
  min_rtt); mass loss ≥ max(8, 10% of sent); or inflight above the
  bottleneck, sent > 1.10 × `bdp_packets` (authenticated delivery-rate ×
  min-RTT estimate, consumed here, not computed here). The BDP guard is
  what survives ECN bleaching / RTT flattening.
- Only with every signal clear is the epoch non-congestion (beta 0.85), at
  most 3 times consecutively, then a forced full cut + 2 full-only cooldown
  epochs, bounding any persistent misclassification.
- Invalid config/inputs raise `ValueError` (fail-closed).

## Seeded paired model (emulation, NOT WAN)

Seed 20261218, 10 trials/scenario, 800 epochs (150 warmup excluded),
epoch = 1 base RTT, one AIMD sender (cwnd +1 clean epoch, ×beta once per
loss epoch), bottleneck cap packets/epoch with drop-tail queue = cap,
queue delay = q/cap × base RTT, ECN marking ramping from q ≥ cap/4,
random loss before the bottleneck. Loss positions and jitter are
pre-generated per trial and shared identically by all arms (paired); arms
differ only in the beta law. The differentiated arm runs the real
classifier on authenticated feedback whose `bdp_packets` is a windowed
maximum (last 10 epochs) of packets served — the stand-in for a
delivery-rate × min-RTT estimate, lag included. Goodput is packets/epoch;
in the random-loss rows cap=120 is never saturated, i.e. the loss response
itself is the bottleneck being measured.

| Scenario | Legacy | Diff | Oracle | Always-mild | Diff mild/full epochs |
|---|---|---|---|---|---|
| random 0.5% cap120 | 17.32 (qd 0/0) | **33.33** (0/0) | 33.46 | 33.46 | 125/1 |
| random 1% cap120 | 11.93 (0/0) | **22.96** (0/0) | 23.09 | 23.09 | 168/1 |
| random 2% cap120 | 8.85 (0/0) | **16.07** (0/0) | 16.33 | 16.33 | 212/5 |
| congestion only cap40 | 36.57 (15/72) | 36.57 (15/72) | 36.57 | 40.00 (72/80) | 0/30 |
| mixed random 0.1% cap40 | 31.48 (8/58) | **35.29** (11/67) | 35.22 | 39.63 (56/80) | 19/27 |
| hidden signals (ECN bleached + RTT flat) cap40 | 36.57 (15/72) | 36.57 (15/72) | 36.57 | 40.00 (72/80) | 0/30 |
| jitter ±30 ms, random 1% | 13.15 (0/0) | 20.27 (0/0) | 23.95 | 23.95 | 116/24 |
| spurious ECN 5%, random 1% | 12.78 (0/0) | 21.49 (0/0) | 23.80 | 23.80 | 141/11 |
| cross-traffic queue 30 ms, random 1% | 12.31 (0/0) | 12.31 (0/0) | 23.25 | 23.25 | 0/97 |
| hidden signals + BDP estimate inflated 2× cap40 | 36.57 (15/72) | 40.00 (72/80) | 36.57 | 40.00 (72/80) | 101/0 |
| short base RTT 10 ms, congestion cap40 | 36.57 (2/9) | 36.57 (2/9) | 36.57 | 40.00 (9/10) | 0/30 |

(qd = queue-delay mean/p95 ms. A fifth arm, diff without the BDP guard,
equals diff everywhere except hidden-signals, where it degenerates to
always-mild: 40.00, qd 72/80, 101 mild / 0 full.)

Two-flow pairs (legacy A vs B, shared queue): congestion cap40 diff share
**0.500** (19.43 vs 19.43 pkt/epoch) vs always-mild share **0.807**
(7.70 vs 32.30 — the theft the classifier exists to prevent); random 1%
cap120 diff share **0.647** (12.81 vs 23.48).

## Honest negatives

1. **Signals are path-wide, not per-cause.** With 30 ms of cross-traffic
   queue in the measured RTT, every random-loss epoch classifies as
   congestion and the gain is exactly zero (12.31 = legacy, oracle 23.25).
   The classifier cannot tell *whose* queue it is.
2. **The BDP guard is only as good as the estimator.** Inflate the estimate
   2× (stale windowed-max after a capacity drop / route change) with
   ECN/RTT hidden and diff degenerates to always-mild (qd 72/80 ms, 101
   mild / 0 full). Without the guard at all, hidden signals alone do the
   same. Estimator freshness is a promotion requirement, not a detail.
3. **Noise erodes the gain.** ±30 ms RTT jitter: 20.27 vs oracle 23.95
   (24 false-congestion epochs); 5% spurious ECN marking: 21.49 vs 23.80.
   Clean-signal rows sit at ~99% of oracle only because the signals are
   clean; do not read them as expected field performance.
4. **Fairness is asymmetric.** Against a legacy flow under random loss the
   differentiated flow takes 64.7% share. That is the intended recovery if
   the loss is truly non-congestion, and indistinguishable from theft if
   the classification is wrong; universal adoption re-equilibrates, mixed
   adoption does not.
5. **Queue delay is not improved.** In congestion/mixed rows diff matches
   legacy goodput and queue delay (mixed qd mean 11 vs legacy 8 ms —
   slightly worse, buying +12% goodput). This is a throughput-under-loss
   mechanism, not a bufferbloat fix; CoDel/FQ-CoDel/LEDBAT own that axis.
6. **Model limits.** Single bottleneck, fluid epoch service, AIMD only
   (no CUBIC/BBR interaction, no pacing/RACK/TLP, no reordering, loss
   before the bottleneck, ECN ramp invented, BDP stand-in is served-count
   windowed-max, not a real delivery-rate estimator). Epoch = 1 RTT with
   as few as 8 packets is below what a real wiring should aggregate.

## Non-claims / promotion gates

No WAN, 95%-of-surface, ZK, or anonymity claim; hosts/cost for any WAN
measurement and any ZK backend remain Lucas's gates. Promotion requires:
authenticated per-epoch loss/ECN/RTT plumbing from the ACK path, a real
delivery-rate BDP estimator with measured staleness under capacity drops,
epoch aggregation policy, interaction study against CUBIC/BBR/AccECN arms
already queued, mixed-adoption fairness measurement, and two-host
measurement before any wiring into the sender.
