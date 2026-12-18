# SACK-reneging guard gate (experiment, opt-in, default off)

Status: standalone experiment in
`experiments/native-dataplane/sack_reneging_guard.py`. Not wired into
the sender, RACK, TLP, framing, or `pir_rpc`. No wire format is
defined here. No WAN, 95%, ZK, or anonymity claim; the paired model
is a seeded emulation, labelled not-WAN, with no hosts. Hosts/cost
for any WAN campaign and the ZK backend remain Lucas's gates.

## Gap

Aggregated/range SACK and RACK assume a SACKed segment is delivered
and invite the sender to discard its retransmit copy. ACK
authentication (HMAC) proves *who* ACKed, and the queued
optimistic-ACK guard (night36) proves receipt *at ACK time* — its
gate doc explicitly leaves open that the receiver may still renege
afterwards. A receiver that SACKs segments beyond a hole and then
drops them (hostile, buggy, or memory-pressured; the failure RFC
2018 warns senders about) leaves a discarding sender with no copy
when the hole fills and the cumulative point stalls at the reneged
segment: recovery degrades to a stall timeout plus an
application-level re-fetch, or a reset. Grep `reneg` over the
night1–36 manifests finds only that night36 non-claim; no slice
covers retention or withdrawal detection.

## Design (clean-room)

- Default `off` = legacy exact (labelled): SACKed segments are
  discarded from the retransmit buffer immediately, later SACK
  withdrawals are ignored, and discarded segments are reported
  `unrecoverable` when the cumulative point reaches them.
- Enabled requires `authenticated_ack=True` (fail-closed): without
  it, forged SACK withdrawals could force retransmits and SACK
  distrust.
- A SACKed segment is retained until the cumulative ACK covers it.
  Absence from `confirm_withdrawals` (default 2) consecutive
  *informative* ACKs (ACKs carrying SACK blocks) while still above
  the cumulative point confirms reneging: the guard requests
  retransmission of the retained copy and counts a strike. After
  `strike_limit` (default 2) confirmed events, SACK trust is
  withdrawn (`sack_credit_allowed=False`; SACK becomes a hint only)
  while cumulative ACKs keep working, so the guard cannot deadlock
  the connection. Reappearance in a SACK resets the withdrawal
  counter; empty/dupack/truncated ACKs and stale reordered ACKs are
  never withdrawal evidence.
- Retention is capped (`max_retained_segments` /
  `max_retained_bytes`); at the cap, SACK credit stops instead of
  memory growing without bound. Invalid config/inputs, ACK/SACK
  beyond what was sent, non-contiguous registration, and clock
  regression fail closed with `ValueError`.

## Paired seeded model (emulation, not WAN)

Seed 20261218, 4,000 trials/arm, same seed per trial index (draws
diverge once behaviour diverges — not identical-draw pairing).
Round-based bulk transfer driven through the real guard: 240
segments × 1,200 B, window 32, receiver window 64, loss 3%, RTT
lognormal (median 60 ms, σ 0.5), RTO fallback retransmits the hole
after 3 rounds without cumulative progress. A reneging receiver
drops each segment with probability 10% at its first SACK beyond a
hole; legacy then pays a 1,000 ms stall + re-fetch RTT per reneged
segment it no longer holds.

- Reneging: legacy mean **22,141.53 ms** (p50 22,629.93; p95
  33,883.33), **19.27** stall+re-fetches/trial vs guard mean
  **2,924.31 ms** (p50 2,431.63; p95 6,794.61), **0** re-fetches,
  7.12 confirmed reneged/trial, 5.99 RTO hole retransmits/trial.
  The counts differ because distrust stops further SACK credit (and
  thus further reneging opportunities) and draws diverge; this is
  not "19 events healed", it is two different trajectories.
- Honest: identical time (mean 584.21 ms both arms, sent 247.45
  both) — the guard buys nothing without reneging. Its cost is
  memory: peak retained mean **34,431.9 B** (p95 61,200 B),
  102,800.7 retained byte-rounds/trial vs 0 legacy.
- SACK-block truncation (30%/70%) and ACK replay/reordering
  (30%/70%) arms: **0 spurious retransmits**, identical completion
  time. In this round-based model the cumulative point usually
  advances each round, so replayed ACKs are stale no-ops and the
  SACK set is usually one block; the model therefore does *not*
  stress the false-positive path hard — the unit tests cover
  reappearance-reset and empty-ACK rules directly.

## Honest negatives

1. **Memory is the price, and it is pinnable.** Honest peak
   retention is ~34 KB mean / 61 KB p95 for a 288 KB transfer in
   the model, and a receiver that SACKs everything while never
   advancing the cumulative point pins retention at the configured
   cap (default 4,096 segments / 8 MiB) per connection. The cap
   bounds it; it does not make it free. Per-class opt-in and cap
   sizing against real rwnd/BDP are promotion questions.
2. **Detection is slow by construction.** Confirmation needs 2
   informative ACKs, so each reneged segment can stall the
   cumulative point for rounds; the guard arm still needed 5.99
   RTO hole retransmits/trial and took ~5× the honest time
   (2,924 vs 584 ms). Lowering `confirm_withdrawals` to 1 trades
   this against false positives from truncation/reordering.
3. **All-reneged blind spot.** If the receiver reneges on
   everything and SACKs nothing, no informative ACK arrives and
   withdrawal is never confirmed; only the sender's RTO/cumulative
   stall recovers. The informative-ACK rule is what prevents
   dupack/truncation false positives — the blind spot is its cost.
4. **Distrust is a blunt lever.** After 2 confirmed events SACK
   credit stops for the connection; a receiver that reneges twice
   early (or is falsely convicted twice) loses SACK/RACK benefit
   for the rest of the transfer. No trust recovery/epoch resync is
   designed here.
5. **Model limits.** One connection, round-based, adversary drops
   10% of first-SACKed segments, stall/re-fetch cost is an assumed
   1,000 ms + RTT, and legacy is assumed to discard on SACK (a
   sender that already retains until cumulative ACK — as RFC 2018
   recommends — needs only the detection/distrust half). Numbers
   are trajectory arithmetic under those assumptions, not measured
   distributions.

## Promotion questions (not solved here)

- Does the real sender discard on SACK today, and where would
  retention live relative to RACK/TLP flight accounting?
- Cap sizing vs rwnd, per-class opt-in (bulk vs control/PIR), and
  interaction with the optimistic-ACK guard (receipt proof +
  retention) and partial reliability (expiry vs retention).
- Trust recovery after distrust, epoch/resync on path migration,
  and `confirm_withdrawals` tuning against real ACK
  truncation/reordering rates (gate: hosts/cost).
