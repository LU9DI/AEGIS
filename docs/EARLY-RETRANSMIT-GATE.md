# Early Retransmit + Limited Transmit gate (experiment, not wired)

Status: opt-in model only. Nothing in the sender, RACK/TLP, PRR, SACK or
`pir_rpc` imports `experiments/native-dataplane/early_retransmit.py`.
Default `enabled=False` is the labelled legacy baseline: fast retransmit
only on the 3rd consecutive duplicate ACK, no new data clocked out by
duplicate ACKs. That baseline is a model assumption, not a verified
description of current wire behaviour.
`limited transmit|early retransmit` = 0 occurrences in the local checkout
src/docs/experiments and in queued night manifests at base `87ac3b7`;
merged TLP probes only after a timer (`PTO=max(10,2*SRTT)`) and RACK
needs time/SACK evidence — neither acts on the duplicate-ACK stream.

## Why

With a small flight the legacy threshold is unreachable, not just slow:
lose the first of 2–3 outstanding segments and at most 1–2 duplicate
ACKs can ever arrive, so recovery waits for TLP/RTO while the receiver
is already signalling the hole.

- Early Retransmit (RFC 5827-style): `flight <= 4` lowers the threshold
  to `min(3, ceil(flight/2))` (2→1, 3→2, 4→2); larger flights keep 3.
- Limited Transmit (RFC 3042-style): on each of the first 2 duplicate
  ACKs below threshold, clock out one new segment if unsent data exists,
  `flight < rwnd` and `flight < cwnd + 2`. Its arrival generates the
  extra duplicate ACK that can reach the threshold — this also covers
  near-tail holes in large flights.
- Inside recovery both are inert (PRR, night16, owns that domain).

Fail-closed: enabling requires `authenticated_ack=True` (duplicate-ACK
count drives retransmits and extra sends; a forged stream is a
spurious-retransmit/window-inflation oracle — intended source is the
merged ACK-HMAC channel). Impossible duplicate-ACK counts for the
flight, invalid counts, `max_limited > 2` or `max_er_flight` outside
[2, 8] raise `ValueError`; nothing falls back to a larger send.

## Evidence (seeded emulation, not WAN)

Seed 20261218, 4,000 paired trials (same flight/hole/reorder/unsent and
same duplicate-ACK drop flags, p=0.05, both arms; spacing 1/flight RTT,
one-way 0.5 RTT, RTO assumption 5 RTT):

| class | legacy RTO frac / rtx p50 | enabled RTO frac / rtx p50 |
|---|---|---|
| small flight (2–4) loss | 0.917 / 5.00 RTT | 0.183 / 1.67 RTT |
| app-limited small loss | 0.907 / 5.00 | 0.331 / 1.67 |
| large flight (8–32) loss | 0.176 / 1.66 | 0.083 / 1.66 |
| tail loss | 1.000 / 5.00 | 1.000 / 5.00 |
| reorder, no loss (spurious) | 0.102 | 0.181 |

Honest negatives: spurious retransmits under reordering nearly double
(0.102→0.181) — the lowered threshold fires on reorder extents legacy
rides out; the adaptive reorder guard must arbitrate before wiring.
Tail loss is completely unchanged (no duplicate ACKs exist; TLP/RTO
territory). App-limited flows get no Limited Transmit (0 sends) and
still fall to RTO in 33% of small-flight losses. Limited Transmit
pushes flight above cwnd (mean excess up to 1.5 segment·RTT in large
flights) — queueing the merged pacing must absorb. ACK decimation
(night15) reduces duplicate ACKs themselves, weakening both mechanisms.
Parameters are stated assumptions, not measurements.

## Non-claims / gates

No WAN, 95%, ZK or anonymity claim. Interaction with the adaptive
reorder guard, ACK decimation (night15), RACK/TLP, PRR (night16) and
the authenticated-ACK channel must be arbitrated before any wiring.
Hosts/cost for WAN and the ZK backend remain Lucas's gates, untouched.
