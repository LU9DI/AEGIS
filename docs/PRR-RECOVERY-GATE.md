# Proportional Rate Reduction recovery gate (experiment, not wired)

Status: opt-in model only. Nothing in the sender, RACK, TLP, DSACK-undo or
`pir_rpc` imports `experiments/native-dataplane/prr_recovery.py`.
Default `enabled=False` is the labelled legacy baseline (cwnd cut to
ssthresh at recovery entry; each ACK releases `max(0, ssthresh - pipe)`).
That baseline is a model assumption, not a verified description of current
wire behaviour. `prr|proportional.rate` = 0 occurrences in the local
checkout src and in queued night manifests at base `87ac3b7`; ECN/DCTCP
and PLPMTUD were discarded as already existing.

## Policy

RFC 6937-style PRR over one recovery episode, in segments:

- `pipe > ssthresh`: cumulative send target
  `ceil(prr_delivered * ssthresh / recover_fs)`; release only the gap.
- `pipe <= ssthresh` (SSRB): release at most the newly delivered count,
  bounded by the reopened window including what this ACK freed.
- `delivered` counts ACKed **or SACKed** segments when first reported;
  the hole-filling cumulative ACK newly delivers only the retransmission
  while `pipe` drops by all previously SACKed data. That asymmetry is
  exactly what makes legacy dump the window and PRR not.
- Hard cap `max_burst_per_ack` (default 16) on any single ACK.

Fail-closed: enabling requires `authenticated_ack=True` (delivered count
drives emission; a forged ACK stream is a send-rate oracle — intended
source is the merged ACK-HMAC channel). Invalid config/episode args,
negative delivered/pipe, ACK outside an episode, or double `begin` raise
`ValueError`; nothing falls back to a larger allowance.

## Evidence (seeded emulation, not WAN)

Seed 20261218, 2,000 paired trials, flight 120, ssthresh 60, ACK batches
uniform 1..8 newly delivered, hole-fill ACK after ~1/6 delivered drops
`pipe` by ~58% of flight while delivering 1:

| metric (p50 unless noted) | legacy | PRR |
|---|---|---|
| max single-ACK burst | 31 (p95 35) | 8 (p95 8) |
| ACKs to emit ssthresh | 13 | 17 |
| total emitted over episode | 128 | 109 |

Honest negatives: PRR emits ssthresh **later** (17 vs 13 ACKs — the
proportionality is bought with refill latency); total emitted exceeds
ssthresh in both arms because the window keeps refilling as `pipe` drains
over the whole episode, so PRR is not a total-volume reduction; and
pacing is already merged, so wire-level burst absorption may already
cover much of this — PRR's residual value is ACK-clock proportionality
and cwnd accounting during recovery, to be arbitrated before wiring.

## Non-claims / gates

No WAN, 95%, ZK or anonymity claim. ACK-batch and hole-fill parameters
are stated assumptions, not measurements. Interaction with RACK/TLP
timing, DSACK undo, pacing quantum and the authenticated-ACK channel
must be arbitrated before any wiring. Hosts/cost for WAN and the ZK
backend remain Lucas's gates, untouched.
