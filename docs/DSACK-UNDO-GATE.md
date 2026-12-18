# DSACK undo gate — spurious-retransmit cwnd restore (opt-in, model only)

Status: experiment, default OFF, no wiring into sender/RACK/TLP/PIR. Seeded
emulation only; no WAN/host claim. Hosts/custo WAN e backend ZK seguem gates
de Lucas.

## Gap

Every loss signal halves cwnd and nothing ever revisits whether the
retransmission was spurious (original merely reordered/delayed, or an early
RTO — the night11 RTO model measured spurious timeouts at 0.1–2.05% of
flights under jitter/spikes). RACK, the adaptive reorder guard and TLP try
to *avoid* spurious retransmits; once one fires, the collapse stands until
AIMD climbs back. Classic TCP recovers with DSACK (RFC 2883: receiver
reports the duplicate range in the first SACK block) + Eifel/DSACK undo
(RFC 3522/4015: restore pre-loss cwnd/ssthresh once, on proof). Grep of
src/docs/experiments: `dsack|eifel` = 0 hits; neither half exists. This is
the recovery complement to the avoidance slices, not a repeat of them, and
it is what makes a more aggressive RTO (night11) affordable: spurious
timeouts stop costing a full AIMD climb.

## Slice

`experiments/native-dataplane/dsack_undo.py`:

- `ReceiverDsack` — tracks cumulative ACK + SACKed ranges; a segment below
  the cumulative point or overlapping a SACKed range yields a `DsackBlock`
  carrying the duplicate subrange (partial overlaps report only the
  duplicate part). Cumulative ACK regression and invalid ranges raise.
- `SenderUndo` — on a loss event, snapshots cwnd/ssthresh and applies the
  legacy halving (`max(4, cwnd/2)`). A DSACK restores
  `restore_fraction` (default 1.0) of the reduction only if it names the
  current loss flight, lies wholly inside a range retransmitted in that
  flight, and no undo has fired for that flight. A newer loss event
  supersedes the pending one (late DSACK = stale, rejected). Restore is
  hard-capped at the pre-loss snapshot: no input inflates cwnd above it.
- Fail-closed: `enabled=True` without `authenticated_ack=True` is refused
  at construction — an unauthenticated DSACK is a cwnd-inflation oracle.
  The merged ACK-HMAC slice is the intended authentication source; wiring
  must prove that channel before enabling. Default OFF = legacy exactly
  (halving stands, DSACK ignored).

## Paired evidence (seed 20261218, identical per-round draws, both arms)

Round-based AIMD emulation, not WAN: 300.000 segments, capacity
100 segments/round, inflight cap 1,2×BDP, spurious/real loss events per
round at the stated rates, genuine DSACK lands one round after a spurious
event. Completion in rounds (lower = faster); excess = segment-rounds sent
above capacity (queue proxy).

| Regime | Legacy rounds | Undo rounds | Ratio | Undos | Excess legacy → undo |
|---|---|---|---|---|---|
| clean | 3013 | 3013 | 1.000 | 0 | 59.038 → 59.038 |
| spurious 0,5%/round | 3231 | 3030 | 0.938 | 18 | 43.235 → 57.333 |
| spurious 2%/round | 4374 | 3087 | 0.706 | 67 | 15.805 → 53.893 |
| mixed 1% + 1% | 4179 | 3533 | 0.845 | 32 | 20.422 → 33.881 |
| real loss 2%/round | 4179 | 4179 | 1.000 | 0 | 20.422 → 20.422 |
| forged DSACK, real loss 2% | 4179 | 3013 | 0.721 | 66 false | 20.422 → 59.038 |

DSACK wire overhead ≤ 0,0002% of payload (8-byte block per spurious event).

## Honest negatives

- Queue cost is real: undo keeps cwnd near the inflight cap, so excess
  above capacity rises 1,3–3,4× in spurious regimes. On a shared bottleneck
  that is latency imposed on others; `restore_fraction < 1` or a lower
  inflight cap trades some completion gain for queue. Not tuned here.
- Forged DSACK (authentication assumed broken) is bounded — 66 false undos
  never push mean cwnd past the 120-segment cap/snapshot — but still
  erases every congestion response: completion flatters the attacker flow
  (0.721×) while excess triples. This is why enabling without the
  authenticated ACK channel is refused, not merely discouraged.
- No benefit where there is nothing spurious: clean and real-loss regimes
  are bit-identical to legacy. Undo is insurance against reorder/early-RTO,
  not a congestion-control improvement.
- Model limits: steady-state AIMD only (no slow start, no cwnd validation
  after idle, one DSACK delay = exactly 1 RTT, loss events exogenous
  rather than queue-driven, single flow). Real reorder distributions and
  DSACK delay variance need the WAN/host gate.

## Non-claims / promotion gates

No WAN, 95%, ZK or anonymity claim; 95% remains speed vs surface on the
redesigned path (private PIR discovery + 1-hop bulk + cache), and this
slice only protects bulk cwnd from spurious collapse. Promotion requires:
wiring proof that DSACKs ride the authenticated ACK channel, interaction
check with RACK/TLP/RTO slices (who owns the loss flight), queue-cost
tuning (`restore_fraction`, inflight cap) under a shared-bottleneck model,
and real-path reorder data behind the hosts/custo gate.
