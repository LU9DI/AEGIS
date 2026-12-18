# F-RTO spurious-timeout gate (experiment, opt-in, default off)

Status: experiment only, no wiring in sender/RACK/TLP/PRR/SACK/`pir_rpc`.
Base `87ac3b7` (#225). No WAN, 95%, ZK or anonymity claim; hosts/cost
WAN and the ZK backend remain Lucas's gates.

## Gap

DSACK undo (night12) repairs a spurious *fast retransmit*; the RTO
estimator (night11) sets the timer. Nothing repairs a spurious
*timeout*: a delay spike longer than the RTO collapses `cwnd` to 1
although every original segment was merely late, and legacy pays a
full slow-start regrowth for a loss that never happened.
`grep -ri 'f-rto|5682'` over src/docs/experiments and the queued
night manifests returns 0 hits at base.

## Mechanism (`experiments/native-dataplane/frto_spurious_timeout.py`)

RFC 5682 spirit with an Eifel-style causality test. On RTO: snapshot
`(cwnd, ssthresh)`, collapse exactly as legacy
(`ssthresh=max(flight/2,2)`, `cwnd=1`), retransmit the oldest
unacked segment. Restore the snapshot (hard cap, once per episode)
only if an ACK both cumulatively covers original data beyond the
retransmitted segment **and** arrives `< min_rtt` after the
retransmit — too early to have been caused by it. A real hole filled
by the retransmit releases buffered data with an identical ACK jump,
but only after ≥ 1 RTT, so it is classified inconclusive and legacy
stands. Restore emits `rto_backoff_hint` for the night11 estimator.
No probe segment: zero extra wire bytes.

Fail-closed: enabling requires `authenticated_ack=True` (merged
ACK-HMAC channel; a forged early covering ACK is a cwnd-restore
oracle). ACK beyond `snd_max`, clock regression, inconsistent
flight, invalid config → `ValueError`/no action. After
`max_consecutive_restores` (default 3) consecutive restores the gate
forces legacy until a non-restore episode — repeated spikes are an
estimator problem, not a restore loop. Default `off` = legacy exact.

## Evidence (seeded paired emulation, not WAN)

Seed 20261218, 4,000 paired trials, RTT = 1, backlog `8*cwnd0`,
`cwnd0` U{16..64}, mix 40% spurious / 40% real loss with buffered
data / 20% spurious with covering ACK lost. Numbers in the night19
manifest; raw output in `paired-results.json` (local artifact).

Honest negatives: spurious ACKs landing at/after `min_rtt` are
missed (detection is well under 100%) and pay full regrowth; lost
covering ACKs gain exactly nothing; a stale overestimated `min_rtt`
after a path change makes real hole-fill ACKs look causal, restoring
cwnd into real loss at a substantial modelled rate — `min_rtt`
freshness is a promotion precondition, not a detail; restore is an
instant cwnd burst pacing must absorb; real loss itself is unhelped.

## Promotion preconditions

Arbitrate with DSACK undo (night12, same snapshot-restore shape —
one undo owner per flight), RACK/TLP timers, pacing (restore burst)
and the RTO estimator (backoff hint must be consumed, `min_rtt`
must be path-fresh). Merge only with CI green after approval.
