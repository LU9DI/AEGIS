# Partial-reliability deadline abandonment (opt-in, default off)

Status: experiment, standalone. Not wired into sender/framing/`pir_rpc`.
No WAN/95%/ZK/anonymity claim. Hosts/cost/ZK remain Lucas's gates.

## Gap

Delivery is fully reliable and in-order per stream: one lost head
frame blocks every later frame (head-of-line) until retransmission
succeeds, even when the application would rather skip a stale frame
(telemetry, presence, superseded control state) than receive it
late. There is no lifetime/abandonment concept in the queued slices
or the sender.

## Slice

`experiments/native-dataplane/deadline_abandonment.py`: clean-room
partial reliability in the spirit of SCTP PR (RFC 3758), not a wire
format.

- Default `off` = legacy exact (labelled): nothing expires, abandon
  notices are ignored, the receiver waits for the head frame.
- Enabled: a frame may carry `lifetime_ms` (10 ms–60 s); unacked at
  `enqueued + lifetime` (queued or in flight) it is abandoned and
  `expire()` returns explicit per-stream notices (batched, cap
  1,024 seqs). The receiver skips exactly those seqs and releases
  buffered successors in order. Reliable frames (no lifetime) are
  never abandoned. Notices are idempotent; a late ACK after abandon
  is a counted no-op, never a resurrection; a notice for a buffered
  but undelivered seq drops it (sender gave up before the ACK).
- Fail-closed: enabling requires `authenticated_ack=True` — a forged
  abandon notice is a data-deletion primitive. Duplicate seqs,
  unknown ACKs, out-of-range lifetimes, clock regression and cap
  overflow raise `ValueError`.

## Evidence (seeded emulation, not WAN/netem)

Seed 20261218, 4,000 paired trials/arm, same draws; head frame +
follower, RTT lognormal (median 80 ms), queue lognormal (median
30 ms), P(head lost)=8%, RTO=max(200 ms, 2.5·RTT). Follower
in-order delivery:

| Arm | p50 | p95 | mean | head abandoned | spurious |
|---|---|---|---|---|---|
| legacy off | 86,13 ms | 254,58 ms | 110,23 ms | 0% | 0% |
| lifetime 400 ms | 86,13 ms | 254,58 ms | 108,68 ms | 8,6% | 0,18% |
| lifetime 200 ms | 86,13 ms | 200,00 ms | 101,90 ms | 11,2% | 2,78% |
| lifetime 100 ms | 86,13 ms | 181,15 ms | 94,42 ms | 34,2% | 25,75% |
| lifetime 50 ms | 81,50 ms | 181,15 ms | 92,76 ms | 83,4% | 75,0% |
| 200 ms + notice loss 5% | 86,13 ms | 200,00 ms | 102,12 ms | 11,2% | 2,78% |

Negatives, honestly: **(1)** the gain is tail-only — p50 never moves
at sane lifetimes, and 400 ms buys no p95 at all (expiry lands after
most RTO recoveries). **(2)** Lifetime is a sharp policy tradeoff:
100 ms already abandons 25,75% of deliverable heads, 50 ms abandons
75% — the application must resync/repair that data itself, a cost
this model does not charge. **(3)** A lost abandon notice (5%)
erodes mean gain and, without a cumulative watermark/repeat-notice
design (not in this slice), a single lost notice can re-block the
stream until retransmission — the notice channel needs the same
reliability thinking as the data. **(4)** Abandonment interacts
with cwnd/RACK accounting (abandoned ≠ lost for congestion
purposes) — not modelled; wiring must not let abandonment hide
congestion loss.

Promotion requires: per-class lifetime policy from real application
staleness budgets, notice reliability design (watermark + repeat),
congestion-accounting decision, and real loss/RTT distributions
(hosts/cost gate).
