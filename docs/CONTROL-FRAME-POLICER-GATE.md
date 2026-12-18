# Control-frame ingress policer gate (opt-in, default off)

Status: experiment decision model only. No wiring in sender/RACK/TLP/
framing/`pir_rpc`; default `off` is the exact legacy (every well-formed
control frame admitted immediately, nothing coalesced or dropped).
Seeded emulation evidence only — not WAN, no speed-vs-surface claim.

## Gap

Nothing bounds the *processing cost* of control frames a peer sends on
an established connection. ACK decimation (night15) is cooperative
sender-side generation — a flooding peer does not cooperate. The
optimistic-ACK guard (night36) validates ACK semantics, but every
flood frame is still processed downstream to be judged. The
stream-reset guard (night39) counts one frame type. The PIR token
bucket in `pir_rpc` admits PIR requests, not data-plane control.
DRR/urgency (night34/44) and pacing shape *egress*. A peer flooding
duplicate/signal ACKs, window updates or pings burns shared relay CPU
and queues legitimate control behind junk. This gate is that decision
only: per connection, per control class, admit / coalesce / drop.
Reset frames are deliberately not a class (night39 owns reset churn);
offering one fails closed as an unknown kind.

## Mechanism (`experiments/native-dataplane/control_frame_policer.py`)

- Separate token buckets per class, so a ping flood cannot starve
  ACKs: `ack_cumulative` 2000/s burst 64, `window_update` 500/s
  burst 32, `ack_signal` 200/s burst 16, `ping` 10/s burst 4
  (defaults invented for the model, not measured from a real relay).
- Coalescible classes (`ack_cumulative`, `window_update`) carry
  monotonic cumulative values: stale values drop, over-rate values
  merge into a single pending slot keeping the maximum, released by
  `poll()` on refill. Pending state is bounded by construction
  (≤1 frame per coalescible class) and coalescing loses no
  information, only ACK-clock granularity. Window credit is never
  revoked (night28), so a lower update is stale by construction.
- `ack_signal` (dup/SACK-hole/ECN) is *not* coalescible and *not*
  stale-droppable — it carries loss information — so it gets a strict
  bucket and excess drops counted. Same for `ping`.
- Enabling requires `authenticated_control=True`, and every offered
  frame must be authenticated (raise + count otherwise, budget
  untouched). Honest scope: this bounds downstream processing *after*
  authentication; it does not bound parse/HMAC-verify cost of
  unauthenticated junk, which belongs to the cookie/flow-admission
  layer. Clock regression, unknown kind, bad value/config fail closed.

## What the seeded model actually shows (honest summary)

Seed 20261218, 20 trials, identical pre-generated workloads per arm;
one shared downstream CPU queue, invented 50 µs/frame service cost;
legit ACKs 32 KiB of data each; metric = ACK *information* latency
(time until an admitted ACK covering that value finishes processing),
median of per-trial p95. Full numbers in the local `paired-results.json`.

- Flood (legit 1600 ACK/s ≈ 50 MiB/s + attacker connection at
  30k signal-ACK/s + 10k ping/s, 1 s): downstream frames
  **41,695 → 1,839** (22.7× fewer), legit ACK p95 **1,029 ms →
  0.076 ms**, same 1,611 legit ACKs covered. This is the whole point:
  shared-CPU protection, not throughput creation.
- Stale cumulative flood (20k/s stale ACKs, 0.5 s): downstream
  10,837 → 794, legit p95 39.9 → 0.063 ms — but all 10,837 offers
  still touched the policer; parse/auth cost is not saved.
- **Negative — ACK-clock cap:** legit 6,400 ACK/s (≈200 MiB/s) against
  the default 2,000/s bucket admits 2,064 ACKs/s, an ACK-clock
  throughput proxy of **64.5 vs 199 MiB/s**, p95 0.52 vs 0.11 ms,
  max single-ACK jump 352 KiB. A byte-counting sender (ABC, night17)
  recovers the bytes but bursts; a per-ACK-clocked sender is capped
  at `rate × bytes-per-ACK`. Sizing the bucket to 8,000/s makes the
  policer transparent in the same workload — the rate must be sized
  from the real ACK rate (throughput ÷ frame ÷ decimation), not
  guessed.
- **Negative — ACK compression:** a legitimate 500-ACK burst after
  idle admits 65 ACKs and releases the rest as one **13.6 MiB**
  cumulative jump. Information latency improves (p95 23.8 → 3.25 ms)
  but the ACK clock arrives as a single step: downstream burst
  sending unless pacing/TSQ (night33) absorbs it.
- **Negative — signal bucket drain:** a noisy stream on the same
  connection spending the signal bucket leaves legitimate loss
  signals 1-of-10 admitted; the 3-dup fast-retransmit threshold is
  never reached inside the window (legacy: 3rd at 5.25 ms), so
  recovery falls back to TLP/RTO. Per-stream signal buckets or a
  reserved share would be needed before wiring; not modelled.
- **Negative — scope:** authenticated-only accounting means a
  pre-auth flood still costs parse + HMAC verify per frame; the
  policer is not a substitute for cookie/flow admission, and rates
  here are invented, not relay-measured.

## Non-claims and promotion gates

Seeded emulation of one CPU queue only. No WAN/95%/ZK/anonymity claim,
no privacy percentage, 1-hop bulk and PIR-only-discovery unchanged.
Promotion requires: rates sized from measured relay ACK/control
rates, a decision on per-stream vs per-connection signal buckets,
interaction checks with decimation (night15), ABC (night17), TSQ
(night33) and the reset guard (night39), and two-host measurement
(hosts/cost = Lucas's gate; ZK backend gate untouched).
