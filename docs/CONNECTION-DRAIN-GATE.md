# Connection drain gate (opt-in, experiment)

Status: local experiment slice (night38), **not wired** into sender, RACK,
TLP, framing or `pir_rpc`. Default `off` = labelled legacy exact
pass-through. Seeded emulation only — no WAN, 95%, ZK or anonymity claim.
Hosts/cost/ZK remain Lucas's gates.

## Gap

Nothing in the night1–37 queue or, per manifest dedupe, in main governs
teardown semantics. Stall watchdog (night27) declares a dead connection,
partial reliability (night35) abandons data by lifetime, blind-RST guard
(night30) challenges unauthenticated resets — but a sender that frees state
the moment the app closes cannot retransmit a lost final flight. The tail
is silently truncated and recovery is left to the app: detect, reconnect,
resend. The larger the final flight and the loss rate, the more often a
"successful" close is actually a truncation.

## Design (clean-room; spirit of QUIC draining, RFC 9000 §10.2, and TCP
lingering close/TIME_WAIT, RFC 9293; not QUIC, not TCP, no wire format)

`experiments/native-dataplane/connection_drain_gate.py` is a pure decision
gate; it sends nothing.

- `begin_close(now, final_seq, unacked_bytes, rto_s)`: with nothing unacked,
  closes complete immediately. Otherwise enters `draining` with a hard
  deadline `now + clamp(6·RTO, 1 s, 30 s)`, retaining the tail.
- Completion requires an **authenticated** cumulative ACK covering
  `final_seq`. Enabling the gate without `authenticated_ack=True` is
  refused (`ValueError`): an unauthenticated FIN/ACK must never fake
  completion or truncate the tail. Unauthenticated ACK/control is ignored
  and counted. ACK beyond `final_seq` (optimistic-ACK territory, night36)
  and ACK regression never complete a drain.
- `poll(now)` returns `retransmit_unacked` at RTO cadence, bounded by
  `max_retransmit_rounds=5`; after the budget, it waits for the deadline.
  At the deadline it closes **incomplete, explicitly** — incompleteness is
  declared to the caller, never hidden.
- New outbound data during drain is rejected (caller backpressures or
  reopens); authenticated inbound data is still admitted (half-close) but
  never extends the deadline. A duplicate `begin_close` is idempotent and
  never extends the deadline (anti-linger). Authenticated peer FIN is
  noted but neither completes our drain nor extends it.
- A tail larger than `max_retained_bytes` (default 8 MiB) is refused
  before teardown (`ValueError`, state stays open): the caller splits or
  waits instead of silently truncating.
- Invalid config/inputs and clock regression fail closed with
  `ValueError`. No silent clamping except the documented deadline clamp.

## Paired seeded model (emulation, not WAN)

Seed 20261218, 4,000 trials/scenario, identical pre-drawn RTT (lognormal,
median 80 ms, σ 0.5), per-segment loss matrix and final-ACK-loss draws for
both arms. Final flight 8 × 1,200 B. Legacy arm is a labelled assumption:
immediate teardown, unauthenticated control accepted, lost final flight ⇒
truncation detected by the app after an assumed 2.0 s, then reconnect
(1 RTT) + resend of lost segments (1 RTT). Drain arm drives the real gate;
retransmits only SACK-missing segments (range SACK exists in main — stated
assumption), duplicates only when the final ACK itself is lost.

| Scenario | Legacy truncated | Legacy complete mean/p95 (s) | Drain incomplete | Drain complete mean/p95 (s) | Drain retrans B | Drain state-s |
|---|---|---|---|---|---|---|
| clean | 0% | 0.092 / 0.185 | 0% | 0.092 / 0.185 | 0 | 0.092 |
| loss 1% | 7.5% | 0.248 / 2.127 | 0% | 0.114 / 0.286 | 95 | 0.114 |
| loss 5% | 33.7% | 0.796 / 2.272 | 0% | 0.196 / 0.569 | 503 | 0.196 |
| loss 15% | 72.6% | 1.612 / 2.346 | 0% | 0.366 / 0.888 | 1,725 | 0.366 |
| final-ACK loss 30% | 0% | 0.092 / 0.185 | 0.1% | 0.211 / 0.711 | 3,842 (all dup) | 0.211 |
| unauth FIN-ACK attacker (loss 1%) | 100% | 2.184 / 2.370 | 0% | 0.114 / 0.286 | 95 | 0.114 |
| blackhole 50% loss | 99.6% | 2.176 / 2.370 | 12.9% | 1.059 / 2.375 | 9,336 | 1.059 |

## Honest negatives

1. **Clean path buys nothing.** Completion is identical; the only effect is
   holding connection state ~1 RTT (0.092 state-s mean) per close. At high
   close rates this is TIME_WAIT-style state accumulation; a global cap on
   concurrent drains is not designed here.
2. **Lost final ACK ⇒ duplicate retransmission.** With 30% final-ACK loss
   the drain retransmits an already-delivered tail (3,842 B mean, all
   duplicates), completion mean more than doubles (0.092 → 0.211 s), and
   0.1% still end declared-incomplete despite full delivery. Receiver dedup
   is assumed, not proven.
3. **Blackhole still fails, slower to declare in the tail.** At 50% loss,
   12.9% of drains end incomplete at the deadline (p95 declaration 2.375 s,
   no better than legacy's assumed 2.0 s detection) while spending 9,336 B
   of retransmissions and 1.06 state-s per close.
4. **Attacker arm depends on the legacy assumption.** If ACK HMAC (merged)
   and the blind-RST guard (night30) are wired, unauthenticated FIN-ACK is
   already rejected and that scenario's gain is zero; the gate's remaining
   value is the loss/truncation path.
5. **Model limits.** One connection, independent loss, SACK-missing-only
   retransmission, assumed 2.0 s app detection, no interaction measured
   with stall watchdog (night27), partial reliability (night35) or
   optimistic-ACK (night36) — who owns the tail when several gates are on
   is a policy decision. If the real sender already lingers until final
   ACK, this slice is only the explicit deadline/budget/auth rules.

## Promotion requirements (not done here)

Verify live what the real sender does at close; decide drain-window and
retained-cap sizing against real RTT/RTO and close rates (hosts/cost gate);
design the concurrent-drain cap; prove receiver dedup for duplicate tail
retransmission; review interaction with nights 27/30/35/36 before wiring.
