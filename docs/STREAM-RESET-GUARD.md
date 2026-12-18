# Stream-reset / churn guard (opt-in experiment, not WAN)

Status: local experiment slice (night39, 2026-12-18), default **off**, no
wiring in sender/RACK/TLP/framing/`pir_rpc`. No claim of WAN performance,
95%, ZK, or anonymity. Hosts/cost and ZK backend remain Lucas's gates.

## Gap

The only stream limit found in the checkout is an active-stream
*concurrency* cap (`telescoping.py`). Concurrency does not bound *churn*:
a peer that opens a stream and resets it immediately — the HTTP/2 "Rapid
Reset" pattern (CVE-2023-44487), QUIC `RESET_STREAM` analogue — never
holds many streams at once, yet forces full per-stream setup/teardown
work (state, crypto, scheduling) for zero useful bytes. Nothing counted
resets or short-lived streams per connection. (The PIR endpoint's global
token bucket is a different plane and stores no per-connection state.)

## Mechanism (clean-room)

Spirit: post-2023 HTTP/2 server mitigations (reset counting, GOAWAY after
sustained abuse) and QUIC flow-control accounting (RFC 9000). Not HTTP/2,
not QUIC, no wire format. Per connection, O(1) state, no client identity
stored:

- Token bucket (burst 20, refill 2/s) charged **only** for "wasted"
  resets: reset with age < 1 s **and** < 4 KiB transferred. A reset after
  real transfer is legitimate cancellation and is free.
- A completion with ≥ 4 KiB earns 0.1 token, capped at the bucket size —
  a busy legitimate connection earns headroom; farming cheap completions
  cannot bank unbounded budget.
- Bucket exhausted → new streams throttled for a 5 s cooldown; 3
  exhaustion episodes within 60 s → `close_connection` verdict, latched
  (GOAWAY analogue). Episodes older than the window expire.
- Default off = labelled legacy exact pass-through (all admitted, resets
  uncounted, no state kept).
- Fail-closed: enabling requires `authenticated_control=True`.
  Unauthenticated reset/complete events are ignored and counted, never
  charged — a spoofed reset must not spend a victim connection's budget
  and get it throttled/closed. Invalid config/inputs and clock
  regression raise `ValueError`.

## Seeded paired model (emulation, labelled not-WAN)

One FIFO server queue; legitimate stream = 5 ms assumed server work,
wasted-reset stream = 2 ms assumed setup/teardown work (assumed, not
measured); horizon 10 s, legit 20 streams/s; identical pre-generated
arrival draws in both arms; guard arm drives the real guard per
connection; accounting timestamped at stream arrival. 200 trials/scenario,
seed 20261218. Full numbers in the slice manifest / `paired-results.json`.

- Rapid-reset attack (400 resets/s, one connection): wasted work
  7.98 s → 0.064 s per 10 s window; legit p95 latency 36.9 ms → 7.8 ms;
  zero legit rejections (separate connection).
- Clean legitimate traffic: identical in both arms (5.28 ms mean) — the
  guard buys nothing and costs nothing measurable here.

## Honest negatives

1. **Legitimate burst cancellation is punished.** If the legitimate
   client itself cancels 50% of its streams wasted (navigation,
   abandonment, racing), the guard rejects ~55.6 of ~98 would-complete
   legit streams per window. Tuning burst/refill against real cancel
   behaviour is mandatory; the defaults are not validated.
2. **Reconnect/Sybil churn mostly evades it.** An attacker taking a fresh
   connection every 25 resets keeps wasted work at 6.73 s vs 7.98 s
   legacy (only −16%): the guard is per-connection by design and stores
   no identity. A global/aggregate budget (like the PIR endpoint bucket)
   or connection-rate limiting would be a separate, privacy-sensitive
   design — not done here.
3. **Slow drip below refill is invisible.** 1.5 wasted resets/s
   (< 2/s refill) passes entirely, identical to legacy. That is the
   price of not punishing ordinary cancellation; aggregate slow-drip
   across many connections is unbounded by this slice.
4. **Model limits.** One queue, assumed work costs, no crypto/scheduling
   measurement, no interaction measured with the concurrency cap,
   challenge-ACK guard, or blind quota; if the real stack already counts
   resets, this slice is only explicit budget/escalation/auth semantics.

## Promotion requirements

Verify live what the real stack does on stream reset (work per stream,
existing counting), measure legitimate cancel rates to size
burst/refill/useful thresholds, decide the aggregate/reconnect policy
(privacy review), and review interaction with existing caps before any
wiring. Merge only with green CI after approval.
