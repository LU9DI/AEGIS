# Happy-Eyeballs dialer gate (opt-in, default off)

Standalone experiment: `experiments/native-dataplane/happy_eyeballs_dialer.py`.
No wiring into sender/RACK/TLP/`pir_rpc` or any real dialer; default
`off` reproduces the legacy sequential dial exactly (full connect
timeout per address before trying the next).

## Gap

The queue hardens an established connection and PIR discovery, but
nothing covers connection establishment to a multi-address endpoint.
If the first address of a relay (e.g. one address family) is
blackholed — packets dropped, no refusal — a sequential dialer waits
the whole connect timeout before trying the next address, so one
dead address costs seconds before any data-plane mechanism starts.
RFC 8305 (Happy Eyeballs v2) exists for exactly this in dual-stack
TCP; this is a clean-room scheduling/decision function in that
spirit, not a dialer and not TCP.

## Design (privacy-constrained racing)

- Attempt *i* starts at `i * stagger_ms` (default 250 ms, RFC 8305's
  recommended connection-attempt delay), unless a winner already
  connected; a definitive fast failure (refusal) starts the next
  attempt immediately instead of waiting out the stagger.
- **Same pinned identity only.** Racing is refused unless every
  candidate carries the same `pinned_identity`. Racing distinct
  relays to pick the fastest would leak client presence/timing to
  relays that never serve the connection — a different, unreviewed
  policy, explicitly out of scope.
- **No payload before authentication.** Enabling requires
  `authenticated_handshake=True`: the winner must prove the pinned
  identity before any payload byte, losers are aborted with zero
  payload bytes. Without it, a fast impostor address could win the
  race — fail-closed instead.
- Budgets: at most `max_attempts` candidates ever started, at most
  `max_parallel` in flight; candidates beyond budget are never
  contacted. `max_parallel=1` degenerates to legacy timing (tested).
- Fail-closed: empty/duplicate candidates, identity mismatch,
  missing pinned identity, unauthenticated handshake, stagger
  outside [10, 2000] ms or ≥ timeout, invalid outcomes →
  `ValueError`.

## Evidence (seeded paired model, not WAN)

Seed 20261218, 4,000 trials/scenario, identical outcome streams per
arm, 2 addresses, timeout 3,000 ms, stagger 250 ms, healthy latency
lognormal (median as stated, σ=0.5):

| Scenario | Legacy p50 | Racing p50 | Racing extra-endpoint rate |
|---|---|---|---|
| First blackholed, second healthy (60 ms) | 3,059.6 ms | **309.6 ms** (p95 391.1) | 1.000 (both arms contact both) |
| First slow (900 ms), second healthy | 908.3 ms | **309.6 ms** (p95 384.4) | 0.996 |
| Both healthy (60 ms) | 60.7 ms | 60.7 ms | 0.002 |
| Both healthy, slowish (200 ms) | 197.7 ms | 197.7 ms (p95 455.4→410.1) | **0.326** |
| First refused fast (5 ms) | 65.5 ms | 65.5 ms | 1.000 (both arms) |
| Both blackholed | fail at 6,000 ms | fail at 3,250 ms | 1.000 (both arms) |

## Honest negatives

1. **Surface cost is real when latencies approach the stagger.**
   Both-healthy at 200 ms median: racing fires a second, correlatable
   probe in 32.6% of dials for zero p50 gain (p95 −45 ms). The
   stagger is a privacy/latency dial, not a free win; 250 ms is
   RFC 8305's value for clearnet TCP, not measured for this system.
2. **No gain where legacy already reacts:** fast refusal → identical
   p50; healthy-fast first address → identical p50. The entire gain
   is the blackhole/slow-first tail.
3. **Same-identity restriction bounds the benefit:** if the relay
   itself (not one address) is down, racing its addresses buys only
   earlier failure declaration (6,000→3,250 ms in model), not
   connectivity. Failover across relays remains unbuilt/unreviewed.
4. **Abort is modelled, not proven:** losers receive zero payload by
   construction here; a real dialer must prove loser teardown (no
   half-open state, no late winner flipping the connection) and that
   the authenticated handshake really precedes payload on the winner.
5. Parallel probes are trivially correlatable by an observer of both
   paths; this trades a metadata signal for tail latency. No
   anonymity claim.

## Non-claims and promotion gate

Seeded emulation of connect latencies only — no WAN, 95%, ZK or
anonymity claim. Promotion requires: real address-family/blackhole
rates from deployment (hosts/custo gate, Lucas), a reviewed decision
on stagger vs surface, proof of loser teardown + authenticated-
handshake-before-payload in the real dialer, and interaction review
with path-migration (night20) so racing and migration do not fight
over endpoint selection. Backend ZK and WAN hosts/cost remain Lucas
gates, untouched.
