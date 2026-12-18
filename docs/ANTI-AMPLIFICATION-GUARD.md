# Anti-amplification guard (opt-in, experiment)

Status: experiment, default **off** = exact legacy (unlimited sends,
inputs ignored, no state/counters; labelled hypothesis, not verified
wire behaviour). No wiring into sender/RACK/TLP/framing/`pir_rpc`, no
wire format, no I/O, no cryptography. PIR stays control/discovery only;
this bounds bytes sent to a peer whose address is not yet validated on
the one-hop bulk path.

## Problem
Before a peer proves it can receive at the address it claims (ACK of a
handshake flight, a caller-verified validation token), every byte sent
to that address may be reflected at a spoofed third party. A small
spoofed initial triggering a large flight (certificate chain, discovery
manifest) makes the server a bandwidth amplifier. Neighbours do not
cover this: client puzzle makes the sender pay compute, blind quota /
control-frame policer bound volume for known peers, blind-RST guard
stops forged resets — none bounds the byte ratio toward an
*unvalidated* address.

## Policy (enabled, fail-closed)
In the spirit of the QUIC 3x rule (RFC 9000 §8.1, not a port):
- Per peer, bytes authorised pre-validation ≤
  `floor(factor × bytes_received)` (default factor 3, config-bounded
  to [1, 10]). `authorize_send` commits authorised bytes as sent
  (conservative if the caller sends less); retransmissions count again;
  the caller counts full datagram bytes in both directions.
- Construction requires `authenticated_control=True`; every call
  requires `authenticated=True`. Received counts and `mark_validated`
  are security inputs — unauthenticated calls are refused, counted,
  and change nothing.
- `mark_validated` lifts the budget; the marker is a grace for
  in-flight calls, not refreshed by sends, expiring `idle_timeout_s`
  (default 30 s) after validation. After validation the caller owns
  the connection and should stop consulting the guard / `forget`.
- Tracked-peer table capped (default 4096): a new peer at a full table
  is refused (allowed 0, counted), nobody is evicted. Entries expire
  `idle_timeout_s` after the last bytes *received* (send attempts do
  not refresh). Expiry is lazy (accessed peer; full scan only when a
  new peer meets a full table, throttled to once per
  `scan_interval_s`, default 1 s — an unthrottled scan was itself a
  CPU DoS under flood in this slice's first model run).
- Malformed config/peer/bytes/time (incl. bool-as-number, NaN/inf,
  non-monotonic time) raises `ValueError` when enabled.

## Evidence (seeded paired model, labelled emulation, not WAN)
Seed 20261218, identical pre-generated draws in both arms, guard arm
drives the real class, legacy = unlimited sends. Flights lognormal
median 4200 B (2000 draws) unless stated; legit RTT 50 ms, PTO 300 ms.
See `paired-results.json`.

| scenario | legacy | guard | ratio |
|---|---:|---:|---:|
| spoofed small initial (64–256 B), flight ~4.2 KB | 9.20 MB reflected, 29.1x amplification | 0.95 MB, **3.0x** | 0.103 |
| spoofed padded initial (1200 B) | 9.20 MB, 3.83x | 6.54 MB, 2.73x | 0.711 |
| factor misconfigured to 10 | 9.20 MB, 29.1x | 3.14 MB, 9.93x | 0.341 |
| legit padded client, ACK validates | 50 ms mean | 81.6 ms mean, 1265/2000 delayed ~1 RTT | 1.632 |
| legit client, 20% ACK loss | 50 ms mean | 121.7 ms mean, p95 400 ms | 2.434 |
| legit small flight (2400 B ≤ budget) | 50 ms | 50 ms, 0 delayed | 1.000 |
| validated (non-spoofing) attacker | 489214 B | 489214 B | 1.000 |
| table flood (20000 spoofed peers, cap 4096) | admits | 0/1000 legit admitted during flood; admitted after expiry | — |

## Negatives / limits
1. **Bounds the ratio, not absolute bytes**: an attacker who pads
   initials to 1200 B still gets 2.73x and 6.9x more reflected bytes
   than with small initials (6.54 MB vs 0.95 MB) — the guard raises
   attacker bandwidth cost, it does not cap total reflection; quota /
   policer neighbours remain necessary.
2. **Legit clients pay latency**: 63% of padded clients (flight >
   3600 B budget) wait ~1 extra RTT for the validating ACK (mean
   1.632x); with 20% ACK loss the mean is 2.434x and p95 400 ms (PTO
   waits). Token-based pre-validation or a smaller first flight would
   avoid this and are not modelled.
3. **State table is a new DoS surface**: 20000 spoofed peers fill the
   4096 cap and 0/1000 new legit peers are admitted until entries
   expire (30 s). Cap sizing, per-prefix aggregation and expiry are
   promotion questions, not solved here; the expiry scan itself had
   to be throttled after the first model run showed it as a CPU DoS.
4. **Non-spoofing attacker unaffected** (ratio 1.000 exact): once an
   address validates, this guard does nothing — it is not a flood
   limiter. Factor misconfiguration scales the bound linearly
   (factor 10 → 9.93x).
5. NAT rebinding / address migration mid-handshake resets the budget
   (new peer id), commit-on-authorize over-counts short sends, and
   interaction with client puzzle / quota / policer is not modelled;
   flight/initial distributions are invented and declared — sizing
   needs real handshake traces.

## Non-claims
Seeded emulation of a decision policy only. No WAN, 95%, ZK, anonymity
or privacy claim. Hosts/cost for real WAN measurement and any ZK
backend remain Lucas's gates. One hop remains mandatory where policy
requires IP anonymity.
