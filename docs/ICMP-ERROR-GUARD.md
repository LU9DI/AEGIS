# ICMP error guard (opt-in, experiment)

Decision-only guard in
`experiments/native-dataplane/icmp_error_guard.py`. No wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O, no packet
parsing. The caller decodes the ICMP error and presents
`(kind, quoted_id, quoted_size, advertised_mtu)`; the guard decides what
the sender may do about it.

## Why

ICMP errors are unauthenticated. A sender that honours them at face
value gives an off-path attacker two levers: a forged Packet-Too-Big
clamps the path MTU to an attacker-chosen tiny value, and a forged
Destination-Unreachable tears the session down. PLPMTUD in main covers
the opposite failure (PTB filtered/absent, black hole); blind-RST
validates RST/SYN sequence exactness; neither validates an ICMP error
that is present but forged.

## Mechanism

1. **Quote validation** — the error must quote a packet actually sent
   recently (caller registers `quote_id` + size; ids must be
   unpredictable off-path, as transport seq/ports quoted in the ICMP
   payload are). Unmatched, size-mismatched or stale quotes are ignored.
2. **PTB sanity/floor/step/rate** — advertised MTU must be below the
   quoted size and current MTU, never raises MTU, is floored (default
   1280), moves at most `max_step_down` per accepted PTB, at most one
   accepted PTB per interval. An on-path attacker quoting validly is
   bounded at the floor, not eliminated.
3. **Unreachable never tears down** — it marks the path suspect and
   asks for an authenticated probe. Teardown requires
   `confirm_dead(authenticated=True)` after a probe window with no
   authenticated ACK; an authenticated ACK clears suspicion.

Default `enabled=False` is exact legacy (labelled): every error honoured
immediately as presented, inputs unvalidated, no state. Enabling
requires `authenticated_control=True` (fail-closed construction);
without an authenticated feedback/probe channel suspicion could never
resolve. Malformed input while enabled raises `ValueError`, state
untouched; the quote registry is capped/TTL-expired and denies
fail-closed at capacity. Not thread-safe: caller serializes.

## Honest limits

- On-path attacker with a valid quote still clamps to the floor
  (1500→1280 in the model): bounded damage, not prevention.
- Legitimate death is detected slower: probe window + probes before
  teardown, where legacy tears down at once.
- A legitimate PTB whose quote is mangled by NAT/truncation is ignored;
  the sender waits for its PLPMTUD probe (out of scope) instead of
  clamping immediately.
- Quote-id unpredictability is the caller's responsibility; predictable
  ids collapse layer 1 to the on-path case.
- Seeded emulation only, labelled not-WAN; no host measured, no claim
  WAN/95%/ZK/anonymity. Promotion needs real quote formats from the
  framing layer, probe/ACK wiring decisions and WAN distributions
  (hosts/cost = Lucas gate).
