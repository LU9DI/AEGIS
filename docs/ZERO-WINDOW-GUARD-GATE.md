# Zero-window persist probe + silly-window avoidance — gate

Status: experiment, opt-in, default off, no wiring in sender/RACK/TLP/
`pir_rpc`. Spirit of RFC 9293 §3.8.6.2.1 and the classic persist timer;
not a TCP port.

## Problem

- Receiver advertises `rwnd=0`; the reopen update is lost. A sender
  that only reacts to updates stalls until an application timeout —
  nothing it sends elicits a fresh window advertisement.
- Dual: a receiver freeing a few bytes at a time (silly window) makes
  the sender emit a stream of tiny segments, each carrying full
  framing/AEAD overhead.

## Design (`experiments/native-dataplane/zero_window_guard.py`)

Pure decision function over `(now_ms, rwnd, unsent, inflight)`; sends
nothing itself.

- Default off = labelled legacy exact: `send min(rwnd, unsent)`
  immediately, never probe, never hold. (Model assumption about the
  real sender, not verified wire behaviour.)
- Enabled + `rwnd=0` + unsent > 0: persist probe of 1 byte after
  `initial_probe_ms` (default 1000 ms; callers should pass ~2×SRTT),
  doubling to `max_probe_ms` (60 s), hard cap `max_probes` (12) per
  episode, then `stalled` — operator/application reset required.
  Deliberate divergence from TCP, which probes forever. A delivered
  reopen update recovers even after the cap.
- Enabled + small `rwnd`: hold while data is inflight unless the usable
  window fits all unsent, holds ≥1 whole MSS (sent floored to MSS
  pieces, remainder held), is ≥ half the max window ever seen, or
  nothing is inflight (no ACK clock to wait on).
- Fail-closed: enabling requires `authenticated_ack=True` (forged
  `rwnd=0` = stall DoS; forged reopen = receiver overrun; intended
  source is the merged ACK HMAC). Invalid config/inputs and clock
  regression raise `ValueError`; nothing is silently clamped.

## Evidence

Paired seeded emulation (not WAN), seed 20261218, 200 trials × 3
scenarios, identical event streams per arm; see the night23 manifest
for numbers. Headline: lost-reopen stall 53,955 ms → 2,732 ms mean,
stalled fraction 0.495 → 0; silly-window trickle segments
1,504.5 → 180.0 with completion time unchanged (receiver-bound).

Honest negatives: probes are pure overhead on a legitimate long zero
window (12 probes, cap hit before a 5-minute reopen — recovery then
depends on the delivered update or an operator reset); first byte is
delayed by the silly-window hold (10 → 88.7 ms mean in the trickle
model); probe traffic is observable on the wire and reveals that the
sender has data queued behind a zero window.

## Non-claims / promotion criteria

No WAN, 95%, ZK, or anonymity claim. Promotion requires: wiring behind
the same opt-in in the real sender with the ACK-HMAC window source,
an SRTT-derived initial probe interval, a declared policy for the
`stalled` verdict, and two-host measurement (hosts/cost = Lucas gate).
