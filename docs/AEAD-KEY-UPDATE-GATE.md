# AEAD key-update (epoch rollover) gate — opt-in experiment

Status: standalone experiment, **default off, no wiring** in sender,
RACK/TLP, framing, or `pir_rpc`. Clean-room decision function in the
spirit of QUIC key update (RFC 9001 §6); not QUIC, derives no keys,
encrypts nothing.

## Gap

Compact framing fails closed at sequence exhaustion and declares
"rekey to a new epoch mandatory" (`COMPACT-FRAMING-PMTU-GATE.md`), but
nothing decides when to roll keys *before* that cliff. CID rotation
(night25) rotates the flow identifier, not the key. A long-lived bulk
connection therefore either parks unbounded packets/bytes under one
AEAD key — past the operator's declared usage bound for the AEAD —
or hits exhaustion mid-transfer and must tear down/reconnect.

## Semantics

- Sender counts packets/bytes/age under the current epoch. Crossing
  a soft limit (packets, bytes, or age) makes an update due;
  reaching the hard packet limit without a completed update is
  fail-closed `stop`: never send past the declared AEAD usage bound,
  never reuse a nonce space.
- At most one update in flight. A new update requires an
  **authenticated** ack of traffic under the current epoch; forged
  acks/requests raise (epoch churn / desync DoS). Peer-initiated
  updates are honoured only via the authenticated control channel.
- Anti-churn floor (`min_packets_between_updates`, `min_interval_s`):
  an instantly-acking peer cannot force rekey-per-packet. The hard
  limit overrides the floor only for stopping, never for sending.
- Receiver accepts current epoch, next epoch (peer updated first),
  and previous epoch only within a grace bounded in *received
  packets* (not wall time, so slow-drip old-epoch replay cannot hold
  the old key alive once new traffic flows). Jumps > 1 and stale
  epochs are rejected. Wire phase is 1 bit (`epoch % 2`); trial
  order current → next → previous, and the trial count is reported
  as the honest CPU cost of the 1-bit phase.
- Default `enabled=False` is exact legacy: single epoch, no update
  ever, `stop` at the hard limit, no receiver grace state.
- Fail-closed: enabling without `authenticated_control=True`,
  soft ≥ hard, non-positive/non-finite limits, oversize packets,
  future-epoch acks, and clock regression raise `ValueError`.

## Evidence (seeded paired emulation, not WAN)

See `MANIFEST.md` / `paired-results.json` in the staging directory:
same stream and ack draws for legacy (stop + reconnect at hard
limit), this gate, and naive rekey-on-soft-limit without ack gating
(desync drops when the update signal is lost). Scenarios: long bulk
with fast ack, long bulk with slow/lossy ack, short connection.

## Non-claims and promotion requirements

- No WAN-real / 95% / ZK / anonymity claim. Epoch transitions are
  visible to an observer; this is usage-bound hygiene, not metadata
  hiding (that is CID rotation / timing cover, separate slices).
- No forward-secrecy claim by itself: that depends on KDF + old-key
  erasure wiring, which is deliberately not in this slice.
- Under sustained ack loss the gate stalls at the hard limit by
  design — the fail-closed price; soft/hard headroom must cover
  ack delay × packet rate or stalls are guaranteed (modelled).
- Short connections gain nothing (modelled negative).
- Promotion requires: wiring behind the framing epoch field with a
  real KDF/erasure review, declared per-AEAD usage bounds from the
  chosen AEAD's limits (not the placeholder defaults here),
  authenticated-ack plumbing from the existing ACK path, and
  two-host measurement (hosts/cost = Lucas's gate).
