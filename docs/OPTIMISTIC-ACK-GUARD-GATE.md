# Optimistic-ACK guard gate (experiment, opt-in, default off)

Status: standalone experiment in
`experiments/native-dataplane/optimistic_ack_guard.py`. Not wired into
the sender, RACK, TLP, framing, or `pir_rpc`. No wire format is
defined here. No WAN, 95%, ZK, or anonymity claim; the paired model
is a seeded emulation, labelled not-WAN, with no hosts. Hosts/cost
for any WAN campaign and the ZK backend remain Lucas's gates.

## Gap

ACK authentication (HMAC) proves *who* ACKed. Byte counting (ABC,
queued night17) bounds cwnd growth per ACK count. Neither proves the
receiver actually received the data. A legitimate-but-hostile or
buggy peer can ACK segments it never received — or has not received
yet, predicting sequence numbers — and the sender grows cwnd,
discards its retransmit buffer, and injects a burst the path never
earned. This is the classic optimistic-ACKing receiver cheat; grep
`optimistic|reneg` over the night1–35 manifests and the local
checkout text finds no slice covering it.

## Design (clean-room)

- Default `off` = legacy exact (labelled): every cumulative ACK is
  accepted, including ACKs beyond the highest segment sent; cwnd
  growth is always allowed; the echo is ignored.
- Enabled requires `authenticated_ack=True` (fail-closed): without
  it, an on-path observer who reads nonces in flight could forge the
  echo. With it, forging still needs the peer's ACK key.
- Each segment carries an unpredictable nonce (8 B default; the
  caller draws it, e.g. `secrets.token_bytes`). The receiver keeps a
  hash chain over the *contiguous* segments received,
  `chain_i = SHA256(chain_{i-1} || seq_i || nonce_i)`, and echoes a
  16 B truncation at its cumulative ACK point. The sender
  precomputes the expected echo per seq.
- An ACK advances the cumulative point and allows cwnd growth only
  when the echo matches. ACKing the future is rejected
  (`beyond_sent`); ACKing without the nonces, or skipping a hole
  (the chain cannot be computed over a missing nonce), is rejected
  (`echo_mismatch`). Rejected ACKs are strikes; 3 consecutive
  strikes freeze cwnd *growth* for `freeze_ms` (default 1 s) while
  valid ACKs still advance delivery, so the guard cannot deadlock
  the connection. A valid ACK resets the strike count. Duplicate
  ACKs at the acked point and stale reordered ACKs are no-ops that
  neither grow nor strike.
- Retransmissions must reuse the original nonce for the seq; a
  conflicting nonce is refused on both sides, since the receiver
  chain would otherwise diverge. Nonce reuse across seqs,
  non-contiguous registration, clock regression, and the
  tracked-segment / buffered-nonce caps all fail closed with
  `ValueError` instead of growing state without bound.

## Honest negatives

1. **Overhead is real and regressive.** 8 B nonce per segment plus a
   16 B echo per ACK (amortised over 2 segments) is ~1.33% at
   1200 B segments but **25% at 64 B frames**. Small-frame traffic
   (control, PIR queries) should not pay this; a per-class opt-in
   and possibly a shorter echo are promotion questions, not solved
   here.
2. **The freeze punishes the honest path after an attack.** In the
   mixed model arm, strikes followed by honest ACKs cost the full
   `freeze_ms` of growth stall. A hostile peer can thus trade
   cwnd inflation for a growth freeze — a smaller, bounded harm,
   but a real denial-of-growth lever.
3. **Retransmit linkability.** Reusing the nonce lets an on-path
   observer link a retransmit to its original segment, working
   against the metadata-privacy slices (CID rotation, padding,
   timing cover). Encrypting the nonce field, or a chain that
   tolerates re-nonced retransmits, is unresolved design work.
4. **Proof of receipt is narrow.** The echo proves the receiver
   holds the contiguous nonces; it does not prove application
   processing, durability, or that the receiver will not renege
   later. A peer that genuinely received everything and ACKs
   truthfully-but-early gains nothing from the guard's absence and
   loses nothing to its presence; a compromised ACK key or a
   colluding receiver who did receive the data is entirely outside
   this defence.
5. **State and resync are unfinished.** The sender retains expected
   echoes for unacked segments and refuses past
   `max_tracked_segments`; epoch rollover / resync after restart,
   interaction with SACK ranges, RACK/TLP loss accounting, and
   cwnd accounting for rejected ACKs (rejected ≠ congestion loss)
   are wiring questions deliberately out of scope.

## Evidence

Seeded paired model (seed 20261218, 4,000 trials/arm, same draws;
slow start, initial window 10 segments, 6 rounds, 1200 B segments,
lognormal RTT/BDP): see `paired-results.json` beside the manifest
and the numbers quoted there. The accept/reject behaviour itself is
unit-tested directly against the state machine; the model is
arithmetic over that behaviour, not a network measurement.

## Promotion criteria

Per-class overhead budget (especially small frames), a retransmit
nonce design that does not leak linkability, epoch/resync and SACK
interaction design, freeze-parameter tuning against a
denial-of-growth adversary, and real RTT/loss distributions from a
deployment (hosts/cost gate). Until then: default off, no wiring.
