# Stream-ID quarantine after close (opt-in experiment, not WAN)

Status: local experiment slice (night40, 2026-12-18), default **off**, no
wiring in sender/RACK/TLP/framing/telescoping/`pir_rpc`. No claim of WAN
performance, 95%, ZK, or anonymity. Hosts/cost and ZK backend remain
Lucas's gates.

## Gap

Hop stream IDs in the checkout are random 32-bit values checked only
against *active* streams (`telescoping._allocate_hop_stream_ids` resamples
only on collision with a live stream; the relay accepts any nonzero ID
that is not currently active). The moment a stream closes, its ID is
eligible for immediate reuse. Where demux keys on the stream ID and
per-stream sequence numbers restart per incarnation, a late frame from
the old incarnation (retransmission, reorder-buffer drain, relay queue)
arriving after the ID was recycled can be delivered into the new stream:
cross-stream data mixing inside one circuit. Connection drain (night38)
governs connection teardown and stream-reset churn (night39) governs
reset rate; neither quarantines IDs. This is the stream-level analogue
of TCP TIME_WAIT incarnation protection (RFC 9293), clean-room; not TCP,
no wire format.

Honest scope: if the real demux also keys on a monotonic per-circuit
sequence and AEAD (as parts of telescoping do), a recycled ID alone may
already be harmless and this guard buys little. Promotion must first
establish which demux key each plane actually uses.

## Mechanism

Per connection, a bounded registry of recently closed IDs:

- Default `off` = labelled legacy exact: every open admitted, closes
  unrecorded, allocation returns the first candidate unchecked, no state.
  The caller's active-stream collision check is unchanged either way.
- Enabling requires `authenticated_control=True`, else construction
  raises. An unauthenticated close is ignored and counted — it must never
  quarantine a victim's ID or fill the registry (spoofed-close DoS). An
  unauthenticated open is refused outright.
- `note_close` quarantines the ID for `quarantine_s` (default 30 s,
  should exceed the maximum plausible late-frame lifetime). Re-close
  extends, never shortens. Purge is lazy via an expiry heap.
- `admit_open` refuses a quarantined ID; `allocate` resamples locally
  drawn candidates (zero and quarantined IDs) up to `max_resamples`,
  then fails closed. Out-of-range candidates raise (caller bug).
- The registry is hard-bounded (`max_quarantined`, default 8192).
  Overflow latches saturation: new opens refuse until entries expire,
  rather than silently evicting quarantine. Steady occupancy is
  `close_rate * quarantine_s`; size the cap above that.
- Invalid config/IDs and clock regression raise `ValueError`.

Alternatives considered: deterministic counter IDs (no reuse for 2^32
opens, but predictable IDs aid blind injection targeting and leak stream
count/rate to observers — random IDs are anti-guessing); generation
counters in the ID (wire-format change, out of scope for a no-wiring
slice); evict-oldest on overflow (silently reopens the reuse window
under exactly the churn attack that matters — rejected in favour of
fail-closed refusal, whose cost is measured below).

## Evidence (seeded paired model, emulation, not WAN)

Seed 20261218, 15 trials/scenario. ID space scaled to 20 bits so reuse
is measurable (labelled scaled; analytic row extrapolates to the real
32-bit space). Arrival/close/late-frame draws pre-generated per trial
and identical in both arms; candidate IDs from one pre-drawn sequence
(guard may consume extras when resampling). Streams: Poisson opens,
exponential lifetime (mean 1 s); a close emits a late frame with
probability 0.2 after a lognormal delay (median 2 s). *Reuse exposure*
= open allocated an ID closed within the 30 s quarantine window;
*crosstalk* = that ID also had a late frame still in flight.

- High churn (100 opens/s, 600 s, sigma 1.0): legacy reuse exposure
  **167.1** and crosstalk **4.13** per window; guard **0** exposure,
  **0.067** crosstalk, 0 refusals, 169 resamples per 60,093 opens
  (0.28%), mean occupancy 2,925 / peak 3,147 entries.
- Low churn (1 open/s, 3600 s): legacy exposure **0.067/hour**,
  crosstalk 0 in both arms. The guard buys nothing measurable here and
  still holds ~30 registry entries — state for no benefit.
- Heavy-tail late frames (sigma 1.8): guard crosstalk **3.67** vs legacy
  **8.67** per window — only a 58% cut. Late frames that outlive the
  30 s quarantine still cross into a recycled ID; quarantine length is
  a bet on the late-frame tail, and the tail is unmeasured.
- Undersized registry (cap 1,024 at 100 closes/s, steady demand ~3,000):
  guard refuses **36,382 of 60,046 opens (60.6%)** and overflowed closes
  leak **3.07** reuse exposures back in. Fail-closed saturation is a
  self-DoS under churn if the cap is undersized — and an attacker who
  can force churn can force saturation. Sizing is load-bearing.
- Analytic, real 32-bit space, 30 s window: expected reuse exposure
  **2.5e-5/hour** at 1 close/s, **0.25/hour** at 100/s, **25/hour** at
  1,000/s (quadratic in churn). Crosstalk is the small subset where a
  late frame is actually in flight. At moderate churn the absolute
  risk is low; the guard bounds the high-churn worst case.

## Non-claims / promotion gates

Seeded emulation of one connection only; scaled ID space; late-frame
probability/delay assumed, not measured; no interaction measured with
the active-stream cap, stream-reset guard, reorder buffer, or AEAD
sequence keying. No WAN/95%/ZK/anonymity claim. Promotion requires:
confirming the real demux key per plane (if monotonic circuit sequence
+ AEAD already binds incarnation, drop the slice); measuring the real
late-frame lifetime tail to set `quarantine_s`; sizing `max_quarantined`
against real churn with a saturation policy decision (refuse vs degrade)
and privacy review of per-connection closed-ID state; deciding opt-in
per plane. Hosts/cost/ZK remain Lucas's gates.
