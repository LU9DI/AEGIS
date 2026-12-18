# Watermark jitter gate (opt-in, default off)

Status: experiment decision model only. No wiring in sender/RACK/TLP/
framing/`pir_rpc`; default `off` is the exact legacy (immediate release,
no queue state). Seeded emulation evidence only — not WAN, not an
anonymity claim, no percentage of privacy is claimed anywhere.

## Gap

Size leakage (PIR padding buckets), PIR emission timing/count (dummy
slots), connection-ID linkability (rotation) and entry-guard pinning are
covered elsewhere. The bulk data plane's *timing* channel is not: an
adversary who modulates inter-packet gaps upstream of the single relay
hop, or observes both sides, can correlate ingress/egress gap sequences
(flow watermarking / traffic confirmation). A fixed added delay is no
defence at all — it only shifts the sequence (measured: correlation
identical to legacy). Only per-packet random delay attenuates the
correlation, at a latency/buffering price this gate makes explicit.

## Mechanism (`experiments/native-dataplane/watermark_jitter.py`)

- One instance per flow. `delay = cap_ms * uniform`, uniform in `[0,1)`
  supplied by the caller from a CSPRNG (entropy quality cannot be
  verified by the module; a degenerate stream of identical draws is
  refused fail-closed).
- Strictly FIFO/order-preserving release:
  `release_i = max(arrival_i + delay_i, release_{i-1})` — jitter never
  reorders the stream, but head-of-line holding creates release bursts
  (measured cost, worst at bulk rate).
- Enabling requires `authenticated_control=True`: the cap is privacy
  policy. Unauthenticated reconfigure (shrink = disable the defence,
  inflate = latency DoS) is refused and counted; authenticated changes
  apply to future packets only, never retroactively releasing queued
  packets early.
- Buffer caps (packets/bytes) fail closed: enqueue raises and is
  counted; a packet is never released early to relieve pressure.
- Packet sizes are untouched and remain a perfect correlation channel
  (measured `size_corr = 1.0` in every scenario). Combining with size
  padding is a separate, already-queued decision.

## What the seeded model actually shows (honest summary)

Bounded jitter attenuates correlation monotonically and multiplies the
observation length a matched filter needs, but it does **not** prevent
detection of a moderate/strong watermark on a flow of a few hundred
packets at any cap up to 100 ms (detection rate stays 1.0; mean added
latency at cap 100 is ~50 ms). It only suppresses detection for weak
watermarks (amp 5 ms, cap 100: detection 1.0 -> 0.025) or short flows
(40 packets, cap 100: 1.0 -> 0.625), and at bulk rate only by collapsing
egress gaps into bursts (74.7% of gaps < 10% of base at cap 25 on a
1 ms-gap flow, mean added delay 19.5 ms from FIFO queueing). Treat this
as an attacker-cost raiser with a steep latency price, not a fix.
Constant-rate shaping / cover traffic for bulk would be the stronger
defence and is deliberately not this slice (it taxes the speed goal
directly and needs its own decision).

## Non-claims / promotion requirements

No WAN/95%/ZK/anonymity claim; 95% remains speed vs surface in paired
real WAN, unproven; hosts/cost and ZK backend remain Lucas's gates;
1 mandatory hop when policy requires IP anonymity is unchanged; PIR
remains discovery/metadata only, bulk encrypted on the data plane.
Promotion would require: a policy decision on which traffic classes may
pay mean `cap/2` latency, CSPRNG draw plumbing, interaction study with
pacing/TSQ/reorder buffer/RACK (burst release vs pacing), size-channel
combination, multi-flow buffer accounting, and two-host measurement
(hosts/cost gate) before any default-on discussion.
