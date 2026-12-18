# Spin-bit passive RTT observer (opt-in, estimate only)

Status: local experiment slice (night76, 2026-12-18). Not wired into
sender/RACK/TLP/framing/`pir_rpc`; no wire format, no I/O, stdlib only.
Default `off` = exact legacy (observations ignored incl. malformed, no
state, no counters, estimate always `None`).

## Idea

The latency spin bit (RFC 9000 §17.4; valid-edge counter in
draft-ietf-quic-spin-exp) flips once per round trip at each endpoint, so a
passive observer of one direction sees an edge roughly every RTT.
`SpinBitRttObserver` consumes `(timestamp, spin)` observations and emits a
smoothed RTT estimate (EWMA, α=1/8), a VEC-style count of consecutive
valid edges, and a confidence `vec/(vec+2)`. This is the observer side
only: it does not generate spin bits and does not parse packets.

## Trust model

The spin bit is unauthenticated by design: any on-path party can flip,
zero (bleach), or randomize it. The estimate is an **untrusted hint** for
telemetry/diagnostics and must never be the sole input to congestion
control, RTO, admission, or any security decision. Enabling still requires
authenticated control (`authenticated_control=True`, fail-closed) so an
unauthenticated peer cannot switch on a new measurement surface.

Plausibility gating bounds, but does not eliminate, injected bias:

- sample must lie in `[min_rtt_s, max_rtt_s]` (default 1 ms–10 s) and,
  once an estimate exists, within `[srtt/4, srtt*4]`;
- invalid edges reset the valid-edge counter and resynchronise the edge
  clock without moving the estimate;
- after 8 consecutive invalid intervals that are mutually consistent
  (within 1.5×) and inside the absolute bounds, the observer re-baselines
  — a genuine abrupt path change is indistinguishable from a consistent
  forger, so recovery time is traded for a documented forgery surface;
- the estimate is withheld when stale (no valid edge for `4 × srtt`);
- many packets with no edge far beyond the known RTT count one suspected
  bleach episode per run (bleaching vs one-way/idle reverse direction is
  indistinguishable from one direction).

Malformed input, invalid config, and clock regression raise `ValueError`
when enabled and leave state untouched. Memory is O(1).

## Seeded paired model (labelled non-WAN emulation)

20 seeds/scenario, 20 s each, packets every ~2 ms (15% spacing jitter)
unless noted, estimate checked every 0.5 s after 1 s; legacy comparator is
a fixed 100 ms assumption (no passive estimate). Medians across seeds:

| scenario | median abs. err | availability | legacy fixed-100 ms err |
|---|---:|---:|---:|
| stable 40 ms | 0.17% | 100% | 150% |
| stable 180 ms | 0.05% | 100% | 44% |
| step 40→160 ms @10 s | 0.24% | 100% | 38% |
| step 30→300 ms @10 s | 0.09% | 87.5% | 67% |
| jittery 80 ms (lognormal σ=0.3/interval) | 6.0% | 100% | 25% |
| sparse/lossy (20 ms spacing, 30% loss, 80 ms) | 1.9% | 100% | 25% |
| bleached (spin=0 after 10 s) | 0.09% while available | 48.7% | 25% |
| adversarial flips every 30 ms after 10 s (true 80 ms) | **46.5%** | 100% | 25% |

## Honest negatives

1. **Adversary within the ratio window wins.** Flips every 30 ms against
   an 80 ms path are plausible samples; the estimate converges to the
   forged value (46.5% median error, worse than the fixed-100 ms legacy
   guess) with full availability and rising confidence. Gating only stops
   implausible forgery. Hence: hint only, never a control input alone.
2. **Consistent forger forces re-baseline.** The 8-interval recovery that
   rescues a genuine 10× step (87.5% availability vs 48.7% without it in
   an earlier model run) is equally available to a forger.
3. **Bleaching is silent data loss, not detection.** After bleaching the
   estimate goes stale and is withheld (availability 48.7% ≈ first half
   only); the single suspected-bleach count cannot distinguish bleaching
   from a one-way or idle reverse path, and a genuine 10× step produced
   8 false bleach suspicions during re-baselining.
4. **Sparse flows quantise badly.** Error scales with packet spacing/RTT;
   at spacing comparable to the RTT, whole spin intervals are missed and
   samples become multiples of the RTT (rejected or, if consistent,
   re-baselined to a multiple). The model only covers spacing ≤ RTT/4.
5. **One direction, one vantage.** The estimate is the RTT as seen at the
   observer's position, including endpoint reaction delay; it is not the
   sender's RTT and says nothing about the reverse path alone. Anycast or
   path changes mid-flow look like steps (see 2).
6. Distributions are invented and declared; dimensioning (ratio, streak,
   stale factor) needs traces from a real deployment. No claim of WAN,
   95%, ZK, anonymity, or privacy properties; enabling a spin bit at an
   endpoint is itself a (separate, unmodelled) information-disclosure
   decision for the endpoint operator.

## Promotion path

Re-dedupe against main and the queued slices, land as new files only with
CI green, keep default `off`, and require a separate authenticated-control
wiring decision before any consumer reads the estimate. Real-host/WAN
measurement remains a Lucas gate (hosts/cost).
