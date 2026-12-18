# Range-merge planner (opt-in, experiment)

Status: experiment, default **off** = exact legacy (one fetch per requested
range, order preserved, inputs ignored, no counters). No wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O. PIR stays
control/discovery only; this plans fetch geometry on the one-hop bulk path.

## Problem
Each missing chunk fetched as its own request pays a full per-request cost
(RTT/queueing/server turnaround), even when two needed ranges sit a few KiB
apart. Fetching the gap bytes can be cheaper than another round trip.
Neighbours do not cover this: write batching / window-update coalescing
(main) coalesce sender emission, control-frame policer (night45) coalesces
control frames, hedged requests (night60) duplicate a slow request,
prefetch admission (night62) decides speculative fetch, directory cache
(night69) avoids repeat lookups. None decides which needed ranges to merge
across a gap, trading wasted gap bytes against saved requests.

## Policy (enabled, fail-closed)
- Construction requires `authenticated_control=True`; every `plan()` call
  requires `authenticated=True` plus caller bandwidth / per-request
  overhead estimates. Unauthenticated calls are refused and counted, no
  plan produced — forged feedback must not widen the merge threshold.
- Overlapping/adjacent ranges always merge (zero waste). A positive gap
  `g` merges iff `g <= min(max_gap_bytes, bandwidth * request_overhead)`,
  cumulative waste ratio `waste/(useful+waste) <= max_waste_ratio`
  (default 0.5), and merged span `<= max_span_bytes` (default 8 MiB).
- Malformed ranges/estimates/config raise `ValueError` when enabled.

## Evidence (seeded paired model, labelled emulation, not WAN)
Seed 20261218, identical pre-generated ranges in both arms, 200 chunks of
64 KiB, up to 8 requests in flight (each wave pays overhead once), bytes
transfer serially at bandwidth. See `paired-results.json`.

| scenario | legacy | merged | ratio |
|---|---:|---:|---:|
| clustered gaps (mean 32 KiB), 25 MB/s, 80 ms overhead | 2.524 s, 200 req | 0.864 s, 3 req, 6.49 MB gap | 0.342 |
| sparse gaps (mean 4 MiB), same path | 2.524 s | 2.531 s, 197 req | 1.003 |
| low RTT / slow link (1 MB/s, 2 ms) | 13.157 s | 13.166 s, 189 req | 1.001 |
| stale estimate (told 25 MB/s+80 ms, true 1 MB/s+5 ms) | 13.232 s | 19.639 s, 3 req | 1.484 |
| quiet (5 ranges, large gaps) | 0.093 s | 0.093 s | 1.000 |

## Negatives / limits
1. **Estimate quality is the mechanism**: a stale 25x bandwidth estimate
   makes merging 48% *slower* than legacy. Promotion requires measured,
   authenticated, freshness-bounded path feedback — not constants here.
2. **No win when gaps are sparse or RTT is low**: ratios 1.003 / 1.001 —
   wave quantisation and small waste make it slightly worse, not neutral.
3. **Gap bytes are real**: 6.49 MB wasted (33% of fetched bytes; 49% on top of useful) in the winning
   scenario — bandwidth cost and cache pollution, plus head-of-line delay
   of the last useful byte behind gap bytes.
4. **Parallelism shrinks the benefit**: the model caps concurrency at 8;
   with unbounded parallelism the per-request cost amortises and only the
   waste remains. Interaction with adaptive concurrency / bulkhead /
   hedged requests is not modelled.
5. Chunk/gap/overhead distributions are invented and declared; sizing
   (`max_gap_bytes`, waste ratio, span) must come from measured bulk
   fetch traces.

## Non-claims
Seeded emulation of a decision policy only. No WAN, 95%, ZK, anonymity or
privacy claim. Hosts/cost for real WAN measurement and any ZK backend
remain Lucas's gates. One hop remains mandatory where policy requires IP
anonymity.
