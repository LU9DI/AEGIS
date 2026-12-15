# AEGIS PIR transport P0 (2026-12-15, PR #156) — GPT reply incorporated + slice pre-registered

GPT reply to HOF-20261215-04 (Holy-Of-Holies issue #8, comment
7746711369; advisory data, not authorization): P0 transport
(congestion/RTT, short queues, BDP, multiplexing, QUIC/MASQUE;
measure on the same transport against `direct_framed`); P1 OHTTP
only for small/stateless queries; P2 keep PIR 4 servers + XOR +
ZK parity, study preprocessing/hints/smaller banks/batch with
total cost; P3 Fast/Strong profiles only with explicit threat
model; Conflux later research; benchmark separating
transport/query/PIR, same workload/transport/hardware,
p50/p95/throughput/TTFB/loss/CPU/memory/bytes, 95% goal preserved
without swapping the metric. No model/surface/goal change adopted
here; those remain Lucas decisions. 95% bar: **FAILED**, unchanged.

## Ranking (expected gain / cost / risk), after GPT reply

| # | Alternative | Gain | Cost | Risk |
|---|---|---|---|---|
| P0a | Pipelining/multiplexing depth under real RTT (this slice) | high throughput when RTT-bound; ~0 on loopback single-fetch | low: `fetch_many` exists; bench-only first | batch size/timing visible, session linkage (already documented); not single-fetch surface |
| P0b | Short queues / congestion control, BDP-sized windows | tail latency under load | medium: needs load harness + queue policy | unfairness/starvation if mis-tuned; unproven bottleneck today |
| P0c | QUIC/MASQUE transport | 0-RTT, stream multiplexing, loss recovery | high: new stack, PQ/metadata re-derivation | large surface; loopback gain unproven; defer until P0a/b quantify RTT share |
| P1 | OHTTP for small stateless queries only | hides client IP from gateway for tiny queries | medium | does not hide query from relay+gateway collusion; not a PIR substitute |
| P2 | Preprocessing/hints/smaller banks/batch, total cost | only path with sublinear online work | high: offline/epoch/hint lifecycle | model change — Lucas decision; ZK parity impact open |
| P3 | Fast/Strong profiles | product-level latency/privacy choice | medium | only with explicit threat model per profile — Lucas decision |
| — | Conflux | multipath latency/privacy research | high | later research, not a slice |

## Slice (smallest measurable P0): pipelining depth under emulated RTT

All prior framed numbers are loopback-sequential, which hides the
RTT/BDP term GPT flagged. This slice measures only that term:
existing `PirFramedClient.fetch` (sequential) vs existing
`fetch_many` depth 8 (pipelined/multiplexed on the same two
connections), through a bench-local delay proxy adding 10 ms per
direction (20 ms RTT) to every connection — PIR nodes and the
`direct_framed` baseline alike, same transport/workload/hardware.
No library, wire, mask, model, or surface change; bench + doc only.

Criterion registered BEFORE measurement:

- Fixture: N=10,000 x 1 KiB, native width-5 nodes as separate
  processes, exact record asserted every fetch, loadavg recorded.
- Rounds interleaved (order rotated), 25 measured rounds + 3
  warmup, each variant moving 8 records per round, two full runs,
  none discarded.
- Primary PASS iff median records/s of PIR pipelined-8 >= 4.0x PIR
  sequential in BOTH runs (theory ~(RTT+scan)/(RTT/8+scan) ~7x;
  4x leaves room for proxy/scheduling overhead).
- Secondary (reported, not pass/fail): direct sequential vs
  direct pipelined-8 on the same delay transport; PIR pipelined
  vs direct pipelined ratio; p50/p95 round latency; wire
  bytes/record. The integral 95%-of-direct bar is unchanged and
  expected to still FAIL; no 95% claim either way.
- Not measured here (limitations): loss, congestion control,
  CPU/memory per node, TTFB split, WAN jitter — delay proxy is
  fixed-delay loopback, not a network claim. Batch size/timing
  visibility and session linkage of `fetch_many` apply unchanged.

Run: `PYTHONPATH=src python3 experiments/bench_framed_rtt_pipe.py`

## Result (2026-12-15, delay proxy 10 ms/direction, loadavg ~1.7-1.9)

Two full runs, none discarded, exact records asserted:

- run1: PIR sequential 47.8 records/s (round p50 167.4 ms) ->
  PIR pipelined-8 356.4 records/s (p50 22.5 ms, p95 23.6 ms)
  = **7.456x**; direct sequential 48.6 -> direct pipelined-8
  387.5 records/s = 7.973x; PIR/direct pipelined = 0.9197x.
- run2: PIR sequential 47.5 -> pipelined-8 356.0 records/s
  (p50 22.5 ms, p95 23.7 ms) = **7.495x**; direct 48.5 ->
  386.4 records/s = 7.967x; PIR/direct pipelined = 0.9213x.
- Wire bytes/record: PIR 4,564 vs direct 1,032 (unchanged).

Criterion (>=4.0x both runs): **PASS**. Interpretation, bounded:
at 20 ms RTT the transport term dominates and pipelining depth
recovers ~7.5x throughput for PIR and ~8.0x for direct alike —
the gain is transport, not PIR; the residual PIR-vs-direct gap
under pipelining (0.92x, ~1.8 ms/round) is the scan+framing term.
This is a throughput-under-RTT result for the existing opt-in
`fetch_many` path only: batch size/timing visibility and session
linkage apply, single-fetch loopback surface is unchanged, and
the integral 95%-of-direct bar remains **FAILED** (0.92x < 0.95x
even on this RTT-dominated pipelined surface; no metric swap).
Next P0 steps (routine, own criteria): depth sweep + short-queue
load harness with loss/CPU/memory/TTFB split before any
QUIC/MASQUE commitment (P0c); OHTTP (P1) and profiles (P3) need
explicit threat models; preprocessing/hints (P2) is a Lucas
model decision.

## Slice 2 (pre-registered before measurement): depth sweep + harness

Next P0 step named above. No library/wire/mask/model/surface change;
bench + doc only (`experiments/bench_framed_pipe_sweep.py`, committed
before any run of it). Same fixture/transport as slice 1: N=10,000 x
1 KiB, native nodes as separate processes, delay proxy 10 ms per
direction (20 ms RTT) in front of PIR nodes and `direct_framed`
alike. Each round moves 64 records chunked by depth
{1,2,4,8,16,32,64} (PIR `fetch`/`fetch_many`, direct pipelined
framed sends of the same depth), 7 measured rounds + 2 warmup,
order rotated, two full runs, none discarded, exact records asserted.

- Primary PASS iff median records/s PIR depth32 >= 1.50x PIR depth8
  in BOTH runs (theory: RTT amortizes until server scan/client mask
  work dominates; 1.5x is well under the ~3x pure-RTT prediction).
- Secondary (reported, not pass/fail): full sweep PIR vs direct at
  same depth (95% bar unchanged, expected FAILED at every depth; no
  metric swap), knee = smallest depth within 90% of best PIR rate,
  p50/p95 round latency.
- Harness (reported, no invented pass/fail): stall injection
  (seeded p=0.02 per forwarded chunk, +40 ms; app-level loss-LIKE
  head-of-line stall, NOT packet loss — no TCP retransmit/congestion
  emulation) at depths 8/32 PIR vs direct retention; node/client
  CPU + RSS deltas over the run (node A also hosts direct responder,
  raw attribution); TTFB vs full-batch at depth 8 via raw framed
  probes through the same proxies.
- Limitations unchanged: fixed-delay loopback, batch size/timing
  visibility, session linkage; single-fetch surface untouched.
  Preprocessing/hints (P2) remains a Lucas model decision.
