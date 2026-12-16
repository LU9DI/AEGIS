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

### Result slice 2 (2026-12-15, loadavg ~1.5, exact records asserted)

Median records/s, depth 1/2/4/8/16/32/64 (64 records/round):

- run1 PIR: 47.8 / 94.1 / 185.6 / 357.5 / 670.1 / 1175.7 / 1937.8;
  direct: 48.7 / 97.2 / 194.3 / 389.0 / 772.8 / 1536.5 / 2997.2.
- run2 PIR: 47.7 / 94.8 / 186.6 / 355.0 / 658.6 / 1154.3 / 1982.9;
  direct: 48.6 / 97.3 / 194.1 / 388.2 / 771.3 / 1531.7 / 3004.1.
- PIR d32/d8 = **3.289x / 3.252x** — criterion (>=1.50x both runs):
  **PASS**. No knee inside the range: knee (90% of best) = 64, the
  `fetch_many` cap; throughput still RTT-amortizing at the cap.
- PIR/direct same depth falls with depth (run1/run2): d1 0.98/0.98,
  d8 0.92/0.91, d32 0.77/0.75, d64 0.65/0.66 — as RTT amortizes, the
  per-query scan+mask term (absent in direct) becomes the bound.
  Depth-1 ratio >0.95 on this RTT-dominated surface is NOT a 95%
  pass: integral bar unchanged **FAILED**, no metric/surface swap,
  single-fetch loopback surface untouched. PIR round p95 shows
  contention spikes (e.g. d8 384/198 ms vs p50 ~179/180 ms; direct
  p95 ~p50) — tail not explained here, not hidden.
- Stall harness (p=0.02/chunk, +40 ms, seeded): retention vs clean
  PIR d8 0.79/0.70, PIR d32 0.52/0.60, direct d8 0.88/1.00, direct
  d32 0.51/0.51. Deeper pipelines lose more to head-of-line stalls
  for both; d8 direct run2 ~1.00 shows chunk-coalescing noise in
  this app-level injector — loss-like only, no packet-loss claim.
- TTFB depth8 (15 samples): PIR p50 20.7/20.8 ms, full batch
  22.6/23.4 ms; direct p50 20.6/20.5 ms, full 20.6/20.6 ms — first
  byte is RTT-bound and near-identical; PIR pays ~2-3 ms after it.
  One PIR TTFB p95 spike 47.4 ms (run2), reported as-is.
- CPU/memory whole run: node A +1.15/+1.17 CPU-s, RSS 116.5 MiB;
  node B +0.98/+0.97 CPU-s, RSS 116.4 MiB; client +2.00/+2.07
  CPU-s, peak RSS 39.3 MiB. Raw deltas (node A hosts direct too).
- `tests.test_pir_two_server`: 45 OK. Bench+doc only, no library
  change. Next routine P0: explain PIR p95 tail (server threading/
  client mask path under depth) with own pre-registered criterion
  before any queue/QUIC commitment; P2 preprocessing/hints and P3
  profiles remain Lucas decisions.

## Slice 3 (pre-registered before measurement): p95 tail diagnosis

Slice 2 PIR round p95 spikes (d8 384/198 ms vs p50 ~179/180 ms) are
unexplained; with 7 rounds its p95 is the max, so artifact vs real
tail is open. Candidates: (a) n=7 artifact; (b) bench delay proxy
(reader/writer threads + sleep in the client process, GIL/scheduling);
(c) server per-frame recv/answer/sendall spacing; (d) client mask/xor/
select path; (e) host scheduling under load. No library/wire/mask/
model/surface change in this diagnostic; bench + doc only
(`experiments/bench_framed_tail.py`, committed before any run of it).
Depth-8 single batches, 120 measured + 10 warmup, order rotated,
exact records asserted, two full runs, none discarded: PIR vs direct
through the same delay proxy, PIR vs direct with no proxy (same
nodes), and raw PIR via proxy with client phase split
mask/send/wait_first/read_rest/xor.

- Tail REAL iff PIR-proxy batch p95/p50 >= 1.50 in BOTH runs
  (direct-proxy ratio reported on the same transport).
- Localization: proxy/RTT path iff PIR no-proxy p95/p50 < 1.50 in
  both runs while PIR-proxy is real; server/client path iff both
  are real. Phase dominant iff its (p95-p50) share of total
  (p95-p50) >= 50%; otherwise diffuse/scheduling.
- No speedup claim either way; any fix gets its own pre-registered
  criterion before measurement. 95% bar unchanged **FAILED**;
  preprocessing/hints (P2) and profiles (P3) remain Lucas decisions;
  QUIC/MASQUE (P0c) not committed on an unexplained tail.

Run: `PYTHONPATH=src python3 experiments/bench_framed_tail.py`

### Result slice 3 diagnosis (2026-12-15, loadavg ~1.0, exact asserted)

Per-batch depth-8, n=120: PIR-proxy p50/p95 22.77/34.66 ms
(p95/p50 **1.522**) run1, 22.05/24.84 (**1.126**) run2;
direct-proxy same transport 1.208/1.072. Criterion (real iff
>=1.50 both runs): **NOT REAL** — slice-2 spike was largely the
n=7 p95=max artifact plus episodic scheduling (run1 elevated
everywhere, incl. direct no-proxy p95/p50 8.63, max 30.7 ms;
run2 calm). No-proxy PIR p50 2.19/1.77 ms, p95/p50 3.21/1.74.
Phase tail share: read_rest 0.44/0.44 + wait_first 0.30/0.44
(no phase >=50%: diffuse by the registered rule); mask ~0.10 ms
and xor ~0.07 ms p50 are negligible — Python mask/xor overhead is
not the tail. The remaining median cost after first byte
(read_rest p50 1.33/1.13 ms for 7 answers) is server per-frame
recv/answer/sendall spacing. No speedup claimed; 95% **FAILED**.

## Slice 3b (pre-registered before measurement): server answer coalescing

Attack the one structural term found: `PirFramedServer._handle`
does recv-loop + answer + sendall per frame. Change: drain
already-arrived bytes (one bounded recv), parse every complete
frame in hand, answer in order, one joined sendall; never wait
for more frames, partial frame retained, per-frame
`max_requests` counting and fail-closed/no-oracle semantics
preserved (answers collected before a deviating frame are sent,
then close, as today). Same wire/masks/model/order; joining
already-queued answers adds no new batch visibility beyond the
existing `fetch_many` session linkage. A/B in one bench
(`experiments/bench_framed_coalesce.py`, committed with this
registration before any run): legacy `_handle` copy vs library
server, in-process native nodes, depth-8 batches n=120 + 10
warmup interleaved/rotated, exact records, direct connection and
same delay proxy, direct_framed reference on same transport.

- Primary PASS iff coalesced no-proxy PIR batch p50 <= 0.90x
  legacy p50 in BOTH runs.
- Secondary (reported): p95/p50 both paths, proxy p50/p95,
  direct reference. If FAIL, library change is reverted and no
  speedup claimed. 95% bar unchanged **FAILED** either way.

Run: `PYTHONPATH=src python3 experiments/bench_framed_coalesce.py`

### Result slice 3b (2026-12-15, loadavg ~1.0, exact asserted)

Depth-8 batch p50/p95 ms, legacy -> coalesced: no-proxy
1.922/3.776 -> 1.447/2.384 (run1), 1.876/2.518 -> 1.348/1.930
(run2); p50 ratio **0.753 / 0.719** — criterion (<=0.90x both
runs): **PASS**, library change kept. Via delay proxy p50
22.19->21.94 / 22.14->21.84 ms, p95/p50 1.148->1.065 /
1.055->1.054; direct_framed same transport p50 20.56/20.55 ms,
so coalesced PIR/direct ~0.94x on this RTT surface — integral
95% bar unchanged **FAILED**, no metric swap. Limitation: A/B
nodes in-process (shared GIL; legacy p50 matches slice-3
separate-process 1.77-2.19 ms, but absolute values are not a WAN
or separate-host claim); gain is syscall/framing spacing, not
scan: at depth the per-query native scan+mask term still bounds
PIR/direct (0.65x at d64, slice 2). `tests.test_pir_two_server`:
46 OK (new coalesced-drain/partial/deviation test).

## Alternatives evaluated (2026-12-15) + recommendation

- Python/syscall overhead: mask ~0.10 ms + xor ~0.07 ms p50 per
  d8 batch (negligible, measured); server per-frame syscall
  spacing was real and is now coalesced (3b PASS). Client select
  loop and joined sends already batched. No further Python
  micro-opt justified without a new measured term.
- p95 tail: not a structural PIR tail by the registered rule
  (slice 3); episodic host scheduling hits direct too. Short
  queues/congestion (P0b) remain unproven until a load harness
  with competing traffic exists; QUIC/MASQUE (P0c) deferred —
  RTT term already amortized by pipelining, tail not transport-
  structural in this evidence.
- Depth: no knee <=64 cap (slice 2); raising the cap trades
  batch-size/timing visibility + stall retention (0.5-0.6 at d32)
  for throughput — product/privacy tradeoff, not routine.
- Sublinear PIR / preprocessing / hints (P2): PROPOSAL only.
  Only path that cuts the dominant per-query scan term, but it
  changes the model (offline/epoch/hint lifecycle, total cost,
  ZK-parity interaction, 4-server/XOR baseline) — Lucas decision,
  not adopted here. OHTTP (P1) and Fast/Strong profiles (P3)
  likewise need explicit threat models (Lucas).
- Recommendation (routine next): load harness with competing
  traffic + loss before any queue/QUIC commitment; keep 95%
  FAILED until a Lucas-approved model change or a measured
  scan-term cut. Next blocker is the scan term itself, not
  transport framing.
