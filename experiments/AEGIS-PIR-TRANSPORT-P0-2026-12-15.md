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
