# PIR framed vs direct_framed, 0.95 bar (2026-12-15, PR #156) — PRE-REGISTERED

Committed BEFORE any measurement of this slice. Measurement-only: no
library/model/surface change (4-server XOR + ZK-parity baseline,
Byzantine consensus separate, hints path untouched; no aggregator,
no Piano/Fast/Strong). Question: in which transport regimes, if any,
does the current framed PIR fetch reach 95% of the speed of
`direct_framed` (index-revealing lookup on the identical framing)?

## Criterion (fixed before measuring)

- Speed ratio = direct p50 / framed p50 (equivalently framed p50 <=
  direct p50 / 0.95). Per-regime PASS iff ratio >= 0.95 in BOTH runs
  AND exact record on every fetch. p95 ratio reported alongside;
  a regime where p50 passes but p95 ratio < 0.95 is labelled
  "p50-only", not a clean pass.
- Integral 95% claim: only if ALL regimes pass cleanly. Passing
  only RTT-dominated regimes does NOT declare the 95% goal met —
  which regime defines "surface speed" is Lucas's open decision.
  No metric/regime cherry-picking after seeing numbers.
- Two full runs per regime, none discarded; loadavg recorded.

## Workload / regimes (same transport, hardware, nodes for both)

- Fixture: N=10,000 x 1 KiB records, native width-5 nodes as
  separate processes, loopback, TCP_NODELAY, persistent conns.
  Framed = library `PirFramedClient.fetch` (2 node conns in this
  harness); direct = raw framed index query, 1 conn, same headers.
- Regimes (bench-local fixed-delay proxy per direction, both
  variants behind identical proxies; fixed delay only — not a
  WAN/congestion/loss claim): RTT 0 (no proxy), 1 ms, 5 ms, 20 ms.
- Interleaved A/B alternating order per sample, same target
  sequence both variants. n per variant per run: 400 at RTT 0,
  100 at RTT > 0. Warmup 10/regime, not counted.
- Reported per variant/regime/run: p50, p95, sequential throughput
  (n/sum), TTFB p50 (bench-local raw-socket probe, same framing:
  send -> first answer byte; PIR = first byte from either node),
  wire bytes/req (counted: queries+answers), client CPU s/req
  (process_time delta), RSS MiB (client + node processes).
  Pipelined throughput depth 8 (fetch_many vs direct pipe) at
  RTT 0 and 20 ms only, 25 rounds x 8, reported not pass/fail.

## Result (2026-12-15, loadavg 1.06/1.55/1.65, exact every fetch)

`PYTHONPATH=src python3 experiments/bench_framed_vs_direct_95.py`
(pre-registration commit d815eaa, before measuring):

| regime | framed p50 ms (2 runs) | direct p50 ms | ratio p50 | ratio p95 | verdict |
|---|---|---|---|---|---|
| RTT 0 | 0.209 / 0.259 | 0.031 / 0.030 | 0.147 / 0.115 | 0.250 / 0.126 | FAIL |
| RTT 1 ms | 2.234 / 1.836 | 1.524 / 1.357 | 0.683 / 0.739 | 0.717 / 0.873 | FAIL |
| RTT 5 ms | 5.655 / 5.758 | 5.360 / 5.368 | 0.948 / 0.932 | 0.845 / 0.527 | FAIL |
| RTT 20 ms | 20.877 / 20.980 | 20.504 / 20.550 | 0.982 / 0.980 | 0.905 / 0.918 | p50-only |

- Integral 95%: **FAILED** (not all regimes clean). Even the most
  RTT-dominated regime is p50-only: p95 ratio 0.90-0.92 < 0.95.
  No 95% claim; which regime defines surface speed remains Lucas's
  decision, and this slice gives no regime that passes cleanly.
- TTFB p50 framed/direct ms: 0.164/0.029 (RTT0), 1.505/1.279 (1ms),
  5.611/5.381 (5ms), 20.823/20.557 (20ms).
- Sequential throughput req/s framed vs direct: ~3.5k vs 13.8-27.6k
  (RTT0); 46-47 vs 48 (20ms). Pipe8 req/s: 4260 vs 56711 true-pipe
  direct (RTT0); 322 vs 250 (20ms — pipelining hides RTT, transport
  effect, not a PIR gain; the harness "direct" pipe8 entry was
  sequential-8, use direct_true_pipe).
- Wire bytes/req: framed 4564 vs direct 1036 (4.4x). Client CPU
  ms/req RTT0: 0.055-0.064 vs 0.017-0.022; at RTT>0 CPU is
  contaminated by the in-process delay-proxy threads (framed has
  2 proxied conns vs 1) — reported, not attributed. RSS: client
  ~33-35 MiB, each node ~114-116 MiB.
- Limits: fixed-delay loopback proxy adds its own wakeup latency
  to both (direct p50 at nominal 1 ms RTT measured 1.36-1.52 ms);
  shared CPU, p95 tails noisy; 2 node conns in harness vs 4-server
  baseline (more servers would not help framed latency/bytes);
  hints path not measured here (separate slice, already PASS on
  its own bar) — this verdict is about the framed non-hint fetch.
