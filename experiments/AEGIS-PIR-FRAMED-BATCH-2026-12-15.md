# PIR framed batch fetch (2026-12-15, PR #156 branch) — PRE-REGISTERED

## Why this slice

After framed transport (AEGIS-PIR-FRAMED-2026-12-15.md), single-fetch
p50 ~0.32-0.36 ms vs native answer 0.14-0.17 ms/node: the rest is
per-fetch wakeups/syscalls/selector rounds + Python client work
(measured 2026-12-15, this machine: make_query_pair ~10 us,
_xor_bytes 1 KiB ~5 us, ready-socket select ~2-3 us each). Micro-trimming
those is a few percent. `PirFramedClient.fetch_many(indices)` pipelines
K independent queries over the existing framed connections (server
already serves sequential frames per connection; wire format, masks,
answers, model unchanged), amortizing wakeup/selector cost over K
records. Optional existing `PirMaskPool` wiring into the framed client
(single-use CSPRNG slices, caller-owned) removes per-query RNG setup.

## Design / hardening (opt-in, lab transport only)

- K bounded 1..64; ALL indices validated before any mask is generated
  or byte sent (invalid batch = zero dispatch, connection stays usable).
- Independent fresh mask pair per index (pool slices single-use);
  duplicates allowed, each gets its own masks.
- Whole batch fail-closed: any transport/framing deviation closes both
  connections, client unusable, no partial result, masks never replayed.
- Exact header/length validation per answer frame; trailing bytes fail.
- Metadata: batch size + timing visible to both nodes; K queries linked
  to one transport session (same session-linkage limitation as framed/
  keep-alive, now explicitly per-batch). No auth/encryption added:
  still NOT a pir_rpc replacement, anonymous+authenticated channel only.
- 4-server XOR + ZK-parity baseline, Byzantine consensus untouched.
  No ZK/verifiable/anonymity claim. Batch throughput is NOT the
  single-fetch 95%-of-direct surface: latency per batch grows with K,
  and a direct client could batch too. 95% bar unchanged, still judged
  on single fetch vs direct_framed, expected to still FAIL.

## Criterion registered BEFORE any measurement of this slice

- Fixture unchanged: N=10,000 x 1 KiB, same bench script, exact record
  asserted for every record; two full runs, none discarded.
- New mode `pir_native_framed_batch8`: batches of 8, 200 records total
  per run (25 batches), throughput = records/s.
- PASS (integrate as opt-in throughput mode) iff in BOTH runs, same
  run/machine: batch8 records/s >= 1.50x `pir_native_framed`
  single-fetch req/s. (Answer work is serial per node, so ceiling is
  ~answer-rate/single-rate; 1.5x demands real wakeup amortization.)
- If criterion fails: record numbers, do not claim a speedup;
  integration then needs an explicit decision.

## Result (same day, shared/contended CPU, loopback, N=10,000 x 1 KiB)

Two full bench runs, none discarded, exact record asserted every record:

- run1: pir_native_framed 512 req/s p50 0.656 ms ->
  pir_native_framed_batch8 485 records/s (batch p50 7.19 ms) = 0.95x.
  direct_framed only 3,024 req/s this run (vs 24.9-42.2k in the framed
  slice): machine heavily contended by parallel work, p95 ~2.4-67 ms.
- run2: pir_native_framed 195 req/s p50 2.00 ms p95 60.7 ms ->
  batch8 926 records/s (batch p50 3.01 ms) = 4.75x.
  direct_framed 21,323 req/s.

Criterion (>=1.50x in BOTH runs): **FAIL** (0.95x, 4.75x). No speedup
claimed. Ratios under this contention measure scheduler noise more
than the slice; a clean-machine re-measurement would be a NEW
pre-registration, not a retroactive pass, and these runs stay on
record. `fetch_many` + mask-pool wiring remain in tree as opt-in,
correctness-tested API with NO performance claim; keep-vs-remove as a
throughput feature is an explicit decision for GPT/Lucas (routine
per Lucas's delegation, flagged in the handoff report), not assumed
by this slice. 95% single-fetch bar still FAILED (framed vs
direct_framed 0.169x run1 / 0.009x run2 throughput under contention;
not comparable to the quieter framed-slice runs, recorded as measured).

Tests: `PYTHONPATH=src python3 -m unittest tests.test_pir_two_server`
45 tests OK (+3 batch: exact/duplicates/pool, invalid batch dispatches
nothing and stream stays in sync, bad 2nd answer frame fail-closed
with no partial result; bench smoke mode set updated).
