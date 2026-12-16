# PIR native answer kernel v2 (2026-12-15, PR #156 branch) — PRE-REGISTERED

## Why this slice

Framed single-fetch p50 ~0.32-0.36 ms vs native answer 0.14-0.17 ms/node
(AEGIS-PIR-FRAMED-BATCH-2026-12-15.md): the server answer is still the
largest single component, and it is memory-bound — width-5 subsets read
2,000 scattered 1 KiB rows (2 MiB) from a 64 MiB table per answer. The
current kernel walks one row at a time and prefetches only the first
cache line of the row 16 blocks ahead, so memory-level parallelism is
limited by one sequential stream plus row jumps. Kernel v2 keeps the
identical table/queries/answers/model and only changes the walk:
4 subset rows interleaved word-by-word (4 independent load streams,
XOR-combined per word) plus prefetch of the next group's rows. No
protocol, privacy, ZK, verifiability or anonymity change; 4-server XOR
+ ZK-parity baseline and Byzantine consensus untouched. Width stays 5
(width 6+ exceeds MAX_PRECOMPUTE_BYTES; raising the cap is a separate
decision, not taken here). Sublinear/preprocessing PIR would change
the model/hint assumptions and is NOT smuggled into this slice.

## Criterion registered BEFORE any measurement of this slice

- Fixture unchanged: N=10,000 x 1 KiB, width 5, same table/masks for
  both kernels, byte-identical answers asserted vs the plain path.
- Primary: in-process interleaved A/B (old kernel vs v2, alternating
  order per round to cancel drift), median answer time, two full runs,
  none discarded. PASS iff v2 median >= 1.20x faster than the current
  kernel in BOTH runs.
- Secondary (reported, not pass/fail, given today's shared-CPU
  contention): two-node bench `pir_native_framed` vs `direct_framed`
  on the same transport; the integral 95%-of-direct single-fetch bar
  is unchanged and expected to still FAIL — no 95% claim either way.
- If criterion fails: record numbers, keep the old kernel as the
  answer path (v2 not wired in), no speedup claimed.

## Result (same day, loopback, N=10,000 x 1 KiB, width 5)

In-process interleaved A/B, alternating order per round, n=1,920 calls
per kernel per run, byte-identical vs plain path asserted (8 masks):

- run1: old 0.1571 ms -> v2 0.0902 ms median = 1.742x
- run2: old 0.1658 ms -> v2 0.0928 ms median = 1.788x

Criterion (>=1.20x both runs): **PASS**. `answer()` now calls v2; the
old kernel remains in the C source only as the A/B reference. Wiring
note: v2 needed its own ctypes argtypes in the loader (without them
raw addresses truncate to C int and the call segfaults — caught in
the bench harness before any number was recorded).

Secondary, one full two-node bench run (200 samples/mode, exact record
asserted): `pir_native_framed` p50 0.2675 ms, 1,775 req/s vs
`direct_framed` p50 0.0276 ms, 34,974 req/s on the same transport =
0.051x throughput. 95%-of-direct single-fetch bar: still **FAILED**,
no 95% claim. (Batch8 measured 4,921 records/s in this run; that is
not a retroactive pass of the batch slice's failed criterion.)
Remaining single-fetch cost is now mostly wakeups/syscalls/Python
client+server framing around a ~0.09 ms answer; the next order of
magnitude needs sublinear/preprocessing PIR (model decision) or
removing per-fetch Python/syscall rounds, not another kernel walk.

Tests: `PYTHONPATH=src python3 -m unittest tests.test_pir_two_server`
OK; full bench `experiments/bench_two_node_pir.py --json` exit 0.
