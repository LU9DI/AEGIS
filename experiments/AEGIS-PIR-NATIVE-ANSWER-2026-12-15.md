# PIR native answer (2026-12-15, PR #156 branch) — PRE-REGISTERED

Criterion registered BEFORE any measurement of this slice:
- Fixture unchanged: N=10,000 records x 1 KiB, exact record asserted.
- PASS (integrate, opt-in only) iff BOTH, same run/machine:
  1. in-process native answer() median >= 2.0x the numpy flat-row
     answer() median (interleaved rounds, same masks), answers
     byte-identical to plain/numpy paths incl. none/all-bits masks;
  2. two-node bench native mode throughput >= 1.5x pir_fast_http
     throughput in the same run.
- The integral 95%-of-direct bar (throughput >=0.95x direct AND
  p50 <= direct/0.95) is unchanged, reported separately, and is
  expected to still FAIL; no pass claim without both halves.
- Same queries/wire/model; no ZK/verifiable/anonymity claim; table
  memory stays within MAX_PRECOMPUTE_BYTES (block-8 table excluded
  by that cap). If criterion fails: record numbers, do not integrate
  as a claimed speedup.

## Result (same day, shared CPU, AMD EPYC, gcc -O3 -march=native)

Change: opt-in `precompute_native_blocks(5)` — shipped
`src/anonlab/pir_native.c` compiled locally (ctypes, cache keyed by
source hash, no download), width-5 subset table 65,536,000 B/node
(within MAX_PRECOMPUTE_BYTES; width 8 = 327.7 MB refused by cap),
hugepage-backed table (best-effort MADV_HUGEPAGE, plain-buffer
fallback) + selector precompute with 16-block prefetch. Same
queries/wire/answers/model; no ZK/verifiable/anonymity claim;
4-server XOR + ZK-parity baseline and Byzantine consensus untouched.
Variants measured, none discarded: native direct-selected 1.70-1.82x
numpy, subset-4 1.68x, subset-5 plain 2.14x raw / 1.92-1.93x
integrated (ctypes overhead), +raw-address/thread-local buffer
1.92-2.24x, +hugepages 2.26x raw, +prefetch 2.78x raw. Subset-8
3.51x raw but over the memory cap — not integrated.

Criterion 1 (in-process >=2.0x numpy): PASS. Integrated answer()
median 0.139/0.165 ms vs numpy 0.420/0.420 ms = 3.02x/2.55x
(2 sessions, interleaved rounds, byte-identical answers incl.
none/all-bits masks, odd N=101 x 37 B in tests).

Criterion 2 (two-node >=1.5x pir_fast throughput): PASS both runs.
`bench_two_node_pir.py` unchanged fixture + new pir_native_http
mode, 200 samples, exact record asserted:
run1 native p50 1.212 ms, 394.6 req/s = 1.574x fast (250.7),
0.242x direct (1630.0); run2 native p50 1.117 ms, 620.5 req/s =
1.847x fast (336.0), 0.835x direct — run2 direct collapsed to
743 req/s under shared-CPU contention, inflating the ratio; it is
recorded and not claimed (p50 half fails regardless).

**95% bar still FAILED** (best honest run 0.242x direct throughput,
p50 ~2.9x direct; ~3.9x throughput short). Answer is no longer the
dominant cost end-to-end (0.14-0.17 ms of 1.12-1.21 ms p50):
next attack is transport/client overhead (per-request HTTP
connection, Python client XOR/validation) or a sublinear/
preprocessed PIR construction — not more answer tuning.

Tests: `PYTHONPATH=src:tests python3 -m unittest
test_pir_two_server` OK (34 tests, incl. native widths 2/4/5/8
exactness, cap refusal at width 8, double-enable and numpy/native
conflict refusal; skips only when no C compiler exists).
