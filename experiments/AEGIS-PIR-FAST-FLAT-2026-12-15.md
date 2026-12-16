# PIR fast answer, flat-row gather (2026-12-15, PR #156 branch)

Change: numpy subset table stored flat `(blocks*16, words)` with
per-block row offsets; `answer()` gathers via one 1-D fancy index
instead of 2-D `(block, selector)` indexing. Same queries, wire,
answers, table bytes (40,960,000 B/node at N=10,000x1KiB), model.
No protocol/ZK/anonymity change; 4-server XOR + ZK-parity baseline
and separate Byzantine consensus untouched.

Variants measured in-process first (N=10,000x1KiB, shared CPU,
none discarded): flat-rows 1.19-1.31x current 2-D gather in 4/4
runs; grouped-by-selector, uint8 view, chunked accumulate,
batch-8, unpackbits selector expansion, take+out buffers and
selector-table were slower or noise-level and not integrated.
Block-8 table (327 MiB) exceeds MAX_PRECOMPUTE_BYTES (64 MiB).

Two-node bench (`bench_two_node_pir.py`, unchanged fixture,
200 samples, exact record asserted), 2 runs after the change:
fast p50 1.763/2.045 ms, 247.9/222.6 req/s = **0.212x/0.209x
direct** (direct 1172.0/1063.3 req/s), 2.37x/1.55x plain PIR.
Prior slice reported 0.17-0.24x direct, so this is inside the
previous range under shared-CPU noise -- the in-process gain is
the evidence, not an end-to-end ratio improvement claim.
**95% bar still FAILED** (~4.5x throughput and ~3.5-4.1x p50
short). One pre-change run this session spuriously "passed"
because direct collapsed to 222 req/s under contention; it is
recorded here and not claimed. Next attack remains a native
answer path or sublinear/preprocessed PIR construction; Python
gather tuning is near its floor (gather+reduce copies ~2.5 MiB
per answer).

Tests: `PYTHONPATH=src:tests python3 -m unittest
test_pir_two_server` OK (incl. new none/all-bits edge masks vs
plain path, odd N/record length exactness unchanged).
