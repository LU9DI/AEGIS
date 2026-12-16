# PIR fast answer + local adblock first slice (2026-12-15)

## PIR throughput slice (same fixture/protocol/bar as
AEGIS-TWO-NODE-PIR-BENCH-2026-12-15.md)
Pre-registered before measurement: fast mode >= 1.5x plain PIR
throughput in the same run (N=10,000 x 1 KiB, 200 samples, exact
record asserted); integral 95%-of-direct bar unchanged.
Change: opt-in `PirReferenceServer.precompute_numpy_blocks(4)`
(optional `pir-fast` extra; identical queries/wire/answers/model,
40,960,000 B subset table per node, setup excluded from per-query
timing as with any precomputation) + stdlib block answer moved to
C selector-expansion/map/reduce (was a Python loop slower than the
plain path) + client int-XOR reconstruction in all PIR modes.
Without numpy the fast bench mode falls back to plain and is
flagged (`pir_fast_setup.numpy: null`), never claimed.

Results (two runs, shared-CPU loopback, none discarded):
Run 1: direct p50 0.619 ms / 1061.8 req/s; PIR p50 4.317 / 110.7
(0.104x); PIR-fast p50 2.486 / 181.4 (**0.171x direct, 1.64x PIR**).
Run 2: direct p50 0.471 / 1047.5; PIR p50 2.943 / 145.7 (0.139x);
PIR-fast p50 1.930 / 251.6 (**0.240x direct, 1.73x PIR**).
Pre-registered 1.5x met in both runs. **95% bar still FAILED**
(fast needs a further ~4.0-5.6x throughput; p50 ~4.1x direct;
~35-51 ms p95 tail under shared-CPU contention reported, not
trimmed). Next attacks still need a sublinear/preprocessed PIR
construction or a native answer path, not tuning constants.
No ZK/verifiable-computation claim added; Merkle-bound result
verification and canary detection (88%) boundaries unchanged.

## Adblock first slice (Lucas's requirement, new)
Spec: `docs/ADBLOCK-SPEC-2026-12-15.md` (local-only filtering;
signed lists via PIR/reputation; network/DNS + cosmetic DOM +
vetted scriptlets; SSAI/obfuscated-DOM arms race, no 100% claim
for YouTube/social). Engine: `src/anonlab/adblock.py`
(EasyList subset: network rules/exceptions/options, cosmetic
compound selectors + `#@#`, scriptlet parse-only, unsupported
counted). Corpus: `experiments/adblock_corpus.py`, synthetic
labeled social-sponsored + video-player cases, bar pre-registered
in the spec (recall >= 90%, FPR <= 5% on that corpus).
Result: network TP8/FN0/FP0/TN10, cosmetic TP7/FN0/FP0/TN5,
overall recall 1.0, FPR 0.0 on 30 synthetic cases -- a regression
gate for the engine, **not** a real-world blocking rate. Real
lists are not vendored/fetched yet (licensing + signed-update
pipeline = Lucas's decision).

## CI workflow counts (still blocked on permission)
New module+test change the stale counts again: Lucas's manual web
edit is now `-eq 42` -> `-eq 44` (src/anonlab modules) and
`-eq 26` -> `-eq 30` (tests) at the same four lines;
`experiments/ci-workflow-counts.patch` updated. Until then
recovered-source stays red on the count check only.

## Tests
`PYTHONPATH=src:tests python3 -m unittest test_adblock
test_pir_two_server`: 36 tests OK (numpy exactness incl. odd
N/record size, block widths 2/4/8 exact, corpus gate, bench
smoke with fast mode).
