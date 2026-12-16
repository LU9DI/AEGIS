# Two-node PIR benchmark + Merkle-bound verification (2026-12-15)

## Fixture (pre-registered bar, unchanged)
- Script: `experiments/bench_two_node_pir.py` (rerunnable, `--json`).
- Two node **processes** on loopback HTTP, identical replicas,
  N=10,000 records × 1 KiB (deterministic SHAKE-256 fixture),
  200 sequential samples/mode after 10 warmup, exact record asserted
  on every sample. Python 3.12.3, shared-CPU VM (numbers vary run to
  run; both runs reported, none discarded).
- Bar: throughput ≥ 0.95× direct **and** p50 ≤ direct/0.95.
- Modes: `direct_http_single` (GET from one node; reveals index —
  speed baseline only; single-server information-theoretic PIR is
  impossible, no such claim), `pir_two_node_http` (parallel masks to
  both nodes, XOR; non-collusion assumed), `pir_merkle_http` (same
  over Merkle-bound records + root verification),
  `single_answer_inproc` (one replica `answer()` with random masks;
  component cost, retrieves nothing alone).
- Enabling change: `MAX_RECORDS` 4096 → 16384 in
  `src/anonlab/pir_two_server.py` (64 MiB DB cap still bounds
  memory/work; mask-pool test bound updated 513 → 2049).

## Results (two runs, final script)
Run 1: direct p50 0.418 ms / p95 1.123 ms / 1094 req/s;
PIR p50 3.786 / p95 51.18 / 127.3 req/s (**0.116×** throughput,
p50 9.06× direct); PIR+Merkle p50 6.452 / p95 106.3 / 41.5
(0.038×); single answer p50 1.680 / p95 5.941 / 249 req/s.
Run 2: direct p50 0.953 / p95 3.679 / 666 req/s;
PIR p50 4.209 / p95 53.56 / 111.5 req/s (**0.167×**, p50 4.42×);
PIR+Merkle p50 4.676 / p95 55.91 / 99.0 (0.149×);
single answer p50 1.260 / p95 1.686 / 488 req/s.
Wire bytes/req: direct 1024; PIR 4548 (2×(1250 mask + 1024 answer));
PIR+Merkle 5444 (record 1024+14×32 proof bytes).

## Verdict
**95% bar FAILED**, by a wide margin: PIR throughput is ~0.12–0.17×
direct (needs ≈6–8× more to reach 0.95×) and p50 is ~4.4–9.1×
direct. The ~50 ms PIR p95 tail (vs ~4 ms p50) is consistent across
runs in this shared-CPU loopback setup and is reported, not trimmed.
Bottleneck: per-answer work over the whole 10k×1 KiB database
(single-answer p50 1.26–1.68 ms in-process) plus two HTTP round
trips; direct fetch is O(1). Loopback only — not a WAN, anonymity,
or production claim. Goal unchanged; next attacks would need a
sublinear/2D or preprocessed PIR construction, not tuning constants.

## Verifiability advance (not ZK)
Merkle-bound records (`build_merkle_bound_records`,
`retrieve_two_server_pir_merkle_checked`): each record carries its
Merkle sibling path (14×32 B at N=10,000); PIR retrieves it without
revealing the index to either replica; client verifies against an
authenticated snapshot root and fails closed on any corruption.
Tests: honest retrieval at several indices; single-byte corruption
at record/proof positions always detected; wrong root and wrong
record shape fail closed. This is deterministic **result**
verification (recovered bytes = DB[index] under that root, up to
SHA-256 collision resistance) — stronger than canary detection
(704/800 = 88%, probabilistic, 8× cost). It does **not** prove a
replica computed its answer correctly, is **not** zero-knowledge,
requires the root authenticated out of band, and aborting is
observable (privacy-with-abort). ZK/verifiable-computation
construction choice remains Lucas's decision.

## CI workflow counts (blocked on permission, by design)
The GitHub App has no Workflows permission and none can be granted,
so `.github/workflows/` cannot be pushed from here. Consolidating
modules/tests just to hit the stale 42/26 counts would obscure the
recovered-source gate, so it was **not** done. The exact fix is
saved in `experiments/ci-workflow-counts.patch`; one-step web edit
for Lucas: in `.github/workflows/recovery-validation.yml` on branch
`experiment/pir-authority-batch-waitall`, lines 148–149 and 198–199,
change `-eq 42` → `-eq 43` (src/anonlab modules) and `-eq 26` →
`-eq 29` (tests), commit via the GitHub web editor. Until then CI
stays red on the count check only.

## Tests
`PYTHONPATH=src:tests python3 -m unittest test_pir_two_server`:
31 tests OK (incl. canary 704/800, new Merkle/cap/bench-smoke
tests). `test_pir_manifest` needs pytest (absent in this VM; CI
installs it). Threshold suites were not rerun to completion under
shared-CPU contention in this session.
