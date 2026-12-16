# Packed backup storage (pre-registered 2026-12-15)

Next step named by streaming-epoch iter2 PASS (36b29d9):
packed/native hint storage if RSS matters. Streaming build
peak RSS 119.1-119.6 MiB vs packed state 23.827 MiB
(client-only) at N=10,000x1KiB C=100 H=2,000 B=20,000
single-sided + authenticity. Python-object overhead
dominates; largest suspect is per-backup structures:
B=20,000 x (frozenset of C/2=50 chunk ids + list of C=100
coords), vs parity ints (real packed state, ~20 MiB).

## Slice

Representation-only change inside `BackupSwapHintClient`
(both constructors, same rng consumption order):
backup tuple `(frozenset A, list coords, pa, pac)` becomes
`(int bitmap A, array coords, pa, pac)`; coord typecode
sized to chunk_size ('H'/'I'/'Q'). No protocol, privacy,
state_bytes, eligibility, promotion-order, or public
behavior change; `pos`/hint structures untouched (cache
wrapper reads `pos`). Nothing adopted/default-on; 95%
surface-speed goal remains FAILED, no joint-IT/ZK claim.

## Pre-registration (before implementing/measuring)

1. Bit-identical state vs pre-change code, fixture
   records=Random(1) 1000x32B, chunks=20 hints=300
   backups=200 rng=Random(7) authenticity on, SHA-256 over
   hint_chunks/coords/parities/backup bitmaps/coords/
   parities (canonical encoding in new test):
   single-sided 8a0a18c9e4504f12add0ababfec382829827aab30
   ee27640c2d5ade1235eaa58 state 55200;
   two-sided bfee43159479f528c27dd761a96bfbb2a476e1aa64299
   e6e8a83e902ab4077f7 state 61600.
2. Existing suites pass unchanged: backup-swap, streaming
   epoch (equivalence all variants), answer authenticity,
   cache backup-swap, leakage. Exact queries covered there.
3. Bench fixture identical to streaming-epoch bench
   (bench_hint_streaming_epoch.py, seeds 20261215/777):
   PASS iff streaming peak RSS < 90 MiB both seeds
   (prediction ~65-80; frozenset+list removal) AND
   streaming < in-memory both seeds. Wall reported only.
   FAIL = disclose, keep or revert on evidence, no
   threshold shopping.

## Result: PASS

State fingerprints bit-identical to pre-change code both
variants, both constructors; 29 tests OK (packed-backup,
backup-swap, streaming epoch, authenticity, cache,
leakage). Bench (same fixture/seeds): streaming peak RSS
64.2 MiB both seeds vs 119.1-119.6 before (-46%, bar
<90), in-memory 84.5-84.7 vs 144.5-144.6; wall streaming
2.91-2.94 s vs 3.24-3.28, in-memory 3.44-3.58 vs
3.10-3.11 (reported only). state_bytes unchanged
23.827 MiB client-only. Remaining overhead vs packed
state: parity ints (~20 MiB, real state), hint_coord
dicts, pos sets, tuple/array headers. Representation
only; nothing adopted/default-on, 95% FAILED. Next if
RSS matters: packed hint_coord/pos; GPT reply + ZK
parity semantics still open.
