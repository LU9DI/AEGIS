# AEGIS PIR streaming epoch build + total-cost ledger (2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, ZK-parity obligation open,
95% surface FAILED/unclaimed, no metric swap, nothing adopted.
External consult state: GPT HOF AEGIS comment 7752793666 still
last on bridge Issue #8 (no reply); Gemini/Claude new answers
not accessible in workspace/repo (live browser = main agent).
Known-junk download-4 priced dead end (d5cb923); authenticity
opt-in PASS (c74fc5d). Next gap: standing client construction
takes the whole DB in memory (`records` list + Python int per
record) and headline down8/total8.5 excludes epoch rebuild:
every epoch (Q=20,000) needs a full-DB stream to recompute
hint/backup parities (+ record hashes if authenticity on).
Coords are chosen client-side and never sent during build;
streaming the DB once is the privacy-preserving build (server
computing parities would learn coords and link online vectors).

## Slice

`BackupSwapHintClient.from_stream(record_iter, n=, rec_len=,
...)`: same rng consumption order as `__init__` (structures
first, parities accumulated during one pass over the stream),
reverse index record->(hint|backup side) built from coords.
Fail closed: short/extra stream, wrong record length, bad
geometry raise and return no client. No protocol/privacy/
state_bytes change; opt-in constructor only.

## Pre-registration (before measuring)

1. Equivalence (tests): same seed, single-sided + two-sided,
   authenticity on/off: streaming state (hint chunks/coords,
   parity, backups incl. both parities, pos, hashes,
   state_bytes) byte-identical to in-memory; queries exact.
2. Fail-closed tests: truncated stream, extra record, wrong
   rec_len, n not divisible by chunks.
3. Bench fixture N=10,000x1KiB C=100 H=2,000 B=Q=20,000
   single-sided + authenticity, 2 seeds: build wall s, peak
   RSS delta vs in-memory constructor (subprocess ru_maxrss),
   exact spot queries. PASS iff equivalence+fail-closed tests
   pass AND streaming peak RSS < in-memory peak RSS both
   seeds. Python-object overhead disclosed, packed state
   unchanged (25.827 MiB expected).
4. Total-cost ledger for standing config (arithmetic from
   measured/known quantities, no new claim): online down
   8 KiB/q, upload vector bytes/q (C coords packed), epoch
   rebuild download N KiB / Q, state MiB, server XORs/q
   (per server and total), amortized total down incl. rebuild
   at Q in {2k, 20k, 200k} (Q>H/B scaling disclosed as
   arithmetic, B=Q assumed). 95% FAILED regardless; adoption
   of streaming as default build path = routine if PASS,
   default-on authenticity / model changes remain Lucas.

## Iteration 1 result: FAIL on RSS bar
Equivalence/fail-closed tests pass (26 tests with related
suites OK), state 23.827 MiB client-only (+2 MiB cache =
25.827 standing). But streaming peak RSS 194.0 MiB vs
in-memory 144.7-144.9 MiB both seeds, wall 4.8-5.0 vs
3.0-3.4 s: Python reverse index (~1M record->backup refs)
costs more than the DB list it avoids at this fixture.
Not claimed. Ledger measured: upload packed 101 B/q,
server record reads 100/q (25/server) vs direct 1;
rebuild amortized down Q=2k/20k/200k = 5.0/0.5/0.05 KiB/q,
total down 13.0/8.5/8.05 KiB/q (B=Q arithmetic).

## Iteration 2 pre-registration (before re-measuring)
Replace reverse index with chunk buffering: stream arrives
chunk-major; buffer one chunk (m records), then scan
hints/backups structures for refs into that chunk
(H*C + B*C membership checks, same XOR count). No per-record
index. Same equivalence/fail-closed tests and RSS bar
(streaming peak < in-memory, both seeds); wall reported.
Prediction: RSS below in-memory (DB list+ints avoided,
chunk buffer 100 KiB), wall higher than iter1.

## Iteration 2 result: PASS
Chunk-buffered streaming: peak RSS 119.1-119.6 MiB vs
in-memory 144.5-144.6 MiB both seeds (-17%), wall
3.24-3.28 vs 3.10-3.11 s, state identical 23.827 MiB
client-only, 26 tests OK (equivalence all variants,
fail-closed, exact queries, related suites). Python object
overhead still dominates packed state (119 vs 23.8 MiB);
streaming removes DB-list/int materialization, not hint
structure overhead. Epoch rebuild download is now priced
in total: down 8.5 KiB/q at Q=20k incl. rebuild, not 8.
Opt-in constructor; default build path unchanged, nothing
adopted, 95% FAILED. Next: packed/native hint storage if
RSS matters; GPT reply + ZK parity semantics still open.
