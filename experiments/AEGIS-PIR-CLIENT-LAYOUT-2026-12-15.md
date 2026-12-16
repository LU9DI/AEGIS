# PIR client layout / begin+finish profile (pre-registered 2026-12-15)

Standing state unchanged: hints IT backup-swap single-sided,
download 8 records/q, cache+dummy skew fix, measured attack
leakage ~0, packed backup storage; tail diagnosis
(e04b585): client begin+finish ~60% of mean total, max-of-4
carries 89-99% of variance, materialized oracle ceiling FAIL.
95% surface-speed goal FAILED, metric not swapped; baseline
4 servers XOR + ZK parity (separate Byzantine consensus).
Nothing here changes model, wire format, download, server
view distribution, or adoption status; no 95%/ZK/joint-IT
claim. Any code change is opt-in, default off.

## Why this slice

Begin+finish mean 0.203-0.208 ms of 0.34 ms mean total
(loopback fixture N=10,000x1KiB, C=100, H=2,000, S=4).
Suspects, to be profiled before optimizing: ~50 junk-coord
`randrange` calls + 4 `getrandbits(1)` flips per begin
(production rng is SystemRandom: per-call os.urandom),
frozenset/dict scans building the query vector, promotion
side construction + `sorted()`, 102 pos-set updates, 1 KiB
int XORs, SHA-256 answer check.

## Candidate mechanisms (representation/distribution only)

1. Batched uniform junk coords: one `getrandbits(k*b)` draw,
   b=ceil(log2(m)) bits per value, per-value rejection
   (>= m redrawn from a refill draw). Exactly uniform and
   independent, same distribution as repeated `randrange`;
   only RNG-call count changes. Flips from one draw likewise.
2. Bitmap real-set + local-variable layout in begin/finish;
   `insort` instead of `sorted(side+[cx])` in promotion.
3. No change to: hint choice distribution, backup promotion
   choice, bucket contents/order distribution, wire bytes,
   download (8 records/q), state_bytes accounting, auth
   fail-closed semantics (no mutation on hash mismatch).

## Pre-registration (before measuring)

Profile: cProfile over begin/finish loops, fixture above,
single-sided + authenticate_answers, seeds 20261215/777,
seeded rng for reproducibility; plus begin-only timing with
production SystemRandom (disclosed, unseeded) since bench
rng understates per-call urandom cost.

A/B: fresh clients per variant, same seed/target sequence,
interleaved blocks of 100 queries, warmup 100, n=2,000
paired queries/seed; exact record asserted every query;
a target missing in either variant is skipped in both and
counted (disclosed). Answers precomputed in-process via
bucket_answer (server compute excluded; this prices client
only — transport e2e is a follow-up only if bars pass).
Bars: opt-in variant must cut begin+finish mean AND p95
>=20% vs current code, both seeds; state_bytes identical;
download/wire unchanged by construction + tests. Else FAIL
and no code lands (profile findings only).
95%: even total elimination of begin+finish leaves
max-of-4 ~0.10/0.19 ms vs direct p50/p95 0.054/0.089-0.101
ms, so loopback 95% remains FAIL; ratio arithmetic
(T_direct >= 19*Delta) reported, no claim.
Tests: existing backup-swap/authenticity/packed/streaming
suites + new opt-in tests (exact retrieval, junk coord
range/uniformity sanity, auth fail-closed no-mutation,
epoch exhaustion, state_bytes parity).

## Iter1 result: FAIL pre-registered bar (disclosed, both runs)

Seeded A/B run1 (loadavg ~1.5): mean -27.9/-27.0%, p95
-10.7/-15.0%. Run2: mean -18.4/-18.5%, p95 -16.2/-16.5%,
p50 -20.9/-19.2%. Bar was mean AND p95 >=20% both seeds:
FAIL. Production SystemRandom (unseeded): mean -39.5/-51.1%,
p95 -47.1/-48.4%, begin p50 136-140 -> 37-39 us (batched
coords remove ~50 urandom calls/query). Exact every query,
state_bytes parity at build. Code NOT landed on iter1 alone.

## Iter2 pre-registration (before measuring; bar unchanged)

Additional representation-only changes, same opt-in flag:
(a) pos index as list-of-lists in fast mode (remove/append
instead of set discard/add; same contents semantics);
(b) hint choice by uniform index into containing list
(exactly uniform, no sorted() copy);
(c) junk coords from batched bytes when m<=256: byte v
accepted iff v < (256//m)*m, value v % m — exactly uniform;
bit-packed rejection retained for m>256.
Bar unchanged: begin+finish mean AND p95 >=20% vs current
code, both seeds, same fixture/protocol; production-rng
reported separately, not a substitute bar. If iter2 fails,
code is reverted and only profile findings land.

## Iter2 result: PASS bar (both runs, both seeds)

`python3 experiments/bench_hint_client_layout.py`, fixture
above, n=2,000 paired/seed after 100 warmup, exact every
query, loadavg ~1.3-1.5:
- Seeded begin+finish gain: mean -34.4/-32.0% and
  -30.7/-31.5%; p95 -37.7/-30.3% and -26.1/-30.9%;
  p50 total 128-133 -> 85-89 us. Bar (>=20% mean and p95,
  both seeds) PASS.
- Production SystemRandom (unseeded): mean -59.2/-58.2%,
  p95 -55.4/-53.1%; begin p50 134-136 -> 29-30 us. The
  seeded bench understated the production cost of ~54
  per-query RNG calls; batched draws remove it.
- Profile attribution (seeded, pre-opt): begin 44 us,
  finish 135 us; finish sections dominated by pos-set
  discard/add and side construction (cache-scattered
  objects), not big-int XOR (~1 us) or SHA-256 (~2-4 us).
- state_bytes identical at build (5,746,500 at bench
  backups=2,900; formula unchanged). Actual extra RAM in
  fast mode: side/complement bytes ~100 B/backup plus
  list-pos vs set-pos (disclosed; RSS not re-measured,
  packed-storage RSS bar was for default representation).
- Tests: 40 OK (fast-layout 7 new: exact single/double,
  auth fail-closed no-mutation, exhaustion, state parity,
  from_stream, update, chunks guard, batched uniformity;
  plus backup-swap/authenticity/packed/streaming/cache/
  multiserver suites).
Limits: opt-in only, default off, no adoption/default-on
decision taken; wire bytes, download 8 records/q, server
view and all distributions unchanged by construction
(uniformity sanity-tested, not a privacy proof; joint-IT
still unproven). Loopback e2e not re-run: even with
begin+finish p50 ~85 us seeded (~90 production), max-of-4
~102/192 us p50/p95 (tail diag) keeps direct/PIR ratio
~0.3-0.4 on loopback, far from 0.95; T_direct >= 19*Delta
still needs multi-ms direct RTT. 95% FAILED, metric
unchanged. Next bottleneck is transport/max-of-4 variance
and server_buckets+encode, not client begin/finish.
