# PIR e2e transport A/B: fast client layout translation (pre-registered 2026-12-15)

Standing: hints IT backup-swap single-sided, download 8
records/q, cache+dummy skew fix, attack leakage ~0 measured,
packed storage, opt-in fast client layout PASS in-process
(8db655a: begin+finish seeded mean -31..-34%, p95 -26..-38%;
production rng -58..-59%; default off, NOT adopted).
Tail diag (e04b585): max-of-4 = 89-99% of e2e variance,
client ~60% of mean. Loopback e2e was NOT re-run after the
layout change. 95% surface-speed goal FAILED, metric not
swapped; baseline 4 servers, XOR, ZK parity separate,
non-collusion; threshold-1/Piano/aggregator rejected.
Nothing here changes model/wire/download/distributions or
adoption; no 95%/ZK/joint-IT claim.

## Question

Does the in-process begin+finish gain survive same-transport
end-to-end (encode + 4-server max-of-4 + finish), and what
share is encode (`server_buckets` + framing) vs begin vs
max-of-4 vs finish? Fair direct baseline on identical
transport/framing (index-revealing, 1 conn, 1 KiB).

## Pre-registration (before measuring)

Fixture/transport identical to tail bench: N=10,000x1KiB,
C=100, H=2,000, S=4, single-sided + authenticate_answers,
seeds 20261215/777, 4 forked server processes, loopback TCP
TCP_NODELAY persistent conns, length-prefixed framing,
server service_ns header, bucket XOR server-side, down
8 KiB/q PIR vs 1 KiB direct. Variants interleaved per query
index, rotating order, same target sequence (miss-filtered
by dry run as before): (a) PIR default layout, (b) PIR
fast_client_layout=True, (c) direct. Warmup 100, n=1,500,
2 runs (one per seed), none discarded, loadavg recorded,
exact record asserted every answer. Total = begin+encode +
max-of-4 RTT + finish (selector overhead excluded, as
before, disclosed). Components timed separately: begin,
encode, per-server RTT/service, finish.
Secondary (disclosed, unseeded, not a bar): production
SystemRandom clients, same protocol, one run.
Bars: translation PASS iff fast cuts e2e mean AND p50
>=10% vs default, both seeds. p95/p99 reported; prediction
p95 gain < mean gain (max-of-4 variance dominates) — a p95
regression >5% either seed fails translation regardless.
Encode share: if encode mean >=25% of fast begin+encode+
finish, next slice is opt-in fast wire-encode (same bytes);
else encode is not the bottleneck.
95%: direct/fast-PIR ratios p50/p95 + Delta + 19*Delta
(T_direct >= 19*Delta for 0.95); expected FAIL loopback.
No adoption/default-on decision from this bench alone.

## Iter1 result: FAIL seeded bar; production-rng gain large

`python3 experiments/bench_hint_e2e_fast_transport.py`,
n=1,500/seed +100 warmup, exact every answer, misses 0/0
seeded, loadavg ~1.1, 4 CPUs:

| seed | variant | p50 ms | p95 ms | mean ms |
|---|---|---|---|---|
| 20261215 | default | 0.321 | 0.664 | 0.402 |
| 20261215 | fast | 0.273 | 0.596 | 0.348 |
| 777 | default | 0.335 | 0.584 | 0.378 |
| 777 | fast | 0.297 | 0.568 | 0.351 |
| prod-rng | default | 0.429 | 0.823 | 0.494 |
| prod-rng | fast | 0.284 | 0.610 | 0.348 |
| both | direct | 0.039-0.041 | 0.093-0.106 | 0.052-0.068 |

Fast gain seeded: mean +13.2%/+7.0%, p50 +15.2%/+11.4%,
p95 +10.2%/+2.8%, p99 +8.0%/-4.5%. Bar (mean AND p50
>=10% both seeds): FAIL on seed-777 mean. Cause priced:
client begin+finish fell ~43 us both seeds (begin
48->38-42, finish 131-132->94-98 us) but max-of-4 mean
moved -7/+17 us between variants (scheduling noise,
70-96% of variance); e2e mean at n=1,500 cannot resolve
a ~40 us client gain against that variance reliably.
Production SystemRandom (unseeded, disclosed, 1 fast miss
skipped): mean +29.5%, p50 +33.8%, p95 +25.9% — default
begin 155 us (per-call urandom) vs fast 46 us; this is
the deployment-relevant rng, but it was pre-registered
as secondary/not-a-bar and is not retroactively promoted.
Encode: 38-40 us mean both variants/seeds/rng = 21.5-22%
of fast client time (begin+encode+finish ~175 us), ~11%
of fast e2e mean; below the 25% pre-registered trigger
but the largest remaining client component after finish.
Service p50 ~24 us unchanged. 95%: direct/fast ratio p50
0.138-0.142, p95 0.163-0.178 loopback FAIL; Delta p50
0.234-0.256 ms => T_direct >= 4.45-4.86 ms for 0.95 at
p50, p95 >= 9.0-9.7 ms. No adoption/default-on change.

## Iter2 pre-registration (before measuring)

Opt-in fast wire-encode, same bytes/distributions: library
helper returning per-server (coords bytes, bucket-1 bitmap)
directly from PendingQuery (vector slice as bytes, bitmap
from real set + flip), guard chunk_size<=256; equivalence
to server_buckets-derived encoding asserted in tests and
bench (byte-identical frames). No protocol/wire/download/
distribution change; helper unused unless caller opts in.
Bars: (a) in-process encode mean AND p95 cut >=50% vs
server_buckets+encode path, both seeds, paired same
pending queries; (b) e2e fast+fast-encode vs fast+old
encode, same transport/protocol as iter1, mean AND p50
>=5% both seeds, p95 regression >5% fails; production-rng
secondary disclosed. Code lands only if (a)+(b)+tests
pass; else reverted, findings only. 95% expected FAIL.

## Iter2 result: encode PASS, e2e bar FAIL (stalls) — code reverted

`python3 experiments/bench_hint_fast_encode.py`, 2 full runs,
n=1,500/seed, exact every answer, frames byte-identical
asserted every in-process query, tests 42 OK while code was
present. Run1: encode in-process mean 31.9/31.6 -> 13.1/12.9
us (-58.8/-59.0%), p95 -57.8/-66.4% (bar (a) PASS); e2e
p50 +10.6/+8.8% but mean +11.5/-22.0%, p95 +10.5/-15.2%
(bar (b) FAIL). Run2 (replication, run1 not discarded):
encode p50 -57.9/-58.2%, p95 -58.4/-61.0% (mean
contaminated +26.7% gain seed 777); e2e p50 +11.6/+11.1%,
mean +17.5/-63.8%, p95 -8.6/-13.4% (FAIL). Production-rng
secondary: e2e p50 +7.7/+5.7% both runs. Diagnosis:
common-mode host stalls (direct baseline mean 0.06 ->
0.27-0.87 ms, p99 up to 50 ms, all variants incl. direct)
make e2e mean/p95 at n=1,500 unresolvable for a ~20 us
encode gain; p50 gain was consistent in all 6 e2e
comparisons (+5.7..+11.6%). Per pre-registration ("code
lands only if (a)+(b)+tests pass; else reverted"), the
helper + its tests were REVERTED; diff preserved at
experiments/fast-encode-iter2.patch (bench needs it
re-applied to rerun). No metric swap: p50 consistency is
reported as observation, not retroactive PASS.
95%: direct/PIR p50 ratio 0.119-0.143, loopback FAIL.
Next slice candidate: re-land decision under a new
pre-registration with stall-robust statistics (paired
per-query differences, median/trimmed estimators, direct-
baseline stall gate declared in advance) or quieter host;
then finish (~95 us, largest client component) profile.
