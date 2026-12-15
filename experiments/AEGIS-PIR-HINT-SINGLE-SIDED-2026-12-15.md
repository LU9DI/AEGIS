# AEGIS single-sided backup hints (Zelda-inspired, 2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, IT hints; no Piano/PRF seed
derivation (that would downgrade IT to computational — Lucas
decision, not done), no aggregator, no metric swap. 95% surface
remains FAILED/unclaimed. Prior: backup-swap (cee59c2) zeroed
link+diff recovery but state 49.65 MiB @ Q=20k, down 8 records/q,
joint IT unproven.

## Literature (web, 2026-12-15)

Zelda (ePrint 2025/1340, Ghoshal/Zhou/Peng/Shi): first concretely
efficient IT multi-server preprocessing PIR, sublinear online
computation, client-specific preprocessing (servers store only DB),
core = mPPRS (multi-way privately puncturable random set: succinct
key for a random index set, punctured per server so no server
learns removed index), partially-broken-hint refresh, offline
precomputed parities cutting online bandwidth; beats QuarterPIR
(PRF-based) on online time/client space at price of higher offline
maintenance. Lesson for us: store only what promotion needs
(punctured side), pay offline, never PRF-compress coords if IT is
to be kept. Full mPPRS adoption = Lucas decision (new construction,
proof burden), not this slice.

## Slice: single-sided backups

Current backup stores BOTH complementary parities (2 KiB of its
2,460 B) although promotion uses exactly one: the side not
containing target chunk cx. Variant: store only side-A parity;
a backup is eligible only when cx not in A (~half the pool for a
given cx), chosen uniformly among eligible (scan from pool end;
A sets iid so first-eligible is uniform among eligible), skipped
backups stay for later queries. Promoted subset A+{cx} has the
same distribution as before (random C/2 subset of complement of
cx, conditioned cx not in A) — no new marginal bias claimed;
joint/pool-depletion distribution remains unproven, same caveat
as backup-swap. Risk priced in advance: pool depletion may strand
the epoch tail (remaining A sets biased toward past cx), so slack
B>Q may be needed; exhaustion is explicit EpochExhausted before
sending, never silent fallback. Down stays 8 records/q (unchanged,
not hidden); offline build computes one parity instead of two.

Honest packed state accounting for BOTH variants (fair baseline):
coord = ceil(log2(m)) bits (m=100 -> 7), subset = C-bit bitmap,
parity = rec_len. Baseline backup = 2048+88+13 = 2,149 B;
single-sided = 1024+88+13 = 1,125 B (-47.6% before slack).
state_bytes() switches to this packed formula for both variants;
prior 49.65 MiB figure used unpacked 4-8 B/coord and is not
compared against packed numbers.

## Pre-registration (BEFORE measurement)

Fixture identical to backup-swap bench: N=10,000 x 1 KiB, C=100,
H=2,000, S=4, Q=20,000 uniform targets, seeds 20261215 and 777.
Sweep fixed in advance: B in {Q, 1.05Q, 1.10Q}, both seeds.
PASS iff at some B <= 1.10Q, both seeds: epoch completes >=99.9%
of Q queries (answered+miss, no exhaustion before), exact answers
100%, miss <=0.1%, link+diff exact recovery <=1% all-4 AND
single-server views (same attack/bar as before), and packed client
state >=35% below packed baseline at same Q. Reported regardless:
completion per B/seed, state MiB, offline s + amortized ms/q,
down records/q (8, unchanged), backups left. 95% verdict FAILED
regardless; no joint-IT/privacy claim beyond measured attack;
nothing adopted as default (flag off by default).

## Results (measured after pre-registration d2da264)

`python3 experiments/bench_hint_single_sided.py` (78 s wall),
tests backup-swap+multiserver+leakage 14 OK. Packed baseline
re-measured same run: state 43.053 MiB, offline 2.22-2.61 s
(0.111-0.130 ms/q amortized), recovery 0.0/0.0, completion 1.0.

- B=Q: completion 1.0 both seeds (answered 19,999/19,998, miss
  <=0.01%), recovery all-4 0.0, single-server 0.0, state
  **23.521 MiB (-45.4%)**, offline 1.77-1.84 s (0.089-0.092 ms/q).
- B=1.05Q: completion 1.0, recovery 0.0/0.0, state 24.594 MiB
  (-42.9%). B=1.10Q: 25.667 MiB (-40.4%), same privacy/correctness.
- PASS vs pre-registered bar at B=Q already. Caveat: tail
  exhaustion risk quantified only on 2 seeds; B=1.05Q slack is
  cheap insurance and still -42.9% — recommended operating point
  if Lucas adopts, not adopted here (flag default off).
- Unchanged/not hidden: down 8 records/q, joint multi-query IT
  unproven (pool-depletion correlation unanalyzed), epoch still
  needs full-DB streaming offline per rebuild, 95% FAILED.
  Next cost frontier: down 8x (unlabeled buckets) and offline
  rebuild download; Zelda mPPRS proper / partially-broken refresh
  is the literature path, adoption = Lucas decision. HOF-08 text
  (prior doc) still pending approval; nothing published.
