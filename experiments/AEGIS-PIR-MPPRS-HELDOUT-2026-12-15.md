# AEGIS mPPRS greedy_consume held-out robustness (2026-12-15, PR #156)

Baseline preserved: standing design = single-sided backup-swap
hints, down 8, state 23.52 MiB, flag off. greedy_consume PASS
experiment-only at H=14,200 (f43c35c): miss 0.085%/0.095% vs
0.1% bar (17 and 19 misses vs ceiling 20) -- thin, seed-sensitive
margin; down 6/total 6.5, state 33.82 MiB, threshold-1 collusion
priced, NOT adopted (HOF-20261215-11 / Lucas decision pending).
95% surface FAILED/unclaimed, no metric swap, ZK-parity and
joint-IT/selection-bias blockers unchanged.

## Problem

Two seeds cannot price a point whose margin is 1-3 misses.
Poisson-scale fluctuation (sd ~4-5 misses at mean ~18) predicts
frequent bar breaches on unseen seeds. Before the adoption
decision is priced on H=14,200, measure (a) miss robustness on
held-out seeds, (b) the smallest H restoring robustness, i.e.
the honest state price, (c) selection-bias audit at multiple
lags (consumed-hint choice depends on coverage state = past
targets; iteration-2 audit covered lag 1 only). Measurement
only: no protocol change, no adoption either way.

## Pre-registered criteria (BEFORE measurement)

Fixture identical: N=10,000 REC=1024 Q=20,000 ell=(0,1,1,1)
B=Q, records/targets/client-rng derived from seed as in
bench_hint_mpprs_promotion.py. Held-out seeds (unused in any
prior hint bench): 31415, 27182, 16180, 14142, 17320, 22360,
24494, 26457. Configs per seed, same records/targets:
greedy_consume H in {14,200, 15,500, 17,000}; unconditional
H in {14,200, 17,000} (same-H comparators). No seed/config
dropping; all 40 runs reported.

PASS (experiment only) iff:
1. Exact 100% of answered and completion >= 99.9% in all runs.
2. Robustness: some H <= 17,000 with greedy_consume miss
   <= 0.1% on ALL 8 held-out seeds; smallest such H is the
   priced robust point (state reported). If H=14,200 breaches
   on any seed, that point is declared NOT robust (negative
   result retained, iteration-2 PASS stays as measured on its
   two seeds -- no retroactive goalpost move).
3. Lag audit (greedy_consume vs unconditional, H=14,200,
   pooled over seeds): target-from-k-queries-ago in consumed
   set rate <= max(0.1%, 2x unconditional same-lag rate) for
   k in {1,2,4,8,16,32}; lag-1 xor-of-heads estimator hit
   <= 1%. This is a sanity measurement, NOT a joint-IT proof.
Reported regardless: per-seed miss counts, pooled miss rate
with Wilson 95% CI per config, state MiB per H, down/total,
online ms/q, fallback counts. FAIL on any criterion =>
recorded as-is; standing down-8 unchanged; 95% FAILED
regardless; threshold-1 price unchanged.

## Result (bench_hint_mpprs_heldout.py, pre-reg 589ba00): PASS

All 40 runs exact, completion 1.0, fallbacks 0, down 6/total 6.5.
Misses per seed (ceiling 20 for 0.1%):
- greedy_consume H=14,200 (33.822 MiB): 19,18,12,16,9,9,10,13
  -- 8/8 <= bar, pooled 106/160,000 = 0.066%, Wilson95
  [0.055%, 0.080%] entirely below bar. Robust point = H=14,200
  as priced; iteration-2 seeds (17,19) were near the top of
  this distribution, not lucky outliers below it.
- greedy_consume H=15,500 (35.108 MiB): 12,8,5,5,5,4,3,10;
  pooled 0.032% [0.025,0.043]. H=17,000 (36.592 MiB):
  4,3,2,4,1,1,1,2; pooled 0.011% [0.007,0.018].
- unconditional H=14,200: 86,73,61,83,66,75,74,78 (pooled
  0.373%); H=17,000: 29,29,32,23,12,22,29,27 (pooled 0.127%,
  1/8 seeds <= bar). Greedy consumption, not H, carries the
  gain: at equal state miss is ~5.6x lower.
Lag audit H=14,200 pooled (~160k queries/config): in-set rate
greedy 0.029/0.031/0.028/0.031/0.027/0.024% at lags
1/2/4/8/16/32 vs unconditional 0.042/0.046/0.034/0.046/0.037/
0.043% -- greedy below baseline at every lag, all << 0.1% cap.
Lag-1 estimator hit greedy 10/159,886 (0.006%) vs unconditional
19/159,396 (0.012%), bar 1%. Online 0.096 vs 0.074 ms/q
(Python greedy scan). Tests: hint suites 25 OK.
Limits: per-epoch breach risk is not zero (max 19/20, mean
13.3/seed; a >20 epoch remains plausible at few-% level --
H=15,500 buys pooled 0.032% for +1.29 MiB if that risk matters
at adoption). Audit = in-set rates + one estimator, lags <=32,
uniform targets; selection-bias/joint-IT proof, threshold-1
collusion price, ZK parity unchanged. Verdict: mPPRS priced
point down 6/total 6.5/state 33.8 MiB/miss<=0.1% is robust on
10/10 seeds total, still NOT adopted (HOF-20261215-11 / Lucas),
standing down-8 unchanged, 95% FAILED.
