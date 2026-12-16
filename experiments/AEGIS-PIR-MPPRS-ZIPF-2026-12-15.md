# mPPRS greedy_consume under non-uniform (Zipf) targets — pre-registered

Date: 2026-12-15. Standing: down-8 backup-swap unchanged, mPPRS
down-6/total-6.5 greedy_consume H=14,200 NOT adopted (threshold-1
collusion price, HOF-20261215-11 / Lucas), 95% surface FAILED.
All prior hint audits used uniform targets; real browsing is
skewed, and skew stresses both coverage (popular records burn
covering hints faster) and the lag audit (previous target is
likely popular, so raw in-set rates rise mechanically — only
the greedy-vs-unconditional comparison at same alpha/H is
meaningful). This slice prices that; it changes no model, no
metric, no adoption.

## Pre-registration (before measuring)

Fixture identical: N=10,000 REC=1024 Q=20,000 ell=(0,1,1,1)
B=Q, records/client-rng from seed as in held-out bench.
Targets iid Zipf over rank=index, P(rank r) ∝ (r+1)^-alpha,
alpha in {0.8, 1.2}, sampled with a dedicated rng seeded
seed+777 (same target stream for every config at a seed/alpha).
Seeds (unused in prior hint benches): 55501, 60613, 70717,
80821. Configs per seed/alpha, same records/targets:
greedy_consume H in {14,200, 15,500, 19,500}; unconditional
H=14,200 (same-H comparator + lag baseline). 32 runs, none
dropped.

Prediction (recorded to be falsified): alpha=0.8 miss rises
above uniform pooled 0.066% but H=19,500 may hold <=0.1%;
alpha=1.2 breaches 0.1% at every H<=19,500 (top ranks dominate
and deplete their coverage early in the epoch).

PASS (experiment only) iff:
1. Exact 100% of answered and completion >= 99.9% in all runs.
2. Per alpha, some H <= 19,500 with greedy_consume miss
   <= 0.1% on ALL 4 seeds; smallest such H is the priced
   robust point for that alpha. If none, that alpha is
   declared NOT robust at priced state (negative retained;
   uniform result unchanged, no goalpost move).
3. Lag audit (H=14,200, pooled per alpha): greedy in-set rate
   <= 2x unconditional same-lag/same-alpha rate for lags
   {1,2,4,8,16,32}, and lag-1 xor-of-heads estimator hit
   <= 2x unconditional. Sanity measurement, NOT joint-IT proof.
Reported regardless: per-seed miss counts, pooled miss +
Wilson95, miss share from top-100 ranks, state MiB, down/total,
online ms/q, fallbacks. FAIL on any criterion => recorded
as-is; standing down-8 unchanged; 95% FAILED regardless;
threshold-1 price unchanged; nothing adopted.

## Result (bench_hint_mpprs_zipf.py, pre-reg 7951648): FAIL both alphas

All 32 runs exact, completion 1.0, fallbacks 0, down 6/total 6.5.
Top-1/top-100 target share: alpha=0.8 ~3.7%/30.0%;
alpha=1.2 ~20.9%/75.3%.
Pooled miss (4 seeds, ceiling 20/seed for 0.1%):
- alpha=0.8 greedy H=14,200: 4,980/5,010/4,986/5,010 per seed,
  pooled 24.98% Wilson95 [24.68,25.28]; H=15,500 24.33%;
  H=19,500 22.61%; unconditional H=14,200 25.66%.
- alpha=1.2 greedy H=14,200: pooled 72.25% [71.94,72.56];
  H=15,500 71.68%; H=19,500 70.01%; unconditional 72.35%.
No H<=19,500 is robust at either alpha -- criterion 2 FAIL,
far beyond the alpha=0.8 prediction (H=19,500 does not hold).
93-98% of misses are top-100 ranks. Mechanism is structural,
not greedy-specific (unconditional ~same): uniform random hint
sets give each record ~equal coverage and backup promotion
replenishes uniformly, so a record asked ~740x/epoch (top-1,
alpha=0.8) exhausts its covering hints early; raising H by
37% buys only ~2.4pp. The uniform-target priced point
(down6/state33.8/miss<=0.1%, 10/10 seeds) does NOT transfer
to skewed workloads at Q=2N repeats.
Lag audit H=14,200 pooled: in-set greedy <= unconditional at
nearly every lag both alphas (alpha=0.8: 0.040-0.063% vs
0.039-0.077%; alpha=1.2: 0.086-0.194% vs 0.127-0.185%),
within 2x. Estimator: alpha=0.8 greedy 8/60,010 (0.013%) vs
unconditional 3/59,470 (0.005%) = 2.6x rate -- criterion 3
FAIL on that sub-check (small counts, absolute rate tiny);
alpha=1.2 6/22,193 vs 4/22,117 within 2x.
Tests: hint suites 27 OK. Verdict: skewed-target robustness
NOT established; candidate fixes (popularity-biased hint-set
sampling, local cache of public popular records, shorter
epochs/refresh, fallback pricing) each change leakage/state/
model assumptions and need their own pre-registration -- and
any adoption still needs HOF-20261215-11/Lucas. Standing
down-8 unchanged (note: backup-swap standing design has the
same uniform-coverage structure and presumably the same skew
exposure -- unmeasured), 95% FAILED, nothing adopted.
