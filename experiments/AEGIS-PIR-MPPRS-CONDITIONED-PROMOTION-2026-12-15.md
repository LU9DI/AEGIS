# AEGIS mPPRS conditioned/greedy promotion (2026-12-15, PR #156)

Baseline preserved: standing design = single-sided backup-swap
hints, down 8, state 23.52 MiB, flag off (00dd535). mPPRS
puncture iteration 2 PASS experiment-only at H=19,500 (bb7bddb):
down 6/total 6.5, state 39.06 MiB (+66%), threshold-1 collusion
priced, NOT adopted (HOF-20261215-11 / Lucas decision pending).
95% surface FAILED/unclaimed, no metric swap, no bespoke crypto,
ZK-parity and joint-IT blockers unchanged.

## Problem

Iteration 1 at H=14,200 (state 33.82 MiB) FAILED miss
0.39%/0.46% > 0.1% bar: unconditional promotion does not restore
coverage of the just-queried target (consumed hint contained it,
replacement contains it w.p. 8/16384), lambda_eff 5.5 vs nominal
6.93. Iteration 2 bought miss back with +37% hints. This slice
tests whether promotion policy alone recovers the H=14,200 state
point, i.e. cuts mPPRS state 39.06 -> ~33.8 MiB (-13%) at the
same miss bar, pricing the adoption decision better. No adoption
either way; threshold-1 price unchanged.

## Variants (flag `promotion=`, default unconditional = current)

- `conditioned`: promote a uniformly random backup whose set
  contains the just-queried target (pool selection, Zelda
  Lemma 5.2 conditioning via pool instead of fresh generation).
  Coverage of target is restored exactly; other members perform
  a random walk (step var ~2*7/16383 per query, sd ~4.1 over
  Q=20,000 vs mean 6.93) -- predicted miss may still FAIL.
  If no backup contains the target (pool starvation), fall back
  to unconditional promotion and count it.
- `greedy`: conditioned pool, but (a) consumed hint = containing
  hint whose other members have highest current coverage
  (sacrifice redundant coverage), (b) promoted backup =
  containing-target backup maximizing sum of 1/(1+coverage)
  over its set (mean-reverting coverage). Same starvation
  fallback, counted. Selection depends on coverage state, hence
  on past targets: single-server leakage audit below is a
  sanity measurement, NOT a proof; joint IT remains unproven
  and this dependence is disclosed as a new assumption to prove
  before any adoption.

Privacy audit (both variants): when a promoted hint is later
used for a different target, server s=1..3 sees its punctured
key. Adversary candidate set for the previous target =
{x in [N]: exists msk consistent with sk_s, current target in
Set(msk), x in Set(msk)} (feasibility via free rerandomized
entry, as in single_consistent). Report candidate-set size
distribution and simple-estimator (xor of row heads) hit rate
on the previous target. Collusion pair exact recovery already
priced at threshold-1; not re-measured.

## Pre-registered criteria (fixture N=10,000 REC=1024 Q=20,000
ell=(0,1,1,1) B=Q, seeds 20261215/777, same records/targets;
comparators same run: unconditional H=14,200 (iteration-1
replica) and unconditional H=19,500 (iteration-2 PASS config))

PASS (experiment only) iff BOTH seeds, greedy at H=14,200:
1. exact 100% of answered; miss <= 0.1%; completion >= 99.9%.
2. down 6, total <= 6.5, packed state <= 34 MiB.
3. starvation fallback <= 1% of promotions.
4. prev-target audit: median candidate-set size >= 9,000 for
   each server s, estimator hit rate <= 1%.
Reported regardless: conditioned variant same metrics, both
comparators, online ms/query, fallback counts, candidate-size
min/p10. FAIL on any criterion => negative result recorded,
flag stays off, H=19,500 remains the priced mPPRS point.
95% FAILED regardless.

## Result iteration 1 (bench_hint_mpprs_promotion.py, c7d7fb6): FAIL

Both seeds, same run. Unconditional H=14,200 replica: miss
0.39%/0.46% (matches iteration 1), state 33.822 MiB.
Unconditional H=19,500: miss 0.09%/0.05%, state 39.064 MiB.
Conditioned H=14,200: miss 0.27%/0.16% (still >0.1% bar),
starvation fallback 12.4%/12.2% of promotions.
Greedy H=14,200: miss 0.02%/0.01% PASS, completion 1.0, exact,
down 6/total 6.5, state 33.822 MiB, online 0.103/0.107 ms/q
vs 0.067 unconditional -- BUT fallback 13.4%/13.7% (criterion 3
FAIL) and prev-target audit FAIL: estimator hit 903/7181 =
12.6% and 910/7099 = 12.8% (criterion 4, bar 1%). Cause:
conditioned promotion puts prev target in the promoted set by
construction; server 1 enumerates the set up to the rerandomized
entry and the xor-of-heads combo equals prev w.p. ~1/8. Pool
conditioning destroys the threshold-1 property for the previous
target -- this is why Zelda refresh is partially-broken +
rerandomized, not pool selection, and why standing backup-swap
promotes a complementary backup. Candidate-size metric as
pre-registered was also mis-specified: set-membership candidates
given sk_1 number ~8 (set size) even unconditionally; the
correct leak metrics are prev-in-set rate (100% conditioned vs
~0.043% baseline) and estimator hit rate. No goalpost move:
iteration 1 FAIL, flag off, H=19,500 remains priced mPPRS point.

## Iteration 2 pre-registration (BEFORE measurement)

Variant `greedy_consume`: greedy consumed-hint choice only
(sacrifice hint whose other members are best covered),
promotion unconditional (last backup, as standing). Hypothesis:
coverage balancing on the consumption side alone recovers most
of greedy's miss gain at H=14,200 without conditioning the
promoted set on the target. Residual risk: consumed-hint choice
depends on coverage state (past targets), so selection bias is
possible; audit with corrected metrics. Same fixture/seeds/
comparators, plus conditioned/greedy rows already measured.
PASS (experiment only) iff BOTH seeds greedy_consume H=14,200:
1. exact 100% answered; miss <= 0.1%; completion >= 99.9%.
2. down 6, total <= 6.5, state <= 34 MiB, fallback 0.
3. prev-target audit over all answered queries after the first:
   prev-in-consumed-set rate <= 0.1% (baseline ~0.043%) and
   xor-of-heads estimator hit rate <= 1% (baseline ~0.01%).
Reported regardless: online ms/q, prev-in-set and estimator for
unconditional H=14,200 same run as audit baseline. FAIL =>
coverage-balancing path closed at this fixture; 95% FAILED
regardless; nothing adopted either way.

## Result iteration 2 (bench_hint_mpprs_promotion.py, 821aaa3): PASS experiment

Greedy_consume H=14,200 both seeds: exact, completion 1.0,
miss 0.085% (17/20,000) and 0.095% (19/20,000) <= 0.1% bar --
thin margin, seed-sensitive; down 6/total 6.5; state 33.822
MiB (vs 39.064 at H=19,500 unconditional, -13.4%; vs standing
single-sided 23.52 MiB still +44%, priced); fallback 0;
prev-in-set 0.030%/0.040% (unconditional same-run baseline
0.045%/0.015%), estimator hit 1/19,982 and 1/19,980. Online
0.088/0.082 ms/q vs 0.069/0.073 unconditional H=14,200 (greedy
scan cost, Python prototype). Tests: hint suites 27 OK.
Limits: audit covers immediate-previous target + one estimator
only; consumed-hint choice depends on coverage state, so
selection bias at other lags/aggregates and joint IT remain
unproven -- a proof obligation before any adoption, same class
as existing joint-IT blocker. Threshold-1 collusion price
unchanged. Verdict: mPPRS priced point improves to down 6/total
6.5/state 33.8 MiB/miss<=0.1% at this fixture, still NOT adopted
(HOF-20261215-11 / Lucas), standing down-8 unchanged, 95%
FAILED. Next blockers: threshold-1 decision, selection-bias +
joint-IT proof, ZK parity.
