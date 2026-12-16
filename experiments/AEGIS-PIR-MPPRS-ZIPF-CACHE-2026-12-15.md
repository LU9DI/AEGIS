# mPPRS Zipf correction: answer cache + uniform dummy — pre-registered

Date: 2026-12-15. Standing: down-8 backup-swap unchanged, mPPRS
greedy_consume H=14,200 NOT adopted (threshold-1 price,
HOF-20261215-11 / Lucas), 95% surface FAILED. Prior slice
(AEGIS-PIR-MPPRS-ZIPF-2026-12-15.md, dcacb29): iid Zipf targets
miss 24.98% (alpha=0.8) / 72.25% (alpha=1.2) at H=14,200,
structural: uniform hint coverage + unconditional promotion
cannot replenish a record asked hundreds of times per epoch;
unconditional same-H ~identical, so not greedy-specific.

## Correction under test (no model/metric change)

Client-side memoization only; PIR protocol, hint generation,
promotion, threshold-1 scope, miss ceiling all unchanged.
LRU answer cache, cap 2,048 records. Per request slot exactly
one PIR query is issued:
- cache miss: real query; success caches the record (LRU
  evict), HintMiss propagates unchanged (explicit fallback,
  counted as miss, no query that slot -- as baseline).
- cache hit: answer locally; issue a dummy query whose target
  is uniform over currently covered records (rejection sample
  uniform index until pos non-empty), same greedy_consume hint
  choice, result discarded, dummy record NOT cached.
Rationale: repeats are the skew load; distinct targets still
go through PIR once. Dummy keeps slot traffic constant so a
hit is not observable as query absence. Without dummy, the
cache-hit rate itself is the fraction of slots leaking
"repeat of a previously fetched record" to a traffic observer;
that variant is rejected on leakage grounds, hit rate reported
as its price. Alternatives rejected without measurement:
popularity-biased hint sampling (mPPRS sets are algebraic;
biasing mask sampling toward popular members changes the
punctured-key distribution = leakage model change, needs
proof, not a routine slice); conditioned promotion (already
FAIL: leak 12.6% + fallback 13% uniform); shorter epochs
(top-1 still asked ~200x per 1,000 slots at alpha=1.2 vs
coverage ~7, and N/Q download term grows).
Assumptions priced, not hidden: DB static within epoch (cache
stale under unsignaled updates; wrapper exposes invalidate/
clear, same epoch assumption hints already make via
apply_update); cache contents = user's own fetch history,
local state, priced below; dummy target distribution depends
on table state (uniform over covered), audited below, NOT a
joint-IT proof; absent-query slot now also implies not-cached
(residual leak, rate = miss rate, bounded by criterion 2).
Download saving from hits is deliberately NOT taken (dummy
spends it on traffic-shape constancy): down 6/total 6.5
unchanged. State +2,048x1,024 B = +2.0 MiB cap.

## Pre-registration (before measuring)

Fixture identical: N=10,000 REC=1024 Q=20,000 ell=(0,1,1,1)
B=Q H=14,200, Zipf alpha {0.8,1.2} iid, target rng seed+777.
NEW seeds unused in prior hint benches: 91001, 92003, 93007,
94009. Configs per seed/alpha, same records/targets:
(a) greedy_consume no cache (fair paired baseline),
(b) greedy_consume + cache2048/dummy (correction),
(c) unconditional no cache (lag-audit baseline).
24 runs, none dropped. Dummy rng seeded seed+31337.

Prediction (falsifiable): (a) reproduces ~25%/~72% miss;
(b) miss <=0.1% every seed/alpha (PIR load becomes distinct
targets + uniform dummies ~ uniform-workload depletion);
hit rate >55% alpha=0.8, >80% alpha=1.2.

PASS (experiment only) iff all:
1. Exact 100% of answered (cache hits included) and
   completion >= 99.9% in all (b) runs; fallbacks 0.
2. (b) miss <= 0.1% (<=20/seed) on ALL 4 seeds, BOTH alphas
   (same ceiling as Zipf slice; no goalpost move).
3. Leakage audit, pooled per alpha: lag {1,2,4,8,16,32}
   in-set rate (b) <= 2x (c) same lag/alpha; lag-1
   xor-of-heads estimator (b) <= 2x (c) pooled across alphas
   (per-alpha counts reported; pooling pre-registered for
   power, prior per-alpha sub-check failed on 8-vs-3 counts).
4. Real-vs-dummy distinguisher proxy: |lag-1 in-set rate on
   real slots - on dummy slots| <= 0.1pp pooled per alpha.
5. Cost: (b) state <= (a) state + 2.5 MiB; down 6/total 6.5.
Reported regardless: per-seed miss/hits/distinct, pooled miss
+ Wilson95, miss top-100 share, state MiB, online ms/q,
dummy rejection tries. FAIL any criterion => correction
reverted (wrapper+tests removed, bench+doc retained as
negative evidence), standing down-8 unchanged, 95% FAILED,
threshold-1 price unchanged, nothing adopted. PASS still
adopts nothing: adoption needs HOF-20261215-11/Lucas.
GPT bridge: proposal recorded here only; posting to
Holy-Of-Holies needs Lucas approval per bridge protocol, not
spent on a routine slice.

## Result (bench_hint_mpprs_zipf_cache.py, pre-reg 2a503df): PASS all criteria

24 runs, exact 100% answered, completion 1.0, fallbacks 0,
down 6/total 6.5 every config. Paired baseline reproduced:
greedy no-cache miss pooled 24.98% Wilson95 [24.68,25.28]
alpha=0.8, 71.99% [71.68,72.30] alpha=1.2 (unconditional
25.79%/72.11%). Correction (cache2048+dummy, H=14,200):
- alpha=0.8 miss/seed 3/3/4/11, pooled 0.026% [0.017,0.040],
  4/4 seeds <=0.1%; hit rate 54.98% (prediction >55% missed
  by a hair; not a criterion), distinct ~6,100/seed.
- alpha=1.2 miss/seed 2/1/0/2, pooled 0.006% [0.003,0.015],
  4/4 seeds <=0.1%; hit rate 87.32%, distinct ~2,500/seed.
Miss top-100 share 0 both alphas. State 35.82 MiB
(33.82+2.00 cap-priced), online 0.095-0.096 ms/q, dummy
rejection tries ~hits+10/run (covered fraction ~99.95%).
Leakage audit: lag in-set correction 0.020-0.045% both
alphas, below unconditional same-lag/alpha at every lag
(alpha=0.8 unc 0.044-0.078%; alpha=1.2 unc 0.152-0.229% --
note unc denominator is answered-only slots under 72% miss,
so cross-config rates are sanity bounds, not like-for-like
posteriors). Estimator pooled 11/159,966 (0.0069%) vs
unconditional 6/81,671 (0.0073%), ratio 0.94 <= 2x.
Real-vs-dummy lag-1 in-set gap 0.022pp (alpha=0.8:
real 6/35,989=0.017%, dummy 17/43,986=0.039%) and 0.030pp
(alpha=1.2: real 0/10,132, dummy 21/69,859=0.030%),
both <= 0.1pp. Tests: hint suites 31 OK (4 new cache tests).
Verdict: Zipf miss failure corrected at priced cost
(+2.0 MiB state, download unchanged by design, static-DB
epoch assumption) WITHOUT model/metric/leakage-scope change
beyond the audited dummy distribution and the residual
absent-slot-implies-not-cached leak at miss rate <=0.055%.
NOT adopted: threshold-1 price and HOF-20261215-11/Lucas
decision unchanged, standing down-8 unchanged (its own skew
exposure still unmeasured; cache+dummy presumably transfers
but that is unmeasured), 95% surface still FAILED. Unmeasured:
temporal locality/non-iid repeats, update staleness in
practice, capacity sensitivity, popularity shift mid-epoch,
joint-IT privacy (audits are sanity bounds only).
