# Standing down-8 skew exposure + cache transfer — pre-registered

Date: 2026-12-15. Standing: single-sided backup-swap hints,
down 8/total 8.5, state 23.521 MiB, flag off. mPPRS
greedy_consume+cache2048/dummy PASS under Zipf (7ea2bbc) but
NOT adopted (threshold-1 price, HOF-20261215-11/Lucas); 95%
surface FAILED. Open gap named in both Zipf docs: the standing
down-8 design's own skew exposure is unmeasured, and whether
the cache+dummy correction transfers to it (i.e. is not tied
to the threshold-1 adoption decision) is unknown. This slice
measures both; it changes no model, metric, default or
adoption. Baseline 11/12 preserved: 4 servers, XOR, ZK parity
scope untouched (no ZK claim here).

Why exposure is genuinely uncertain: backup-swap promotion is
target-conditioned by construction (promoted hint contains the
just-answered record), so a repeat is re-covered by its own
promotion unless that hint is burned by an intervening query
first; mPPRS promotion is unconditional, which is exactly why
it failed Zipf (miss 24.98%/71.99%). Coverage per record here
is ~H*(C/2+1)/N = 10.2 hints, vs mPPRS ~7.

## Pre-registration (before measuring)

Fixture = standing point: N=10,000 REC=1024 C=100 H=2,000
B=Q=20,000 S=4 single_sided=True, records/client-rng from
seed as in single-sided bench. Workloads per seed, target rng
seed+777: uniform (fair paired control), Zipf alpha {0.8,1.2}
iid rank=index (same generator as mPPRS Zipf benches).
NEW seeds unused in prior hint benches: 111001, 222003,
333007, 444009. Configs: uniform+no-cache (control),
Zipf+no-cache (exposure), Zipf+cache2048/dummy (transfer;
existing CachedMpprsClient reused duck-typed over
BackupSwapHintClient -- same pos/n/rec_len/begin/finish
surface, verified by new test; no src change). 20 runs, none
dropped. Dummy rng seed+31337. Cache: LRU 2,048, hit issues
uniform-over-covered dummy, result discarded/not cached,
traffic-constant, static-DB epoch assumption -- identical
semantics and priced caveats as the mPPRS cache slice
(+2.0 MiB cap state, download saving deliberately not taken).

Prediction (falsifiable): uniform control miss <=0.1% all
seeds (reproduces standing point); Zipf no-cache miss exceeds
0.1% at both alphas but far below mPPRS 25%/72%
(target-conditioned promotion partially self-heals repeats);
cache transfer miss <=0.1% all seeds/alphas.

Verdicts (experiment only, nothing adopted either way):
1. Bench validity: uniform control exact 100%, completion
   >=99.9%, miss <=0.1% every seed; else results void.
2. Exposure: standing declared skew-robust iff Zipf no-cache
   miss <=0.1% (<=20/seed) ALL seeds BOTH alphas; otherwise
   declared EXPOSED with pooled miss + Wilson95 per alpha
   (negative retained, no goalpost move).
3. Cache transfer PASS iff Zipf+cache: exact 100% answered,
   completion >=99.9%, miss <=0.1% all seeds/alphas,
   link+diff exact recovery <=1% all-4 and single-server
   views every run (same attack/bar as standing bench;
   prediction rate and top-1 target share reported as the
   skewed-prior comparator), state <=23.521+2.5 MiB,
   down 8/total 8.5 unchanged.
Reported regardless: per-seed miss/hits/distinct, pooled miss
+ Wilson95, miss top-100 share, hit rate, state MiB,
preprocessing offline s (full-DB stream = N records/epoch =
0.5/q amortized, inside total 8.5), online ms/q, recovery
rates, dummy tries. Total-cost comparison vs mPPRS+cache
(state 35.82 MiB, down 6/total 6.5, threshold-1) is priced
side-by-side only; choosing between them is the
HOF-20261215-11/Lucas decision, not this slice. FAIL any
criterion => recorded as-is, standing unchanged, 95% FAILED.
GPT bridge: proposal recorded here only; posting needs Lucas
approval per bridge protocol, not spent on a routine slice.

## Result (bench_hint_down8_zipf_cache.py, pre-reg 2150c6a)

20 runs, exact 100% answered every run, recovery all-4 and
single-server 0.0 every run (prediction rate 0.0; top-1 share
3.6-3.8% alpha=0.8, 21.0-21.2% alpha=1.2), down 8/total 8.5.
Uniform control PASS (validity): miss 1/0/1/2 per seed, pooled
0.005%, completion >=99.99%.
Exposure, no cache: alpha=0.8 miss 0/1/2/1 pooled 0.005%,
completion >=99.985% -- skew-robust at this alpha, prediction
of >0.1% miss FALSIFIED (target-conditioned promotion does
self-heal repeats; contrast mPPRS 24.98%). alpha=1.2 miss 0
every seed BUT EpochExhausted at slot 13,119-13,418,
completion only 65.6-67.1%, with ~6.6-6.9k backups stranded:
exposure is via single-sided eligibility exhaustion, not
coverage miss -- top ranks concentrate in chunk 0, eligible
backups (cx not in A) for that chunk deplete while ineligible
ones remain. Pre-registration flaw disclosed: criterion 2
named miss only, so as written it "passes"; declaring
robustness on that would be metric-shopping. Verdict:
standing down-8 EXPOSED at alpha=1.2 (epoch dies at ~2/3),
robust at alpha=0.8, by the completion standard applied to
every other config in this and prior slices.
Cache transfer PASS all criteria: alpha=0.8 miss 1/0/0/0
pooled 0.001%, hit 54.68%; alpha=1.2 miss 0/0/0/0, hit
87.31%; completion >=99.99% both (uniform dummy targets
spread cx, so eligibility depletion disappears), state
25.521 MiB (+2.0), down 8/total 8.5, preprocessing offline
~2.0-2.4 s/epoch (full-DB stream N=0.5/q inside total),
online ~0.41-0.53 ms/q (Python prototype, seed 222003 runs
slower across all configs incl. control -- machine noise,
not config effect). Tests: hint suites 32 OK (3 new).
Total cost side-by-side (priced, not chosen): standing+cache
state 25.52 MiB down 8/total 8.5 vs mPPRS+cache state
35.82 MiB down 6/total 6.5 at threshold-1 price; standing
without cache needs no cache at alpha<=0.8 but fails epoch
completion at alpha=1.2, fixable by cache+dummy (+2 MiB,
static-DB assumption) or presumably B slack / eligibility-
aware backup provisioning (unmeasured, own pre-registration;
B=1.05Q slack already recommended for tail exhaustion --
note uniform/alpha=0.8 runs also exhausted at slots
19,997-19,999 in 7/12 uniform+alpha=0.8 runs, completion still
>=99.985%). NOT adopted: no default/model/metric change,
HOF-20261215-11/Lucas decision unchanged, 95% FAILED.
Unmeasured: alpha between 0.8-1.2 exhaustion threshold,
temporal locality, B-slack fix at alpha=1.2, joint-IT.
