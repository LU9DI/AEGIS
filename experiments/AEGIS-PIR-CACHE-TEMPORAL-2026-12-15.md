# Cache+dummy standing: temporal locality / hot-set shift — pre-registered

Date: 2026-12-15. Standing: single-sided backup-swap hints,
down 8/total 8.5, flag off, cache2048/dummy opt-in wrapper
(hardened 91d0e3b), state 25.521 MiB. Zipf iid alpha 0.8/1.2
PASS (ba37c2c); B-slack priced out (95e83d6). Named unmeasured:
temporal locality. Real workloads are bursty and popularity
rotates; iid Zipf may misstate both hit rate and the chunk-0
eligibility exhaustion that broke no-cache alpha 1.2. This
slice measures exactly that; no model/metric/default/adoption
change, mPPRS threshold-1 not chosen, baseline 11/12 (4
servers, XOR, ZK parity open) preserved, 95% FAILED unchanged.

## Pre-registration (before measuring)

Fixture identical to ba37c2c: N=10,000x1KiB, C=100, H=2,000,
B=Q=20,000, S=4, alpha=1.2 (worst measured), 4 NEW seeds
(555011, 666013, 777017, 888019), exact record asserted,
link+diff recovery audited both views, dummy traffic constant
1 query/slot. Workloads, same marginal generator family:
(iid) Zipf alpha1.2 control; (locality) with prob 0.5 repeat a
uniform pick from the last 32 targets, else fresh Zipf draw;
(shift) Zipf rank r mapped to (offset+r) mod N, offset rotates
0/2500/5000/7500 every 5,000 queries (hot set jumps chunks).
Cache capacities {1024, 2048} per workload (24 runs). State
priced at capacity; down/total unchanged 8/8.5.

Predictions (falsifiable): locality raises hit rate vs iid and
completion holds; shift lowers hit rate (cold cache per phase)
but spreads chunk concentration, completion holds; 1024 may
fail alpha1.2 bars where 2048 passes (frontier point).

Verdicts: robustness PASS iff cache2048, ALL seeds x ALL
workloads: completion >=99.9%, miss <=0.1% (<=20/seed), exact
100% answered, recovery_all/one <=1%. Cache1024 reported as
frontier: viable iff same bars all seeds/workloads (state
saving then priced); any failure recorded as-is, no bar moved.
Nothing adopted/default-on either way; adoption remains
Lucas/HOF-20261215-11. Unmeasured after this: alpha 0.8-1.0
threshold, B=1.05Q+cache tail, churn+cache combined,
joint-IT proof, concurrent slots (rejected by design).

## Result (pre-reg 874b129, bench_hint_cache_temporal.py, 24 runs)

PASS robustness, both capacities. All seeds x workloads:
completion >=99.98% (worst 19,996/20,000, shift/2048), miss
total 1/480,000 slots, exact 100% answered, recovery_all/one
0.0 everywhere, down/total 8/8.5. Hit rates: iid 84.2-87.4%,
locality 91.2-92.3% (prediction confirmed), shift 80.5-81.5%
(colder, completion holds as predicted). Cache1024 meets the
same bars as 2048 in all 12 of its runs: frontier point viable
at state 24.521 vs 25.521 MiB (-1.0 MiB), hit cost ~2.7pp iid,
~0.5pp locality, ~0.9pp shift. Disclosed tail: 13/24 runs end
EpochExhausted in the last <=4 slots with 1-4 backups stranded
(eligibility mismatch at pool end; B=Q exactly, dummy burns
every slot) — inside the >=99.9% bar but the epoch-end edge is
real: B=1.0002Q slack or epoch rollover before slot Q would
erase it, unmeasured here. Online ms/q 0.39-1.75 under heavy
host contention, not a latency claim. NOT adopted/default-on;
standing+cache vs mPPRS+cache (threshold-1) remains
Lucas/HOF-20261215-11; 95% FAILED unchanged, no joint-IT claim.
