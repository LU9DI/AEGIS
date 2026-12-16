# Standing down-8 B-slack pricing at Zipf alpha=1.2 — pre-registered

Date: 2026-12-15. Standing: single-sided backup-swap hints,
down 8/total 8.5, state 23.521 MiB at B=Q=20,000, flag off.
Prior slice (ba37c2c): standing EXPOSED at Zipf alpha=1.2 via
single-sided eligibility exhaustion (EpochExhausted ~13.2k,
completion ~66%, miss 0), robust at alpha=0.8; cache2048/dummy
transfer PASS both alphas (state 25.521 MiB, static-DB epoch
assumption). Named unmeasured there: "B slack /
eligibility-aware backup provisioning (unmeasured, own
pre-registration)", alpha between 0.8-1.2 exhaustion threshold.
This slice prices the B-slack alternative to cache on equal
terms; it changes no model, metric, default or adoption.
Baseline 11/12 preserved: 4 servers, XOR, ZK parity scope
untouched (no ZK claim here). mPPRS/threshold-1, aggregator,
Piano, Fast-Strong not used. 95% surface FAILED, unchanged.

Why selection policy cannot fix alpha=1.2 at B=Q (arithmetic,
not measurement): Zipf alpha=1.2 puts 75.08% of mass in chunk
0 (ranks 0-99 of N=10,000, C=100), so ~15.0k of Q=20k queries
need a backup with chunk0 not in A; provisioning gives each
backup P(chunk0 not in A)=1/2, pool ~10k at B=Q. Every answered
chunk-0 query consumes one such backup, so no backup-selection
policy completes the epoch at B=Q; only more backups (B slack),
skew-matched provisioning (needs demand knowledge; not tested
here), or cache+dummy (dummy spreads cx) can. Backup packed
price from state_bytes formula: 1,125 B/backup (1024 parity +
13 bitmap + 88 coords), so +0.25Q = +5.36 MiB, +0.5Q =
+10.74 MiB, +1.0Q = +21.47 MiB, vs cache +2.0 MiB.

## Pre-registration (before measuring)

Fixture = standing point: N=10,000 REC=1024 C=100 H=2,000
S=4 single_sided=True, Q=20,000 queries/epoch, records/
client-rng from seed as in prior bench. NEW seeds unused in
prior hint benches: 555011, 666013, 777017, 888019. Target rng
seed+777, Zipf rank=index, same generator as prior benches.
Configs (7 x 4 seeds = 28 runs, none dropped):
- control: alpha=1.2, B=Q, no cache (paired replication of
  exposure on new seeds; validity anchor);
- B-slack: alpha=1.2, B in {1.05Q, 1.25Q, 1.5Q, 2.0Q}, no cache;
- threshold point: alpha=1.0, B=Q, no cache;
- comparator: alpha=1.2, B=Q, cache2048/dummy (same seeds,
  dummy rng seed+31337, identical semantics to ba37c2c).
Note B>Q lengthens epoch capacity beyond Q queries; epoch
still ends at Q queries (queries/epoch fixed), extra backups
are stranded state, priced in state MiB. Preprocessing
offline stream unchanged (N records/epoch, 0.5/q in total 8.5);
backup construction time reported via offline s.

Prediction (falsifiable): control exhausts ~13k completion
~66% (replicates); B=1.05Q/1.25Q still exhaust (eligible pool
~10.5k/12.5k < ~15k demand); B=1.5Q borderline (pool ~15k vs
demand ~15.0k, seed-dependent, predicted FAIL completion on
>=1 seed); B=2.0Q completes all seeds at state ~44.99 MiB;
alpha=1.0 B=Q exhausts late (chunk-0 mass 52.97%, demand
~10.6k > pool ~10k) completion <99.9%; cache comparator PASS
as before. If B=1.5Q passes all seeds, prediction falsified
and recorded as such.

Verdicts (experiment only, nothing adopted either way).
Corrected standard from ba37c2c applied uniformly -- a config
is epoch-robust iff ALL of: exact 100% answered, completion
>=99.9% (EpochExhausted counts against completion; miss-only
verdicts are metric-shopping, disclosed flaw last slice),
miss <=0.1% (<=20/seed), link+diff exact recovery <=1% all-4
and single-server views, down 8/total 8.5 -- every seed.
B-slack declared a viable cache alternative iff some B<=1.5Q
is epoch-robust at alpha=1.2 with state <= cache comparator
state +2.5 MiB (i.e. <=28.02 MiB); otherwise cache+dummy is
recorded as the cheaper measured fix and B-slack priced out
at this fixture (negative retained, no goalpost move).
Reported regardless: per-seed miss/completion/exhausted_at/
backups_left/eligible0 initial+final, pooled miss + Wilson95,
state MiB, offline s, online ms/q, recovery, hit rate
(comparator). FAIL any criterion => recorded as-is, standing
unchanged, 95% FAILED. GPT bridge: proposal recorded here
only; posting needs Lucas approval per bridge protocol, not
spent on a routine slice.

## Result (bench_hint_down8_bslack.py, pre-reg 88924d5)

28 runs, exact 100% answered every run, recovery all-4 and
single-server 0.0 every run, down 8/total 8.5, miss <=1/seed
every config (pooled <=0.003%, Wilson95 upper <=0.009%) --
miss never binds; completion is the binding criterion, as
the corrected standard assumed. Predictions all confirmed.
Control alpha=1.2 B=Q replicates exposure on new seeds:
exhausted 13,293-13,413, completion 66.5-67.1%, ~6.6k
backups stranded, elig0 9,984-10,023 -> 0.
B-slack alpha=1.2 no-cache: 1.05Q completion 69.6-70.4%
(state 24.594 MiB); 1.25Q 82.8-84.0% (28.886 MiB); 1.5Q
borderline as predicted -- 2/4 seeds complete, 2/4 exhaust
at 19,882/19,888 (completion 99.41/99.44% < 99.9% bar,
elig0_init 14,899/14,979 on the failing seeds vs
15,001/15,129 passing), state 34.250 MiB; 2.0Q epoch-robust
all seeds (completion 100%, miss <=1) at state 44.979 MiB,
20k backups stranded by construction, offline ~4.9 s,
online ~1.06 ms/q (Python prototype; backup scan grows
with B). Alpha=1.0 B=Q: exhausted 18,623-19,100,
completion 93.1-95.5% -- exhaustion threshold lies between
alpha 0.8 (robust, ba37c2c) and 1.0 at this fixture.
Cache comparator same seeds PASS all criteria: completion
>=99.985%, miss 0, hit 87.19%, state 25.521 MiB, online
~0.48 ms/q (tail exhaustion at slots 19,997/19,999 in 2/4
seeds, inside completion bar; B=1.05Q+cache unmeasured).
Verdict per pre-registration: B-slack is NOT a viable cache
alternative at this fixture -- the only epoch-robust slack
(2.0Q) costs 44.979 MiB vs cache 25.521 MiB (+19.46 MiB,
1.76x), and 1.5Q already exceeds the 28.02 MiB cap while
failing completion on half the seeds. Cache+dummy remains
the cheaper measured fix for alpha=1.2 (static-DB epoch
assumption priced, unchanged). Selection-policy fix at B=Q
is arithmetically impossible (see pre-reg), so remaining
no-cache route is skew-matched provisioning, which needs
demand knowledge and its own privacy audit. Tests: hint
suites 34 OK (unittest discover test_pir_hint*). NOT
adopted: no default/model/metric change, HOF-20261215-11/
Lucas decision unchanged, 95% FAILED. Unmeasured: alpha
0.8-1.0 threshold point, temporal locality, B=1.05Q+cache
tail, skew-matched provisioning, joint-IT.
