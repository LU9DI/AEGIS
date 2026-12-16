# PIR epoch phase-prior flattening: pre-warm / padding pricing — pre-registration

Date: 2026-12-15. Baseline preserved: 4 servers, XOR, ZK
parity goal open, single-sided backup-swap download 8
(8.5 amortized), cache2048+uniform dummy standing
candidate, 95% surface FAILED, metric unchanged. No
threshold-1/Piano/aggregator, no model/default/wire
change; measurement/pricing only, no library code change.
Nothing adopted whatever the outcome; joint multi-query
IT remains unproven.

## Motivation

Claude multi-query slice (444af42) found no per-slot or
pair classifier above chance, but disclosed a residual
phase prior: P(real) ~0.50-0.55 in the first 100 slots
vs ~0.086-0.090 in decile 9 (Zipf1.2+cache), because
the cache starts cold. An adversary who can observe
epoch start (offline rebuild / first query) knows this
prior without identifying which slots are real. This
slice prices two flattening families, neither adopted:

(a) Pre-warm: W synthetic Zipf1.2-sampled requests run
through the same cache wrapper before user traffic, so
the cache is already warm at user-slot 0. Assumes the
target distribution is known (alpha=1.2 exactly here —
optimistic, disclosed) and that pre-warm queries are
indistinguishable in form (they are ordinary PIR slots;
servers see them). Two adversary views reported:
user-phase (adversary knows when user traffic starts)
and observable-phase (slots counted from first pre-warm
query; during pre-warm P(user-real)=0 by construction,
so a known fixed W only shifts the step — random-W is
NOT tested here and no claim is made for it).
(b) Padding: extra dummy PIR slots (uniform covered
target, result discarded, not cached — same form as
cache-hit dummies) inserted before user slot i with
expected count max(0, r_i/c - 1), where the declared
rate model r_i = 0.09 + 0.44*exp(-i/700) is fit only to
the previously published windows (first100 ~0.525,
first500 ~0.355, decile9 ~0.088), c in {0.20, 0.15} is
the target observable P(real), fractional counts are
Bernoulli-rounded. Padding is inserted regardless of
whether slot i is real or cache-hit (schedule depends
only on i, never on kind/target — otherwise the pad
count itself would leak kind).

## Fixture (declared before measuring)

Bench `experiments/bench_hint_phase_flatten.py`.
N=10,000, C=100, H=2,000, Q=20,000 user slots, S=4,
rec_len=32B, single-sided, fast_client_layout=True,
authenticate_answers=True, cache2048+uniform dummy,
Zipf alpha=1.2 user targets. NEW seeds 161803/141421
(not the Claude-slice seeds; schedule above is therefore
out-of-sample). Configs per seed: baseline; pre-warm
W in {500, 2000, 5000} (synthetic targets seed+555,
backups B=Q+W so user epoch length is preserved);
padding c in {0.20, 0.15} (B=Q+12000 declared cap,
consumed backups reported; if padding exhausts B the
epoch ends early and that is a result, not a rerun).
Exact returned record asserted every user slot (and
pre-warm/pad slots). HintMiss slots issue no query
(counted, disclosed). EpochExhausted ends the epoch.

## Metrics and bars (declared before measuring)

Primary: (1) phase-only AUC — score = -observable slot
index, label user-real vs all other observable slots
(cache dummy / pad / pre-warm synthetic); 0.5 = phase
carries no information. For pre-warm also user-phase
AUC (slots from user start, pre-warm excluded).
(2) Window P(user-real): first100, first500, first2000,
decile0, decile9 (user-phase; observable-phase windows
also reported for pre-warm), ratio first100/decile9.
Costs: extra observable queries (count and % of Q),
backups consumed beyond Q, user slots completed,
HintMiss count, cache occupancy after pre-warm,
synthetic cache-hit rate during pre-warm.
Flattening counts as effective only if BOTH seeds have
ratio first100/decile9 <= 2.0 AND phase AUC <= 0.55
(user-phase AUC for pre-warm, observable for padding);
the cheapest effective config is the headline, with its
cost. If none is effective, that is the result. Weak/
partial flattening is reported as measured, not rounded
up. Predictions: baseline ratio ~5-6, phase AUC
0.58-0.63; pre-warm W=2000 ratio <=2 at +10% queries;
padding c=0.15 effective but costs more queries than
pre-warm W=2000; padding c=0.20 ratio ~2-3 (early
windows only partly flattened, decile9 unchanged ~0.09
so ratio floor is set by c/0.09). Note padding cannot
raise late P(real); flattening to a constant over the
whole epoch would need c <= decile9 rate (~0.09), i.e.
padding everywhere — priced only via the c sweep trend,
not run. 95% FAILED regardless; no adoption, no privacy
proof either way.

## Result (bench_hint_phase_flatten.py, pre-reg 02a7967)

Exact every completed slot; HintMiss 0 all 12 runs;
EpochExhausted only in last <=5 user slots where B=Q+W
(baseline/pre-warm), never under padding headroom.
Bar applied as declared: user-phase ratio/AUC for
pre-warm, observable-phase for padding. NO config is
effective (ratio <=2.0 AND AUC <=0.55, both seeds):

- Baseline: first100 0.61/0.55, decile9 0.082/0.092,
  ratio 7.49/6.01, phase AUC 0.618/0.608. Phase alone
  is a real classifier (prediction range hit).
- Pre-warm W=500 (+2.5% queries): ratio 3.67/3.82,
  user AUC 0.600/0.587. W=2000 (+10%): first100
  0.21/0.25, ratio 2.57/2.73, AUC 0.572/0.561.
  W=5000 (+25%): first100 0.18/0.19, decile0
  0.133/0.129, ratio 2.21/2.08, AUC 0.541/0.534 —
  AUC bar met, ratio bar missed narrowly both seeds
  (first100 n=100, noisy; not rounded to a pass).
  Cache after pre-warm 164-187 / 510-513 / 957-1008
  of 2048; synthetic hit rate 0.63-0.67 / 0.74 /
  0.80-0.81; user real queries fall 2507->1928 and
  2572->2020 at W=5000 (pre-warm also buys hits).
  Observable-phase view is a reverse leak at large W
  if W is known/fixed: observable AUC 0.424/0.418 at
  W=5000 (early slots certainly not user-real).
  Fixed-W pre-warm therefore only helps against an
  adversary who knows user start but not... precisely:
  it flattens user-phase prior while creating a
  known zero-rate head; random-W / mixing pre-warm
  into rebuild traffic is untested and unclaimed.
- Padding c=0.20 (+3.1% queries, 622-624 pads):
  observable first100 0.34/0.23, ratio 4.22/2.51,
  AUC 0.598/0.588. c=0.15 (+6.0%, 1203-1204 pads):
  first100 0.26/0.17, decile0 0.152/0.142, ratio
  3.47/1.81, AUC 0.582/0.572. Cheaper than pre-warm
  per ratio point but AUC stays high: the declared
  schedule stops padding once r_i<=c, while the real
  rate keeps decaying across the whole epoch
  (decile0 ~0.15 -> decile9 ~0.08 observable), so
  phase gradient persists epoch-wide. Flattening AUC
  needs c at/below the late rate (~0.09) with pads
  throughout — trend-priced only, not run. Padding
  backup cost is the pads consumed (~1.2k), not the
  +12k bench headroom cap.
- Predictions: baseline and pre-warm AUC ranges hit;
  "W=2000 ratio <=2" FALSIFIED (2.6-2.7); "c=0.15
  effective" FALSIFIED on AUC both seeds and ratio
  seed 161803.

Limits: alpha known exactly for pre-warm sampling
(optimistic; distribution mismatch untested), one
fixture (B~Q, cache2048, rec_len 32B), first100 window
n=100, timing of pads/pre-warm assumed indistinguishable
(constant slot form only; inter-arrival timing out of
scope), no random-W, no pre-warm+padding combination,
no learned/joint sequence attack. Tests backup-swap+
cache-backup-swap+fast-layout 23 OK; no library change.
Joint multi-query IT still unproven. 95% FAILED,
nothing adopted. Next candidates (separate pre-reg):
pre-warm W~5000 + light padding to c~0.13, or
epoch-wide padding c~0.09 priced honestly (~+25-35%
queries by trend), or random-W pre-warm observable-
phase analysis; adoption still gated on Lucas/GPT.
