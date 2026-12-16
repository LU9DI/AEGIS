# PIR Claude multi-query attacks: lineage / exclusion / epoch-boundary / pool-depletion — pre-registration

Date: 2026-12-15. Baseline preserved: 4 servers, XOR, ZK
parity goal open, single-sided backup-swap download 8
(8.5 amortized), cache2048+uniform dummy standing
candidate, 95% surface FAILED, metric unchanged. No
threshold-1/Piano/aggregator, no model/default/wire
change; measurement only, no library code change.
Nothing adopted; joint multi-query IT remains unproven
whatever the outcome.

## Motivation

Claude consult (AEGIS-PIR-TAIL-MATERIALIZED) required
before any adoption of materialized/striping/layout
mechanisms: "hint-lineage overlap, exclusion-set
intersection, epoch-boundary dummy rate, pool-depletion
drift; classifier AUC CI must contain 0.5." Gemini
promotion attack measured support-intersection scorer,
known-target coord co-occurrence (precision 4.5%) and
reuse timing (AUC 0.509-0.517). The four Claude families
above were never operationalized. This slice measures
them against the standing config with an adversary who
sees only, per slot: the unlabeled partition {R,J}
(all-4 view; single-server is a projection), the full
coord vector, and slot order. Hint id, side labels,
real/dummy kind, targets, origin and backup choice are
ground truth for scoring only. Every adversary feature
below is invariant to swapping R/J within any slot
(enforced by construction), so no label leaks into the
features.

Theory notes (why signal, if any, is coupling-only):
single-slot partition+vector is uniform independent of
target chunk under uniform hint/coords; fresh-hint
repeats would keep exclusion intersections uninformative
unlabeled. Couplings that could leak: (i) promoted hint
S=A+{cx_prev} with coord at cx_prev = previous PIR
target's local coord — skewed if origin was a real
Zipf-miss slot, uniform if dummy/initial; (ii) backup
pool depletion: single-sided promotion removes backups
whose A excludes cx, so remaining/promoted A drifts
toward containing hot chunks; (iii) cache cold-start:
real fraction falls as cache warms, promoted-hint
fraction rises from 0 to ~1 over the epoch.

## Fixture (declared before measuring)

Bench `experiments/bench_hint_claude_attacks.py`.
N=10,000, C=100, H=2,000, B=Q=20,000, S=4, rec_len=32B
(partition/vector/drift independent of rec_len,
disclosed), single-sided, fast_client_layout=True,
authenticate_answers=True, cache2048+uniform dummy.
Configs: (1) Zipf alpha=1.2 targets (standing);
(2) uniform targets + cache (control: real/dummy both
uniform, no coord skew, no hot-chunk drift expected).
Two new seeds 314159/271828. Exact returned record
asserted every completed slot. HintMiss slots issue no
query (counted, disclosed as observable absence,
excluded from attacks); EpochExhausted ends the epoch.

## Attacks and bars (declared before measuring)

AUCs are Mann-Whitney with Hanley-McNeil 95% CI
(approximation disclosed). Claude bar: CI contains 0.5.
Material leak := AUC >= 0.55 with CI excluding 0.5 in
both seeds of the Zipf config. Any CI excluding 0.5
below 0.55 is reported as weak signal, not rounded to
"no leak" and not inflated to a break. Uniform control
excluding 0.5 on the same feature marks it artifact/
confound, not skew leak. Multiplicity: primary feature
per attack named below; secondaries disclosed, not
selected post hoc as the headline.

1. Lineage overlap (pairs). Positive: (t,u), u's hint
   was promoted at t. Negative: same u, t' at a lag
   drawn from the empirical positive-lag distribution,
   t' != t (controls epoch phase of u and lag).
   Invariant pair features: max_inter (max of 4 side
   intersections), total coord matches, aligned coord
   matches max(m_RR+m_JJ, m_RJ+m_JR) [primary],
   max cell coord matches.
2. Exclusion-set intersection. (a) Same-record PIR
   target pairs, lag<=5000 (sample cap 20,000) vs
   lag-matched different-record pairs ending at same u;
   same-chunk/different-record pairs secondary. Features
   as (1), primary max_inter. (b) k=4 groups: first 4
   PIR slots of records with >=4 slots; statistic
   max over all 16 side alignments
   (corrected from 8 before measuring: complement
   alignment intersection differs, no quotient) of |intersection|
   [primary] vs random 4-slot groups; labeled-oracle
   |intersection of true J| reported only as upper-bound
   context (adversary does not have labels). Fraction of
   groups containing a lineage pair disclosed (repeat
   target may reuse its own promoted hint).
3. Epoch-boundary dummy rate. Ground truth: real
   fraction in slots [0,100), [0,500), [0,2000), each
   decile, last decile. Adversary single-slot invariant
   features: low10=#{coord<=9}, low5=#{coord<=4},
   -coord_sum, hot_asym=|2*#{chunks0-9 in R}-10|,
   side_low_asym=|low10_R-low10_J|, per-server bucket
   imbalance sum_s |2*|R cap group_s|-25|.
   Labels: real vs dummy; origin-real vs
   origin-dummy/initial [primary feature low10];
   promoted vs initial origin; decile9 vs decile0
   [primary feature hot_asym].
4. Pool-depletion drift. Ground truth: promoted backup
   A inclusion rate for chunk0, hot chunks 0-9, cold
   chunks 90-99, by promotion decile; remaining-pool A
   inclusion (hot/cold) at decile-boundary snapshots;
   eligible-backup fraction for chunk0 vs chunk mean at
   snapshots. Adversary proxy: hot_asym and low10 mean
   by decile (from attack 3 features).

Predictions: pair AUCs 0.50-0.53; low10 origin-real
0.51-0.53 (CI may exclude 0.5, below material bar);
real-vs-dummy ~0.5; hot A inclusion rises over deciles
in Zipf, flat in uniform; real fraction decile0 >>
decile9. 95% FAILED regardless; no privacy proof either
way — measured families only.

## Result (bench_hint_claude_attacks.py, pre-reg 83951a8/4c533f8)

Exact every completed slot; HintMiss 0 all runs.
Zipf+cache: slots 19,997/19,998 (EpochExhausted at the
last 3/2 slots, B=Q eligible depletion at epoch end),
real 2,498/2,538, dummy 17,499/17,460. Uniform+cache
control: 19,999/20,000 slots, real ~16,050.
No primary feature crosses the Claude bar in the Zipf
config, either seed; no material leak (>=0.55) anywhere.
Across all 148 reported AUCs (both configs), 8 CIs
exclude 0.5 vs ~7.4 expected by chance at 95%; 7 of the
8 are in the uniform control and directions are mixed —
consistent with multiplicity noise, disclosed in full
below for primaries/secondaries in Zipf.

1. Lineage pairs (n~18,000 pos/seed): primary
   aligned_matches AUC 0.500 [0.494,0.506] / 0.500
   [0.494,0.506]; max_inter 0.505 [0.499,0.511] /
   0.501 [0.495,0.507]; total/max-cell matches
   0.499-0.501. Unlabeled lineage pairs are not
   identifiable by overlap/coord features. (Known-target
   conditional leak from Gemini attack B is unchanged:
   it needs the target, then coord match is near-
   deterministic per true pair but ~4.5% precision over
   a 1,000-slot candidate window.)
2. Exclusion: same-record pairs (n~8,590) primary
   max_inter 0.496 [0.488,0.505] / 0.497 [0.489,0.506];
   same-chunk pairs (n=20,000) 0.501/0.499; coord
   features 0.493-0.506, all CIs contain 0.5 in Zipf.
   k=4 groups (1,413/1,376): max-alignment intersection
   mean 10.14/10.09 vs random-group control 10.11/10.09,
   AUC 0.507 [0.486,0.528] / 0.499 [0.478,0.521].
   Labeled-oracle |cap J| mean 6.86/6.85 (theory ~6.99)
   shows the exclusion signal exists only with side
   labels the adversary does not have; unlabeled max
   alignment (~10.1) swamps it. 11-13% of groups contain
   a lineage pair, still no measurable AUC.
3. Epoch boundary: ground-truth real fraction Zipf
   first100 0.55/0.50, first500 0.36/0.35, first2000
   0.250/0.250, decile0 0.250/0.250 falling to decile9
   0.086/0.090 (uniform control first100 1.00, deciles
   ~0.91 -> ~0.79). But per-slot adversary classification
   fails: real-vs-dummy all 6 features AUC 0.492-0.510,
   CIs contain 0.5 both seeds; decile9-vs-decile0
   primary hot_asym 0.497/0.500, other features
   0.492-0.515 CIs contain 0.5; origin-real primary
   low10 0.502 [0.490,0.515] / 0.498 [0.486,0.511] —
   predicted coord-skew signal absent (cache removes
   hot locals; miss-stream local coords are near-uniform
   at this resolution, diluted by 99 uniform coords).
   Sole Zipf CI exclusion: origin-real hot_asym
   secondary, seed 271828, 0.485 [0.473,0.498] (opposite
   direction, not replicated seed 314159: 0.502).
   Residual boundary exposure is a phase prior only: if
   epoch start is observable (offline rebuild), adversary
   knows P(real) ~0.5 in first 100 slots vs ~0.09 late,
   without identifying which slots. Flattening that
   (pre-warm/padded dummy rate) costs traffic; not
   prototyped here, adoption decision not taken.
4. Pool-depletion drift is small in standing config:
   promoted-A hot-chunk (0-9) inclusion decile0
   0.497/0.497 -> decile9 0.503/0.504; cold (90-99)
   0.502/0.501 -> 0.495/0.495; remaining-pool snapshot
   hot 0.500/0.500 -> 0.503/0.504 (decile9 snapshot,
   2,000 left), cold 0.498/0.499 -> 0.495/0.495;
   chunk0 promoted-A inclusion noisy 0.47-0.51, no
   trend. Uniform control drifts nearly identically
   (removal count dominates; dummy-uniform PIR targets
   dilute hot-chunk eligibility filtering), so drift is
   not a skew fingerprint at this fixture. Adversary
   proxies flat: hot_asym decile means 2.26-2.40 no
   trend, low10 means 9.91-10.14 (uniform expectation
   10). No-cache skewed config would drift more (known
   exhaustion/scan blow-up); that dependency stands.

Limits: all-4 adversary view, features as pre-registered
(no learned classifier / belief-propagation over the
full sequence; a stronger joint inference attack is not
ruled out), one fixture (B=Q, alpha=1.2, cache2048,
rec_len 32B), Hanley-McNeil CI approximation, pair
negatives lag-matched but AUC treated unpaired, timing/
size metadata out of scope (constant 1 query/slot by
construction; HintMiss absence 0 here but observable in
general). Tests backup-swap+cache+fast-layout 23 OK;
no library change. Joint multi-query IT still unproven;
these four Claude families measured at AUC~0.5 under
the declared features. 95% FAILED, nothing adopted.
Next: joint sequence inference (belief propagation over
labelings/lineage) or phase-prior flattening pricing —
both need separate pre-registration; adoption of any
mechanism still gated on Lucas/GPT decision.
