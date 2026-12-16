# AEGIS PIR Gemini consult evaluation + promotion attack (2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, ZK-parity obligation,
non-collusion not weakened, 95% surface FAILED, no metric
swap, nothing adopted. GPT HOF AEGIS reply still pending
(comment 7752793666 last on bridge); Gemini answer received
via main agent (summary). Streaming-epoch slice pre-registered
b018a4a, deferred behind this attack per instruction.

## Rank 1: 2 server pairs, download 4 — REJECTED as stated
Splitting 4 servers into 2 pairs so each query downloads 4
records total either (a) assigns the target chunk's half to
one pair and junk to the other: pair identity / bucket-size
asymmetry localizes cx to a half (50 chunks) unless both
pairs run identical real/junk structure, which is exactly
download 8; or (b) makes each pair an independent 2-server
XOR PIR: collusion threshold for chunk localization drops
from 4-server to 2-server within a pair, and cross-pair
partition intersection (each pair sees its half's real/junk
split) recombines to the labeled-bucket leak priced in
known-junk/labeled variants. That weakens non-collusion —
model change, Lucas decision, not prototyped without a proof
that pair views are jointly simulatable. Download 4 remains
priced: labeled = chunk leak; known-junk = frequency leak.

## Rank 2: retain blocks, omit re-download, fixed schedule
Already covered: answer cache (2048) + uniform dummy on hit
keeps exactly one PIR query per slot, traffic count/timing
constant; hit rate Zipf alpha1.2 84-87% measured. Omitting
the dummy (true omission) leaks hit/miss by count and timing
and re-exposes popularity; a fixed schedule with padding
queries IS the dummy. Residual leaks are subtler: dummy
target uniform-covered vs real Zipf-miss, and promotion
provenance timing — measured by attack C below, not assumed
away. No new mechanism.

## Rank 3: deferred ZK parity / pre-commit
Acceptable only with explicit semantics: batch audit proves
parity for a disclosed window after the fact; during the
window answers are trusted-but-detectable (authenticity hash
already gives detection, zero-mutation, no attribution, no
parity proof). Silently calling deferred audit "verifiable
retrieval" would weaken verifiability — rejected wording.
MPC-in-the-head over GF(2) with precomputation: online prover
work per query must fit the low-RTT floor (fixed bytes+crypto
overhead is the binding constraint at low RTT, per Gemini and
our transport benches); precomputation shifts cost offline
but per-query proof size/openings still download. Design +
costing only; adoption/semantics = Lucas decision.

## New attack: swap-promotion support-intersection / temporal
Promoted hint support S=A+{cx} (A backup side, cx previous
target chunk, coord at cx = previous target local coord).
On reuse for cy: real R=S\{cy} (contains cx if cy!=cx),
junk J=complement+{cy}; adversary sees unlabeled {R,J} +
full vector (all-4 view; single-server is a projection).
Three pre-registered measurements, standing config fixture
N=10,000 C=100 H=2,000 B=Q=20,000 single-sided + cache2048
+ dummy, Zipf alpha1.2, 2 seeds, rec_len 32B (partition/
vector/timing independent of rec_len, disclosed):

A. Support-intersection chunk guess: for sampled t, candidates
   J_t (50, cx in J_t); score(c)=sum over next W=200 slots of
   |side_c(t') cap J_t|-|side_other(t') cap J_t|; guess argmax.
   Control: same scorer on previous W slots (no promotion
   signal possible). Report exact guess (random-in-J =2%),
   top-10 containment (random 20%), both seeds, future vs past.
B. Known/guessed-target coordinate co-occurrence: adversary
   knows x at t; scan next W=1,000 slots for first vector'
   coord at cx == x_local. Report recall (true promoted-hint
   reuse detected), precision (first match is true reuse vs
   1/100-coord false positive), lag to reuse; conditional
   label leak: true detection labels R' side, cy' narrowed
   100->50. Also measured P(top-1 Zipf guess = real target)
   to price guessability without side info.
C. Temporal origin distinguishing: lag until promoted hint
   reused, origin slot real vs dummy; median, reused<=1,000
   fraction, never-reused fraction, AUC(real lag < dummy lag).
   AUC 0.5 = indistinguishable timing.

Bars: attack A is a leak iff future exact guess >2x past
control AND >4% both seeds; B/C reported as measured
conditional leaks with scope (known target / timing), any
mitigation (e.g. coord re-randomization impossible without
breaking parity; dummy-target distribution matching;
promotion delay) prototyped only if it preserves baseline
and is pre-registered separately. 95% FAILED regardless.

## Result (bench_hint_promotion_attack.py, 2 seeds, ~20k slots)
Slots real ~2,520 / dummy ~17,470 (cache hit ~87%).
A: future exact 2.14/2.29% vs past control 2.57/2.14%
(random-in-J 2%); top-10 18.3/19.1% vs past 20.4/19.3%
(random 20%). No support-intersection leak by pre-registered
bar; scorer has no future signal beyond noise.
B: promoted hint reused within 1,000 slots 38.8-39.5%,
median lag 437-464. First coord-match precision only 4.5%
both seeds: 1/100 false-match rate over W=1,000 gives ~10
candidate slots, so known-target co-occurrence identifies
the reuse slot weakly (conditional label leak 100->50
candidates applies only if true slot identified). Top-1
record is 0.04% of real (miss) slots: cache removes hot
records from real-query stream, guessability low here.
C: reuse lag median real 1,278-1,321 vs dummy 1,215-1,232;
within-1,000 38.1-39.2% vs 38.7-38.8%; never-reused real
7.1-7.3% vs dummy 10.4%; AUC 0.509-0.517. Weak timing
distinguishability; never-reused gap confounded by epoch-end
censoring (dummy share rises as cache warms, dummy origins
later). No mitigation prototyped: no bar crossed, baseline
unchanged. Joint multi-query IT still unproven; this attack
family measured, not a proof. 95% FAILED.
