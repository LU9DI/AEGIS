# Known-parity junk (download 4) — pre-registered

Date: 2026-12-15. GPT consulted HOF-20261215-12 (comment
7752793666), reply pending; this is our own candidate while
waiting, not a GPT idea. Idea: server returns ONE combined
XOR per server (download 4 vs standing 8) if client knows
junk-bucket parity. Junk coords drawn from a retained pool
of R known records (state R x 1KiB) gives known parity;
real coords are one-time hint/backup coords (fresh uniform).
Suspected flaw: pool values repeat at rate ~0.5/|pool_ch|
per query vs fresh real values ~0.5/M, so a frequency
classifier separates junk from real, narrowing target chunk
toward the labeled-bucket leak (candidate 50) from no-info
100. Baseline 4-server XOR/non-collusion unchanged; 95%
FAILED; nothing adopted.

## Pre-registration (before measuring)

Vector-level simulation (parity correctness by construction,
not re-measured): N=10,000, C=100, M=100, H=2,000, Q=20,000,
uniform targets, 2 seeds (333019, 444023). Hints subset
C/2+1 fresh coords, burn+backup-swap promotion as standing
(single-sided eligibility ignored: vector distribution only,
disclosed). Variants: pool R in {2048, 8192} retained
uniform records; control fresh-uniform junk (parity unknown,
download 4 impossible — privacy control isolating pool
repetition). Attacker: per chunk, value counts over past
vectors; coord classified junk iff prior count >= 3 (fixed
before measuring); candidate chunks = junk-classified
chunks (cx coord is junk); exact guess = junk-classified
chunk whose coord has highest prior count (ties: lowest
chunk). Metrics after 1,000-query warmup: mean candidate
size, cx-in-candidate rate, exact chunk guess rate
(no-info baseline 1%, labeled-bucket candidate 50),
pool-empty-chunk junk failures.
Viable iff R<=2048 AND mean candidate >=90 AND exact guess
<=2% AND junk failures <=0.1% slots, both seeds. Prediction:
FAIL by frequency separation; R=8192 frontier reported.
Either way download-4-by-known-junk is not adopted without
Lucas; result feeds GPT/Gemini/Claude consult as a priced
dead end or a regime to beat.

## Iteration 1 result + flaw disclosure (bench_hint_known_junk.py)

As pre-registered: R=2048 candidate 99.93, guess
1.64-1.78%; R=8192 candidate 99.98, guess 1.07-1.19%;
control candidate 100, guess 1.09-1.12%; failures 0.
Technical PASS of the stated bar at R=2048 — NOT claimed:
the classifier was mis-specified. Absolute count>=3
saturates (M=100, Q=20,000: every value appears ~200x);
pool values differ in RATE (~0.030/query at R=2048 vs
~0.005 non-pool), which a relative classifier exploits.
Guess 1.7% vs 1.1% control already shows the leak.

## Iteration 2 pre-registration (before measuring)

Same simulation/seeds/variants/control; corrected attacker:
junk iff prior count > 0.012*i at R=2048 (geometric mean of
pool/non-pool rates), > 0.0075*i at R=8192, > 0.012*i
control; candidate/guess/in-candidate as before. Same
viability bar (R<=2048, candidate>=90, guess<=2%,
failures<=0.1%). Prediction: FAIL, candidate ~60 at
R=2048 (50 junk + ~20% of real coords landing on pool
values), ~85-90 at R=8192 (8MiB state) with weaker rate
separation; control candidate ~100 (fresh junk rate =
real rate, classifier ~never fires... disclosed: control
candidate then 0-ish, guess undefined->0; control purpose
is guess-rate comparison only).

## Iteration 2 result

FAIL as predicted. R=2048: candidate 60.61 both seeds
(chunk narrowed 100->~61, cx-in-candidate 1.0, guess
1.64-1.78% vs 1% no-info). R=8192 (8MiB retained pool):
candidate 90.3-90.4, cx-in 99.1-99.3% (vs 90% for a random
90-subset — still concentrated), guess 1.07-1.19%.
Control guess 0.83-0.88%. Known-junk download-4 priced:
saves 4 records/query download, costs retained-pool state
+ measurable chunk leak at viable state; NOT adopted,
dead end unless a mechanism hides pool repetition (that
is exactly a question for GPT/Gemini/Claude). Standing
download-8 unchanged; 95% FAILED.
