# AEGIS mPPRS puncture threshold>1 (2026-12-15, PR #156)

Standing design unchanged: IT hints backup-swap single-sided,
down 8 records/query, state 23.52 MiB, exact-recovery leakage
measured 0.0 (00dd535). 95% surface FAILED/unclaimed, no metric
swap, no aggregator/Piano, nothing adopted here. Prior puncture
(bb7bddb): down 6/total 6.5, state 39.06 MiB, server 14 XORs,
but threshold-1: any colluding pair recovers target exactly
100/100. This slice asks only: can puncture reach threshold>1,
at what priced cost? Lucas delegated routine slices to
Muse+GPT; adoption still needs joint decision (HOF-20261215-11).

## Literature

Zelda (Ghoshal et al., ePrint 2025/1340, full paper recovered
in prior slice) and Singh/Wei/Zikas (ePrint 2024/780) are
threshold-1 by construction: 2024/780 states threshold 1 for
2t servers explicitly; Zelda Sec.4.4 privacy is per-server.
No t>1 client-preprocessing puncture construction was found
in this search (2026-12-15); t-private PIR without hints is
classical (Chor et al.; Beimel-Ishai): additive sharing of the
unit query vector over k servers gives threshold k-1, download
k records, but linear server work and O(n)-bit upload. That
comparator is priced below, not claimed as puncture.

## Prototype: pair-shared puncture (standard additive sharing)

Reuse exact mPPRS adaptation ell=(0,1,1,1), H=19,500, B=Q
(bb7bddb). Client knows ys, so only the 3 real lists
L_s=Lists_s[y_s] (sizes 4/2/1) are needed; dummy lists are
NOT sent (sending both with secret assignment would let a
pair guess an element of a recovered dummy list, which
contains the target: exact-guess ~1/8 for s=1, worse).
Each L_s is additive-secret-shared as coefficient bitvectors
over n_pad=16,384: share_a uniform dense, share_b=share_a XOR
mask(L_s); parity(L_s)=parity(share_a) XOR parity(share_b).
Assignment to distinct physical pairs: L_1->(0,1), L_2->(2,3),
L_3->(0,2). Hence any single server holds only uniform dense
shares (zero information); any colluding pair reconstructs at
most one list; triples reconstruct at most two lists; all-4
reconstruct all three lists. No bespoke crypto: additive
sharing of a linear (XOR-parity) answer, as in classical
t-private linear PIR; the puncture/hint layer is unchanged.

Predicted leakage of one recovered list (analysis, to verify):
every element of L_s has bit offset[s] equal to 1-y_s while
target bit offset[s] equals y_s (entries of other rows are 0
in that block), and x = l XOR Delta with Delta uniform over
the opposite half-space. So one list leaks exactly 1 bit
(y_s), candidate count 8,192/16,384, exact guess <=1/8192.
Pair leakage = 1 bit (not zero: this is NOT t=2 IT privacy in
the zero-leakage sense), triple <=2 bits, all-4 = 3 bits,
exact recovery still bounded by 1/8192 in all cases. Sparse
shares cannot fix the cost with zero single-share leakage:
share_b=R XOR L_s with R uniform over a family F has support
F XOR L_s; zero leakage for all L_s forces F invariant under
those translations, i.e. a union of cosets of their span
(essentially even-weight sets), so typical share weight is
Theta(n_pad). Dense shares are inherent to this route.

Predicted costs: download 6 records/query (total 6.5 incl.
offline DB amortized, same as bb7bddb), state 39.06 MiB,
upload 6 shares x 2,048 B = 12,288 B/query (vs 88 B baseline,
32 B threshold-1 puncture), server record-XORs = total share
popcount, expected 6 x 8,192 = 49,152/query (vs 100 baseline,
14 puncture). Classical comparator (additive unit-vector
sharing, 4 servers, no hints): download 4, state 0, upload
8,192 B, server 4 x 8,192=32,768 XORs, threshold-3 zero
leakage -- dominates pair-shared puncture except state is
better and download lower; both lose server work vs baseline
by >300x. Prediction: threshold>1 exact-recovery is
achievable, adoption FAILS on server work/upload/1-bit leak.

## Pre-registration (BEFORE measurement)

Fixture identical to prior slices: N=10,000x1KiB, Q=20,000
uniform targets, seeds 20261215/777, baseline single-sided
re-measured same run/process. Full epoch: exact answers,
miss, completion via underlying hint client (list parities).
Dense-share transport verified exactly on first 200 answered
queries/seed (actual share generation + server parity over
set bits + reconstruction), with counted popcount server
XORs, upload/download/state accounting, and online ms/query
on that subsample vs baseline same 200 targets (Python
prototype timing, not a transport claim). Leakage: for every
answered query, recovered-list bit check for all 3 lists
(target bit != list bit), candidate count 8,192 analytic;
pair/triple/all-4 reconstructed-list counts by assignment;
single-server shares uniform by construction (assert share
popcount distribution only as sanity, no privacy claim from
measurement). PASS (experiment only) iff both seeds: exact
100% answered, miss <=0.1%, completion 1.0, dense subsample
exact 200/200, pair exact-guess bound <=1/8192 (<=1% bar),
download exactly 6. Adoption bar (separate, stricter):
download <8 AND server XORs <=200/query AND upload <=176
B/query AND pair zero-leakage AND state <=40 MiB; predicted
FAIL. 95% FAILED regardless; ZK-parity blocker unchanged;
flag off; standing down=8 design remains.

## Results (measured after b80f166): PASS experiment, FAIL adoption

Correction to pre-registered mechanism (prediction held,
mechanism did not): one list does not reveal a coordinate
bit -- upper-row entries randomize lower blocks. Exact
posterior, by likelihood counting over (Delta_b,Delta_c,
Delta_d) parameterizations: uniform over 8,192 candidates
for each single list (support rule in bench in_support:
element matching x above block s has block-s bit opposite
x), 4,096 for any two lists, 2,048 for all three (verified
by enumeration on sampled hints; support check on every
answered query 59,946/59,946 + 59,970/59,970). So pair leak
= exactly 1 bit of entropy, triple <=2, all-4 = 3 bits,
exact guess <=1/8192 at every collusion level; single
server zero information by uniform dense shares. This is
threshold>1 for exact recovery, NOT zero-leakage t=2 IT.

Bench 56 s, both seeds: exact 100% answered, miss
0.09%/0.05%, completion 1.0, dense transport exact 200/200
per seed, down 6/total 6.5, state 39.064 MiB, upload
12,288 B/query, server XORs counted mean 49,161/49,156
per query, dense online 87/93 ms/query Python subsample
vs baseline same-run down 8/total 8.5, state 23.521 MiB,
server 100 XORs, upload 88 B, online subsample
0.27/0.26 ms/query (subsample scopes differ slightly:
dense includes share generation+parity, baseline bucket
answers+finish; order-of-magnitude only, no transport
claim). Offline 0.03 ms/query both seeds.

Verdict: PASS pre-registered experiment (threshold>1 exact
recovery at down 6), FAIL adoption bar by ~490x server
work and ~140x upload vs baseline, plus 1-bit pair leak
and +66% state; classical additive unit-vector sharing
(down 4, threshold-3 zero leak, 32,768 server XORs)
dominates it on every axis except hint state. Sparse-share
route closed by coset-invariance argument above. NOT
adopted: standing single-sided backup-swap down=8 remains
the design; puncture stays threshold-1 (bb7bddb) or
pair-shared at unacceptable server cost. Next blockers
unchanged: Muse+GPT/Lucas decision on threshold-1
(HOF-20261215-11), ZK parity proof, joint-IT proof,
95% surface FAILED. Tests: hint suites 21 OK.
