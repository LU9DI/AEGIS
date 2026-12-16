# AEGIS mPPRS puncture prototype (2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, IT hints backup-swap
single-sided remains the standing design (00dd535 PASS, down 8,
state 23.52 MiB, flag off). 95% surface FAILED/unclaimed, no
metric swap, no aggregator/Piano/Fast-Strong, nothing adopted
here. Lucas delegated the decision to Muse+GPT (bridge
HOF-20261215-11, comment 7748777257, awaiting GPT reply at
pre-registration time); this slice is the proposed experiment,
flag-off, adoption requires a further joint decision.

## Literature recovered (full paper, not only abstract)

Zelda, Ghoshal/Zhou/Peng/Shi, ePrint 2025/1340 (Dec 4 2025
version; code github.com/p-b-p-b/Zelda implements S=2 only).
Correction to our frontier doc: Zelda is NOT down=4. Basic
scheme (Fig.6): server 0 is preprocessing-only, online servers
1..S-1 each return rlen parities (list of subsets); Sec.8.1
cuts online to 1 parity/server only by pre-discovering extra
w parities stored per hint (state+offline cost). Refresh is
partially-broken hints (consumed hint replaced by backup
modified to contain idx, one parity invalidated) plus
background refresh; base correctness is constant-probability,
boosted by parallel repetitions. At our fixture
(N=10,000x1KiB, Q=20,000) faithful Zelda total cost
(preprocessing+refresh+repetitions) exceeds down=8; quoting
online download alone would be a metric swap. Singh/Wei/Zikas
ePrint 2024/780 (PMPRS) and CGK20/Shi et al. puncturable sets:
same puncture idea, computational (PRF) in CGK/Shi, IT in
SWZ/Zelda at the costs above.

## Adaptation designed for AEGIS (exact, no broken hints)

Generalized mPPRS with variable block lengths (Zelda Fig.12
idea, power-of-two padding): n=16,384 (6,384 dummy zero
records; padded server storage counted), S=4, block lengths
ell=(0,1,1,1), rlen=(1,2,2,2), tail T=11 bits, |Set|=8,
P(idx in Set)=8/16384=1/2048. Entry msk[i][x]: blocks of rows
>i are 0, block i is x, lower blocks+tail random. Puncture
sk_s (s=1..3 online; row 0 never contacted online): rows <s
singleton msk[i][y_i], row s full with entry y_s rerandomized
(random bits only), rows >s full. Server s returns parities
of Lists_s[y], y in [rlen_s] (set sizes 4,2,1 for s=1,2,3):
online download 2+2+2=6 records/query. Answer =
v0 XOR p1 XOR p2 XOR p3, v0=parity(Set(msk)) stored per hint
(rlen0=1), p_s=Lists_s[y_s] parity; algebra per Zelda
symmetric-difference identity. Also measured: S=5 variant
ell=(0,0,1,1,1), rlen=(1,1,2,2,2), 4 online servers,
download 7, same |Set|/state, for the 4-online-servers option.

Refresh without broken hints: H=14,200 hints (mean matches
lambda=H/2048=6.93, predicted miss e^-lambda=0.098%) plus
B=Q=20,000 unconditional backups; consumed hint replaced by
next backup as-is (never conditioned on target), so hint
table stays iid and errors are never silent: no match =
explicit HintMiss, pool empty = explicit EpochExhausted.
Hints generated client-side from the offline DB download of
the epoch (same assumption as current design; no server knows
any hint, unlike Zelda preprocessing server). Offline download
counted: 10,000 records/epoch amortized over Q. State per
hint/backup packed: 1,024 B parity + 7 entries x 14 bit = 13 B
= 1,037 B; predicted state (14,200+20,000)x1,037 B = 33.8 MiB
vs 23.52 MiB baseline (+44%, priced, not hidden). Predicted
server work 14 record-XORs/query (lists 2x4+2x2+2x1) vs 100
bucket coords baseline; upload 18 entries x 14 bit = 32 B vs
100 coords x 7 bit = 88 B baseline. Delta update touches
hints/backups whose Set contains the index (pos index,
expected (H+B)/2048 = 16.7), no O(B) scan.

Privacy price, stated before measuring: mPPRS is threshold-1
IT (perfect per-server privacy, Zelda Sec.4.4 proof adapted
to variable ell). Any two online servers colluding can
reconstruct the original entries and idx exactly (sk_s full
rows >s plus sk_t singletons <t), whereas current hints
measured link+diff recovery 0.0 even all-4. Repo baseline
model is non-colluding replicas, but this is a real
degradation vs the standing design and blocks adoption unless
Muse+GPT/Lucas accept threshold-1 explicitly. Joint
multi-query: table iid + unconditional promotion (Zelda
Lemma 5.2 structure), no promoted-contains-target caveat;
still not a proof for this adaptation.

## Pre-registration (BEFORE measurement)

Fixture identical to single-sided/frontier: N=10,000x1KiB,
Q=20,000 uniform targets, seeds 20261215/777, same records/
targets for baseline re-measured in the same run/process
(single-sided, B=Q) for timing/server-ops fairness. Configs:
S4 ell=(0,1,1,1) and S5 ell=(0,0,1,1,1), H=14,200, B=Q.
PASS (experiment only, not adoption) iff both seeds, S4:
exact answers 100% of answered, miss <=0.1%, completion 100%
(no exhaustion), online download exactly 6 records/query,
total download incl. offline DB amortized <=6.5 records/query
(<8 baseline online alone), packed state <=40 MiB, server
record-XORs <=20/query, upload <=40 B/query, single-server
view: every candidate idx consistent with sk_s (constructive
check on sampled queries) and simple-estimator exact guess
<=1%. Reported regardless: S5 same metrics (download 7),
offline build time + amortized ms/query, online client+server
ms/query both designs same run, state MiB, miss/completion,
collusion exact recovery for server pairs and all-online
(expected 1.0, priced), padded server storage. 95% FAILED
regardless; ZK-parity blocker unchanged; flag off.

## Iteration 1 results (measured after d3a3a0d): FAIL on miss

Bench 39 s, both seeds, exact 100% answered, completion 1.0.
S4: down 6, total 6.5, state 33.822 MiB, server XORs 14,
upload 32 B, offline 0.036-0.042 ms/q, online 0.102-0.118
ms/q vs baseline same run down 8/total 8.5, state 23.521 MiB,
server XORs 100, upload 88 B, offline 0.137-0.151 ms/q,
online 0.449-0.533 ms/q. Single-server: every sampled
candidate consistent 297/297+300/300, estimator guess
0.01%. BUT miss 0.39%/0.46% > 0.1% bar: FAIL. Cause:
unconditional promotion does not restore iid table conditional
on past targets (consumed hint contained past target; Zelda
Lemma 5.2 needs replacement conditioned on idx, which here
would need pool selection that starves late-epoch or a
preprocessing server that knows hints). Effective lambda
5.5 vs nominal 6.93 (depletion factor 0.79). S5: down 7,
total 7.5, state 33.855 MiB, miss 0.31%/0.38%, same FAIL.
Collusion solver in iteration 1 was buggy (ignored
rerandomized-entry comparison between sk_s full row t and
sk_t row t); corrected solver in iteration 2, pair with last
online server expected exact, priced as before.

## Iteration 2 pre-registration (BEFORE measurement)

Same fixture/seeds/configs, only H=19,500 (lambda_nom=9.52,
predicted lambda_eff=7.5 by measured 0.79 depletion, miss
~0.05%), predicted state (19,500+20,000)x1,037 B=39.1 MiB.
PASS iff both seeds S4: exact 100%, miss <=0.1%, completion
1.0, down 6, total <=6.5, state <=40 MiB, server XORs <=20,
upload <=40 B, single-server consistency 100% sampled and
guess <=1%. Reported regardless: S5, timings vs baseline
same run, corrected collusion exact recovery (pair 1+last,
all-online), effective download including native-PIR
fallback at 8 records per miss. Adoption still blocked on
threshold-1 acceptance (GPT HOF-11 / Lucas); 95% FAILED.

## Iteration 2 results (measured after 6ddc1ed): PASS experiment

Bench 38 s, tests hint suites 19 OK. S4 both seeds: exact
100%, answered 19,982/19,990, miss 0.09%/0.05% (<=0.1% bar),
completion 1.0, down 6, total 6.5, effective with native
fallback 6.507/6.504 records/query, state 39.064 MiB
(<=40; +66% vs baseline 23.521, priced), server XORs 14 vs
100, upload 32 B vs 88 B, offline 0.046/0.050 ms/q vs
baseline same run 0.153/0.134, online in-process
0.098/0.111 ms/q vs baseline 0.462/0.451 (Python prototype
timing, not a transport/latency claim vs native PIR).
Single-server: candidate consistency 300/300 both seeds,
estimator guess <=0.015%. Collusion pair (1+last) exact
recovery 100/100 sampled both seeds, as predicted:
threshold-1 is the price. S5 (4 online): down 7, total 7.5,
state 39.102 MiB, miss 0.025%/0.05%, upload 51 B, online
0.111/0.129 ms/q, collusion exact 100/100.
Verdict: puncture cuts total download 8.5 -> 6.5
records/query (-24%) and server work 100 -> 14 XORs at
+66% client state, padded server DB 16 MiB, 3 online
servers (S4) and threshold-1 collusion. NOT adopted:
standing design remains single-sided backup-swap down 8
until Muse+GPT (HOF-20261215-11) / Lucas explicitly accept
threshold-1 + state cost; next blockers unchanged: that
decision, ZK parity proof, joint-IT proof for adaptation,
95% surface FAILED.
