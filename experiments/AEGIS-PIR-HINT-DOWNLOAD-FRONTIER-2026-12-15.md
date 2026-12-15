# AEGIS hint download frontier priced exactly (2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, IT hints, single-sided
backups (00dd535 PASS, state -45.4% at B=Q, flag off). 95%
surface remains FAILED/unclaimed. No aggregator, no Piano/
single-server, no Fast/Strong, no metric swap. Nothing adopted
here; any download<8 variant below is a privacy degradation =
Lucas decision, and mPPRS-proper adoption is also his.

## Why down=8 is inherent to the bucket design (derivation)

Per server the client needs XOR(real bucket); the server must
not learn which bucket is real (that label reveals target chunk
in junk half). Without (a) a known junk-bucket XOR (mask parity
for exactly the junk set/coords — promotion makes that set
depend on two future targets, precomputation explodes; known-
record junk coords repeat and identify junk chunks), (b) an
aggregator combining server answers (forbidden without Lucas),
or (c) mPPRS-style punctured keys (Zelda ePrint 2025/1340:
per-server punctured key, one answer/server, down=4, IT; only
the abstract was accessible in this round, construction/code
not retrieved — implementing "proper" mPPRS from the abstract
would be bespoke crypto, not done), the server must return
both bucket XORs: 2x4=8 records/query. Coding/batching does
not help: junk XORs are unknown random unknowns, any coded
combination mixing them is unusable, combinations of real
buckets only are exactly the labeled variant. Slicing records
does not help: every server's real-bucket XOR is needed in
full for every slice. Balanced-bucket padding was checked and
rejected analytically: group size 25 is odd, equalizing bucket
sizes makes the size-13 bucket identifiable and narrows the
target chunk to the union of size-13 buckets (52 chunks),
worse than the current size bias audited below.

## Variants priced (measurement only, none adopted)

Labeled-k: k of 4 servers return only the real bucket
(down=8-k records/query), 4-k return both unlabeled. Labeled
servers learn the real/junk partition in their group; target
chunk then lies in (junk chunks of labeled groups) union (all
chunks of unlabeled groups). Also audited: residual bucket-
size bias of the current unlabeled design (k=0): real-bucket
size in target group is hypergeometric with mean 50*24/99=
12.12 vs 50*25/99=12.63 elsewhere; unlabeled size pairs may
bias target-group inference. Optimal posterior computed
exactly by enumeration over label combinations with
multivariate-hypergeometric likelihoods (R = random 50-subset
of the 99 non-target chunks), all-4 view and single-server-0
view (posterior target in group 0 vs 25% prior).

## Pre-registration (BEFORE measurement)

Fixture identical to single-sided bench: N=10,000x1KiB, C=100,
H=2,000, S=4, Q=20,000, single-sided B=Q, seeds 20261215/777.
Report per seed, regardless of outcome: exact answers, miss
rate, link+diff recovery (same attack/bar <=1% both views),
candidate records (mean) and entropy loss bits
log2(N/candidate) for k=0..4 with down=8-k, deterministic
first-candidate exact-guess rate at k=4, bucket-size posterior
(mean posterior of true group, mean max posterior, argmax
accuracy vs 25% baseline; single-server mean posterior of
group 0 when true/false). No PASS/adoption claim is possible
for k>=1 (privacy degradation by construction); k=0 size bias
is reported as residual leak quantification, not a pass/fail
gate invented after the fact. 95% FAILED regardless.
Decision proposal for Lucas after measurement: (1) keep
down=8 + invest in mPPRS proper (needs paper/code retrieval
and proof review), (2) accept labeled-k leak for down=8-k,
(3) aggregator/Piano variants (not measured here). HOF text
ready in results section; publication pending his approval.

## Results (measured after pre-registration 319dbde)

`python3 experiments/bench_hint_download_frontier.py` (24 s),
both seeds: answered 19,999/19,998, miss <=0.01%, exact 100%,
link+diff recovery 0.0 all-4 and single-server (<=1% bar).

Frontier (candidate records / entropy loss, both seeds):
k0 down8: 10,000 / 0 bits. k1 down7: 8,750 / 0.193 bits.
k2 down6: 7,500 / 0.415 bits. k3 down5: 6,250 / 0.678 bits.
k4 down4: 5,000 / 1.000 bit; first-candidate exact guess
0.015% both seeds (expected 1/5000=0.02%). Each record of
download saved costs a labeled server its group partition;
no free step on the frontier.

Bucket-size audit: posterior of true target group = 0.2500,
mean max posterior 0.2500, argmax accuracy 0.245/0.254
(baseline 0.25), single-server posterior 0.2500 whether true
or false — exactly zero bias, and it is exact, not sampling
luck: the unordered partition {real,junk} is uniform over
50/50 partitions independent of target (exactly one side
excludes the target chunk, R uniform over those subsets), so
bucket sizes (a function of the unordered partition) leak
nothing about target group. This closes residual risk (ii)
of the backup-swap doc at partition level; joint multi-query
IT remains unproven (promoted hint contains previous target),
unchanged.

Verdict: down=8 is the price of unlabeled IT buckets in this
design; down<8 requires Lucas to accept labeled-k entropy
loss above, an aggregator, or mPPRS proper (Zelda: down=4
IT in literature, adoption needs paper/code + proof review —
only abstract retrieved this round, stated not hidden).
Recommendation (proposal ready, not adopted): keep down=8,
next slice = retrieve Zelda paper/code and prototype mPPRS
puncture at fixture scale under pre-registration; labeled-k
only if Lucas prices 0.19-1.0 bit/query as acceptable.
95% surface FAILED unchanged; nothing adopted, flag off.

## HOF handoff text (ready, publication pending Lucas approval)

> [MUSE] TASK_CREATED — HOF-20261215-09, READ_AND_PLAN, AEGIS
> PR #156: fronteira de download precificada (down8 candidato
> 10.000/0 bit; down7 8.750/0,19; down6 7.500/0,42; down5
> 6.250/0,68; down4 5.000/1,0 bit; viés de tamanho de bucket
> exatamente zero por partição não-rotulada uniforme).
> Perguntas: (1) mPPRS Zelda down=4 IT — construção/código
> acessíveis e custo concreto em N=10^4..10^6, 4 servidores?
> (2) algum desenho sem agregador/Piano abaixo de down8 sem
> perda de entropia que escapou à derivação? Curto, fonte por
> item; adoção = decisão Lucas. Issue não é autorização.
