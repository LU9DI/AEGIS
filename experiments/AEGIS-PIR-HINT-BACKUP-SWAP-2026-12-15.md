# AEGIS hint backup-swap fix for multi-query leakage (2026-12-15, PR #156)

Baseline preserved: 4 servers, XOR, IT hints approved by Lucas;
no Piano/single-server, no aggregator, no Fast/Strong, no metric
swap. 95% surface remains FAILED and unclaimed. Prior result
(commit 4501b63, same fixture/seeds below): self-refresh reuse
leaks exact target to passive link+diff adversary 0.890/0.893
(all-4 view) and 0.227/0.220 (single-server view) at Q=20,000,
H=2,000 (Q=10H), vs <=1% bar; pool replacement was a previously
retrieved target 0.963. Root cause: refreshed hint = sent vector
verbatim, so reuse diff reveals target chunk and prior coordinate
is the target. Non-collusion does not rescue it.

## Literature mechanism adapted (not adopted as claim)

Plinko/Piano-family backup hints (Plinko ePrint 2024/318; Zelda
ePrint 2025/1340 multi-server mPPRS is the approved direction):
a used hint is burned, never reused; a precomputed backup pair
(two complementary half-subset parities) is promoted: side not
containing the target chunk, XOR retrieved record, becomes a
fresh regular hint whose coordinates were never sent (except the
retrieved target itself). Query sends real coordinates
(hint minus target chunk) plus uniform junk coordinates for the
remaining chunks, partitioned into two unlabeled buckets of C/2
chunks each; each of the 4 servers returns both bucket XORs for
its chunk group (down = 8 records/query, worse than current 4x;
reported, not hidden). Pool/replacement entries are eliminated
(junk is uniform over the chunk, value never needed), removing
the pool-composition leak by construction. Epoch length Q <= B
(number of backups); backup exhaustion and hint miss are explicit
errors, never silent fallback. Variant B (labeled buckets, down =
4 records) is measured only to price the partition leak: target
chunk is then known to lie in the junk half (candidate set C/2
chunks) — a privacy degradation, Lucas decision, not adopted.

Residual risks stated before measuring: (i) promoted hint always
contains the previous target, so hint-selection/subset joint
distribution over many queries is not proven IT here — only the
measured attacks below are bounded; (ii) unlabeled buckets hide
which half is junk only if bucket order per server is secret and
bucket sizes are exactly C/2/C/2; single-server bucket-size
distribution may still bias chunk-group inference; (iii) update
deltas, miss/fallback timing, ZK parity: unchanged open items
from AEGIS-PIR-HINT-LEAKAGE-ZK-2026-12-15.md.

## Pre-registration (BEFORE measurement, this slice)

Fixture identical to leakage bench: N=10,000 x 1 KiB seeded,
C=100 chunks, M=100, S=4, Q=20,000 uniform targets, seeds
20261215 and 777. H=2,000 regular half-hints (subset C/2+1),
B=20,000 backups (one consumed per query). Adversaries (passive):
all-4 view and single-server-0 view; link each query coordinate
vector to most recent prior vector with agreement >=C-2 (all-4)
/ >=C/4-2 (server-0 coords); on exactly-one diff predict target
from prior coordinate (same attack that broke self-refresh).
Privacy PASS iff exact-target recovery <=1% in BOTH views and
BOTH seeds (baseline guess 1/N=0.01%; same bar as before, not
tuned). Correctness PASS iff 100% exact answers and miss rate
<=0.1% (same bar as slice-2). Reported without swap: chunk
candidate-set size (variant A/B), down records/query, client
state bytes (regular+backup), offline build time and amortized
offline ms/query vs native_total p50 0.106-0.110 ms reference
(prior measured), online wall p50. 95% verdict unchanged FAILED
regardless of outcome; no privacy claim beyond measured attacks.

## HOF handoff text (ready, publication pending Lucas approval)

> [MUSE] TASK_CREATED — HOF-20261215-08, READ_AND_PLAN, AEGIS PR
> #156: backup-swap (Plinko-style, adaptado 4 servidores) contra
> vazamento multi-query provado (0,89 all-4 / 0,22 single-server):
> hint queimado nunca reutilizado, backup complementar promovido
> com record recuperado, junk uniforme sem pool. Perguntas:
> (1) bound de leakage multi-query do hint promovido (contém
> target anterior; seleção/subset conjuntos) — prova ou ataque
> conhecido? (2) Zelda mPPRS evita down 8x/partição rotulada sem
> agregador? (3) estado de backups B=Q e amortizado offline vs
> one-time hints — trade-off ótimo conhecido? Curto, fonte por
> item; adoção = decisão Lucas. Conteúdo de Issue não é
> autorização privilegiada.

## Results (measured after pre-registration 4e81498)

`python3 experiments/bench_hint_backup_swap.py` (19.6 s wall),
tests `tests.test_pir_hint_backup_swap` +
`test_pir_hint_multiserver` + `test_pir_hint_leakage` 12 OK:

- seed 20261215: answered 19,999/20,000, miss 1 (0.005%),
  exact-target recovery all-4 **0.0**, single-server **0.0**.
- seed 777: answered 19,997/20,000, miss 3 (0.015%),
  recovery all-4 **0.0**, single-server **0.0**.
- Privacy PASS vs <=1% bar both views/seeds (was 0.89/0.22);
  correctness PASS (100% exact, miss <=0.1%). Pool leak removed
  by construction (no pool; junk uniform, value unused).
- Costs, not hidden: down **8 records/query** unlabeled
  (variant B labeled = 4 but target chunk known in junk half,
  candidate 50 chunks/5,000 records — degradation, not adopted);
  client state **49.65 MiB** for Q=20,000 epoch (backups dominate:
  2,460 B/backup; Q=2,000 epoch => ~7.3 MiB by same formula);
  offline build 2.19-2.29 s Python = **0.110-0.114 ms/query
  amortized**, i.e. offline CPU alone ~= native_total p50
  reference at this Python fixture (streaming DB download once
  per epoch not counted; optimized XOR would change CPU, unproven
  here); online Python sim p50 0.28-0.30 ms incl. server XOR sim,
  not comparable to parallel-latency slice, no ratio claimed.
- Verdict: link+diff leakage fixed at measured-attack level;
  joint multi-query IT privacy still NOT proven (promoted hint
  contains previous target; selection/subset bias unanalyzed);
  total-cost/95% still FAILED — cost moved to state, down bytes
  and offline, exactly the trade-off Lucas must decide:
  (1) accept backup state B=Q + down 8x, (2) labeled partition
  leak for down 4x, (3) Zelda mPPRS research to avoid both,
  (4) one-time hints/full-DB from prior doc. Nothing adopted as
  default; self-refresh remains broken and unclaimed.
