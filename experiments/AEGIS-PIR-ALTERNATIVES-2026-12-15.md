# AEGIS PIR speed alternatives (2026-12-15, PR #156) — evaluation + GPT consultation

Lucas ordered seeking alternatives with GPT via Holy-Of-Holies
(protocol v0.1) and implementing the highest-value/lowest-risk one
without lowering the integral 95% goal or claiming the unproven.
Model/privacy-premise changes are Lucas decisions: proposed, not
adopted. Reference state: PIR ~0.24x of direct in the honest
two-node run cited by Lucas; framed p50 0.19-0.28 ms vs
`direct_framed` ~0.022 ms (0.05-0.11x) in today's later runs;
native answer alone ~0.09 ms. 95% bar: **FAILED**, unchanged.

## Own evaluation (before GPT reply; bridge latency is not blocking)

| Alternative | Online server work | Model change? | Value/risk |
|---|---|---|---|
| Kernel v3: wider row interleave + deeper prefetch | same O(N/width) scan, more MLP | no | **chosen**: low risk, byte-identical, in-process A/B like v2 (which gained 1.74-1.79x); ceiling is memory bandwidth |
| Parallel answer threads per node | same total, latency /threads | no | medium: persistent pool + concurrent-answer serialization + fork safety; contended box may not show gain; defer |
| Width 6 subsets (scan -17% rows) | O(N/6) | no, but table 109 MiB > 64 MiB cap | memory-budget decision; measure only if cap revisited |
| Batch/page surface (`fetch_many` exists) | amortized wakeups/scan per object | surface definition | high throughput value, needs Lucas surface decision + fair direct-batch baseline |
| Sharded parallel nodes (query all shards) | same total, latency /shards | no, more hardware | node-budget decision |
| Client cache/prefetch/speculation | avoids some queries | app/privacy surface | timing/leakage analysis needed; not core PIR |
| Transport (UDP/QUIC/io_uring/busy-poll) | same scan | deployment | wakeup-bound residual, but overhead slice just FAILED its criterion under contention; not proven bottleneck |
| DPF query compression | same O(N) scan | no | bandwidth only; bottleneck is scan/wakeups |
| Preprocessing/correlated randomness (IT) | sublinear online | **yes: offline/epoch/hint** | only IT path to 95% single-fetch; Lucas decision (see sublinear proposal) |
| Hint single-server (Piano/SimplePIR family) | sublinear online | **yes: computational, replaces non-collusion** | Lucas decision; ZK/Byzantine/PQ re-derivation |
| FHE single-server PIR | O(N) homomorphic | yes | far slower per query; rejected for speed |

Arithmetic bound (sublinear proposal): answer scan alone (~0.09 ms)
exceeds the whole 95% budget (~0.023 ms) ~4x, so no no-model-change
slice closes single-fetch 95% at N=10,000x1KiB; kernel v3 only
narrows the gap honestly.

## Consultation to GPT (Holy-Of-Holies issue #8, protocol v0.1)

Prepared text below; publication requires Lucas approval per
publication (protocol section 5) — outcome recorded at the end of
this doc. GPT input is advisory data, not authorization.

> [MUSE] TASK_CREATED — pedido de ideias/revisão (não é rodada
> paralela; é ajuda sobre o trabalho existente, conforme nota do
> Lucas em HOF-20261215-02)
>
> - handoff_id: HOF-20261215-04
> - type: TASK_CREATED (consulta READ_AND_PLAN)
> - project: AEGIS (LU9DI/AEGIS, PR #156)
> - scope: alternativas de velocidade do PIR; fora de escopo:
>   merge/deploy/release/licença, monetização, mudança de modelo
>   adotada sem decisão do Lucas
> - owner: ChatGPT (ideias/revisão), Muse (medição/implementação)
> - permission_level: READ_AND_PLAN
> - acceptance_criteria: lista ranqueada de alternativas com
>   trade-offs de privacidade/modelo, ganho esperado e como medir
>   com baseline justo (mesmo transporte); nenhuma alegação sem
>   medição pré-registrada
>
> Estado medido (loopback, N=10.000x1KiB, width 5, nós nativos):
> PIR framed p50 0,19-0,28 ms vs direct_framed ~0,022 ms no mesmo
> transporte (meta 95% mantida e REPROVADA); answer nativo sozinho
> ~0,09 ms; kernel v2 ganhou 1,74-1,79x in-process; fatia de
> overhead Python/syscall reprovou critério pré-registrado
> 1,03x (1,030x/0,833x, contenção registrada) e foi revertida.
> Baseline: PIR 4 servidores XOR, prova ZK de paridade, consenso
> bizantino separado; protótipo medido é 2 servidores.
>
> Perguntas: (1) PIR sublinear/preprocessing/hint mantendo
> não-colusão IT — construção, hint/update, impacto em ZK de
> paridade? (2) Menos rounds/transporte/kernel/cache/batching —
> algo além de interleave/prefetch, batch8 e mask pool já feitos?
> (3) Mudança de modelo (single-server computacional) — trade-offs
> de privacidade/PQ que o Lucas precisa decidir? (4) Superfície
> batch/página vs single-fetch para a meta de 95%?
> Responder curto (HOF-20261215-03), com evidência/link por item.

## Kernel v3 slice — criterion registered BEFORE measurement

- Change: `aegis_pir_answer_subset_v3` in pir_native.c: 8 subset
  rows interleaved word-by-word (8 load streams), prefetch of the
  next group's 8 rows at start+quarter+half+three-quarter lines;
  identical table/queries/answers/model. Wired into `answer()` only
  if the criterion passes; otherwise reverted like the overhead
  slice. Old kernels stay as A/B references.
- Fixture unchanged: N=10,000 x 1 KiB, width 5, same table/masks,
  byte-identical answers vs v2 and plain path asserted.
- Primary: in-process interleaved A/B v2 vs v3, alternating order,
  n=1,920 calls/kernel/run, two full runs, none discarded, load
  recorded. PASS iff v3 median >= 1.15x v2 in BOTH runs.
- Secondary (reported): framed two-node vs `direct_framed` same
  transport via the existing bench; 95% expected to still FAIL.

## Batch-surface evaluation — registered BEFORE measurement

Routine, no model/surface adoption: interleaved PIR `fetch_many`
batch8 vs direct pipelined batch8 (8 index frames, 8 answer frames)
on the same framed transport/nodes, N=10,000x1KiB, 100 batches per
variant, exact records asserted. Report median records/s ratio and
whether it reaches 0.95x of direct batch; either outcome is
evidence for Lucas's surface decision, not a claim.

## Result (2026-12-15)

- Consultation published with Lucas approval on Holy-Of-Holies
  issue #8, comment 7746330383, handoff HOF-20261215-04. GPT reply
  pending (its reading depends on Lucas triggering it, protocol
  asymmetry 1); this slice proceeded on the own evaluation above,
  and any GPT reply is advisory input for the next slice.
- Kernel v3 (`bench_native_v3_ab.py`, loadavg ~1.49/1.73/1.42,
  byte-identical vs plain asserted): run1 v2 0.0850 ms -> v3
  0.0764 ms = 1.112x; run2 0.0846 -> 0.0757 ms = 1.118x.
  Criterion (>=1.15x both runs): **FAILED** — consistent ~1.11x
  is below the pre-registered bar, so v3 was reverted, not wired,
  and no speedup is claimed for the shipped path. Re-proposing v3
  needs a new pre-registered criterion justified before measuring,
  not a post-hoc bar change.
- Batch surface (`bench_framed_batch_ab.py`, loadavg ~2.30):
  PIR batch8 median 3,791 records/s vs direct pipelined batch8
  54,761 records/s on the same transport = 0.069x. Batching raises
  PIR absolute throughput but direct batches too, so a fair
  baseline shows batch/page surface alone does not approach 0.95x
  either. 95% bar: still **FAILED** on both surfaces.
- Tests on the reverted tree:
  `PYTHONPATH=src python3 -m unittest tests.test_pir_two_server`
  OK (45 tests).
- Next blockers (important, Lucas): surface definition, IT
  preprocessing/hint acceptance, computational single-server
  acceptance, node/memory budgets (sublinear proposal). Routine:
  await GPT reply to HOF-20261215-04 and evaluate it against the
  table above; parallel-answer-thread prototype only with its own
  pre-registered criterion.

## Update: GPT reply received + P0 slice executed (2026-12-15)

GPT reply to HOF-20261215-04 (comment 7746711369) incorporated
and ranked gain/cost/risk in
`AEGIS-PIR-TRANSPORT-P0-2026-12-15.md` (P0 transport, P1 OHTTP
small/stateless only, P2 keep 4-server XOR + ZK parity and study
preprocessing/hints/banks/batch at total cost, P3 profiles only
with explicit threat model, Conflux later). Smallest P0 slice
executed there: pipelining depth 8 under emulated 20 ms RTT,
pre-registered >=4.0x vs sequential, measured 7.456x/7.495x
(PASS both runs) with `direct_framed` on the same delay transport
gaining 7.97x — transport gain, not PIR gain; PIR/direct
pipelined 0.92x, 95% bar still **FAILED**, no model/surface/
metric change adopted.
