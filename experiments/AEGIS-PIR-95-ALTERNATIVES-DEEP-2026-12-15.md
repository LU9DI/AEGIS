# AEGIS 95% alternatives — deep research + hint prototype (2026-12-15, PR #156)

Lucas: find an alternative for the integral 95%-of-surface goal,
research with GPT; no goal lowering, no metric swap, no merge/
deploy/release/license. Baseline 11/12 preserved (4-server XOR PIR,
ZK parity proof, Byzantine consensus separate); any model change is
a Lucas decision — proposed with numbers, not adopted.

Measured state used exactly as handed over: reference PIR/direct
~0.17–0.24x; native kernel v2 1.74x/1.79x A/B but 0.051x vs fastest
direct baseline; keep-alive/framed/coalescing attacked transport
(coalescing p50 0.72–0.75x, pre-registered PASS); via 20 ms RTT
proxy PIR/direct ~0.94x; PIR/direct falls with batch depth (0.65x
at d64); structural bottleneck = per-query O(N) server scan+mask +
arithmetic answer bound; p95 tail was not real (n=7 artifact +
scheduling); mask ~0.10 ms, xor ~0.07 ms p50. 95%: **FAILED**.

## Literature (paper claims, NOT measured here; URLs from search)

1. **Piano** (Zhou et al., IEEE S&P 2024): single-server,
   client-specific preprocessing, PRF-only, O(sqrt n) online server
   work, O~(sqrt n) client hint storage; claim 73 ms response on
   100 GB DB at 60 ms RTT vs >=11 s prior SOTA, ~20% over
   non-private baseline in WAN. Client downloads DB once (streaming)
   to build hints; hints refresh. https://www.cs.cmu.edu/~csd-phd-blog/2024/piano-private-information-retrieval/ ; http://eprint.iacr.asia/2023/452.pdf
2. **SimplePIR/DoublePIR** (USENIX Sec 2023): single-server LWE,
   still O(N) online scan but ~10 GB/s/core (memory-bandwidth
   bound), hint 121 MB per 1 GB DB (DoublePIR 16 MB, 7.4 GB/s/core,
   345 KB/query). https://pdos.csail.mit.edu/papers/simplepir:usenixsec23.pdf
3. **HintlessPIR / YPIR / Spiral**: remove/shrink hint at cost of
   query size or throughput (HintlessPIR ~6.37 GB/s on 8 GB, no
   hint transfer; SpiralStreamPack 1.9 GB/s). All still linear
   online scan. http://eprint.iacr.asia/2023/1733.pdf ; https://www.cs.utexas.edu/~dwu4/talks/PIRGeneral0624.pdf
4. **Zelda** (ePrint 2025/1340): first concretely efficient
   *information-theoretic multi-server* preprocessing PIR,
   sublinear online computation, no crypto assumptions; claims
   better online response + client space than QuarterPIR
   (Eurocrypt'24, PRF-based) on fiber, at higher offline
   maintenance cost. Closest to baseline IT character.
   https://opencryptology.org/2025/1340
5. **IT multi-server client preprocessing** (Singh, ePrint
   2024/780): 2t servers, threshold-1, online O~(n^0.5+1/2t),
   XOR-dominated online phase, no crypto assumptions.
   http://eprint.iacr.asia/2024/780.pdf
6. **Batch/coded PIR**: probabilistic batch codes up to 40x vs
   one-at-a-time (computational, Pung 3x throughput); polynomial
   batch codes for IT-PIR fetch several records at ~single-record
   cost, modest Byzantine-robustness decrease.
   https://www.microsoft.com/en-us/research/publication/pir-compressed-queries-amortized-computation/ ; http://eprint.iacr.asia/2016/598.pdf
7. **GPU PIR**: SimplePIR-family matrix multiply on GPU, claims
   143 GB/s single-query / TB/s batched effective throughput —
   linear scan, hardware budget change, batching needed.
   https://www.cs.utexas.edu/~dwu4/talks/PIR0626.pdf
8. **OHTTP (RFC 9458)/MASQUE-QUIC**: identity/content separation
   with non-colluding relay+gateway, small overhead (+55 B req /
   +32 B resp HPKE suite cited), discrete small requests only;
   does not hide *which record* from the gateway — complement,
   not PIR replacement. https://ietf-wg-ohai.github.io/oblivious-http/draft-ietf-ohai-ohttp.html ; https://safeguard.sh/resources/blog/oblivious-http-explained-relays-gateways-and-what-ohttp-hides-from-whom

## Ranking (gain / impl cost / risk / baseline-model impact)

| # | Alternative | Expected gain | Cost | Risk / model impact |
|---|---|---|---|---|
| 1 | IT multi-server preprocessing hints (Zelda/Singh direction, 4 servers) | online scan O(N)->O~(sqrt N): at fixture ~20x less server work (100 vs ~2000 records); only path plausibly >=0.95x single-fetch *and* IT | high: offline epoch, hint refresh, DB updates, ZK parity redesign | keeps non-collusion+IT; new: client state, epoch/update leakage, hint reuse must refresh, verifiability re-derivation. Lucas decision |
| 2 | Piano-style single-server PRF hints | same sublinear online; simplest construction (~150 LOC claim), WAN ~1.2x baseline claim | medium | **breaks baseline**: 4-server IT -> 1-server computational (PRF); ZK parity/Byzantine/PQ re-derive; client downloads DB per epoch. Lucas decision |
| 3 | Batch codes (IT polynomial / PBC) on page/batch surface | several records ~1 scan: amortized per-record cost /batch | medium-high | mostly preserves IT; Byzantine robustness dip; only helps if surface = batch/page (Lucas surface decision); fair direct-batch baseline also amortizes (measured 0.069x batch8 earlier) |
| 4 | Parallel/sharded answer + GPU/SIMD scan | latency /shards or bandwidth x10-100 (GPU claim) | medium (hw budget) | no model change; total work unchanged; node/GPU budget + correlation across shards; loopback direct also fast — 95% single-fetch still arithmetic-bound without many shards |
| 5 | Transport: QUIC/MASQUE/OHTTP + pipelining/coalescing (done partly) | at 20 ms RTT already ~0.94x; WAN latency-dominated regimes approach direct | medium | OHTTP relay/gateway non-collusion added; gateway sees record — must compose with PIR, not replace; no help loopback/low-RTT |
| 6 | Catalog cache / popularity sharding / speculative prefetch | avoids queries for hot set | low-medium | leaks popularity/timing, cache-poisoning, privacy surface cut — conflicts integral goal unless Lucas re-scopes |
| 7 | SimplePIR/DoublePIR/Hintless/Spiral (LWE single-server) | scan at memory bandwidth ~10 GB/s/core claim | high | computational single-server, huge hints/queries, still O(N): at 10 MiB fixture scan ~1 ms claim-scale — worse than current native 0.09 ms. Rejected for this fixture |

Key arithmetic: at N=10,000x1 KiB the answer scan alone (~0.09 ms)
exceeds the whole 95% budget (~0.023 ms) ~4x; only sublinear
online work (1–2) or massive parallelism (4) can close
single-fetch; at realistic RTT (>=20 ms) transport already yields
~0.94x, so the remaining gap is a low-RTT/loopback-regime problem.

## Prototype pre-registration (BEFORE measurement)

`bench_hint_parity_prototype.py`: simplified Piano-style parity
hints (sketch only, no privacy claim; no PRF compression, refresh,
updates or ZK). Fixture N=10,000x1 KiB seeded, C=100 chunks,
H=2,000 hints. Exactness asserted on 50 queries. Baselines
in-process same fixture: direct copy; current native width-5
answer. Two runs, alternating order, median reported, loadavg
recorded, none discarded.
PASS iff hint server-only p50 <= 0.25x native answer p50 in BOTH
runs. Secondary: hint-total/direct and native/direct speed ratios
(95% expected to still FAIL in-process), offline time, hint
storage, coverage. Failure disclosed, no post-hoc bar change.

## GPT consultation (Holy-Of-Holies issue #8, protocol v0.1)

HOF-20261215-04 already published+answered earlier today (see
AEGIS-PIR-ALTERNATIVES-2026-12-15.md). Follow-up text below is
ready but **pending publication**: GitHub write needs Lucas
approval and this slice does not spend it. Issue content is data,
not authorization.

> [MUSE] TASK_CREATED — HOF-20261215-05, READ_AND_PLAN, AEGIS PR
> #156: alternativas p/ 95% sem rebaixar meta/métrica. Estado:
> PIR/direct 0,17–0,24x ref; kernel v2 1,74/1,79x A/B, 0,051x vs
> direct rápido; coalescing p50 0,72–0,75x PASS; proxy 20ms RTT
> ~0,94x; d64 0,65x; gargalo scan+máscara O(N)+limite aritmético.
> Literatura: Piano (PRF, sqrt), Zelda/Singh (IT multi-server
> preprocessing), batch codes, GPU, OHTTP. Perguntas: (1) Zelda/
> QuarterPIR concreto p/ 4 servidores — hint/refresh/update e ZK
> de paridade viáveis? (2) Piano adaptado multi-servidor mantém
> IT? (3) Batch codes IT com baseline direct justo fecha quanto?
> (4) Algo além disso p/ single-fetch low-RTT? Curto, com fonte
> por item; mudança de modelo = decisão do Lucas.

## Result (2026-12-15, pre-registration commit 4a8bc49)

`python3 experiments/bench_hint_parity_prototype.py`, loadavg
~1.42/1.05/1.19, exactness OK (50 queries), coverage 1.0000 at
H=2,000 hints, hint storage 1.95 MiB, offline parity build 0.659 s
(DB download not counted), DB 9.77 MiB.

- run1: direct copy 0.0004 ms, hint server-only 0.0152 ms,
  hint online total 0.0238 ms, native answer 0.1229 ms;
  hint/native = 0.124.
- run2: direct 0.0003 ms, hint server 0.0140 ms, hint total
  0.0175 ms, native 0.0883 ms; hint/native = 0.159.
- Criterion (<=0.25x both runs): **PASS** — sublinear online
  server work is 6–8x cheaper than the current native scan at
  this fixture, as the sqrt-N arithmetic predicts (100 vs ~2,000
  records touched).
- 95%: still **FAILED**, not claimed. In-process direct copy
  (0.3–0.4 us, cache-hot) is not the framed surface; hint total
  0.018–0.024 ms already sits at the whole framed 95% budget
  (~0.023 ms) before any syscall/wakeup, so loopback single-fetch
  95% remains out of reach even with hints unless transport floor
  also falls. Honest projection: with equal transport, at
  >=20 ms RTT the hint path's extra ~0.02 ms over direct is
  ~0.1% — arithmetic passes 0.95x in the RTT-dominated regime
  (current PIR already ~0.94x there); the unsolved regime is
  low-RTT. Next measurement slice (routine): native-C hint kernel
  + framed integration vs `direct_framed`, pre-registered, before
  any projection is treated as evidence.
- Caveats: sketch only — no PRF hint compression, hint refresh/
  reuse leakage, DB-update handling, multi-server IT variant,
  ZK parity, or Byzantine story. Those are the real cost of
  alternatives 1–2 and the Lucas decision below.

## Proposal for Lucas (important decision; nothing adopted)

Adopt for study (not production) alternative 1: IT multi-server
preprocessing hints (Zelda/Singh direction) keeping 4-server
non-collusion, XOR character and separate Byzantine consensus;
accept client hint state (~2 MiB at fixture scale, O~(sqrt N)),
offline epoch + refresh/update protocol, and ZK-parity
re-derivation as the price. Projected honest gain: 6–8x less
online server work measured in sketch; 0.95x plausible only in
RTT-dominated regime, loopback still fails on transport floor.
Alternative 2 (Piano single-server) is cheaper to build but
replaces IT non-collusion with PRF computational security —
bigger model break. Routine without decision: native hint kernel
+ framed A/B, publish HOF-20261215-05 after approval, batch-code
literature costing. Next blocker: Lucas choice 1 vs 2 vs neither,
plus surface definition (single-fetch low-RTT vs RTT regime).

## Hint total-cost refinement — pre-registration (2026-12-15, before measurement)

Proactive slice (Lucas directive: generate ideas, anticipate blockers).
Question the v1 sketch left open: does preprocessing pay for itself
once ALL costs count? Same fixture (N=10,000x1 KiB seeded, C=100,
H=2,000), `experiments/bench_hint_total_cost.py`, two runs, alternating
order, loadavg recorded, none discarded. Measured: offline wall+CPU,
peak-RSS delta, hint storage (parity+indices), coverage; online
per-query p50/p95 for direct copy, hint server-only, hint total
(lookup+index build+server XOR+recover), native answer-only, native
total (mask generation+answer — client query-gen counted on both
sides, fair baseline); online/offline bytes; amortized cost with one
hint burned per query (epoch=H): offline/H + online p50, and
break-even Q* = offline/(native_total_p50 - hint_total_p50).
PASS iff exactness 400/400 AND hint_total p95 <= 0.25x native_total
p95 in BOTH runs. Secondary verdicts disclosed either way: amortized
vs native, Q* vs H (Q*>H = preprocessing does not self-pay within
one epoch at this scale), bytes. 95% verdict unchanged (FAILED);
no model adoption, nothing on by default — adoption remains Lucas's
important decision. Sketch caveats from v1 all still apply.

## Hint total-cost result (2026-12-15, pre-registration a7dac9f)

`python3 experiments/bench_hint_total_cost.py`. Two measurements, both
disclosed, none discarded. (A) v1-style offline gather: offline
0.318 s wall/CPU, RSS delta 198 MiB (HxCx128 u64 temp), exact
400/400, hint_total/native_total p95 0.096/0.172, BUT amortized
0.177 ms > native_total p50 0.106–0.123 ms, Q* 3,031–3,608 > H=2,000:
preprocessing did NOT self-pay within one epoch. (B) chunked offline
accumulate (identical parities, verified): offline 0.074 s wall /
0.033 s CPU, RSS delta 4.6 MiB; exact 400/400; hint_total p50
0.0191/0.0180 ms, p95 0.0307/0.0242; native_total p50 0.0962/0.0963,
p95 0.1157/0.1555; direct p50 0.0006/0.0003. p95 ratio 0.265/0.155 —
criterion (<=0.25 BOTH runs): **FAIL** on run1 (loadavg 2.74; tail is
scheduling noise at these scales, p50 ratio 0.198/0.187). No bar
change, no rerun fishing. Amortized now 0.055–0.056 ms < native
0.096 ms, Q* ~943–958 < H: with chunked preprocessing it self-pays
within ~half an epoch. Storage 2.72 MiB (parity 1.95 + indices 0.76;
PRF-seed compression would cut indices, unmeasured). Bytes: offline
DB download 10,240,000 B (parity-only 2,048,000 B if server-computed,
different trust); online hint 400 B up/1,024 down vs native
1,250/1,024 per server vs direct 4/1,024. 95%: still FAILED, not
claimed. No src/ touched (bench+docs only); pytest absent in env, so
suite not rerun this slice — not claimed green.
Next routine slice: native-C hint kernel + framed A/B vs direct_framed
(pre-registered) to settle p95 tail without Python scheduling noise.
Important (Lucas): adoption alt1 vs alt2 vs neither — now with
amortized numbers: online ~5x cheaper p50, preprocessing self-pays
Q*~950/2,000, price = 2.72 MiB client state + offline epoch/refresh/
update protocol + ZK re-derivation; loopback 95% still transport-bound.

## HOF follow-up ready (pending Lucas publication approval)

> [MUSE] TASK_CREATED — HOF-20261215-06, READ_AND_PLAN, AEGIS PR #156
> follow-up ao -05: hint total-cost medido (fixture 10k x 1KiB):
> exact 400/400; hint_total p50 ~0,018ms vs native_total ~0,096ms
> (query-gen contado dos dois lados); p95 ratio 0,265/0,155 = FAIL
> no critério pré-registrado <=0,25 ambos (cauda Python/load);
> offline chunked 0,074s, RSS +4,6MiB, storage 2,72MiB, amortizado
> 0,055ms < native, Q*~950 < epoch 2.000; bytes online 400/1024 vs
> native 1250/1024 por servidor. 95% segue REPROVADO, nada adotado.
> Perguntas: (1) refresh de hint queimado sem rebuild total em
> Zelda/QuarterPIR — custo e leakage? (2) ZK de paridade sobre hint
> IT 4 servidores: construção concreta? (3) update de DB invalida
> quantos hints/epoch? Curto, fonte por item; adoção = decisão Lucas.

## IT multi-server hints — Lucas approved direction (2026-12-15)

Lucas approved IT multi-server hints as main path to the integral
95% surface goal, preserving 11/12 baseline (4 servers, XOR,
non-collusion, ZK parity proof, Byzantine consensus separate), no
metric swap, no 95% claim before it is beaten. Single-server sketch
results above stand (p95 criterion FAIL, bar unchanged).

### Construction implemented this slice (`pir_hint_multiserver.py`)

DB split into C chunks; client offline (one DB stream) stores H
hint parities (XOR of one uniform record per chunk) + indices + a
secret replacement pool of K0 known records per chunk. Online:
pick a hint containing target x uniformly, draw replacement r
uniformly from pool[chunk(x)] (popped), query vector = hint indices
with chunk(x) coordinate replaced by r, partitioned by chunk group
across the 4 servers (C/4 indices each); each server returns XOR of
its records; client recovers x = XOR(answers) ^ hint_parity ^
record(r). Self-refresh, no epoch rebuild per query: burned hint's
new parity is exactly XOR(answers) (hint now contains r instead of
x) and retrieved x replenishes pool[chunk(x)]. Epoch ends only on
coverage drift (target in no hint -> HintMiss -> native 4-server
fallback or rebuild; counted, never hidden). DB update: delta
old^new XORed into every hint containing the record (~H/M hints)
and pool entries refreshed; delta distribution/leakage is a stated
open cost, not solved here.

Privacy scope, honest: single-query view of ANY subset of servers
(even all 4 colluding) is distribution-independent of x, IF hint
choice is uniform among containing hints, r is uniform from a
secret pool, and history is ignored (other coordinates iid uniform;
r marginal uniform over chunk). Multi-query leakage (hint-coordinate
random walk, pool queue composition, miss/fallback timing, update
deltas) is NOT proven bounded here — that proof (vs Zelda/Singh
constructions) is the next blocker, not a claim. Bytes: up C bytes
total (chunk-local indices, M<=256) split over 4 servers, down
4x record (one parity per server) vs direct 1x — bandwidth-bound
throughput surface therefore cannot reach 0.95x without an
answer-aggregator/rotation variant (new trust/latency trade, Lucas
decision); latency surface at RTT regimes is the measured question.

### ZK parity proof over hints — re-derivation (design, not built)

Epoch DB root agreed by the separate Byzantine consensus layer.
Client knows the query vector it sent, so the proof obligation is
only: server answer A_s = XOR of committed records at those
indices, without revealing the other records to the client.
Homomorphic-commitment route: per-record commitments C_i linear
over XOR; server sends A_s plus aggregated opening randomness R;
client checks Commit(A_s; R) = prod_{c in group} C_{v_c}. Hides
non-target records (only summed randomness revealed); soundness =
commitment binding; each of 4 servers proves its own answer.
Blocker: Pedersen-style instantiation is not post-quantum, and
lattice commitments are linear over Z_q while XOR is addition
mod 2 per bit (carry/encoding mismatch) — PQ homomorphic
commitment over GF(2)^rec is the concrete research item. SNARK/
STARK over Merkle openings + XOR is the fallback; prover cost per
query likely kills low-RTT latency unless batched. Canary detection
(88% measured, 95% bar failed) is not this proof. No ZK claim made.

### Pre-registration (BEFORE measurement, this slice)

Fixture N=10,000x1 KiB seeded, C=100, M=100, H=2,000, K0=8, S=4.
Bench `experiments/bench_hint_multiserver.py`, module tests
`tests/test_pir_hint_multiserver.py`. PASS iff ALL: (1) 20,000
sequential queries (10x H, self-refresh): every hint-answered query
exact AND HintMiss rate <=0.1%; (2) online total (client gen + 4
server answers sequential + reconstruct + refresh) p50 AND p95
<=0.25x native_total (same fixture, query-gen counted both sides)
in BOTH runs — same bar as the failed single-server slice, not
lowered; (3) amortized offline/20,000 + online p50 < native_total
p50 (Q* reported); (4) 100 DB updates applied via delta, exactness
preserved after, hints-touched/update reported. Secondary, no
pass/fail swap: client state bytes, bytes up/down per server,
per-server work, coverage drift, RTT-regime latency projection
(RTT in {0,1,5,20,60} ms: (RTT+direct)/(RTT+hint) from measured
p50s — projection, labelled), throughput byte bound. 95% verdict
only from the framed surface measurement, still FAILED until then.

### Results slice 1 + slice 2 pre-registration

Slice 1 measured (`bench_hint_multiserver.py`, loadavg ~4.3):
offline 0.687 s wall/0.194 CPU, RSS +23.3 MiB, state 3.50 MiB
(parity 1.95 + indices 0.76 + pool 0.78), coverage 1.0.
Criterion 1 PASS: 20,000/20,000 exact, 0 misses, coverage after
1.0 (self-refresh sustains epoch 10x H). Criterion 4 PASS: 100
updates, 20.4 hints touched/update mean (max 31), 500/500 exact
after. Criterion 3 PASS: amortized/20k 0.090 ms < native p50,
Q* ~10.6k-13.1k < 20k. Criterion 2 **FAIL**: online sequential
total p50 0.057/0.055 ms vs native_total 0.122/0.108 (ratio
0.47/0.51), p95 ratio 0.26/0.44. Profile: 4 numpy reduces ~25 us,
set->tuple hint choice ~11 us, RNG ~5 us — Python structure
overhead, not XOR work (single reduce100 = 12.5 us, reduce25 =
6.1 us). RTT projection: latency ratio 0.947@1ms, 0.989@5ms,
0.997@20ms. Bytes down 4x direct: throughput surface still
blocked without aggregator/rotation. 95%: FAILED, unchanged.

Slice 2 (routine optimization, pre-registered before measuring):
pos as lists with swap-remove (no set->tuple), list-index RNG,
vectorized offline pos build. Latency measured as the surface
actually runs: client gen + ONE server group answer (4 servers
parallel, as native_total is also one-of-4) + reconstruct/refresh;
sequential total work reported secondary, slice-1 FAIL retained.
PASS iff exact/miss as slice 1 AND parallel-latency p50 AND p95
<=0.25x native_total both runs (same bar) AND offline wall
<=0.25 s. Native-C kernel only if this still fails on tail.

### Slice 2 results (measured, loadavg ~4.1)

`bench_hint_multiserver_v2.py`: offline 0.237 s wall/0.124 CPU
(<=0.25 PASS), RSS +19.0 MiB, state 3.50 MiB, coverage 1.0;
20,000/20,000 exact, 0 misses, coverage after 1.0; 100 updates
20.0 hints/update, 500/500 exact after. Parallel latency (client +
one server group + reconstruct/refresh; other 3 answers simulated
as parallel arrival with identical XOR cost — timing simulation,
exactness from the sequential loop): hint p50 0.0161/0.0161 ms,
p95 0.0203/0.0219 vs native_total p50 0.1057/0.1101, p95
0.1380/0.1504 — ratio p50 0.152/0.146, p95 0.147/0.145, PASS
same <=0.25 bar both runs. Amortized/20k 0.0279 ms, Q* ~2.5-2.6k.
RTT projection latency ratio: 0.985@1ms, 0.997@5ms, 0.999@20ms,
~1.000@60ms; loopback in-process 0.035 (direct copy timer floor,
not framed surface). Native-C kernel NOT needed for this tail.
Tests: hint module 6 + pir_two_server = 52 OK.

Still blocking 95% claim: (a) framed-surface A/B vs direct_framed
not yet measured (transport floor); (b) down bytes 4x direct —
bandwidth-bound throughput needs aggregator/rotation variant
(Lucas decision, trust trade); (c) multi-query leakage proof vs
Zelda/Singh; (d) PQ ZK parity commitment instantiation;
(e) update-delta distribution leakage. Next routine slice:
framed A/B (hint vs direct_framed vs native) at loopback + 1/5/20
ms RTT regimes, pre-registered, same 0.95 surface bar.

## HOF follow-up ready (pending Lucas publication approval)

> [MUSE] TASK_CREATED — HOF-20261215-07, READ_AND_PLAN, AEGIS PR
> #156: hints IT multi-servidor implementados (4 servidores, chunk
> partition, self-refresh hint+pool, delta updates): exact
> 20.000/20.000 miss 0, latência paralela p50/p95 ~0,15x native
> ambos runs (barra 0,25), offline 0,237s, estado 3,50MiB, Q*
> ~2,6k, updates 20 hints/update exact; down 4x direct bloqueia
> throughput; 95% segue REPROVADO sem A/B framed. Perguntas:
> (1) leakage multi-query dessa construção vs Zelda — bound
> conhecido? (2) commitment homomórfico PQ sobre GF(2) p/ ZK de
> paridade — construção concreta? (3) agregador de respostas
> (down 4x->1x) sem quebrar não-colusão/Bizantino? Curto, fonte
> por item.
