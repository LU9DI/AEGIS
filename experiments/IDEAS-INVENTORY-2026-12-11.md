# AEGIS ideas inventory & feasibility — 2026-12-11

Mined from GitHub issues/PRs/branches and `docs/ROADMAP.md` at main `07fd4b2`.
Research record only; nothing here changes production behavior.

## Open issues (17)

- #35 production-grade network (umbrella, release gates), #33/#11 reproducible
  performance/anonymity baseline, #16 hybrid transport (Multipath QUIC/OHTTP/
  E2EE/erasure), #15 privacy architecture alternatives (MPC/PIR/TEE/blind
  tokens/DHT), #14 low-latency architecture (prefetch/oblivious routing),
  #13 lattice-based PIR backends + verifiability gap.
- Security hardening of PIR RPC/durable state: #30 replay persistence across
  restarts, #26 wall-clock jumps, #23 rate-limit vs replay-cache capacity,
  #21 replay-cache eviction of still-valid nonces, #18 admission order vs
  malformed-query cache exhaustion, #12 concurrent verifier overwriting
  anti-rollback state, #10 hostile path ancestors/same-UID races,
  #7 durable directory authority, #9/#2 verifiable PIR answers (P0 blocker).

## Open PRs (3)

- #37 docs repositioning (conflicts with main), #36 draft gap audit,
  #34 reproducible baseline (scripts/ + workflow + tests).

## Roadmap "Next work" feasibility

| Item | Status / feasibility |
|---|---|
| 1 route-scoring stress | Done (PR #40). Follow-up RTT-validation policy (reject vs clamp) awaits user decision — not implemented. |
| 2 authenticated-confidential PIR transport | Needs protocol review/design; not a bounded coding step. |
| 3 secret-sharing faults | Done (PR #41). Authenticated framing gated on protocol review. |
| 4 Rust QUIC crate | No cargo toolchain in this environment. |
| 5 anonymous credentials / ZK | Design-only until statements/issuers/revocation defined. |
| 6 FHE vs PIR/plain-fetch benchmark | **Implemented this round** as the PIR/plain/full-download baselines (no FHE backend exists to measure): `experiments/pir_cost_benchmark.py`, report `experiments/PIR-COST-BENCHMARK-REPORT-v0.27.md`. |
| 7 WASM/WebTransport frontend | Gated on transport + browser threat model. |
| 8 independent review | External; cannot be self-certified. |

## Next candidates after item 6

- Bounded, testable hardening from issues #18/#21/#23/#26/#30 (PIR RPC replay
  cache) — each needs its issue read in full and a failing test first; they
  touch `src/`, so they deserve their own PRs, not a research harness.
- PR #34 baseline: review/merge decision (adds `scripts/` + workflow).
- RTT-validation policy decision (item 1 follow-up) — user decision pending.

## Brief6 distinguisher 2-de-4 (2026-12-13, n=64, 2000 amostras/classe/par)

`experiments/pir_collusion_distinguisher_probe.py`: mesmo vs índices
distintos, vantagem com IC95 Newcombe, vazamento iff IC exclui 0.
Intra-par AB/CD: vantagem 1,0, IC [0,997289; 1,0] — VAZAMENTO.
Cruzados AC/AD/BC/BD: vantagem 0,0, IC [-0,001917; 0,001917] — sem
vazamento detectado. Controle positivo (reuso de máscara, BD, mesmo
nº amostras): vantagem 1,0, detectado. Sem claim de privacidade/ZK:
conluio 2/4 só é seguro se não for um par PIR inteiro.

## Componente experimental PIR integrado (2026-12-13, sobre main #151)

seção experimental em `src/anonlab/pir_rpc.py` + testes em `tests/test_pir_rpc.py` (arquivos existentes, inventário CI 42 módulos/26 testes intacto):
mecanismos aprovados integrados num caminho real sobre o RPC autenticado
de 2 servidores — máscara fresca uniforme sem parâmetro de RNG exposto
(#147/#148), tag HMAC época+índice de 16 B com chave de autoridade fora
das réplicas e distinta das chaves de transporte (#150), abort
fail-closed sem retornar registro e snapshot pinado obrigatório (#149).
Números do teste de integração (n=8, resposta 4→20 B): honesto 8/8;
abort 3/3 flips de bit amostrados, 8/8 guess-transform, 8/8 stale,
2/2 época/chave erradas; 3/3 configurações inválidas rejeitadas antes
de qualquer query (0 requests aceitos). Módulo experimental, sem claim
de maturidade/privacidade/ZK: conluio intra-par segue recuperando o
índice (#151, vantagem 1,0); cruzado 0,0 naquele probe amostrado não é
prova. Comando: `PYTHONPATH=src python3 -m unittest tests.test_pir_rpc.ExperimentalPirIntegrationTests`.

## Componente PIR redundante 4 servidores — limiar pré-fixado (2026-12-13, antes de implementar/rodar)

Próximo componente integrado: dois pares PIR experimentais independentes
(máscara fresca, tag época+índice, abort fail-closed, snapshot pinado)
em paralelo; retorna o registro se ≥1 par validar a tag, aborta sem
registro se nenhum validar. Pergunta: disponibilidade sob 1 réplica
bizantina, que hoje é 0 (abort 100% no componente de 2 servidores),
sem afrouxar integridade. Custo esperado: tráfego 2×. Limite declarado
antes: superfície de conluio dobra (2 pares; conluio intra-par de
qualquer par segue recuperando o índice, #151) — sem claim de
privacidade/ZK/maturidade.
Limiar (n=8, dado 4 B, resposta 20 B/servidor), aprovação exige TODOS:
honesto 8/8 com 2/2 pares e degraded=False; 1 réplica faltosa em cada
uma das 4 posições × 8 índices × 4 transformações (flip em dado, flip
em tag, guess-transform, stale-epoch) = recuperação do registro correto
128/128 com degraded=True; 2 faltosas, uma por par, posições (0,2) e
(1,3) × 8 índices guess-transform = abort 16/16 sem registro;
configuração inválida (server_id duplicado, chave de autoridade igual
à de transporte da 4ª réplica, snapshot não pinado) rejeitada antes de
qualquer query (0 requests aceitos nas 4); bytes query+resposta por
servidor idênticos aos do componente de 2 servidores (total 2×).
Qualquer número abaixo = reprovado, reportado como tal.
Resultado (2026-12-13): APROVADO no limiar pré-fixado — honesto 8/8
(2/2 pares), recuperação com 1 réplica faltosa 128/128 degraded=True,
abort com 2 faltosas (uma por par) 16/16, 3/3 configurações inválidas
com 0 requests aceitos, query 1 B e resposta 20 B por servidor (total
2× o componente de 2 servidores). Disponibilidade sob 1 bizantina:
0→128/128 amostrado, ao custo de tráfego 2× e superfície de conluio
dobrada. Comando: `PYTHONPATH=src python3 -m unittest
tests.test_pir_rpc.ExperimentalRedundantPirTests` (5 testes, ~8 s).

## PIR máscaras compartilhadas 4-de-4 — limiar pré-fixado (2026-12-13, antes de implementar/rodar)
Correção do vazamento intra-par (#151, vantagem 1,0; pares independentes
do #153 mantêm o vazamento): um único conjunto de 4 máscaras frescas
uniformes cuja XOR é a one-hot do índice (3 uniformes independentes,
4ª derivada), 4 réplicas autenticadas respondem, XOR das 4 respostas +
tag época+índice + snapshot pinado, abort fail-closed sem registro.
Álgebra: XOR de qualquer subconjunto ≤3 é uniforme e independente do
índice (falta ≥1 máscara uniforme); só as 4 juntas recuperam. Tradeoff
declarado: perde a disponibilidade 1-bizantina do #153 (1 faltosa =>
abort), mesmo tráfego total (4 servidores). Sem claim ZK/maturidade;
conluio 4/4 e metadados fora do escopo.
Limiar, aprovação exige TODOS: honesto n=64, 64/64 índices, query 8 B e
resposta 20 B por servidor; probe de conluio n=16, 2000 amostras por
subconjunto (6 pares + 4 trios): recuperação do índice via XOR do
subconjunto ≤3/2000 por subconjunto, com controle positivo par antigo
2-servidores recuperando 2000/2000; 1 réplica faltosa em cada posição
× 4 transformações (flip dado/tag, guess, stale) × 4 índices = abort
64/64 sem registro; config inválida (id duplicado, autoridade=transporte
da 4ª, snapshot não pinado) 3/3 rejeitada com 0 requests aceitos.
Abaixo = reprovado, reportado como tal.
Resultado (2026-12-13): APROVADO — honesto 64/64 (query 8 B, resposta
20 B/servidor), probe conluio recuperação máxima 0/2000 por subconjunto
(10 subconjuntos pares/trios) vs controle positivo par antigo 2000/2000,
abort 1 faltosa 64/64, config inválida 3/3 com 0 requests. Vazamento
intra-par corrigido neste componente (limiar de conluio 2→3 de 4), ao
custo da disponibilidade 1-bizantina do #153. Comando: `PYTHONPATH=src
python3 -m unittest tests.test_pir_rpc.ExperimentalSharedMaskProbeTests
tests.test_pir_rpc.ExperimentalSharedPirTests` (5 testes, ~2 s).
