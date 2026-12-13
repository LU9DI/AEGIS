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
