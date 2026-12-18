# AEGIS — netem: Fast / Shielded / Streaming vs surface e Tor (pré-registro)

Data: 2026-12-18. Limiares abaixo fixados **antes** de rodar a simulação
desta fatia; mudar limiar = novo pré-registro, sem ajuste pós-hoc.

## Contexto e limites (non-claims)

- Overhead warm 256 KiB loopback (PR #242): p95 máx. 0,70 / 0,80 /
  1,45 ms em três runs, meta ≤1,5 ms. Loopback, 4 vCPU compartilhadas:
  **não** é WAN, não é 95% da surface, não é privacidade/ZK.
- Trilema (Das et al.): anonimato forte + baixa latência + baixo
  overhead não são prometidos juntos. Cada perfil declara o sacrifício.
- 95% da surface só é meta declarada do perfil Fast em WAN declarada
  (mesma região, corredor aleatorizado sob teto de latência). Netem num
  runner ≠ WAN; simulação ≠ netem; nenhum dos dois autoriza claim 95%.
- VM local: `ip netns`/`tc netem` não permitido (verificado
  2026-12-18: `setns: Operation not permitted`). Logo esta fatia entrega
  harness de simulação determinística honesta + workflow pronto para
  netem real no GitHub Actions (sudo no runner efêmero, sem custo de
  host, sem secrets). Nenhuma medição externa é inventada: o braço Tor
  é **modelo de referência declarado**, não Tor medido; comparação
  contra Tor real fica `BLOCKED` até existir medição com proveniência
  (`--tor-measurements` com fonte/commit/métricas).

## Perfis (sacrifício declarado)

| Perfil | Uso | Hops | Wire ratio alvo | Latência adicionada alvo | Sacrifica |
|---|---|---|---|---|---|
| Fast | navegação | 3 | ≤1,50 (modelo 1,10) | overhead de rota declarado 2 ms + shaping 0–2 ms + proc. ≤1,45 ms @256 KiB | anonimato forte / correlação temporal |
| Shielded | mensagens assíncronas | 3 | 2,0–2,5 (modelo 2,25) | atraso exponencial média 700 ms/hop (segundos) | latência e banda |
| Streaming | bulk/downloads | 3 | ≤1,20 (modelo 1,15) | startup 2–3 s, blocos fixos | latência inicial e anonimato forte |

Braços de referência: `surface` (direto, denominador pareado, mesmos
seed/cenário/payload) e `tor_reference_model` (3 hops, padding em
células de 512 B, detour declarado de 60 ms, proc. 6 ms, recuperação
2×RTT — **parâmetros assumidos para sensibilidade, não medição**).

## Cenários netem declarados (de `netem-protocol.md`)

N1 LAN limpa (RTT 2 ms, 1000 Mbit, sem perda); N2 (RTT 120 ms,
jitter σ30 ms, perda 1%, 100 Mbit); N3 (RTT 200 ms, jitter σ80 ms,
perda 5%, reorder 2%, 50 Mbit). Payloads 1 KiB e 256 KiB, n=60
amostras pareadas por braço/cenário/payload, seed fixa 20261218,
números aleatórios comuns entre braços (pareamento). Modelo fluido
declarado em `netem_profiles.py`: latência = RTT + jitter comum +
serialização(wire) + recuperação(perda) + overhead do braço;
goodput estacionário = rate/wire_ratio × (1−perda). Não modela
middlebox, PMTU, filas reais nem comportamento do Tor real.

## Limiares pré-fixados (gate da simulação)

- **Fast:** em N2, razão de latência pareada surface/fast p5 ≥ 0,95
  nos dois payloads **e** wire ratio ≤ 1,50. (95% fora de N2/WAN
  declarada não é gate nem claim; em RTT curto o overhead fixo
  domina — ver tabela de break-even no resultado.)
- **Shielded:** wire ratio em [2,0; 2,5], atraso adicionado p50 em
  [1 s; 5 s], goodput estacionário vs surface ≥ 0,35. Latência
  **não** é gated a 95% (sacrifício declarado).
- **Streaming:** wire ratio ≤ 1,20, startup p95 ≤ 3 s, goodput
  estacionário vs surface ≥ 0,80.
- **Tor:** sem gate — `BLOCKED` até medição real com proveniência.
- Veredito máximo desta fatia: `PASS_SIMULATION_ONLY` (ou
  `FAIL_SIMULATION`, publicável como está). Claim externo: `BLOCKED`.
  `license_spdx: null` limita qualquer veredito futuro a
  `PASS_WITH_RESTRICTIONS` no máximo, nunca PASS final.

## Evidence manifest (`evidence_manifest/v1`)

Gerado por `experiments/surface-benchmark/netem_profiles.py`:
schema, commit_sha, dirty, inputs_sha256 (hash canônico de
config+métricas+gates; adulteração = INVALID), seeds, environment,
cenários netem, braços, métricas separadas (nunca um score único),
gates.failed, custo zero, license_spdx null, non_claims.
Validador fail-closed no mesmo módulo; testes em
`test_netem_profiles.py` (determinismo, tamper, caps de veredito,
Tor bloqueado sem medição, trilema declarado).

## Netem real (workflow pronto)

`experiments/surface-benchmark/netem-three-profiles.workflow.yml` (pronto para mover a `.github/workflows/`; push de workflow retornou 403 da integração nesta fatia): job de simulação
(testes + manifest como artefato) e job netem real em runner
`ubuntu-latest` reutilizando `netem_veth_pair.sh` (2 netns + veth,
tbf+netem nos dois egress) com `AEGIS_HOPS=3` — aproximação do
dataplane Fast (3 hops AEAD + recovery) vs surface direta, pareado
ABBA. Shielded/Streaming ainda **não** têm shaping/cover no
`wan_harness.c`: os braços netem deles ficam `BLOCKED` declarados,
sem fingir que hops=3 os representa. Tor real não roda no workflow
(sem rede externa, sem custo): segue `BLOCKED` até campanha do
operador com hosts/medição próprios.

## Resultado

Rodada determinística (seed 20261218, n=60/célula), limiares
inalterados: **FAIL_SIMULATION** — negativo registrado, sem claim.

- Fast N2: razão p5 0,9665 @1 KiB (passa ≥0,95) e **0,9386 @256 KiB
  (falha)**; mediana @256 KiB 151,978 ms surface vs 158,054 ms fast.
  Diagnóstico no manifest (`analysis`): o gate p5 é sensível à cauda —
  jitter comum negativo encolhe o denominador surface (p5 84,499 ms,
  orçamento de overhead p/ 0,95 = 4,447 ms) enquanto o overhead fixo
  declarado (rota 2 + proc. 1,45 + shaping ~1 + serialização wire
  1,10 ≈ 2,097 ms) não encolhe. Break-even: overhead total máximo
  p/ 0,95 é 1,053/2,105/4,211/6,316 ms em RTT 20/40/80/120 ms — em
  RTT curto, só o proc. loopback de 1,45 ms já quebra 95%.
- Shielded N2: wire 2,25, atraso adicionado p50 ~2,06 s, goodput
  estacionário 0,4444× surface — dentro das bandas pré-fixadas.
- Streaming N2: wire 1,15, startup p95 ~2,96 s, goodput estacionário
  0,8696× surface — dentro das bandas pré-fixadas.
- Tor (modelo de referência, não medido): razão p5 0,5365 @1 KiB /
  0,5547 @256 KiB em N2, só para sensibilidade; comparação real
  `BLOCKED`. N1 (LAN) mostra o óbvio declarado: razão Fast p5
  0,3279/0,4177 — 95% não é meta em loopback/LAN.

Evidência: `experiments/surface-benchmark/netem-three-profiles-simulation-20261218.json`
(evidence_manifest/v1, dirty=true/commit base registrados, hash
verificável; o workflow regenera limpo no commit do PR).
Próximo gargalo técnico, sem afrouxar gate: reduzir overhead fixo do
Fast (rota/shaping) ou wire ratio @256 KiB, e só então rerodar com
novo pré-registro; netem real do Fast roda no workflow desta fatia.
