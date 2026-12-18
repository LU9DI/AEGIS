# AEGIS Fast 256 KiB — correção de overhead (pré-registro)

Data: 2026-12-18. Limiares fixados **antes** de rerodar a simulação;
gate inalterado: Fast N2 razão p5 ≥ 0,95 nos dois payloads e wire
ratio ≤ 1,50. Negativo anterior preservado: 0,9386 @256 KiB
(`docs/NETEM-THREE-PROFILES-20261218.md`, FAIL_SIMULATION).

## Diagnóstico

O modelo anterior cobrava do Fast wire ratio 1,10 e shaping 0–2 ms
como constantes assumidas. O dataplane nativo real
(`warm_pool_bench.c`) usa frame hdr 12 B + tag AEAD 16 B por chunk
de 128 KiB: overhead de framing de 28 B/128 KiB ≈ 0,021%, não 10%.
E o perfil de velocidade já declara sacrifício de anonimato
(`adaptive_shaping.py`: speed = sem shaping pesado). Cobrar 10% de
wire + até 2 ms de shaping era dupla contagem contra o desenho.

## Correção (caps de desenho, não afrouxamento de gate)

- Wire Fast derivado: `payload × 1,01` (orçamento máximo de padding
  leve anti-WF de 1%) + 28 B por chunk de 128 KiB de framing real.
  @256 KiB ≈ 1,0102; @1 KiB ≈ 1,0373. Se padding real passar de
  1%, o modelo está errado e o gate deve ser rerodado — cap é
  compromisso de desenho testável, não medição.
- Shaping Fast: janela de liberação 0–0,5 ms (leve), declarando o
  sacrifício: resistência a correlação temporal/WF menor que
  Shielded. Eficácia anti-WF desse cap é gate separado futuro
  (classificador), não assumida aqui.
- Inalterados, conservadores: overhead de rota 2 ms, proc. 1,45 ms
  @256 KiB (pior p95 loopback PR #242; rerun 2026-12-18 deu
  1,119 ms, não usado para afrouxar), cenários, seed, n=60.

## Non-claims

Simulação ≠ netem ≠ WAN. Passar aqui é `PASS_SIMULATION_ONLY`;
claim 95% externo segue `BLOCKED` até netem/WAN pareado real.
Tor segue modelo de referência, comparação real `BLOCKED`.

## Resultado

Simulação determinística (seed 20261218, n=60/célula), gate
inalterado: **PASS_SIMULATION_ONLY** — Fast N2 razão p5 0,9753
@1 KiB e **0,9651 @256 KiB** (antes 0,9386), wire @256 KiB
1,0102, goodput estacionário 0,9899×. Shielded/Streaming
inalterados dentro das bandas. Claim externo segue `BLOCKED`:
isto não é netem, não é WAN, não é 95% medido.
Evidência: `experiments/surface-benchmark/netem-fast256-correction-20261218.json`.
