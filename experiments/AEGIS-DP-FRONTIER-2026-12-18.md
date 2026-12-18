# Fronteira DP falsificável — 2026-12-18

Script: `aegis_dp_frontier_test.py` (só numpy), classificador logístico
split treino/teste 50/50, Δ=100 ms, eps=0,1, delta=1e-6, q=120,
bound TV=0,050, eps_comp(q=120)=7,02. Sem claim de DP provado:
`CONSISTENT_NOT_PROVEN` só diz que este classificador linear não quebrou.

## Base (cover_x=1) — todos FALSIFIED

| perfil | B_med | L_p95 | TV_hat | lo95 | veredito |
|---|---:|---:|---:|---:|---|
| interativo | 21,00× | 0,19 s | 1,000 | 1,000 | FALSIFIED |
| loopix | 25,00× | 3,03 s | 1,000 | 1,000 | FALSIFIED |
| streaming | 1,60× | 2,37 s | 1,000 | 1,000 | FALSIFIED |

## Varredura de cover até lo95 ≤ bound

- interativo: só em cover_x=512 (B_med=10.239,95×, TV_hat=0,100,
  lo95=0,038) — CONSISTENT_NOT_PROVEN, banda impraticável.
  Em 448× (B=8.960,70×) ainda FALSIFIED (lo95=0,067).
- loopix: só em cover_x=224 (B_med=5.376,30×, TV_hat=0,042,
  lo95=0,000) — CONSISTENT_NOT_PROVEN, banda impraticável.
  Em 192× (B=4.608,60×) ainda FALSIFIED (lo95=0,069).
- streaming: FALSIFIED até cover_x=32.768 (B_med=19.661,72×,
  TV_hat=0,434, lo95=0,378). Não derrubou na grade testada.

## Leitura honesta

A soma por candidato vaza o alvo: cover Poisson tem média igual para
todos e o tráfego útil soma só no receptor certo. Aumentar cover
Poisson até esconder isso exige B de milhares de vezes — confirma na
prática o trilema: eps=0,1 com estes perfis não é alegação defensável.
Saída real é moldagem que iguala a distribuição observável
(constant-rate por candidato), não mais ruído Poisson.
