# C4 substituto — admissão limitada bulk + flood interativo (gate CPU)

Data: 2026-12-22. Estado: **proposta docs-only, sem merge, sem promoção.**
Sem claim WAN/ZK, sem custo, sem deploy. Evidência: simulação local
determinística (32 seeds/cenário, asserts OK), envelope constante
1024 B / 4,096 ms (2 Mbps, perfil O1), prioridade interativa com teto de
75% quando há bulk. Isto **não** substitui a 3ª rota do gate WAN nem eleva
o teto `PASSA_LOCAL_SEM_CLAIM_WAN`.

## Por que o C4 original caiu

C4 original (conclusão bulk ≤ FIFO+5%) é inviável sob envelope constante
com prioridade interativa: o bulk só recebe o resíduo do envelope, logo
nenhum escalonador work-conserving fecha o bulk em tempo de FIFO sem
quebrar a prioridade. Critério que nenhum escalonador satisfaz não mede
nada — substituído abaixo por critérios satisfazíveis e falsificáveis.

## Critério substituto C4′ (bulk)

Admissão: fila interna bulk limitada a **cap = 128 células**; excesso fica
**diferido fora do envelope** (best-effort explícito) e reentra quando há
vaga. Nada é descartado silenciosamente.

C4′ passa se, em burst (768 células em t=0) e sustentado (20 s,
1,5 Mbps bulk + interativo 25/s):

1. p95 interativo ≤ 150 ms;
2. goodput bulk sustentado = 100% do ofertado (diferido drena sem perda);
3. fila interna bulk ≤ cap em todo instante;
4. diferido termina em 0.

| cenário | cap | p95 interativo | bulk servido | fila interna máx | diferido máx |
|---|---:|---:|---:|---:|---:|
| burst 768 | 128 | 10,63 ms | 768/768, fim 3,970 s | 128 | 640 |
| sustentado 20 s | 128 | 8,48 ms | 3.670,5/3.670,5 | 128 | 174 |
| burst (controle) | sem cap | 10,63 ms | 768/768, fim 3,970 s | 768 | 0 |

Leitura honesta: a admissão **não muda o fio** (work-conserving idêntico,
mesmos tempos com/sem cap). Ela limita memória/fila interna
(768→128 células = 768 KiB→128 KiB neste modelo) e torna o excesso
explicitamente best-effort, sem travar o interativo. Cap 64/256 dão os
mesmos tempos com fila interna 64/256 — 128 é o ponto proposto, não um
ótimo provado.

## Flood interativo — admissão do próprio interativo (C4-I)

Sem admissão interativa, flood de 400 células/s por 3 s (+ burst bulk 768)
explode: p95 interativo **3.341,34 ms**, fila interna interativa máx 697
células. Cap de fila sozinho (16) protege só quem entra primeiro
(38/1.198 admitidos de imediato, p95 76,27 ms; diferido p95 3.346,77 ms) —
insuficiente como critério.

Critério C4-I proposto: **token bucket de admissão interativa**
150 células/s, burst 16 (≈82% do teto sustentável de 183/s = 75% do
envelope), fila interna interativa ≤ 16, excesso **rejeitado com sinal
explícito** (contado, nunca silencioso). Passa se, no flood acima:
p95 dos admitidos ≤ 150 ms, filas internas ≤ caps, bulk completa 768/768,
e no cenário normal (66,7/s) rejeição = 0.

| política (flood 400/s×3 s + bulk 768) | admitidos | p95 admitido | excesso | bulk |
|---|---:|---:|---|---|
| sem admissão (controle) | 1.198/1.198 | 3.341,34 ms | fila máx 697 | 768/768, 8,05 s |
| cap fila 16, diferir | 38 imediatos | 76,27 ms | diferido p95 3.346,77 ms, sem perda | 768/768, 8,05 s |
| cap fila 16, prazo 150 ms | 38 imediatos + 560 diferidos | 76,27 ms | 601 abandonados c/ sinal | 768/768, 5,59 s |
| **token 150/s burst 16, rejeitar** | **465/1.198 (38,8%)** | **25,10 ms** | **734 rejeitados c/ sinal** | **768/768, 5,05 s** |
| token 183/s burst 16, rejeitar | 563/1.198 (47,0%) | 52,52 ms | 635 rejeitados c/ sinal | 768/768, 5,45 s |
| token 150/s, cenário normal 66,7/s | 201/201 (100%) | 10,63 ms | 0 rejeitados | 768/768, 3,97 s |

Leitura honesta: admissão não cria capacidade — no flood, ~61% do
interativo ofertado é recusado explicitamente para que o admitido fique
em 25 ms e o bulk termine. Rejeitar (vs diferir) devolve envelope ao bulk
(5,05 s vs 8,05 s) ao custo de perda interativa sinalizada; quem precisa
de sem-perda usa diferir e aceita p95 de segundos no excesso. A escolha
rejeitar-vs-diferir é de produto, não deste gate.

## Limites / não-claims

- Simulação CPU local de um único envelope; sem WAN, sem NAT/TURN, sem ZK.
- Token bucket agregado por classe: **não** modela justiça entre peers —
  um peer em flood pode consumir os tokens dos demais. Quota por peer é
  trabalho aberto antes de qualquer promoção.
- Parâmetros (cap bulk 128, token 150/s burst 16) valem para o envelope
  O1 2 Mbps; escalar com o envelope, não copiar como constantes.
- Reprodução: scripts e JSONs no pacote local
  `aegis-c4-admissao-formal-20261222` (sim_admissao_bulk.py,
  sim_flood_interativo.py; seeds 10000–10031; asserts nos dois).
