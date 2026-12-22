# C4 substituto — admissão limitada bulk + flood interativo (gate CPU)

Data: 2026-12-22. Estado: **proposta, sem merge, sem promoção**
(follow-up 2026-12-22: scripts reprodutíveis no repo, bucket por peer e
AUC sob deferimento/rejeição; follow-up 2 na mesma data: teste no CI,
AUC n=1024/classe e bucket hierárquico anti-Sybil por grupo — seção final).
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

## Follow-up: bucket isolado por peer (substitui o agregado)

O bucket agregado acima tem o defeito apontado em auditoria: um peer em
flood seca a cota dos demais. Desenho corrigido: coorte de P peers
registrados, cada um com token bucket próprio de **150/P células/s,
burst 8, sem empréstimo** de cota ociosa. Critério pré-declarado em
`experiments/c4-admission/CRITERIO.md` (sha256
`4fd1080ce48613ee12385544977628a9b600e1ab669a02ad19bc093e47acfff5`),
antes da rodada. Cenário: P=5, 1 flood 400/s×3 s + 4 vítimas 25/s×3 s +
bulk 768, 32 seeds:

| política | vítima admitida | p95 vítima | flood admitido | bulk |
|---|---:|---:|---:|---|
| **por peer 30/s burst 8** | **99,02%** | **14,97 ms** | 97,0/1.198,1 | 768/768, 4,740 s |
| agregado 150/s (controle) | 32,17% | 23,75 ms | 369,9/1.198,1 | 768/768, 5,050 s |

Passa no critério pré-declarado (vítima ≥95%, p95 ≤150 ms, flood ≤99 =
30/s×3 s+burst+1, caps respeitados: fila interativa máx 9, bulk 128).
Custos declarados: sem empréstimo, cota de peer ocioso é desperdiçada
(total admitido menor que no agregado); identidade Sybil multiplica a
cota — P é coorte registrada e custo de identidade está fora do modelo.
Teste unitário: flood esgota só o próprio burst, saldo da vítima intacto
(`experiments/c4-admission/test_c4_admission.py`).

## Follow-up: AUC do observador sob deferimento/rejeição

Mesmo observador do C6 (64 traces/classe, janela 10 s, 6 features,
jitter N(0; 0,2 ms) independente da classe). Classe 0: só bulk
sustentado com cap128 diferindo. Classe 1: bulk idem + interativo.
Critério pré-declarado: com padding+pacing, max |AUC−0,5| ≤ 0,05.

| variante classe 1 | AUC count | bytes média/desvio/máx | gap média/desvio | max \|dev\| | ablação sem padding max \|dev\| |
|---|---:|---|---:|---:|---:|
| defer (25/s, C4′ ativo) | 0,500 | 0,516/0,501/0,500 | 0,487/0,512 | **0,0156** | 0,4885 |
| reject-normal (66,7/s, token150) | 0,500 | 0,477/0,520/0,500 | 0,543/0,500 | **0,0430** | 0,5000 |
| reject-flood (400/s 3 s + 25/s, token150) | 0,500 | 0,469/0,455/0,500 | 0,526/0,511 | **0,0454** | 0,5000 |

Passa nas três variantes, com ressalvas obrigatórias: (1) com envelope
constante o fio padded é idêntico por construção — AUC≈0,5 mede a
construção, não prova indistinguibilidade real; sem padding o leak é
total (dev 0,49–0,50), é o dummy que fecha. (2) dev 0,043–0,045 está
perto do teto 0,05 e dentro do ruído amostral de n=64/classe
(EP do AUC sob nulo ≈0,051) — evidência fraca, não margem confortável.
Jitter correlacionado à carga, dummy distinguível e leak por tempo de
conclusão na aplicação seguem não testados.

## Reprodução (no repo)

```sh
python3 experiments/c4-admission/sim_c4.py   # escreve results.json, exit≠0 se FAIL
python3 -m pytest experiments/c4-admission/test_c4_admission.py -q
```

Reproduz os números acima e os do corpo do documento (burst p95
10,6344 ms, sustentado 8,4832 ms, flood token150 p95 25,1025 ms com
38,80% admitidos, normal 0 rejeitados; 32 seeds, stdlib apenas).
O teste fica em `experiments/` porque o CI trava o inventário
`tests/test_*.py == 27`. (Superado pelo follow-up 2 abaixo: o CI
passou a coletá-lo sem tocar o inventário.)

## Limites / não-claims

- Simulação CPU local de um único envelope; sem WAN, sem NAT/TURN, sem ZK.
- Bucket por peer assume coorte registrada e desperdiça cota ociosa
  por não emprestar; Sybil dentro de um grupo é limitado pelo bucket
  de grupo (follow-up 2), Sybil em muitos grupos e custo de
  identidade/grupo seguem fora do modelo.
- Parâmetros (cap bulk 128, token 150/s) valem para o envelope
  O1 2 Mbps; escalar com o envelope, não copiar como constantes.

## Follow-up 2 (2026-12-22, noite): CI, AUC n=1024, Sybil por grupo

Critério pré-declarado antes da rodada em
`experiments/c4-admission/CRITERIO-FOLLOWUP2.md` (sha256
`3f45427be6c6134740ccc7121f4c16f623a3312116894a37205970a33c5cd76a`).
Sem merge sem ordem de Lucas, sem claim WAN/ZK, custo zero.

### F1 — teste no CI

`test_c4_admission.py` (agora 11 testes) roda no CI: `testpaths` do
`pyproject.toml` ganhou `experiments/c4-admission`, então o `pytest -q`
do passo de validação do checkout coleta e executa o arquivo (falha
dele derruba o CI). Inventário travado intacto (`tests == 27`,
`src/anonlab == 43`). Desvio declarado do critério F1: a linha
explícita redundante no workflow
(`python -m pytest -q experiments/c4-admission/test_c4_admission.py`)
**não** entrou — push de `.github/workflows/*` pela integração
retorna 403 (sem permissão Workflows, tentado 2× em 2026-12-22);
patch pronto para aplicar com permissão, redundância apenas, o
`testpaths` já põe o teste no CI.

### F2 — AUC com n=1024/classe (antes 64)

Mesmo observador/variantes, seeds novas 1000–2023 (independentes da
rodada n=64). EP sob nulo `sqrt((n+m+1)/(12nm))`: n=64 → 0,0512
(maior que o limiar 0,05); n=1024 → **0,0128** (limiar ≈ 3,9 EP).
Limiar inalterado (max|dev| ≤ 0,05):

| variante | max \|dev\| n=64 (EP 0,0512) | max \|dev\| n=1024 (EP 0,0128) | dev/EP | ablação sem padding |
|---|---:|---:|---:|---:|
| defer | 0,0156 | **0,0063** | 0,49 | 0,4836 |
| reject-normal | 0,0430 | **0,0094** | 0,74 | 0,4995 |
| reject-flood | 0,0454 | **0,0136** | 1,07 | 0,4993 |

Leitura honesta: os desvios encolheram com o EP (dev/EP ≈ 0,5–1,1,
compatível com ruído sob nulo) e agora estão longe do teto — mas
segue valendo a ressalva de construção: envelope constante ⇒ fio
padded idêntico por construção; isto valida o envelope, não uma
implementação real (jitter correlacionado, dummy distinguível e leak
de conclusão não testados). Sem padding o leak segue total.

### F3 — Sybil: bucket hierárquico peer + grupo

Desenho: bucket por peer dentro de bucket por grupo (ASN/prefixo
IP/NAT; agrupamento é entrada do operador, fora do modelo). Grupo:
150/G células/s, burst 8; peer: taxa do grupo ÷ peers do grupo,
burst 8; admissão exige os dois tokens, debita só se ambos houver.
1 peer/grupo reproduz o R2 exatamente. **Limite formal:** identidades
no mesmo grupo não multiplicam a cota — admitidos do grupo em janela
T ≤ `8 + (150/G)·T + 1`, independente do nº de identidades. Quem
controla g grupos fica com até g/G: Sybil distribuído por muitos
ASNs/IPs **não** é resolvido; custo de identidade/grupo (registro,
PoW, stake, convite) é pré-requisito declarado de qualquer claim
anti-Sybil. Custo: peers legítimos atrás do mesmo NAT/ASN dividem a
cota do grupo. Teste unitário fixa também o limite (10 grupos ×
burst 8 = 80 admitidos em t=0), para nenhum claim passar dele.

Cenário (32 seeds): 4 vítimas 25/s em grupos próprios + atacante com
20 identidades num grupo, 20/s cada (400/s agregado, flood do R2) +
bulk 768; G=5 ⇒ grupo atacante 30/s:

| política | vítima admitida | p95 vítima | grupo atacante admitido | bulk |
|---|---:|---:|---:|---|
| **hierárquico peer+grupo** | **99,00%** | **15,64 ms** | **97,0/1.196,3** | 768/768, 4,764 s |
| flat por peer 150/24 (controle) | 33,36% | 93,15 ms | 471,5/1.196,3 | 768/768, 5,485 s |

Passa no pré-declarado (vítima ≥95%, p95 ≤150 ms, grupo ≤99, caps:
fila interativa máx 9, bulk 128). No controle flat as 20 identidades
diluem a vítima para 150/24=6,25/s (33,36% com burst) — é a diluição
Sybil que a hierarquia corrige, dentro do limite formal acima.

Reprodução: `python3 experiments/c4-admission/sim_c4.py` (stdlib,
~1 min com AUC n=1024; escreve `results.json`, exit≠0 se FAIL) e
`python3 -m pytest experiments/c4-admission/test_c4_admission.py -q`
(11 testes, também no CI — F1).
