# C4 follow-up 2 — critério pré-declarado (2026-12-22, noite)

Declarado ANTES da rodada que (a) põe `test_c4_admission.py` no CI,
(b) aumenta o n da AUC e (c) trata Sybil nos buckets por peer.
Sem claim WAN/ZK, custo zero, simulação CPU local, mesmo modelo de
`CRITERIO.md` (envelope constante 1024 B / 4,096 ms, 2 Mbps O1).
O critério original (`CRITERIO.md`, sha256 `4fd1080c…`) não muda;
este arquivo só adiciona itens. Qualquer item fora do critério é
FAIL com o número, sem reajustar limiar retroativamente.

## F1 — teste no CI de verdade

`test_c4_admission.py` continua em `experiments/c4-admission/`
(pesquisa, não importado pelo pacote; inventário travado do CI
`tests == 27` e `src/anonlab == 43` intocado). Passa a rodar no CI
por dois caminhos redundantes: `testpaths` do `pyproject.toml`
ganha `experiments/c4-admission` (o `pytest -q` do passo de
validação do checkout coleta) e esse passo ganha uma linha explícita
`python -m pytest -q experiments/c4-admission/test_c4_admission.py`.
Passa se: CI do PR verde no novo head e coleta local mostra os
testes do arquivo dentro do `pytest -q` da raiz.

## F2 — AUC com n maior (mesmo limiar, SE honesto)

Mesmo observador e variantes de R3, mas **n = 1024 traces/classe**
(antes 64), seeds novas 1000–2023 (amostra independente da rodada
n=64, não aninhada). Justificativa: sob H0 (AUC=0,5) o erro-padrão
de Mann-Whitney com n=m é `sqrt((n+m+1)/(12·n·m))`: n=64 → SE≈0,0512
(maior que o próprio limiar 0,05 — o desvio 0,0430/0,0454 anterior
era ruído colado no teto); n=512 → SE≈0,0180; **n=1024 → SE≈0,0128**,
limiar 0,05 ≈ 3,9 SE. Limiar inalterado: padded max|AUC−0,5| ≤ 0,05
em cada variante. Reportar por variante: max desvio, desvio/SE e o
SE. Ablação sem padding reportada sem critério. Leitura honesta de
R3 segue valendo: envelope constante ⇒ fio padded idêntico por
construção; AUC≈0,5 valida a construção, não implementação real.

## F3 — Sybil: bucket hierárquico peer + grupo

Desenho: além do bucket por peer, bucket por **grupo** (ASN, prefixo
IP ou NAT — o agrupamento é entrada do operador/coorte, fora do
modelo). Taxa do grupo = `150/G` células/s (G = nº de grupos),
burst de grupo 8; taxa do peer = taxa do grupo dividida pelos peers
do grupo, burst 8. Admissão exige token dos dois buckets e só
debita se os dois tiverem (sem queima parcial). Com 1 peer/grupo
reproduz exatamente o bucket por peer de R2 (150/P, burst 8).

Limite formal (o que isto prova e o que não prova): identidades
Sybil dentro do mesmo grupo **não multiplicam** a cota do grupo —
admitidos do grupo em qualquer janela T ≤ `8 + (150/G)·T + 1`,
independente do nº de identidades. Quem controla `g` grupos
distintos fica com até `g/G` da admissão: Sybil distribuído por
muitos ASNs/IPs **não** é resolvido aqui; custo de identidade/grupo
(registro, PoW, stake, convite) segue fora do modelo e é pré-
requisito declarado para qualquer claim anti-Sybil. Custo declarado:
peers legítimos atrás do mesmo NAT/ASN dividem a cota do grupo.

Cenário (32 seeds): 4 vítimas 25/s×3 s, cada uma em seu grupo;
atacante com **20 identidades Sybil num único grupo**, cada uma
20/s×3 s (400/s agregado, mesmo flood de R2); bulk burst 768.
G=5 ⇒ grupo do atacante tem 30/s, igual ao flood único de R2.
Passa se TODOS: vítima admitida ≥ 0,95; p95 vítima ≤ 150 ms;
admitidos do grupo atacante ≤ 99 (30/s×3 s + burst 8 + 1);
bulk 768/768; caps respeitados. Controle flat (bucket por peer
150/24, sem grupo) reportado: esperado vítima ≈ 6,25/25 ≈ 0,25 —
é a diluição Sybil que a hierarquia corrige.
