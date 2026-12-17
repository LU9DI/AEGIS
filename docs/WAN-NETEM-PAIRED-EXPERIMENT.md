# AEGIS — Desenho de experimento pareado netem/WAN (somente desenho)

Data: 2026-12-17 · Repo alvo: `LU9DI/AEGIS` · Estado: **pré-registro proposto, nada executado**
Sem claim de WAN, de 95% ou de ZK. Nenhum host contratado, nenhum custo incorrido.

## 0. Proveniência e limite desta entrega

- Verificação ao vivo em 2026-12-17 (main `0185e46`, PRs #209 RACK guard e
  #210 relay mergeados): `docs/WAN-NETEM-HARNESS-95.md`, `docs/NON-CLAIMS.md`
  e demais docs WAN existem na main; busca por este desenho retornou 0
  (dedupe). Este documento **complementa** o harness existente com o
  pré-registro pareado (perfis, braços, gates, estatística); se houver
  divergência com `NON-CLAIMS.md`/`WAN-NETEM-HARNESS-95.md`, os docs do
  repo vencem e este desenho deve ser ajustado antes de qualquer execução.
- Estado registrado do projeto: emulação pareada local; SACK agregado,
  range-SACK, retransmissão RACK-like e guard de 20 ms mergeados;
  framing compacto com break-even de PMTU ~680; crossover de reordenação
  20–150 ms como gargalo aberto.
- Script companheiro: `experiments/native-dataplane/netem-operator-dry-run.sh`
  (dry-run por padrão; aplicar exige `AEGIS_NETEM_APPLY=1` no host do
  experimento, decisão de Lucas). Nada foi executado; nenhum host/custo.

## 1. Pergunta e hipóteses (pré-registradas)

Pergunta: sob impairment controlado e idêntico (netem) entre dois hosts, o
dataplane atual do AEGIS mantém goodput/latência/integridade melhores que suas
próprias ablações — e onde quebra (perda, reorder, RTT alto)?

- H1 (primária): braço A (completo) ≥ cada ablação em goodput mediano pareado
  nos perfis primários P1–P3, sem violar integridade.
- H2: o ganho de A sobre C (sem RACK-like) cresce com perda/reorder.
- H3: o ganho de A sobre D (sem framing compacto) cresce quando PMTU efetivo
  cai abaixo do break-even registrado (~680 B) — testar, não assumir.
- Nula aceitável: resultado negativo é publicável internamente como está;
  nenhum gate abaixo autoriza claim externo de WAN/95%/ZK.

## 2. Topologia (2 hosts)

```
        egress netem+tbf (perfil/2 de delay)        egress netem+tbf
Host X ──────────────── link dedicado ──────────────── Host Y
(cliente/initiator)     mesma AZ/região p/ netem       (relay/responder)
  - AEGIS build pinado    ou regiões distintas         - mesmo build pinado
  - iperf3 client         p/ variante WAN real*        - iperf3 server
  - gerador de carga                                    - sink + SHA-256
  - relógio: chrony/NTP, offset registrado por bloco
```

- Fase 1 (esta): 2 hosts na **mesma** rede de baixa latência base (RTT base
  medido e registrado; alvo < 2 ms) e todo o impairment vem do netem —
  reprodutível, pareado, barato. Isso é emulação WAN, **não** WAN real.
- Fase 2 (decisão de Lucas, fora deste desenho): repetir P2/P3 entre regiões
  reais sem netem de delay (só perda/reorder opcionais), para validar que a
  emulação não esconde middlebox/PMTU real.
- Requisitos por host: Linux com `tc`/netem, root ou CAP_NET_ADMIN, CPU ≥ 4
  vCPU dedicadas (sem steal), NIC ≥ 1 Gbps, disco p/ logs, chrony ativo,
  firewall liberando só as portas do experimento entre os dois IPs.
- Pinagem: mesmo commit (SHA registrado), mesma build/flags, MTU 1500 nos dois
  lados (variante PMTU é perfil, §3), `fq`/`fq_codel` **desligado** na qdisc do
  experimento para não mascarar o netem (registrar qdisc base antes/depois).

## 3. Perfis netem

Delay é **one-way**: aplicar RTT/2 no egress de cada host. Rate via `tbf`
(filho do netem ou hierarquia HTB→netem; fixar uma forma no harness e não
misturar). Perda/jitter/reorder nos dois sentidos, salvo P6 (assimétrico).

| Perfil | Uso | Banda | RTT alvo | Jitter (σ) | Perda | Reorder | Notas |
|---|---|---|---|---|---|---|---|
| P0 | sanity LAN | 1 Gbps (sem tbf) | base | 0 | 0 | 0 | teto local; só calibração |
| P1 | metro (primário) | 200 Mbps | 20 ms | 1 ms | 0,1% | 0,1% | |
| P2 | regional (primário) | 50 Mbps | 60 ms | 3 ms | 0,5% | 0,5% | |
| P3 | intercontinental (primário) | 50 Mbps | 150 ms | 5 ms | 1% | 1% | BDP alto |
| P4 | móvel/perdoso | 10 Mbps | 80 ms | 15 ms | 3% | 2% | cauda longa |
| P5 | reorder-heavy | 50 Mbps | 60 ms | 10 ms | 0,1% | 5% (gap 25%) | ataca crossover 20–150 ms |
| P6 | assimétrico | 100/10 Mbps | 60 ms | 3 ms | 0,5% | 0,5% | up≠down; ACK clocking |
| P7 | PMTU baixo | 50 Mbps | 60 ms | 3 ms | 0,5% | 0,5% | MTU 576 e 1280 (2 subperfis) |

- Distribuição de delay: `distribution normal` (registrar); perda: modelo
  independente na fase 1; burst (`loss gemodel`) só como perfil exploratório
  P8 opcional, fora dos gates.
- Cada perfil é um arquivo versionado (YAML/JSON) com hash; o hash entra em
  cada registro de resultado. Mudar perfil = novo pré-registro.

## 4. Braços (ablação, mesmo binário, flags)

| Braço | Configuração | Isola |
|---|---|---|
| A | completo: SACK agregado + range-SACK + RACK-like + framing compacto | referência |
| B | A sem SACK agregado/range (ACK por pacote/janela simples) | custo do ACK reverso |
| C | A sem retransmissão RACK-like (só RTO) | recuperação de perda/reorder |
| D | A sem framing compacto (framing anterior) | overhead/PMTU |
| R0 | iperf3 TCP e UDP (não é braço) | calibração do link/netem |

Pré-condição de código (antes de rodar): flags de ablação B/C/D precisam
existir ou ser adicionadas atrás de flag default = comportamento atual, com
teste unitário por flag. Se alguma flag não existir, o braço correspondente
sai do pré-registro — não improvisar build diferente por braço.
Carga por célula (perfil × braço): (i) bulk 100 MiB um sentido; (ii) bulk
bidirecional 50+50 MiB; (iii) interativo: 200 req/resp de 64 KiB. Integridade
SHA-256 do payload em toda transferência; payload pseudoaleatório por seed.

## 5. Pareamento, seeds, repetições, estatística

- Unidade pareada = **bloco**: mesma seed de payload + mesmo perfil + janela
  temporal curta, rodando os 4 braços em ordem randomizada (ABBA dentro do
  bloco quando houver 2 repetições). Seed do netem (quando aplicável via
  `tc ... seed` em qdiscs que suportam) e seed do payload derivadas de uma
  seed-mestra registrada no pré-registro (ex.: `20261217`), lista de seeds
  publicada antes da coleta.
- Repetições: **30 blocos** por perfil primário (P1–P3) × 4 braços × 3 cargas;
  15 blocos nos secundários (P4–P7). Justificativa: 30 pares detecta efeito
  mediano pareado de ~0,55σ com ~80% de potência (Wilcoxon, α=0,05 bilateral)
  — registrar como estimativa, recalcular com variância do piloto P0/P1
  (5 blocos descartáveis, fora da análise) antes de congelar o n final.
- Métricas por run: goodput (MiB/s), tempo de conclusão, latência req/resp
  p50/p95/p99, bytes retransmitidos, bytes de ACK/controle, CPU% média/pico,
  RSS pico, integridade (bool), RTT/loss medidos (ping/iperf R0 do bloco).
- Análise pré-registrada: razão pareada A/braço por bloco; mediana + IC 95%
  por bootstrap pareado (10 mil reamostras, seed fixa); Wilcoxon signed-rank
  por comparação; correção de Holm entre as 3 comparações primárias;
  efeito reportado sempre com IC, nunca só p-valor. Sem remover outliers:
  exclusão só por falha de validade do Gate A, registrada com motivo.
- Congelamento: script de análise commitado **antes** da coleta; qualquer
  análise extra é rotulada exploratória.

## 6. Gates pré-registrados

- **Gate A — validade (por bloco; falhou = bloco excluído e refeito):**
  R0 iperf3 dentro de ±10% da banda do perfil e RTT medido dentro de ±10%
  (ou ±2 ms) do alvo; offset de relógio < 5 ms; CPU de nenhum host > 85%
  sustentado; integridade SHA-256 = 100%; qdisc conferida (`tc qdisc show`)
  igual ao perfil. Se > 20% dos blocos de um perfil falharem no Gate A, o
  perfil para e é investigado — não se coleta "no escuro".
- **Gate B — eficácia primária (P1–P3, carga bulk):** A não-inferior a cada
  ablação (limite inferior do IC 95% da razão mediana A/braço ≥ 0,98) **e**
  superior a pelo menos uma (limite inferior > 1,00). Latência interativa
  p95 de A ≤ 1,10× a melhor ablação. Não atingir = resultado negativo
  registrado; próximo passo é diagnóstico, não ajuste de gate pós-hoc.
- **Gate C — robustez/non-claims:** nenhum perfil secundário com regressão
  mediana de A > 15% vs melhor ablação sem explicação registrada; zero falha
  de integridade em qualquer célula; relatório final repete os non-claims
  (emulação netem ≠ WAN real; nada sobre 95%; nada sobre ZK/privacidade) e
  publica dados brutos + hashes de perfil/build junto do resumo.
- Thresholds acima são **proposta deste desenho**; congelar (ou ajustar com
  registro) antes do piloto. Depois do primeiro dado válido, gate não muda.

## 7. Comandos do operador (dry-run primeiro)

Script companheiro: `experiments/native-dataplane/netem-operator-dry-run.sh`. Padrão = só imprime comandos. Aplicar exige
`AEGIS_NETEM_APPLY=1` explícito e roda apenas no host do experimento.

```bash
# 1) conferir ambiente (sem alterar nada)
./experiments/native-dataplane/netem-operator-dry-run.sh check            # tc/ip/chrony/CPU/MTU/qdisc atual
# 2) ver exatamente o que seria aplicado p/ um perfil (dry-run, default)
./experiments/native-dataplane/netem-operator-dry-run.sh show P2 eth0
# 3) aplicar nos DOIS hosts (RTT/2 em cada egress) — só com decisão de Lucas
AEGIS_NETEM_APPLY=1 ./experiments/native-dataplane/netem-operator-dry-run.sh apply P2 eth0
# 4) calibrar R0 antes de cada bloco
iperf3 -c <IP_Y> -t 10 -J > r0-tcp.json
ping -c 50 -i 0.2 <IP_Y>
# 5) rodar a célula (comando real depende do harness do repo — preencher)
#    <harness> --arm A --profile P2 --seed <seed_do_bloco> --workload bulk100
# 6) desfazer SEMPRE ao fim (e em trap de erro)
AEGIS_NETEM_APPLY=1 ./experiments/native-dataplane/netem-operator-dry-run.sh clear eth0
tc qdisc show dev eth0   # conferir volta ao estado base
```

Regras do operador: nunca aplicar netem em interface de produção/SSH sem
console alternativo (risco de se trancar fora); janela de manutenção
combinada; um perfil por vez; log de `tc -s qdisc show` antes/depois de cada
bloco; abortar bloco se Gate A falhar.

## 8. Custo qualitativo (sem contratar nada)

- Fase 1: 2 VMs pequenas/médias na mesma região por horas, não semanas —
  ordem de grandeza de poucos dólares por dia de coleta se forem cloud
  on-demand; ou custo ~zero se forem 2 máquinas já existentes na LAN.
  Tráfego: 30 blocos × 4 braços × ~250 MiB ≈ 30 GB por perfil primário —
  dentro de franquias típicas intra-região, mas conferir egress antes.
- Fase 2 (regiões distintas): custo dominado por egress inter-região e tempo
  de VM ligada; ainda assim experimento de horas/dias, não infraestrutura
  permanente. Valores exatos só com provedor/região escolhidos por Lucas.
- Custo de engenharia > custo de nuvem: flags de ablação + harness + análise.

## 9. Decisões só de Lucas

1. Hosts: quais máquinas/provedor/região (fase 1 mesma rede; fase 2 regiões)
   e teto de custo autorizado.
2. Janela de execução e quem opera (root nos hosts, risco de lockout SSH).
3. Congelar thresholds dos Gates B/C e o n final após o piloto.
4. Backend ZK e qualquer claim externo seguem fora — nada aqui os decide.
5. Reconciliar thresholds/n com `docs/WAN-NETEM-HARNESS-95.md` antes do piloto.

## 10. Riscos e armadilhas conhecidas

- netem em um sentido só subestima RTT e quebra o pareamento — sempre os dois.
- `tbf` mal dimensionado (burst/limit) vira o gargalo real; calibrar no R0.
- CPU saturada mascara dataplane (Gate A barra); pinar IRQ/threads se preciso.
- Reorder do netem sem `gap` pode virar só delay extra; P5 usa gap explícito.
- Relógios dessincronizados invalidam latência one-way: usar só RTT/tempo de
  conclusão local salvo offset comprovado < 5 ms.
- Resultado de emulação não promove claim: promoção exige fase 2 + revisão.
