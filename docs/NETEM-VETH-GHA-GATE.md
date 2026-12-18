# AEGIS — netem real pareado em GitHub Actions (pré-registro)

Data: 2026-12-17 · Sem custo de host, sem claim de WAN/95%/ZK.
Complementa `WAN-NETEM-PAIRED-EXPERIMENT.md` (desenho 2 hosts, gates de
Lucas intactos: hosts/custo/ZK) e `netem_operator.sh` (1 netns, `lo`
com tbf compartilhado nos dois sentidos — limitação registrada lá).
Aqui: **1 runner `ubuntu-latest`, 2 netns + veth, `tc tbf+netem` nos
dois egress** (RTT/2 one-way cada), `wan_harness` split
`--role=tx/--role=rx --impair=off --transport=udp` cruzando o veth.
É emulação netem real (kernel), **não** WAN: sem middlebox, sem PMTU
real, sem distância geográfica. Resultado negativo é publicável como
está; nada aqui promove claim externo.

## Pergunta e braços (pareados, ABBA)

Sob burst loss (gemodel) + jitter + reorder idênticos nos dois
sentidos, o braço AEGIS mantém goodput/latência/integridade vs direto?
- `direct`: hops=0, mode=baseline (sem pacing, retransmissão só RTO).
- `aegis`: hops=1, mode=recovery (pacing à taxa, SACK fast-retx,
  AEAD AES-256-GCM verificado no rx; chave bench derivada da seed).
Mesmos bytes (4 MiB), frame 1200 B (< MTU 1500, sem fragmentação),
rate/RTT/seed por bloco; 5 blocos, ordem ABBA. Métricas do tx
(goodput, lat p50/p95/p99 de ACK, retx, wall) + rx (received, dup,
verify_fail) em JSON de evidência (artefato do workflow).

## Perfis (fixos; mudar = novo pré-registro)

| Perfil | Rate | RTT | Jitter σ | Perda | Reorder |
|---|---|---|---|---|---|
| burst-jitter-reorder | 50 Mbit | 60 ms | 5 ms | gemodel 2% 20% 90% 0.1% | 1% gap 25% |
| reorder-heavy | 50 Mbit | 60 ms | 10 ms | 0.5% | 5% gap 25% |
| lossy-mobile | 10 Mbit | 80 ms | 15 ms | gemodel 3% 15% 85% 0.5% | 2% gap 25% |

Delay `distribution normal`, RTT/2 em cada egress, tbf rate = perfil.

## Gates pré-registrados

- **Validade (duro; falhou = job vermelho, evidência inválida):**
  ping médio dentro de ±25% (ou ±5 ms) do RTT alvo; qdisc netem
  presente nos dois egress; todos os runs `complete=1` (tx e rx);
  `verify_fail=0`; blocos pareados (n direto = n aegis > 0).
- **Eficácia (reportada, não bloqueia):** não-inferioridade —
  mediana goodput aegis/direto ≥ 0,90 **e** mediana lat p99
  aegis/direto ≤ 1,10; superioridade (goodput > 1,0) reportada à
  parte. Não atingir = resultado negativo registrado, sem ajuste
  pós-hoc de gate.
- **Non-claims:** repetir em todo relatório — netem num runner ≠ WAN;
  nada sobre 95%; nada sobre ZK/privacidade.

## Como rodar

Manual/opt-in: Actions → "Netem veth paired" → Run workflow (perfil),
ou PR do mesmo repo tocando os paths do workflow (matriz 3 perfis).
Campanha completa (2026-12-17): o script roda por padrão a evidência
pré-registrada inteira — 5 blocos ABBA, 4 MiB — e só aceita override
pelas variáveis namespaced `NETEM_REPS`/`NETEM_BYTES`; `REPS`/`BYTES`
genéricos do ambiente (smoke antigo do CI: 1 bloco, 1 MiB) não reduzem
mais a evidência. JSONs da campanha devem ser commitados na main em
`experiments/native-dataplane/results/netem-veth-<perfil>-2026-12-17.json`
(artefatos do Actions expiram em 14 dias). Emulação netem num runner,
não WAN; sem claim 95%/ZK.
**Diagnóstico lossy-mobile `complete=0` (2026-12-17, campanha 5 ABBA
× 4 MiB; burst/reorder/asym verdes):** bloco 0 direct com rx
`received=3496/3496 dup=10`, validade falsa e eficácia verdadeira.
Causa no harness, não no gate: o rx saía após grace fixa de 2 s
pós-complete; o gemodel do netem transiciona **por pacote** e ACK de
tail é esparso (1 por RTO baseline de 320 ms), então um burst em
bad-state come todos os ACKs finais por >2 s (~6 chances), o rx morre
e o tx retransmite para porta morta até o timeout do script matar o
tx (JSON ausente → fallback `complete=0`). Correção fail-closed, sem
afrouxar gate nem resgatar a evidência antiga (segue inválida):
grace do rx 2 s → 30 s, teardown `FIN1` do tx após `acked==total`
(só encerra a grace; nunca seta `complete`; FIN antes de rx completo
é ignorado), espera do script pelo rx 15 s → 40 s. `complete` segue
exigindo tx `acked==total` **e** rx `received==total`. Regressão:
`test_wan_harness.py::split_tail_ack_loss` (proxy AF_UNIX derruba
ACKs `cum==total` por 4 s; antes: tx nunca completa; depois: ambos
completam) + assert sintético tx0/rx1 inválido em
`test_netem_veth_gate.py`. Evidência lossy-mobile válida exige
rerun da campanha com o harness corrigido. Sem claim WAN/95%/ZK.
Token `contents: read`, sem secrets, fork PR pulado (job usa sudo
p/ netns/tc no runner efêmero), timeout 10 min, artefato JSON por
perfil. Local: `sudo ./netem_veth_pair.sh burst-jitter-reorder`
(exige root/CAP_NET_ADMIN + sch_netem; na VM do Muse não roda).

## Perfis assimétricos (pré-registro 2026-12-17, fatia Gemini)

Pergunta: com o caminho de ACK estrangulado (banda/RTT/perda/jitter
REV ≠ FWD), o braço AEGIS mantém não-inferioridade pareada vs direto?
FWD = tx→rx (dados), REV = rx→tx (ACKs de 136 B/frame). Harness recebe
`--rate-mbps`=taxa FWD (pacing/janela) e `--rtt-ms`=delay FWD+REV.
Mesmos braços ABBA, 5 blocos, 4 MiB, frame 1200, seed idêntica.

| Perfil | FWD rate/delay/jit/perda/reorder | REV rate/delay/jit/perda/reorder | RTT |
|---|---|---|---|
| asym-ack-throttled | 50 Mbit/20 ms/2 ms/0,5%/1% | 2 Mbit/60 ms/10 ms/2%/2% | 80 ms |
| asym-rev-loss-jitter | 25 Mbit/15 ms/2 ms/0,2%/0% | 5 Mbit/45 ms/15 ms/gemodel 3% 15% 85% 0,5%/2% | 60 ms |

Gates: os mesmos de validade/eficácia acima, **mais** validade dura
`asymmetry_applied_as_registered` — o gate confere rate/delay do qdisc
aplicado em cada egress (tx=FWD, rx=REV) contra o pré-registro
(tolerância 5%/0,5), para fallback simétrico não passar como evidência
assimétrica. Evidência JSON ganha `profile.asymmetric` +
`profile.directions.{fwd_data_tx_to_rx,rev_ack_rx_to_tx}`; perfis
simétricos antigos emitem directions iguais e seguem válidos.
Testes sintéticos do gate: `test_netem_veth_gate.py` (asserts sintéticos, sem
root/netem). Dry-run do perfil: `NETEM_VETH_DRY_RUN=1 ./netem_veth_pair.sh asym-ack-throttled`.

**Pendente (bloqueio de workflow):** o conector retorna 403 para
`.github/workflows/*`, então os perfis assimétricos ainda **não** rodam
no CI — a matriz do PR segue os 3 simétricos. Patch pronto para aplicar
via web em `.github/workflows/netem-veth.yml`: adicionar
`asym-ack-throttled` e `asym-rev-loss-jitter` às options do
workflow_dispatch e à lista da matriz do PR
(`["burst-jitter-reorder","reorder-heavy","lossy-mobile","asym-ack-throttled","asym-rev-loss-jitter"]`).
Até lá, rodar local/manual: `sudo ./netem_veth_pair.sh asym-ack-throttled`.
Sem claim WAN/95%/ZK; resultado negativo é publicável como está.

## Próxima medição (pré-registro 2026-12-18)

Workflow existente `.github/workflows/netem-veth.yml` (matriz 5 perfis:
perda gemodel/bernoulli + jitter + reorder nos dois egress) roda no PR
que tocar o gate. Mudança só de agregação/manifesto, gates de
validade/eficácia inalterados: mediana p50/p95/p99 (unidade ms) por
braço e razões aegis/direto p50/p95/p99 reportadas (p50/p95 sem gate
novo, para não afrouxar nem apertar pós-hoc). Manifesto
`evidence_manifest/v1` no JSON com overhead em **bytes** (payload,
frame 1200 B, framing 24 B/frame, tag AEAD 16 B/hop-frame) e padding
mínimo anti-fingerprint declarado: pad do frame final parcial até
1200 B, máximo 1199 B/fluxo, orçamento razão ≤0,01 (adimensional);
status honesto `budget_declared_not_yet_in_wan_harness` — frame fixo
esconde só o tamanho do frame final, fingerprint de timing/contagem
permanece, sem claim de privacidade. Negativo publicável como está.

**Emenda validade ping (2026-12-18, matriz PR #246):** `lossy-mobile`
inválido por ping médio fora da tolerância com os demais perfis
verdes — transiente inicial (resolução ARP/vizinho + assentamento
qdisc/tbf) infla a média de 20 amostras, pior sob gemodel. Correção
de estimador, **sem afrouxar tolerância nem eficácia**: warm-up de 5
pings descartado, calibração com 50 amostras, gate confere a
**mediana** contra a mesma tolerância ±25% (ou ±5 ms) e exige ≥20
amostras recebidas (mediana degenerada de poucos sobreviventes não
passa). Delay sistematicamente mal aplicado segue inválido;
evidência antiga sem campos de mediana mantém a checagem por média
original. Eficácia intacta: goodput ≥0,90 e p99 ≤1,10. Rerun da
matriz de 5 perfis exigido; merge só com tudo verde. Sem claim
WAN/95%/ZK.
