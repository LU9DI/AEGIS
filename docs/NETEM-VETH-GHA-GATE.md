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
Token `contents: read`, sem secrets, fork PR pulado (job usa sudo
p/ netns/tc no runner efêmero), timeout 10 min, artefato JSON por
perfil. Local: `sudo ./netem_veth_pair.sh burst-jitter-reorder`
(exige root/CAP_NET_ADMIN + sch_netem; na VM do Muse não roda).
