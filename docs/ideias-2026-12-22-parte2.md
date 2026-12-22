# Ideias bulk, TURN e WAN — 2026-12-22 (parte 2)

Registro sem promoção. Sem claim WAN/ZK até 3 rotas reais x >=40 pares + ratificação do relay.

## Bulk/C4
- Filas separadas resolvem p95 interativo (3.050 ms -> 10,6 ms), AUC fecha; bulk +26,2% é inviabilidade aritmética do C4 congelado (ótimo work-conserving), não tuning.
- C4 descartado; admissão limitada só na fila bulk interna testada: cap 128 células, excesso diferido best-effort fora do envelope, nada descartado, p95 10,63 ms burst / 8,48 ms sustentado.
- Critério substituto: p95 <=150 ms + goodput sustentado + fila <=cap + diferido drena sem perda. Envelope externo constante preservado; flood interativo ainda exige admission própria.

## TURN/WAN
- OpenRelay static-auth público morto no PC (DNS TEST-NET, timeout); UDP do PC ok via STUN. Rota Metered com conta grátis é outra e não foi testada/criada.
- Cloudflare Realtime TURN: 1.000 GB/mês grátis, depois US$0,05/GB sem hard-stop publicado; key só dashboard/cofre, nunca chat/repo, parar se pedir cartão. Key de teste via API foi criada e apagada (secret mascarado pelo conector).
- Alternativas R$0: smoke Tailscale/WireGuard/IPv6 PC-Android com ressalva sem TURN/NAT hostil, teto PASSA_SEM_CLAIM_WAN.
- coturn em VPS horária ou Oracle Always Free só com aprovação/gasto de Lucas; Oracle também resolveria 4º domínio Zion, mas exige cartão.
- Corte: criar TURN key Cloudflare no dashboard -> credencial efêmera -> 40 pares PC+Android 4G/5G -> ratificar relay como 3ª rota de envelope via 3º ASN, sem equivaler a endpoint independente.
