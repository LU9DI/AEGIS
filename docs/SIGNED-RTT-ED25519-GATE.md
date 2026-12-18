# RTT assinado Ed25519 + wiring opt-in em route_selection

Data: 2026-12-17 · Sem host/custo, sem claim de WAN/95%/ZK.

Gap: `docs/SIGNED-RTT-METRICS-GATE.md` (PR #222, modelo pareado) provou
quórum/mediana de medidores contra captura por auto-report (forjado
1,000 → assinado 0,000; colusão 1/3 = 0,000, 2/3 = 1,000), mas a
autenticidade era HMAC com chave no verificador — o verificador podia
forjar. O remédio registrado era Ed25519 como em
`src/anonlab/directory.py`. Dedupe ao vivo 2026-12-17: nenhum código
Ed25519 de métrica RTT no repo; PRs abertos são ablação (#195),
correlação (#176), docs/adblock/PIR antigos (replay PIR persistente já
é o PR #52, não duplicado aqui).

## Fatia (opt-in, default intocado)

`experiments/native-dataplane/signed_rtt_ed25519.py` (experiments/, não src/: o workflow recovered-source fixa inventário 42 módulos/26 testes e o GitHub App não tem permissão workflows p/ atualizar a contagem — 403 documentado no PR #195; promoção a src/ exige essa atualização): medidores independentes assinam
`(measurer, source, target, rtt_ms, epoch)` com Ed25519 (domínio
`AEGIS/signed-link-rtt/v1`); o verificador guarda só chaves públicas
(validadas contra small-order/não-canônicas reusando
`directory._validate_ed25519_public_key`) e aceita RTT de link só como
mediana de ≥2 medidores distintos em epoch fresco (idade ≤2), com
high-water mark exportável por `(measurer, source, target)`.
Rejeitados fail-closed: medidor desconhecido, auto-report do relay
(`measurer == source|target`, mesmo se confiável), campo adulterado,
assinatura inválida/não-hex, stale/futuro, replay de epoch antigo,
conflito no mesmo epoch, schema extra/faltante, RTT fora de
0..60.000 ms. `quorum < 2` é recusado (medidor único = captura única).

Wiring: `select_route_with_signed_rtts(...)` alimenta
`route_selection.select_route` só com links verificados por quórum;
não existe parâmetro de RTT não-assinado nesse caminho, e link sem
quórum cai na estimativa geométrica existente. `select_route` e o
default atual não mudam.

## Gate pré-registrado nesta fatia

1. Bateria de forja 100% rejeitada, incluindo atacante assinando com
   chave própria alegando ser medidor confiável (verificador só com
   chaves públicas não forja nem aceita forja).
2. Chave confiável small-order recusada na construção.
3. Replay/conflito rejeitados após export/restore do estado.
4. Wiring: link forjado de 0,001 ms não captura a seleção (no caminho
   não-assinado atual ele captura — baseline do risco, medido no
   teste); middle honesto com quórum vence.

## Medido (testes locais, sem WAN/netem)

`experiments/native-dataplane/test_signed_rtt_ed25519.py`: 6 testes, todos verdes localmente
(`PYTHONPATH=src:experiments/native-dataplane python -m unittest test_signed_rtt_ed25519`, venv com
`cryptography` 51.0.1): quórum/mediana e fail-closed abaixo do quórum,
bateria de 13 forjas rejeitada, auto-report rejeitado, small-order
rejeitada, replay/conflito pós-restore, e captura forjada bloqueada no
wiring (middle honesto escolhido, 2 links medidos).

Limites: quem são os medidores, independência, distribuição/rotação de
chaves e detecção de sondagem ativa são decisões do operador/Lucas;
colusão de quórum quebra a mediana (PR #222); persistência durável do
estado anti-replay é do chamador; medição real/WAN segue gate de Lucas
(2 hosts/custo). Não promove claim algum: sem WAN, sem 95%, sem ZK;
bulk 1 salto não é anônimo vs relay; PIR só controle.
