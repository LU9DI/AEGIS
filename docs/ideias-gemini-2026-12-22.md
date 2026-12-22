# Ideias Gemini — 2026-12-22 (registro, sem promoção)

Fonte: proposta Gemini trazida por Lucas em 2026-12-22. Local não substitui WAN; sem claim WAN/ZK.

## P6 — Separar filas interativa/bulk mesmo envelope
- Local: 32/32, p95 admitido 150 ms, AUC 0,5217 (IC inclui 0,50), fraco residual bulk Classe A 3.010 ms ponta-a-ponta.
- Desenho: filas internas fisicamente separadas interativo/controle vs bulk, pacing constante envelope externo único; preservar anonimato sem head-of-line, sem starvation, sem piorar canal lateral.
- Teste: carga mista interativo+bulk, p95 interativo e AUC juntos.

## Atualização 2026-12-22 — envelope, superado e falsificação
- Envelope externo único com **pacing/padding constante**.
- **Superada:** fila única com backpressure acoplado.
- Critério: AUC próximo de 0,50; próximo passo de validação: 3 nós/rotas WAN reais. Sem claim WAN/ZK até lá.
- **Falsificação 2026-12-22:** separação de filas resolveu p95 interativo, mas o bulk estourou.
- **Próximo ajuste:** controle de admissão/backpressure limitado só na fila bulk interna, mantendo o envelope externo constante.
