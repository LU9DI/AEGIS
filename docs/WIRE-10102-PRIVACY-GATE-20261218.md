# AEGIS Fast wire 1,0102 — checagem de privacidade antes da WAN

Data: 2026-12-18. Pergunta: o padding cap de 1% (wire 1,0102 @256KiB,
PR #245) fica abaixo da barra de privacidade (≥ Tor), a ponto de uma
medição WAN dessa config ter que ser descartada?

## Método e resultado

Classificador determinístico de vazamento por tamanho total
(`experiments/surface-benchmark/wire_privacy_gate.py`, seed 20261218,
20 sites sintéticos, 50 visitas, jitter ±2%, observador vê só bytes
totais no wire). Evidência:
`experiments/surface-benchmark/wire-privacy-gate-20261218.json`.

| Braço | Acurácia classificador | Wire médio |
|---|---|---|
| Fast 1,0102 | **1,000** | 1,0109 |
| Células fixas tipo Tor (modelo) | **1,000** | 1,0117 |
| Célula fixa 4096 (mailbox WAN) | 0,927 | 1,0627 |
| Shielded 2,25× + cover | 0,776 | 2,8811 |

## Veredito honesto

- **Privacidade forte de tamanho: REPROVA em todos os braços**
  (gate ≤0,30; acaso 0,05). Volume total identifica o site mesmo com
  células fixas tipo Tor; só cover comparável à variância do payload
  mudaria isso, ao custo que o DP frontier já falsificou como prático.
- **Fast não é pior que o modelo de células Tor neste eixo**
  (1,000 vs 1,000): o corte de wire 1,10→1,0102 não abriu brecha nova
  de tamanho em relação à quantização tipo Tor. A config não precisa
  ser descartada por padding de tamanho antes de medir WAN.
- O que Fast sacrifica de verdade é **timing/correlação** (shaping
  ≤0,5 ms declarado), não tamanho. Claim "≥ Tor" global segue
  **bloqueado**: Tor medido continua `BLOCKED`, timing/count não
  modelados aqui, e Fast declara sacrifício de anonimato forte.
- Mailbox WAN (célula 4096 + ritmo constante) é transporte separado:
  valida caminho/ASN/padding, não o perfil Fast nem 95%.

## Manifesto WAN completado

`experiments/wan-r0/node.mjs` agora emite `evidence_manifest/v1` com
p50/**p95/p99** AEGIS e surface, **goodput_ratio** (células entregues
AEGIS/surface) + goodput Mbit/s, **perdas reais** dos dois braços
(surface antes engolia erro em silêncio), commit SHA/dirty do
Actions, `license_spdx: null` (teto pass-with-restrictions).
Loopback local: 5/5 probes, perdas 0, p99 presente, exit 0.

Non-claims: sem claim WAN/95%/anonimato/ZK; ajuste RACK-TLP/pacing só
sobre cauda real da run WAN, nunca sobre esta simulação.
