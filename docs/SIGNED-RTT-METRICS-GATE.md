# Métricas RTT assinadas por medidores — gate (modelo pareado)

Data: 2026-12-17 · Sem host/custo, sem claim de WAN/95%/ZK.

Gap: `docs/ROADMAP.md` item 1 — validação por piso geométrico limita
a mentira, mas atacante tolerante ao limiar anunciando RTT plausível
(no piso) ainda captura mediana de 40% das seleções vs 4% de baseline
(`experiments/RTT-ADAPTIVE-FORGERY-REPORT-v0.27.md`); o remédio
registrado é métrica medida/assinada no diretório, que não existia.
Dedupe ao vivo 2026-12-17: nenhum código de métrica assinada no repo;
PRs abertos são ablação/correlação/docs. Assinatura do próprio relay
não resolve (ele assina a própria mentira) — quem assina é medidor
independente.

## Fatia

`experiments/native-dataplane/signed_rtt_metrics.py`: 3 medidores
sondam cada relay e assinam `(medidor, relay, rtt_ms, epoch)`; o
verificador aceita RTT só como mediana de ≥2 medidores distintos em
epoch fresco (idade ≤2), com high-water mark persistível por
`(medidor, relay)` — replay de epoch antigo e conflito no mesmo
epoch são rejeitados fail-closed. Auto-assinatura do relay, medidor
desconhecido, tag adulterada, stale/futuro e schema extra também.
Sem quórum, o relay cai para a estimativa geométrica (nunca para
auto-report). Autenticidade aqui é HMAC-SHA256 com chave do medidor
detida pelo verificador — modelo de autenticidade (o relay não tem a
chave, não forja); produção exige Ed25519 como em
`src/anonlab/directory.py`, pois verificador HMAC também forja.
Modelo pareado semeado, topologias idênticas nos braços; **não** é
WAN/netem. Atacante por papel: perto no mapa (piso 18 ms), RTT real
90 ms, auto-reporta no piso. Honestos: piso U(20,50), real
piso×U(1,3; 2,2); ruído de medição σ=3%.

## Gate pré-registrado nesta fatia

1. Auto-report forjado captura ≥3× baseline honesto (ameaça real).
2. Assinado ≤ baseline + 0,03.
3. Colusão de 1/3 medidores ≤ baseline + 0,05 (mediana limita).
4. Zero relay honesto rejeitado; bateria de forja 100% rejeitada.

## Medido (modelo pareado, 400 trials, gate PASS)

| braço | captura |
|---|---:|
| baseline honesto | 0,000 |
| auto-report forjado (no piso) | 1,000 |
| **assinado (quórum 2/3, mediana)** | **0,000** |
| assinado, 1/3 medidores coludindo | 0,000 |
| assinado, 2/3 coludindo | 1,000 (quebra — sensibilidade honesta) |

Sweep do RTT real do atacante (200 trials/ponto): assinado acompanha
o baseline em todos — 30 ms: honesto 0,995 / assinado 0,995;
45 ms: 0,115 / 0,110 (colusão 1/3: 0,155); 60–90 ms: 0 / 0;
forjado = 1,000 em todos. Relay honesto rejeitado: 0/9.600.
Bateria de forja: 9 rejeições (tag, stale/futuro ×3, medidor
desconhecido/auto-assinatura ×2, conflito mesmo epoch, schema,
replay). Custo modelo: 3 reports × ~40 B por relay por epoch.

Limites: medidores precisam existir e ser independentes de verdade
(quem opera, quantos, rotação de chave = decisão de Lucas/operador);
medição ativa pode ser detectada/priorizada pelo relay (medir pelo
caminho real vs sonda dedicada não modelado); estado anti-replay
aqui é em memória exportável, persistência durável é fatia seguinte;
HMAC ≠ assinatura pública (ver acima). Não promove claim algum:
sem WAN, sem 95%, sem ZK; bulk 1 salto não é anônimo vs relay;
PIR só controle.

Reproduzir: `python3 signed_rtt_metrics.py --selftest` e
`python3 -m unittest test_signed_rtt_metrics` em
`experiments/native-dataplane/`.
