# Critério pré-declarado — campanha WAN3 30/30 (2026-12-22)

Declarado antes de qualquer corrida real. Sem merge sem ordem de Lucas,
custo zero, sem conta/key/host novo, sem claim WAN/ZK/anonimato: segue
`PASSA_LOCAL_SEM_CLAIM_WAN` até uma campanha real passar neste critério.

## O que faltava

`wan3_harness.py` expunha só `--check-config` (probe/serve de 1 handshake
existiam como funções, sem runner de campanha nem veredito). Sem runner,
quando o gate de Lucas abrisse não haveria como produzir a evidência
30/30 por hop de forma repetível — cada corrida seria script improvisado.

## Critério (congelado; mudar exige novo critério declarado antes)

- Hops obrigatórios: `initiator->middle`, `initiator->exit`,
  `middle->exit`. Como nenhum vantage enxerga os 3, a campanha roda em
  dois vantages (initiator: 2 hops; middle: 1 hop) e os relatórios se
  juntam com `--merge`. Hop faltando/duplicado no merge = FAIL.
- Por hop: **30/30 handshakes híbridos** X25519+ML-KEM-768 independentes
  (sem retry que apague falha; falha fica no relatório), cada um com eco
  AEAD (padrão 10 trials × 1024 B) e **integridade 100%**.
- Reportados por hop: handshake p50/p95, eco RTT p50 (mediana dos p50 por
  sessão) / p95 (máximo dos p95 por sessão, conservador), goodput
  (bytes de eco íntegros / tempo total do hop).
- `PASS_WAN` só com os 3 hops passando **e** 3 endpoints de nó distintos
  não-loopback **e** atestado do operador de redes distintas.
  Loopback/duplicado/sem atestado = `LOCAL_ONLY`, nunca WAN.
  Config faltando = `BLOCKED` (exit 2) sem tocar a rede.
  Dublês em memória = `OFFLINE_FAKE`, nunca WAN e não mergeável.
- Credenciais só por env (`AEGIS_TURN_*`; identidade privada do nó só
  `AEGIS_NODE_IDENTITY_PRIVATE_HEX`), nunca em relatório/log/chat/repo.
  Identidade pública pinada por hop (64 hex) é obrigatória — sem pin,
  BLOCKED. `--serve` sem env de identidade gera efêmera e imprime a
  pública para pinar (declarado não-persistente).
- TURN serve exige `--peer-relayed`: os dois lados alocam primeiro e
  trocam os endereços relayed fora de banda (limite do subset RFC 8656
  atual, declarado — não é claim de interoperabilidade TURN geral).

## Como rodar quando o gate abrir (gate segue de Lucas)

1. Lucas cria a TURN key gratuita (Cloudflare) no cofre/env dos nós, ou
   fornece 3 endereços Tailscale/WireGuard em redes distintas, e ratifica
   (ou não) relay TURN como 3ª rota — relay prova WAN via ASN terceiro,
   não endpoint independente.
2. Em middle e exit: `wan3_campaign.py --serve <host:port> --sessions 30`
   (anotar `identity_public_hex` de cada um).
3. No initiator: `--endpoint` ×3 + `--hop initiator->middle=...` +
   `--hop initiator->exit=...` + `--distinct-networks-attested`
   (+ `--transport turn` se for o caso) `--out initiator.json`.
4. No middle: idem com `--hop middle->exit=...` `--out middle.json`.
5. `--merge initiator.json middle.json` → veredito único.

## Resíduos declarados

- PASS_WAN é medição de transporte entre 3 nós; não prova anonimato,
  resistência a correlação, ZK nem escala (coorte ≥1.000 segue outro gate).
- Identidade do relay é Ed25519 clássica pinada; cliente segue anônimo
  neste caminho (autenticação de cliente é fatia separada).
- Goodput é de eco ping-pong sequencial, não throughput saturado.
