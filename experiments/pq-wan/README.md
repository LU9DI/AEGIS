# PQ handshake + WAN 3 nós + anti-Sybil + identidade PQ (fatias 2026-12-22)

Research only; nada aqui é importado pelo pacote nem ligado no caminho
padrão. Critério pré-declarado: `CRITERIO.md`. Doc do gate:
`docs/PQ-HANDSHAKE-WAN3-GATE.md`. Sem claim WAN/ZK — segue
`PASSA_LOCAL_SEM_CLAIM_WAN`.

- `hybrid_handshake.py` — X25519 + ML-KEM-768, suite única fail-closed
  (downgrade rejeitado antes de derivar chave), transcript assinado
  Ed25519 pinado, HKDF sobre os dois segredos. Autenticação de
  cliente opt-in fail-closed (`client_finish_authenticated` /
  `server_accept_authenticated`, critério em
  `CRITERIO-CLIENT-AUTH.md`): prova de 99 B sobre o transcript,
  chave pinada obrigatória, sem fallback anônimo; identidade estável
  linka sessões no relay (≠ anonimato). Requer
  `cryptography>=50` (extra `onion-lab`); sem a lib, recusa em vez de
  degradar para clássico.
  Identidade híbrida v2 (critério em `CRITERIO-PQ-IDENTIDADE.md`):
  suite separada `...-ed25519-mldsa65-v2`, relay e cliente com prova
  dual Ed25519+ML-DSA-65 (AND) sobre transcript + chaves híbridas,
  aceitação só com chave híbrida pinada de 1984 B
  (`server_accept_hybrid_authenticated`, prova CA2 de 5360 B),
  downgrade v1↔v2 rejeitado nos dois sentidos, sem fallback
  clássico. Overhead local medido: 2667→11269 B no fio e p50
  0,95→2,13 ms (CPU compartilhada, n=100; não é WAN). Identidade
  pinada segue linkável (não-linkabilidade é a fatia Privacy Pass
  abaixo, separada). Coexiste com a via da main #261 (suite v1,
  relay clássico 32 B, cliente PQ CA2 pinado em par
  `server_accept_authenticated_pq`): mesmo formato CA2, mas
  mensagem/transcript e tamanhos de pin distintos — nenhum
  verificador aceita a prova do outro.
- `admission_global.py` — buckets peer⊂grupo⊂pool⊂global; grupos não
  registrados dividem um pool de probation (10%), então inventar
  grupos/identidades não multiplica a cota (limite formal no módulo).
- `privacy_pass.py` — tokens cegos estilo Privacy Pass (assinatura
  cega RSA RSABSSA-SHA384-PSS, RFC 9474; critério em
  `CRITERIO-PRIVACY-PASS.md`): emissor assina sem ver o nonce, resgate
  de uso único com nullifier e loja com teto fail-closed. Protótipo
  de pesquisa (pow Python não é constant-time, RSA não é PQ, wire não
  é RFC 9578); não ligado em admissão/handshake.
- `wan3_harness.py` — probe/serve com handshake PQ + eco AEAD sobre
  UDP direto (Tailscale/WireGuard/público) ou TURN (RFC 8656 subset).
  Credenciais só por env; via v2 opcional dos dois lados
  (`hybrid_identity_private`/`pinned_hybrid_client_publics`,
  relatório marca `identity_hybrid`). Sem gate items,
  `--check-config` sai 2.

```sh
python3 -m pytest experiments/pq-wan/test_pq_wan.py -q   # também no CI via testpaths
python3 experiments/pq-wan/wan3_harness.py --check-config --transport turn
```

- `cloudflare_turn.py` — suporte Cloudflare TURN: key só por env do
  cofre (`AEGIS_CLOUDFLARE_TURN_KEY_ID`/`_API_TOKEN`), geração de
  credenciais efêmeras (TTL 60–86400 s, padrão 3600) com validação
  fail-closed e segredo redigido de repr/erro/log; alternativa
  pré-gerada `AEGIS_TURN_*` mantida. Testes offline com mock HTTP em
  `test_cloudflare_turn.py`. Passo mínimo do Lucas:
  `docs/CLOUDFLARE-TURN.md`.

Gate de Lucas para WAN real: criar a TURN key gratuita no dashboard
Cloudflare e guardar no cofre/env de cada nó (nunca chat/repo; parar
se pedir cartão), ou fornecer 3 endereços Tailscale/WireGuard em
redes distintas. Nenhuma conta/key/host foi criada por agente;
nenhuma medição WAN é alegada — segue `PASSA_LOCAL_SEM_CLAIM_WAN`.
