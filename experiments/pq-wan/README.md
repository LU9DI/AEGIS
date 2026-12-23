# PQ handshake + WAN 3 nós + anti-Sybil (fatia 2026-12-22)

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
  Credenciais só por env. Sem gate items, `--check-config` sai 2.

```sh
python3 -m pytest experiments/pq-wan/test_pq_wan.py -q   # também no CI via testpaths
python3 experiments/pq-wan/wan3_harness.py --check-config --transport turn
```

Gate de Lucas para WAN real: criar a TURN key (Cloudflare/Metered) no
dashboard e guardar no cofre/env de cada nó (nunca chat/repo), ou
fornecer 3 endereços Tailscale/WireGuard em redes distintas. Nenhuma
conta/key/host foi criada nesta fatia; nenhuma medição WAN é alegada.
