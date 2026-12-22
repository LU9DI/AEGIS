# Critério pré-declarado — PQ handshake + WAN 3 nós + anti-Sybil (2026-12-22)

Declarado antes da rodada. Sem merge sem ordem de Lucas, custo zero,
sem claim WAN/ZK: segue `PASSA_LOCAL_SEM_CLAIM_WAN` até medição WAN
real com 3 nós em redes distintas.

## H1 — handshake híbrido X25519 + ML-KEM-768 (fail-closed)
- Suite única `aegis-hybrid-x25519-mlkem768-v1`; oferta sem ela, só
  X25519, só ML-KEM, suite desconhecida ou campo truncado/extra:
  rejeição antes de derivar chave (sem fallback clássico).
- Segredo de sessão = HKDF-SHA256(ss_x25519 || ss_mlkem768) com
  transcript completo (ofertas, nonces, chaves, ciphertext) no salt;
  adulterar qualquer campo muda a chave e quebra a confirmação.
- Relay autentica o transcript com Ed25519 pinado pelo cliente;
  assinatura de outra identidade = rejeição.
- X25519: KAT RFC 7748; chave pública não-canônica/low-order rejeitada.
- ML-KEM-768: tamanhos FIPS 203 (pk 1184, ct 1088, ss 32) e
  encaps/decaps consistentes; seed determinística reproduz a pk.

## H2 — harness WAN 3 nós pronto, sem inventar medição
- Transporte datagrama direto (IP Tailscale/WireGuard/público) ou via
  TURN (RFC 8656: allocate c/ credencial longa, CreatePermission,
  Send/Data indications), credenciais só por env, nunca logadas.
- `--check-config` sem endpoints/credenciais: exit 2 `BLOCKED`
  listando o gate exato de Lucas, sem tocar a rede.
- `is_wan_measurement=true` só com 3 endpoints não-loopback distintos
  + atestado do operador de redes distintas; loopback/mesmo host =
  `local_only`, nunca WAN.
- Critério da campanha real (quando houver key/hosts): 30/30
  handshakes PQ, integridade AEAD 100%, p50/p95 RTT e goodput
  reportados com falhas mantidas; sem isso, nenhum número WAN.

## H3 — anti-Sybil muitos grupos (limite formal, sem claim indevido)
- Buckets aninhados peer ⊂ grupo ⊂ pool ⊂ global, débito tudo-ou-nada.
- Grupos não registrados dividem UM pool de probation (10% do total):
  criar N grupos/identidades novos não multiplica a cota além de
  `probation_rate*T + burst_pool` — limite testado com 100 grupos.
- Registrados têm pool próprio (90%): flood de probation não seca a
  vítima registrada (≥95% admitida no cenário determinístico).
- Resíduo declarado: quem obtém g grupos *registrados* fica com até
  g/G_reg do pool registrado; custo de identidade/registro (PoW,
  convite, Privacy Pass) segue pré-requisito fora deste modelo.
- Memória limitada: teto de peers/grupos rastreados, excesso rejeitado
  com sinal (nunca crescimento ilimitado por Sybil).

## Fora de escopo agora
Tokens cegos/Privacy Pass: só desenho/follow-up no doc do gate,
sem implementação sem desenho aprovado.
