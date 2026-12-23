# Critério pré-declarado — identidade híbrida Ed25519+ML-DSA-65 (2026-12-22)

Declarado antes da implementação desta fatia. Sem merge sem ordem de
Lucas, custo zero, sem claim WAN/ZK/anonimato: segue
`PASSA_LOCAL_SEM_CLAIM_WAN`. WAN real continua gate de Lucas (TURN key
no cofre ou 3 endereços); nenhuma conta/key/host é criada aqui.

## Reprodução do ponto de partida (antes, main 0cf721a)

O acordo de chave já é híbrido (X25519+ML-KEM-768), mas a identidade
das duas pontas é 100% clássica: assinatura do relay de 64 B e prova
de cliente de 99 B, ambas só Ed25519, aceitas por
`server_accept_authenticated`. Um CRQC que quebre Ed25519 forja relay
e cliente pinados sem tocar o ML-KEM — sigilo PQ com identidade
clássica. É o resíduo declarado em `CRITERIO-CLIENT-AUTH.md`
("assinatura PQ (ML-DSA) é follow-up").

## Critério

- Identidade híbrida = Ed25519 (pk 32 B) ‖ ML-DSA-65 (pk 1952 B,
  FIPS 204; sig 3309 B), 1984 B no fio. As duas assinaturas são
  exigidas sempre (AND, nunca OR): quebrar um algoritmo só não basta
  para forjar, e nenhum dos dois é opcional na via PQ.
- Via nova e separada, suite única
  `aegis-hybrid-x25519-mlkem768-ed25519-mldsa65-v2` ofertada sozinha
  no ClientHello e vinculada ao transcript: servidor v2 rejeita
  oferta v1/clássica/mista antes de derivar chave; cliente v2 rejeita
  ServerHello v1 (SH1) como downgrade; servidor v1 rejeita oferta v2.
  A via v1 continua existindo e explicitamente clássica na identidade
  — quem exige identidade PQ não pode cair para ela.
- Relay: assina com as duas chaves (domínio próprio) o transcript
  completo + sua chave híbrida pública inteira. Cliente só aceita
  com a chave híbrida pinada (1984 B; pin clássico de 32 B é
  rejeitado) e as duas assinaturas válidas.
- Cliente: prova `CA2`‖pk_híbrida(1984)‖sig_Ed25519(64)‖
  sig_ML-DSA-65(3309) = 5360 B, as duas assinaturas sobre domínio
  próprio + transcript + chave híbrida do relay + chave híbrida do
  cliente. Relay que exige identidade PQ só aceita via
  `server_accept_hybrid_authenticated`: HMAC válido E prova válida E
  chave híbrida no conjunto pinado não-vazio. Ausente, malformada,
  não-pinada, adulterada em qualquer metade, replay de outra sessão,
  prova para outro relay, prova v1 (CA1) ou chave só-Ed25519 no
  cliente: rejeição fail-closed, sem fallback clássico/anônimo.
- Mix-and-match: compor pk/sigs de identidades distintas (Ed de A +
  ML-DSA de B) não passa — o pin é sobre os 1984 B inteiros e as
  duas assinaturas verificam sob essa chave composta.
- Harness WAN3: via híbrida opcional dos dois lados
  (`hybrid_identity_private`/`pinned_hybrid_client_publics` no serve,
  equivalentes no probe), relatório marca `identity_hybrid`; padrão
  v1 inalterado. Fragmentação existente comporta SH2/CA2 (< 8 KB).
- Overhead medido localmente (bytes no fio + tempo p50, CPU
  compartilhada, número local ruidoso, não é WAN) e registrado no
  gate. Nenhuma chave real criada/commitada; provisionamento,
  rotação e revogação fora de escopo.

## Resíduos declarados (não resolvidos aqui)

- Identidade pinada continua estável e linkável no relay
  (autenticação ≠ anonimato); Privacy Pass/tokens cegos seguem só
  desenho, sem implementação nesta fatia.
- Hello/prova PQ são reconhecíveis por tamanho (5360 B de prova);
  sem padding/cover nesta fatia.
- ML-DSA-65 via `cryptography>=50` (extra `onion-lab`); sem a lib ou
  sem ML-DSA, a via v2 recusa em vez de degradar. Sem auditoria
  independente da composição; sem claim WAN/ZK.
