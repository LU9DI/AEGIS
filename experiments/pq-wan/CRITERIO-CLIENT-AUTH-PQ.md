# Critério pré-declarado — autenticação de cliente híbrida PQ (2026-12-22 noite)

Declarado antes da implementação. Sem merge sem ordem de Lucas, custo
zero, sem claim WAN/ZK/anonimato: segue `PASSA_LOCAL_SEM_CLAIM_WAN`.
Fecha o resíduo declarado em CRITERIO-CLIENT-AUTH.md: "Identidade
continua clássica (Ed25519); assinatura PQ (ML-DSA) é follow-up".
Dedup ao vivo: zero ML-DSA no repo; runner WAN3 já é o PR #260 (não
duplicar); blind-quota local de 18/12 é PIR, não esta fatia.

## Critério (fail-closed, híbrida de verdade)
- Prova v2 `CA2`: Ed25519 **e** ML-DSA-65 (FIPS 204, via cryptography
  já exigida >=50; nenhuma dependência nova), ambas assinando mensagem
  com separação de domínio própria (`aegis-hybrid-client-auth-v2`)
  sobre transcript da sessão + identidade do relay + **as duas**
  chaves públicas do cliente. Uma assinatura só nunca basta: quebrar
  Ed25519 não forja, quebrar ML-DSA não forja.
- Pin é o **par** (ed_pub, mldsa_pub): mix-and-match (ed de A +
  mldsa de B, mesmo com assinaturas válidas) = rejeição. Conjunto
  pinado vazio/malformado = rejeição.
- Sem downgrade: relay que exige v2 aceita só via
  `server_accept_authenticated_pq`; prova CA1 (clássica), anônima,
  truncada, adulterada, de outra sessão ou de outro relay = rejeição,
  sem fallback.
- Caminhos existentes intactos: anônimo v1 e CA1 continuam existindo
  e explicitamente rotulados; quem exige PQ não pode cair neles.
- Tamanhos fixos validados antes de verificar: prova 5360 B
  (3+32+1952+64+3309).

## Resíduos declarados
- Identidade pinada segue estável/linkável (autenticação != anonimato;
  Privacy Pass segue follow-up). Prova grande (5360 B) é reconhecível
  por tamanho. Identidade do relay segue Ed25519 clássica (fatia
  separada, muda wire do ServerHello). Provisionamento/rotação/
  revogação fora de escopo; nenhuma chave real criada/commitada.
