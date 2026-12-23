# Critério pré-declarado — tokens cegos / Privacy Pass (2026-12-22 noite)

Declarado antes da implementação. Autorização: Lucas, 2026-12-22 22:33
BRT (destrave AEGIS) + ordem de prosseguir a noite sem pausas, custo
zero. Sem merge sem ordem de Lucas. Sem claim WAN/ZK/anonimato: segue
`PASSA_LOCAL_SEM_CLAIM_WAN`; WAN real continua gate de Lucas (TURN
key), nenhuma conta/key/host criada.

Dedup ao vivo em main `bb6a064` (#260 runner WAN3 e #261 CA2
mergeados): identidade híbrida do relay já é o PR aberto #262 (não
duplicar); Privacy Pass é só desenho/follow-up em
`docs/PQ-HANDSHAKE-WAN3-GATE.md` ("sem implementação sem desenho
aprovado") e resíduo declarado de `CRITERIO-CLIENT-AUTH-PQ.md`
(identidade pinada linka sessões). Esta fatia é esse desenho,
research-only, fora do caminho padrão.

## Modelo
- Adversário: relay/emissor curiosos ou conluiados tentando linkar
  emissão↔uso e reutilizar token; cliente tentando forjar/reusar.
- Propriedade buscada (local, medida por teste): emissor assina sem
  ver o nonce (cegamento), uso único via nullifier, fail-closed em
  adulteração/replay/cross-key/cross-epoch. NÃO é anonimato de rede:
  timing, IP, tamanho e janela de emissão seguem vazando (lote em
  janela é requisito operacional, fora do código).

## Critério (fail-closed)
- Construção padronizada, sem cripto inventada: assinatura cega RSA
  RSABSSA-SHA384-PSS-Randomized (RFC 9474), RSA >= 2048, e=65537,
  salt PSS 48 B; assinatura final conferida pela verificação PSS da
  `cryptography` (>=50, dependência já existente; nenhuma nova).
- Mensagem preparada com separação de domínio própria
  (`aegis-privacy-pass-v1`) + key_id do emissor + epoch (8 B) +
  nonce aleatório de 32 B. Token resgatado: epoch+nonce+assinatura.
- Emissor rejeita blinded malformado (tamanho, 0, 1, n-1, >= n) sem
  assinar. Cliente rejeita blind_sig que não descega para assinatura
  PSS válida. Resgate rejeita: assinatura/nonce/epoch adulterados,
  outra chave, epoch fora da janela aceita, tamanhos errados.
- Nullifier = SHA-256(domínio || key_id || epoch || nonce), gravado
  no primeiro resgate; segundo resgate do mesmo token (mesmo com
  outro cegamento/assinatura) = rejeição. Loja de nullifiers com
  teto: cheia = rejeita token novo (nunca expulsa nullifier de epoch
  ainda aceito, o que reabriria replay); poda só de epochs expirados.
- Dois cegamentos do mesmo token produzem blinded diferentes (emissor
  não vê o nonce nem reconhece o token no resgate pelo blinded).

## Resíduos declarados
- `pow` modular em Python puro não é constant-time: protótipo de
  pesquisa, NÃO produção; produção exige implementação vetada de
  RFC 9474/9578 (wire aqui não é o do RFC 9578) e auditoria.
- RSA é clássico: token forjável por quem quebrar RSA (Shor) — não é
  PQ; validade curta por epoch limita a janela. Emissor único é
  ponto de confiança (emite ilimitado se quiser; custo por token —
  PoW/convite/pagamento — segue decisão fora do código). Sem
  revogação além de expirar epoch/chave. Nenhuma chave real
  criada/commitada; integração com admissão/handshake fora de escopo.
