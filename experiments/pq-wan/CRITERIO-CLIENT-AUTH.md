# Critério pré-declarado — autenticação de cliente no handshake híbrido (2026-12-22)

Declarado antes da implementação desta fatia. Sem merge sem ordem de
Lucas, custo zero, sem claim WAN/ZK/anonimato: segue
`PASSA_LOCAL_SEM_CLAIM_WAN`. Reprodução do ponto de partida: qualquer
estranho anônimo completa o handshake e `server_verify_client_confirm`
aceita só o HMAC de confirmação — o relay não autentica o cliente
(resíduo declarado no gate de 2026-12-22).

## Critério
- Cliente com identidade Ed25519 de longo prazo assina, com separação
  de domínio, o transcript completo da sessão + identidade do relay +
  sua própria chave pública; prova de 99 B (`CA1`‖pub32‖sig64).
- Relay que exige autenticação só aceita via
  `server_accept_authenticated`: confirmação HMAC válida E prova
  válida E chave do cliente no conjunto pinado (não-vazio).
  Ausente/malformada/não-pinada/adulterada = rejeição (fail-closed),
  sem fallback para o caminho anônimo.
- Replay: prova de uma sessão não vale em outra (transcript inclui
  nonces e chaves efêmeras dos dois lados); prova emitida para outro
  relay também não vale.
- Sem degradação: suite híbrida única e rejeições existentes intactas;
  caminho anônimo v1 continua existindo e explicitamente NÃO
  autenticado (quem exige auth não pode usar só a confirmação).
- Harness WAN3: auth opcional dos dois lados (`client_identity_private`
  no probe, `pinned_client_publics` no serve); padrão inalterado.

## Resíduos declarados (não resolvidos aqui)
- Identidade pinada é estável: o relay linka sessões do mesmo cliente.
  Autenticação ≠ anonimato; tokens cegos/Privacy Pass (follow-up já
  registrado) são o caminho para credencial não-linkável.
- Identidade continua clássica (Ed25519); assinatura PQ (ML-DSA) é
  follow-up. Hello PQ segue reconhecível por tamanho.
- Provisionamento/rotação/revogação das chaves pinadas fora de escopo;
  nenhuma chave real é criada ou commitada nesta fatia.
