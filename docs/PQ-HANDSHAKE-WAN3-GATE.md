# Gate — handshake híbrido PQ, WAN 3 nós, anti-Sybil muitos grupos

Data: 2026-12-22. Estado: **fatia em PR, sem merge sem ordem de Lucas,
custo zero, sem claim WAN/ZK** (`PASSA_LOCAL_SEM_CLAIM_WAN` mantido).
Critério pré-declarado em `experiments/pq-wan/CRITERIO.md`; código e
testes em `experiments/pq-wan/` (fora do inventário travado
`tests==27`/`src==43`, coletados no CI via `testpaths`).

## Reprodução do ponto de partida (antes)

- ML-KEM/Kyber: **zero ocorrências** em `src/`, `tests/`,
  `experiments/c4-admission` — só X25519 clássico (ntor/telescoping).
- Sybil em muitos grupos: declarado não resolvido no gate C4
  (quem controla g grupos fica com g/G; custo de identidade fora).
- TURN: nenhuma conta/key criada; OpenRelay static-auth morto.
  Criar key é gate de Lucas (dashboard → cofre/env, nunca chat/repo).

## H1 — handshake híbrido X25519 + ML-KEM-768 (implementado)

Suite única `aegis-hybrid-x25519-mlkem768-v1`, sem fallback: oferta
só-clássica, só-PQ, desconhecida, truncada ou com campo extra é
rejeitada **antes** de derivar chave. Segredo =
HKDF-SHA256(ss_x25519‖ss_mlkem768, salt=hash do transcript completo);
relay assina o transcript com Ed25519 pinado pelo cliente; confirmação
HMAC dos dois lados. X25519 não-canônico/low-order rejeitado.
KAT RFC 7748; ML-KEM-768 pk 1184 B / ct 1088 B / ss 32 B (FIPS 203),
seed determinística reproduz a pk. Hellos de 1.284 B por lado
(fragmentados no harness). Tempo local do handshake completo
(keygen+encaps/decaps+assinatura, CPU compartilhada, n=100):
p50 ≈ 1,15 ms — número local ruidoso, não é medição WAN.
Resíduo original: isto é acordo de chave entre dois nós; não
autenticava o cliente (fechado em H4 abaixo, opt-in), não esconde
metadados de tamanho/tempo (hello PQ é reconhecível), e a identidade
Ed25519 continua clássica (assinatura PQ, ex. ML-DSA, é follow-up).

## H2 — WAN real 3 nós (harness pronto; medição bloqueada no gate)

`wan3_harness.py`: probe/serve (handshake PQ + eco ChaCha20-Poly1305,
RTT p50/p95, integridade, falhas mantidas) sobre UDP direto
(Tailscale/WireGuard/público) ou TURN RFC 8656 (Allocate com
credencial longa, CreatePermission, Send/Data indications;
credenciais só por `AEGIS_TURN_USERNAME/PASSWORD`, nunca logadas).
`--check-config` sem endpoints/credenciais: exit 2 `BLOCKED` listando
o gate, sem tocar a rede. `is_wan_measurement` só com 3 endpoints
não-loopback distintos + atestado de redes distintas; loopback é
`local_only`. Testes locais: transporte em memória e TURN fake
(allocate 401→autenticado→relay) com eco íntegro — **não** é WAN.
Critério da campanha: 30/30 handshakes/hop, integridade 100%,
p50/p95 e goodput com falhas mantidas.

**Bloqueio exato / passo mínimo de Lucas (um dos dois):**
1. Criar TURN key grátis no dashboard Cloudflare (ou autorizar conta
   Metered grátis) e guardar servidor/usuário/senha no cofre/env dos
   nós — nunca no chat/repo; ou
2. fornecer 3 endereços Tailscale/WireGuard de nós em redes distintas.
Sem isso, nenhum número WAN existe e nenhum é inventado.

## H3 — anti-Sybil muitos grupos (limite formal)

Buckets peer⊂grupo⊂pool⊂global, débito tudo-ou-nada. Registrados:
pool de 90%, grupo ≤ pool/G_reg. Não registrados: **um** pool de
probation de 10% para todos os grupos inventados — limite testado
com 100 grupos×20 identidades: admitidos ≤ `15·T + 8 + 1` (total
150/s), independente do nº de grupos. Vítima registrada ≥95%
admitida sob flood de probation (50 grupos) no cenário
determinístico. Estado rastreado com teto (peers/grupos), excesso
rejeitado com sinal. Resíduo declarado: g grupos *registrados*
dão até g/G_reg do pool registrado — fechar isso exige custo de
identidade no registro, fora deste modelo.

## Follow-up registrado (não implementado): tokens cegos / Privacy Pass

Desenho futuro, sem implementação sem desenho aprovado: emissão de
tokens cegos (Privacy Pass, RFC 9576/9577) como custo de registro de
grupo/peer — emissor separado do relay, token de uso único com
nullifier anti-replay, lote emitido em janela para não correlacionar
emissão↔uso, e o pool de probation como caminho sem token. Questões
abertas antes de codar: quem emite, custo por token (PoW/pagamento/
convite), linkabilidade por timing de emissão, e revogação. É a peça
que limitaria g (grupos registrados por atacante) no H3.

## H4 — autenticação de cliente pinada (fatia 2026-12-22, em PR)

Critério pré-declarado em `experiments/pq-wan/CRITERIO-CLIENT-AUTH.md`.
Reprodução antes: estranho anônimo qualquer completava o handshake e
o relay aceitava só o HMAC de confirmação. Agora, relay que exige
cliente conhecido aceita **só** via `server_accept_authenticated`:
confirmação HMAC válida **e** prova de 99 B (`CA1`‖pub32‖sig64) —
assinatura Ed25519 de longo prazo do cliente, com separação de
domínio, sobre transcript completo + identidade do relay + chave do
cliente — **e** chave no conjunto pinado não-vazio. Ausente,
malformada, não-pinada, adulterada, replay de outra sessão ou prova
para outro relay: rejeição fail-closed, sem fallback anônimo. O
caminho anônimo v1 segue existindo e explicitamente não autenticado.
Harness WAN3 ganhou auth opcional dos dois lados
(`client_identity_private`/`pinned_client_publics`); padrão
inalterado, relatório marca `client_authenticated`. Custo local
(CPU compartilhada, n=100): handshake completo p50 ≈0,75 ms anônimo
vs ≈0,97 ms autenticado — número local ruidoso, não é WAN. Testes:
20 passed, 1 skipped (UDP do sandbox) em `experiments/pq-wan/`.

Resíduos: identidade pinada é estável — o relay linka sessões do
mesmo cliente (autenticação ≠ anonimato; tokens cegos/Privacy Pass
seguem o follow-up não-linkável). Identidade continua clássica
(Ed25519; ML-DSA fechado na via v2 do H5 abaixo). Provisionamento/rotação/revogação das
chaves pinadas fora de escopo; nenhuma chave real criada/commitada.
WAN real segue bloqueada no mesmo gate de Lucas (H2).

## H5 — identidade híbrida Ed25519+ML-DSA-65 (fatia 2026-12-22, em PR)

Critério pré-declarado em `experiments/pq-wan/CRITERIO-PQ-IDENTIDADE.md`.
Reprodução antes (main `0cf721a`): acordo PQ, mas identidade 100%
clássica — assinatura do relay de 64 B e prova de cliente de 99 B,
ambas só Ed25519; quebrar Ed25519 forjava as duas pontas pinadas.
Agora a via v2 (suite única
`aegis-hybrid-x25519-mlkem768-ed25519-mldsa65-v2`, ofertada sozinha e
vinculada ao transcript) exige prova dual AND nas duas pontas: relay
dual-assina transcript + sua chave híbrida inteira (Ed25519 pk 32 B ‖
ML-DSA-65 pk 1952 B = 1984 B pinados; pin clássico de 32 B rejeitado)
e o cliente prova com `CA2` de 5360 B (pk híbrida + sig Ed25519 64 B
+ sig ML-DSA-65 3309 B) sobre transcript + chave do relay + chave do
cliente. Relay que exige identidade PQ só aceita via
`server_accept_hybrid_authenticated` (HMAC + prova dual + pin híbrido
não-vazio). Downgrade v1↔v2 nos dois sentidos, SH1 na via v2, prova
CA1, chave só-Ed25519, adulteração em qualquer metade, replay,
cross-relay e mix-and-match (Ed de A + ML-DSA de B): rejeição
fail-closed, sem fallback clássico/anônimo. A via v1 segue existindo
e explicitamente clássica na identidade. Harness WAN3 ganhou a via v2
opcional dos dois lados (relatório marca `identity_hybrid`); padrão
inalterado. Overhead local (CPU compartilhada, n=100, não é WAN):
fio 2667→11269 B (+8602 B, 4,2×; CH 1284→1300, SH 1284→4609, prova
99→5360) e handshake completo autenticado p50 0,95→2,13 ms. Testes:
26 passed, 1 skipped (UDP do sandbox) em `experiments/pq-wan/`.

Resíduos: identidade pinada continua estável/linkável no relay
(autenticação ≠ anonimato; Privacy Pass/tokens cegos são fatia
separada já na main, não ligados a esta via de identidade). Hello/prova PQ reconhecíveis por
tamanho, sem padding nesta fatia. Provisionamento/rotação/revogação
fora de escopo; nenhuma chave real criada/commitada; sem auditoria
independente da composição. WAN real segue bloqueada no mesmo gate
de Lucas (H2); sem claim WAN/ZK.
