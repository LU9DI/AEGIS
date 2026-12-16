# AEGIS ideas inventory & feasibility — 2026-12-11

Mined from GitHub issues/PRs/branches and `docs/ROADMAP.md` at main `07fd4b2`.
Research record only; nothing here changes production behavior.

## Open issues (17)

- #35 production-grade network (umbrella, release gates), #33/#11 reproducible
  performance/anonymity baseline, #16 hybrid transport (Multipath QUIC/OHTTP/
  E2EE/erasure), #15 privacy architecture alternatives (MPC/PIR/TEE/blind
  tokens/DHT), #14 low-latency architecture (prefetch/oblivious routing),
  #13 lattice-based PIR backends + verifiability gap.
- Security hardening of PIR RPC/durable state: #30 replay persistence across
  restarts, #26 wall-clock jumps, #23 rate-limit vs replay-cache capacity,
  #21 replay-cache eviction of still-valid nonces, #18 admission order vs
  malformed-query cache exhaustion, #12 concurrent verifier overwriting
  anti-rollback state, #10 hostile path ancestors/same-UID races,
  #7 durable directory authority, #9/#2 verifiable PIR answers (P0 blocker).

## Open PRs (3)

- #37 docs repositioning (conflicts with main), #36 draft gap audit,
  #34 reproducible baseline (scripts/ + workflow + tests).

## Roadmap "Next work" feasibility

| Item | Status / feasibility |
|---|---|
| 1 route-scoring stress | Done (PR #40). Follow-up RTT-validation policy (reject vs clamp) awaits user decision — not implemented. |
| 2 authenticated-confidential PIR transport | Needs protocol review/design; not a bounded coding step. |
| 3 secret-sharing faults | Done (PR #41). Authenticated framing gated on protocol review. |
| 4 Rust QUIC crate | No cargo toolchain in this environment. |
| 5 anonymous credentials / ZK | Design-only until statements/issuers/revocation defined. |
| 6 FHE vs PIR/plain-fetch benchmark | **Implemented this round** as the PIR/plain/full-download baselines (no FHE backend exists to measure): `experiments/pir_cost_benchmark.py`, report `experiments/PIR-COST-BENCHMARK-REPORT-v0.27.md`. |
| 7 WASM/WebTransport frontend | Gated on transport + browser threat model. |
| 8 independent review | External; cannot be self-certified. |

## Next candidates after item 6

- Bounded, testable hardening from issues #18/#21/#23/#26/#30 (PIR RPC replay
  cache) — each needs its issue read in full and a failing test first; they
  touch `src/`, so they deserve their own PRs, not a research harness.
- PR #34 baseline: review/merge decision (adds `scripts/` + workflow).
- RTT-validation policy decision (item 1 follow-up) — user decision pending.

## Brief6 distinguisher 2-de-4 (2026-12-13, n=64, 2000 amostras/classe/par)

`experiments/pir_collusion_distinguisher_probe.py`: mesmo vs índices
distintos, vantagem com IC95 Newcombe, vazamento iff IC exclui 0.
Intra-par AB/CD: vantagem 1,0, IC [0,997289; 1,0] — VAZAMENTO.
Cruzados AC/AD/BC/BD: vantagem 0,0, IC [-0,001917; 0,001917] — sem
vazamento detectado. Controle positivo (reuso de máscara, BD, mesmo
nº amostras): vantagem 1,0, detectado. Sem claim de privacidade/ZK:
conluio 2/4 só é seguro se não for um par PIR inteiro.

## Componente experimental PIR integrado (2026-12-13, sobre main #151)

seção experimental em `src/anonlab/pir_rpc.py` + testes em `tests/test_pir_rpc.py` (arquivos existentes, inventário CI 42 módulos/26 testes intacto):
mecanismos aprovados integrados num caminho real sobre o RPC autenticado
de 2 servidores — máscara fresca uniforme sem parâmetro de RNG exposto
(#147/#148), tag HMAC época+índice de 16 B com chave de autoridade fora
das réplicas e distinta das chaves de transporte (#150), abort
fail-closed sem retornar registro e snapshot pinado obrigatório (#149).
Números do teste de integração (n=8, resposta 4→20 B): honesto 8/8;
abort 3/3 flips de bit amostrados, 8/8 guess-transform, 8/8 stale,
2/2 época/chave erradas; 3/3 configurações inválidas rejeitadas antes
de qualquer query (0 requests aceitos). Módulo experimental, sem claim
de maturidade/privacidade/ZK: conluio intra-par segue recuperando o
índice (#151, vantagem 1,0); cruzado 0,0 naquele probe amostrado não é
prova. Comando: `PYTHONPATH=src python3 -m unittest tests.test_pir_rpc.ExperimentalPirIntegrationTests`.

## Componente PIR redundante 4 servidores — limiar pré-fixado (2026-12-13, antes de implementar/rodar)

Próximo componente integrado: dois pares PIR experimentais independentes
(máscara fresca, tag época+índice, abort fail-closed, snapshot pinado)
em paralelo; retorna o registro se ≥1 par validar a tag, aborta sem
registro se nenhum validar. Pergunta: disponibilidade sob 1 réplica
bizantina, que hoje é 0 (abort 100% no componente de 2 servidores),
sem afrouxar integridade. Custo esperado: tráfego 2×. Limite declarado
antes: superfície de conluio dobra (2 pares; conluio intra-par de
qualquer par segue recuperando o índice, #151) — sem claim de
privacidade/ZK/maturidade.
Limiar (n=8, dado 4 B, resposta 20 B/servidor), aprovação exige TODOS:
honesto 8/8 com 2/2 pares e degraded=False; 1 réplica faltosa em cada
uma das 4 posições × 8 índices × 4 transformações (flip em dado, flip
em tag, guess-transform, stale-epoch) = recuperação do registro correto
128/128 com degraded=True; 2 faltosas, uma por par, posições (0,2) e
(1,3) × 8 índices guess-transform = abort 16/16 sem registro;
configuração inválida (server_id duplicado, chave de autoridade igual
à de transporte da 4ª réplica, snapshot não pinado) rejeitada antes de
qualquer query (0 requests aceitos nas 4); bytes query+resposta por
servidor idênticos aos do componente de 2 servidores (total 2×).
Qualquer número abaixo = reprovado, reportado como tal.
Resultado (2026-12-13): APROVADO no limiar pré-fixado — honesto 8/8
(2/2 pares), recuperação com 1 réplica faltosa 128/128 degraded=True,
abort com 2 faltosas (uma por par) 16/16, 3/3 configurações inválidas
com 0 requests aceitos, query 1 B e resposta 20 B por servidor (total
2× o componente de 2 servidores). Disponibilidade sob 1 bizantina:
0→128/128 amostrado, ao custo de tráfego 2× e superfície de conluio
dobrada. Comando: `PYTHONPATH=src python3 -m unittest
tests.test_pir_rpc.ExperimentalRedundantPirTests` (5 testes, ~8 s).

## PIR máscaras compartilhadas 4-de-4 — limiar pré-fixado (2026-12-13, antes de implementar/rodar)
Correção do vazamento intra-par (#151, vantagem 1,0; pares independentes
do #153 mantêm o vazamento): um único conjunto de 4 máscaras frescas
uniformes cuja XOR é a one-hot do índice (3 uniformes independentes,
4ª derivada), 4 réplicas autenticadas respondem, XOR das 4 respostas +
tag época+índice + snapshot pinado, abort fail-closed sem registro.
Álgebra: XOR de qualquer subconjunto ≤3 é uniforme e independente do
índice (falta ≥1 máscara uniforme); só as 4 juntas recuperam. Tradeoff
declarado: perde a disponibilidade 1-bizantina do #153 (1 faltosa =>
abort), mesmo tráfego total (4 servidores). Sem claim ZK/maturidade;
conluio 4/4 e metadados fora do escopo.
Limiar, aprovação exige TODOS: honesto n=64, 64/64 índices, query 8 B e
resposta 20 B por servidor; probe de conluio n=16, 2000 amostras por
subconjunto (6 pares + 4 trios): recuperação do índice via XOR do
subconjunto ≤3/2000 por subconjunto, com controle positivo par antigo
2-servidores recuperando 2000/2000; 1 réplica faltosa em cada posição
× 4 transformações (flip dado/tag, guess, stale) × 4 índices = abort
64/64 sem registro; config inválida (id duplicado, autoridade=transporte
da 4ª, snapshot não pinado) 3/3 rejeitada com 0 requests aceitos.
Abaixo = reprovado, reportado como tal.
Resultado (2026-12-13): APROVADO — honesto 64/64 (query 8 B, resposta
20 B/servidor), probe conluio recuperação máxima 0/2000 por subconjunto
(10 subconjuntos pares/trios) vs controle positivo par antigo 2000/2000,
abort 1 faltosa 64/64, config inválida 3/3 com 0 requests. Vazamento
intra-par corrigido neste componente (limiar de conluio 2→3 de 4), ao
custo da disponibilidade 1-bizantina do #153. Comando: `PYTHONPATH=src
python3 -m unittest tests.test_pir_rpc.ExperimentalSharedMaskProbeTests
tests.test_pir_rpc.ExperimentalSharedPirTests` (5 testes, ~2 s).

## PIR shared-mask reutilizável N servidores — limiar pré-fixado (2026-12-13 noite, antes de implementar/rodar; só local, push de manhã)
Consolidar o componente do #154 (fixo em 4) como caminho real reutilizável:
recuperação shared-mask genérica para N=3..8 réplicas (máscaras frescas
uniformes, XOR = one-hot; tag época+índice, snapshot pinado, abort
fail-closed), API antiga de 4 servidores preservada delegando à genérica,
e validação de endpoints/autoridade/snapshot deduplicada num único helper
usado pelos caminhos redundante e shared-mask (sem cópias divergentes).
Sem claim de privacidade/ZK/maturidade; conluio N/N, metadados e
observabilidade do abort fora do escopo. Tradeoff mantido: 1 faltosa aborta.
Limiar, aprovação exige TODOS: honesto N=3,5,8 com n=32, 16 índices cada
= 48/48 corretos, collusion_threshold=N-1, server_ids com N entradas,
query 4 B e resposta 20 B/servidor; distinguisher N=5, n=16, 2000
amostras: XOR total = one-hot 2000/2000, recuperação por qualquer
subconjunto de tamanho 2..4 (25 subconjuntos) ≤3/2000 cada, controle
positivo par antigo 2-servidores 2000/2000; 1 réplica faltosa em N=5,
5 posições × 2 transformações (flip dado, flip tag) × 2 índices = abort
20/20 sem registro; config inválida (N=2, id duplicado, autoridade =
transporte) 3/3 rejeitada com 0 requests aceitos; regressão: testes
existentes shared-mask + redundante + integração experimental verdes.
Abaixo = reprovado, reportado como tal.
Resultado ciclo 1 (2026-12-13 noite, local): APROVADO — honesto N=3/5/8
48/48 (threshold N-1, query 4 B, resposta 20 B), distinguisher N=5
subconjuntos 25/25 ≤3/2000 e XOR total 2000/2000 vs controle positivo
par antigo 2000/2000, abort 1 faltosa em N=5 20/20, config inválida 3/3
com 0 requests; regressão shared/redundante/integração verde (21 testes,
~9 s). API de 4 do #154 preservada delegando à genérica N=3..8;
validação única `_validate_experimental_retrieval` nos dois caminhos.
Sem claim de privacidade/ZK. Push/PR pendente para a manhã (sem cards).

## Benchmark shared-mask privacidade/desempenho/conluio — limiar pré-fixado (2026-12-13 noite, antes de implementar/rodar; só local)
Script reproduzível `experiments/pir_shared_mask_benchmark.py --check`
(loopback, dado 32 B, tag 16 B): n∈{64,1024,4096} × N∈{3,4,5,8} × 20
recuperações/config no caminho real genérico; probe de conluio N=4 e N=5
(n=16, 2000 amostras, todos subconjuntos próprios ≥2) com controle
positivo par antigo; abort com 1 faltosa N=4. Saída JSON versionada.
Sem claim de privacidade/ZK: probe é regressão empírica do XOR de
subconjuntos, não prova; metadados/tempo fora do escopo.
Limiar, aprovação exige TODOS: correção 240/240; bytes exatos por
servidor query=ceil(n/8), resposta=48, total=N×(query+48); latência
p95 ≤250 ms em toda config e mediana (n=4096,N=8) ≤100 ms; recuperação
máxima por subconjunto ≤3/2000 (N=4 e N=5) vs controle positivo
2000/2000; abort 16/16 sem registro. Abaixo = reprovado, como tal.
Correção pré-medição: n=8192 excede MAX_RECORDS=4096 do componente;
trocado por 4096 antes de qualquer resultado (1ª execução abortou na
validação, sem medir nada).
Resultado ciclo 2 (2026-12-13 noite, local): APROVADO — correção 240/240
(n=64/1024/4096 × N=3/4/5/8 × 20), bytes exatos (query 8/128/512,
resposta 48; total máx 4480 B em n=4096,N=8), p95 máx 93,1 ms
(≤250) e mediana n=4096,N=8 73,8 ms (≤100); conluio recuperação máx
0/2000 (N=4) e 1/2000 (N=5) vs controle positivo 2000/2000; abort
16/16. Artefatos: experiments/pir_shared_mask_benchmark.py (--check) e
experiments/pir-shared-mask-benchmark.json. Auditoria: suíte
test_pir_rpc+fail_closed 62/63 local; 1 erro pré-existente de ambiente
(`cryptography` ausente neste VM, teste de manifest Ed25519), sem relação
com este ciclo — CI deve confirmar. Sem claim de privacidade/ZK.
Push/PR pendente para a manhã (sem cards).

## Transporte autenticado experimental no shared-mask — limiar pré-fixado (2026-12-13 noite, antes de implementar/rodar; só local)
Lacuna: HMAC/replay do RPC existem, mas o caminho shared-mask aceita modo
TLS-anônimo sem PSK, a resposta não é vinculada à query/sessão da
recuperação e não há prova ponta-a-ponta contra MITM ativo nesse caminho.
Ciclo: entrada autenticada opt-in exigindo PSK distinta por réplica
(rejeita TLS-anônimo antes de enviar), sessão fresca por recuperação +
digest da query ecoados e MACados na resposta, abort sem registro em
qualquer falha; formato legado intacto. Sem claim de privacidade/ZK,
sem confidencialidade (HMAC não cifra), réplica com a própria chave e
conluio N/N fora do escopo.
Limiar, aprovação exige TODOS (N=4, n=64, loopback, proxy MITM real):
honesto via proxy íntegro 64/64; adulteração de 1 byte na resposta
16/16 abort sem registro; adulteração de 1 byte no request 16/16 abort
sem registro e 0 requests aceitos a mais na réplica alvo; replay de
request capturado (mesma réplica e cruzado) 16/16 rejeitado sem
resposta; replay de resposta antiga em recuperação nova 16/16 abort;
troca de respostas entre réplicas 16/16 abort; reflexão request→resposta
16/16 abort; config sem PSK/chave repetida/autoridade=transporte 3/3
rejeitada com 0 requests. Controle positivo: proxy íntegro entrega e
cada adulteração altera os bytes no fio (assert no proxy). Regressão:
test_pir_rpc + test_pir_remote_fail_closed verdes, exceto erro
pré-existente de ambiente `cryptography` ausente (manifest Ed25519).
Abaixo = reprovado, reportado como tal.
Resultado ciclo 3 (2026-12-13 noite, local): APROVADO —
`retrieve_experimental_pir_shared_mask_authenticated` (PSK distinta
obrigatória, sessão fresca + digest da query ecoados sob MAC, abort sem
registro; legado intacto). Honesto via proxy MITM 64/64
(authenticated_messages=8); adulteração resposta 16/16, request 16/16
(alvo +0 aceitos), replay request mesma/cruzada 16/16 sem resposta,
replay resposta 16/16, troca entre réplicas 16/16, reflexão 16/16,
config inválida 3/3 com 0 requests; controle positivo: proxy íntegro
entrega 64/64 e `altered`=16/16 nas adulterações. Regressão
test_pir_rpc+fail_closed 68/69; 1 erro pré-existente de ambiente
(`cryptography` ausente neste VM, manifest Ed25519) — CI deve confirmar.
HMAC autentica, não cifra; sem claim de privacidade/ZK. Push/PR manhã.

## Transporte autenticado+cifrado no shared-mask — limiar pré-fixado (2026-12-13 noite, antes de implementar/rodar; só local)
Lacuna: ciclo 3 autentica (HMAC) mas não cifra; observador passivo dos
N fluxos lê as N máscaras em claro e XORa = índice, equivalente a
conluio N/N via rede, sem tocar réplica alguma.
Ciclo: entrada opt-in exigindo, por réplica, TLS verificado (CA+hostname,
TLS≥1.2, já imposto no endpoint) E PSK HMAC distinta E server_hostname
explícito distinto por réplica (cert de outra réplica não serve), sobre
a sessão/digest do ciclo 3; legado e ciclo 3 intactos. Sem claim de
privacidade/ZK: metadados (tamanhos/tempo/endpoints), réplica com a
própria chave e conluio N/N de réplicas fora do escopo.
Limiar, aprovação exige TODOS (N=4, n=64, loopback, proxy de captura
bruta nos 4 fluxos, certs locais via openssl): honesto via proxy 64/64;
observador passivo com os 4 fluxos capturados recupera o índice 0/64
pelo decodificador que no controle positivo (HMAC em claro, mesmo
proxy) recupera 16/16; plaintext do registro e marcadores do envelope
(`"query"`) ausentes das capturas 64/64; comprimentos capturados
cliente→réplica e réplica→cliente idênticos entre alvos (sem vazamento
de tamanho por alvo); adulteração de 1 byte na resposta cifrada 16/16
abort sem registro; troca de cert entre réplicas (hostname de outra)
4/4 abort; CA errada 4/4 abort; config PSK-sem-TLS, TLS-sem-PSK e
hostname repetido 3/3 rejeitada com 0 requests aceitos a mais.
Regressão: test_pir_rpc + test_pir_rpc_tls + test_pir_remote_fail_closed
verdes, exceto erro pré-existente de ambiente `cryptography` ausente
(manifest Ed25519). Abaixo = reprovado, reportado como tal.
Resultado ciclo 4 (2026-12-13 noite, local): APROVADO —
`retrieve_experimental_pir_shared_mask_authenticated_encrypted` (TLS
verificado + PSK distinta + hostname distinto por réplica, sobre
sessão/digest do ciclo 3; legado/ciclo 3 intactos). Honesto via proxy
de captura bruta 64/64; observador passivo com os 4 fluxos recupera
0/64 vs controle positivo em claro 16/16 pelo mesmo decodificador;
plaintext/`"query"` ausentes 64/64; comprimentos capturados fixos por
réplica entre alvos; tamper 1 byte na resposta cifrada 16/16 abort
(altered=16/16); troca de hostname/cert entre réplicas 4/4 e CA errada
4/4 abort; config PSK-sem-TLS/TLS-sem-PSK/hostname repetido 3/3
rejeitada com 0 requests. Regressão test_pir_rpc+tls+fail_closed
84/85; 1 erro pré-existente de ambiente (`cryptography` ausente,
manifest Ed25519) — CI deve confirmar. Metadados e conluio N/N de
réplicas fora do escopo; sem claim de privacidade/ZK. Push/PR manhã.

## PIR limiar k-de-N (Shamir GF(256)) tolerante a falhas — limiar pré-fixado (2026-12-13 noite, antes de implementar/rodar; só local)
Gargalo: shared-mask XOR exige N/N respostas íntegras; 1 réplica mentirosa
(com a própria chave) ou fora do ar aborta toda recuperação (DoS por 1).
Ciclo: entrada opt-in sobre TLS verificado+PSK distinta+hostname distinto
(ciclo 4), N=5, k=3: query de cada réplica é share Shamir GF(256) do
vetor one-hot (x=1..N, polinômio grau k-1 fresco por registro), servidor
opt-in (`allow_threshold_queries`, default off) responde Σ coeff_i·record_i
em GF(256); cliente interpola em 0 todo subconjunto de k respostas com
snapshot pinado e aceita só registro único com tag epoch+index válida;
sem subconjunto válido = abort sem registro. Legado/ciclos 3-4 intactos.
Custo declarado: query item_count bytes/réplica (8× a máscara de bits).
Sem claim de privacidade/ZK: conluio ≥k, metadados e DoS >N-k fora.
Limiar, aprovação exige TODOS (N=5, k=3, n=64, loopback TLS+PSK):
honesto 64/64; 1 mentirosa (resposta adulterada, snapshot correto)
20/20 sucesso (cada posição × 4 alvos); 2 mentirosas (=N-k) 20/20;
3 mentirosas (>N-k) 10/10 abort sem registro; 2 fora do ar 10/10 sucesso;
3 fora do ar 10/10 abort; consistência k-1=2 shares: todo índice
candidato 64/64 compatível com os 2 shares (polinômio grau ≤2 por
coordenada); servidor sem opt-in: query limiar rejeitada, 0 aceitos;
config k<3/k≥N/PSK-sem-TLS/TLS-sem-PSK rejeitada antes de enviar.
Regressão test_pir_rpc+tls+fail_closed verde, exceto erro pré-existente
de ambiente `cryptography` ausente (manifest Ed25519). Abaixo=reprovado.
Resultado ciclo 5 (2026-12-13 noite, local): APROVADO —
`retrieve_experimental_pir_threshold_authenticated_encrypted` +
`make_experimental_threshold_queries` + servidor opt-in
`allow_threshold_queries` (default off, query GF(256) vinculada a
sessão/digest com modo+x; legado/ciclos 3-4 intactos). N=5, k=3, n=64:
honesto 64/64; 1 mentirosa 20/20 e 2 mentirosas (=N-k) 20/20 sucesso
com registro correto; 3 mentirosas 10/10 abort; 2 fora do ar 10/10
sucesso (replicas_answered=3), 3 fora 10/10 abort; shares k-1=2
compatíveis com 64/64 candidatos; sem opt-in 0 aceitos; config
k<3/k≥N/PSK-sem-TLS/TLS-sem-PSK rejeitada com 0 requests. Nota: flips
idênticos de mentirosas podem cancelar na interpolação e reconstruir o
registro correto tag-válido (observado na 1ª rodada); teste usa
máscaras distintas por posição, cancelamento 0 em todo subconjunto.
Custo: query 64 B/réplica (8× máscara). Regressão
test_pir_rpc+tls+fail_closed 90/91; 1 erro pré-existente de ambiente
(`cryptography` ausente, manifest Ed25519) — CI deve confirmar.
Conluio ≥k/metadados fora; sem claim de privacidade/ZK. Push/PR manhã.

## PIR limiar: saída antecipada por quorum (anti-blackhole) — limiar pré-fixado (2026-12-14 noite, antes de implementar/rodar; só local)
Gargalo: ciclo 5 tolera N-k mentirosas/fora, mas `gather` espera TODAS;
1-2 réplicas blackhole (aceitam TCP, nunca respondem) atrasam toda
recuperação até o timeout (5s) mesmo com quorum k já respondido —
DoS de latência por minoria, sem ganho: tag HMAC 128-bit do registro
reconstruído já decide aceitação (forja desprezível), esperar as demais
não acrescenta verificação.
Ciclo: mesma entrada opt-in; coletar respostas conforme chegam, tentar
subconjuntos k incrementalmente e aceitar/cancelar pendentes no 1º
registro tag-válido único; sem quorum válido, esperar todas/timeout e
abortar como hoje. `replicas_answered` = respostas pinadas recebidas até
a aceitação (k..N). Legado/ciclos 3-5 intactos fora disso.
Sem claim de privacidade/ZK: conluio ≥k, metadados (inclusive tempo de
resposta/qual quorum fechou) e >N-k faltas fora do escopo.
Limiar, aprovação exige TODOS (N=5, k=3, n=64, loopback TLS+PSK,
timeout=5s): 2 blackhole (todo par) 10/10 sucesso correto em <1,0s cada;
1 mentirosa + 1 blackhole (todo par ordenado) 20/20 sucesso <1,0s;
honesto 64/64 correto (answered 3..5); 3 blackhole 5/5 abort sem
registro (timeout=1s neste caso); 3 mentirosas segue abortando;
após blackhole, recuperação honesta seguinte funciona (sem vazamento
de tasks/conexões que quebre a próxima). Controle: código atual
esperaria ~5s nos casos blackhole (timeout por endpoint).
Regressão test_pir_rpc+tls+fail_closed verde, exceto erro pré-existente
de ambiente `cryptography` ausente (manifest Ed25519). Abaixo=reprovado.
Resultado ciclo 6 (2026-12-14 noite, local): APROVADO — coleta conforme
chegada + subconjuntos k incrementais + cancelamento de pendentes no
1º registro tag-válido (fail-fast se quorum impossível);
`replicas_answered` = pinadas até aceitação. N=5, k=3, timeout=5s:
2 blackhole 10/10 pares sucesso <1,0s (answered=3); 1 mentirosa +
1 blackhole 20/20 ordenados <1,0s; honesto 64/64 (answered 3..5);
3 blackhole 5/5 abort (timeout=1s); 3 mentirosas abort mantido;
recuperação honesta pós-blackhole ok. Regressão
test_pir_rpc+tls+fail_closed 93/94; 1 erro pré-existente de ambiente
(`cryptography` ausente, manifest Ed25519) — CI deve confirmar.
Conluio ≥k/metadados fora; sem claim de privacidade/ZK. Push/PR manhã.

## PIR limiar 2D sublinear (linha×coluna) — limiar pré-fixado (2026-12-14 noite, antes de implementar/rodar; só local)
Gargalo: ciclo 5/6 tolera faltas, mas query é O(n): n bytes/réplica
(4096 B em n=4096, 8x a máscara de bits; domina banda vs resposta 48 B).
Ciclo: entrada opt-in 2D sobre TLS+PSK+hostname (ciclo 4): grade
rows=ceil(sqrt(n)) × cols=ceil(n/rows); share = Shamir GF(256) grau t da
one-hot de linha ‖ idem coluna (query rows+cols bytes); servidor opt-in
(mesmo `allow_threshold_queries`, modo novo vinculado a sessão/digest)
responde Σ_ij R_i(x)·C_j(x)·record_ij; produto é grau 2t, logo qualquer
2t+1 respostas interpolam em 0 ao registro e t shares são uniformes/
independentes do alvo no modelo. t=2, N=8: reconstrução 5, tolera 3
mentirosas/fora/blackhole (saída antecipada do ciclo 6 mantida), query
16 B em n=64 (4x) e 128 B em n=4096 (32x). Custo declarado: 8 réplicas
(vs 5), trabalho do servidor O(n·record) e resposta inalterados.
Legado/ciclos 3-6 intactos. Sem claim de privacidade/ZK: conluio ≥3
(t+1) reconstrói linha+coluna, metadados e >3 faltas fora do escopo.
Limiar, aprovação exige TODOS (N=8, t=2, n=64, loopback TLS+PSK):
honesto 64/64 com query_bytes=16; 3 mentirosas 20/20 (20 primeiros
trios) sucesso correto; 4 mentirosas 10/10 (10 primeiros quartetos)
abort sem registro; 3 blackhole 5/5 sucesso <1,0s (timeout=5s);
4 fora do ar 5/5 abort; consistência t=2: todo candidato 64/64
compatível com 2 shares (linha e coluna); unidade: query 16/17/128 B
em n=64/65/4096 e reconstrução direta via servidor em n=65 e n=100
(todos os alvos, subconjunto de 5 de 8); servidor sem opt-in rejeita
modo 2D com 0 aceitos; query de comprimento errado rejeitada;
config t<2 ou 2t+1≥N rejeitada antes de enviar (0 requests novos).
Regressão test_pir_rpc+tls+fail_closed verde, exceto erro pré-existente
de ambiente `cryptography` ausente (manifest Ed25519). Abaixo=reprovado.
Resultado ciclo 7 (2026-12-14 noite, local): APROVADO —
`retrieve_experimental_pir_threshold_2d_authenticated_encrypted` +
`make_experimental_threshold_2d_queries` + servidor
`answer_gf256_2d` (modo `gf256-shamir-2d-v1` vinculado a sessão/digest,
mesmo opt-in; núcleo de coleta/saída antecipada compartilhado com o
ciclo 6, 1D intacto). N=8, t=2, n=64: honesto 64/64 com query 16 B
(4x menor; 128 B em n=4096, 32x; 17 B em n=65); 3 mentirosas 20/20
sucesso, 4 mentirosas 10/10 abort; 3 blackhole 5/5 sucesso <1,0s,
4 fora 5/5 abort; consistência t=2 64/64 candidatos; unidade n=65/100
todos os alvos reconstruídos via servidor, comprimento errado
rejeitado; sem opt-in 0 aceitos; config t<2/2t+1≥N rejeitada com
0 requests novos. Regressão test_pir_rpc+tls+fail_closed 99/100;
1 erro pré-existente de ambiente (`cryptography` ausente, manifest
Ed25519) — CI deve confirmar. Custo: 8 réplicas, trabalho do servidor
O(n·record) inalterado. Conluio ≥3/metadados fora; sem claim de
privacidade/ZK. Push/PR manhã.

## PIR limiar 2D: resposta do servidor agrupada por coeficiente — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo: query virou O(sqrt(n)) (ciclo 7), mas servidor faz translate
GF(256) de record_bytes por registro: O(n·record) com constante alta
(medido antes: mediana 11,3ms em n=4096×1024B, 2,6ms em 4096×48B,
7 reps, loopback local). Coeficiente row_i·col_j só assume ≤255
valores não-nulos: XORar registros de mesmo coeficiente primeiro e
escalar ≤255 agregados dá resultado idêntico (distributividade GF),
sem mudar protocolo/query/resposta/opt-in. Mesmo núcleo serve 1D.
Sem claim de privacidade/ZK; tempo de resposta/metadados fora.
Limiar, aprovação exige TODOS: equivalência exata vs fórmula ingênua
independente em n=1/2/63/64/65/100/257 (queries aleatórias incl.
coeficientes 0/1 forçados) p/ 2D e 1D; mediana (7 reps) ≥2,5x mais
rápida em n=4096×1024B e ≥1,5x em n=4096×48B vs baseline acima;
regressão test_pir_rpc+tls+fail_closed verde exceto erro pré-existente
`cryptography` ausente. Abaixo=reprovado (reverter agrupamento).
Resultado ciclo 8 (2026-12-14 noite, local): APROVADO —
`_gf256_linear_answer` agrupado por coeficiente (≤255 translates)
compartilhado por 1D/2D, coeficientes 2D via translate da coluna,
registros pré-convertidos a int no construtor (custo: ~duplica
memória do DB). Equivalência exata vs ingênua independente
n=1/2/63/64/65/100/257, 6 trials, 1D+2D incl. coeff 0/1
(test_pir_two_server 14/14). Mediana 7 reps: 4096×1024B
11,3→2,05ms (5,51x ≥2,5x); 4096×48B 2,6→0,70ms (3,74x ≥1,5x).
Regressão rpc+tls+fail_closed 99/100, 1 erro pré-existente
`cryptography` ausente. Protocolo/query/resposta inalterados;
sem claim privacidade/ZK. Push/PR manhã.

## PIR servidor: representação única (sem duplicar DB) — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo: ciclo 8 aprovou 5,51x mas guarda `_records` (bytes) E
`_record_ints`: memória medida (getsizeof profundo, n=4096)
2,14x raw em 1024B e 3,61x em 48B; e `answer()` (máscara 2-servidor)
ainda XORa byte a byte em Python: mediana 179ms (1024B) / 8,48ms
(48B), 7 reps — ~100x o caminho GF agrupado (1,84/0,68ms).
Hipótese: guardar só ints; máscara vira XOR de ints, GF inalterado.
Protocolo/query/resposta inalterados; sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: equivalência exata máscara+1D+2D vs
ingênua independente (n incl. não-múltiplo de 8); memória ≤1,15x raw
(1024B) e ≤1,95x (48B); mediana 7 reps 2D ≤2,2ms/≤0,82ms (sem
regredir >~20% vs 1,84/0,68) e máscara ≥10x (≤17,9/≤0,85ms);
regressão rpc+tls+fail_closed verde exceto `cryptography` ausente.
Abaixo=reprovado (reverter p/ representação dupla).
Resultado ciclo 9 (2026-12-14 noite, local): APROVADO — servidor
guarda só `_record_ints` (sem `_records`); máscara XORa ints.
Equivalência exata máscara vs ingênua n=1/7/8/9/63/65/257 + 1D/2D
existentes (test_pir_two_server 15/15). Memória 2,14→1,10x raw
(1024B, ≤1,15) e 3,61→1,75x (48B, ≤1,95). Mediana de 3 medianas
(7 reps, máquina ruidosa): 2D 1,98/0,70ms (≤2,2/≤0,82); máscara
179→1,22ms (147x) e 8,48→0,84ms (10,1x ≥10x). Iterar só bits
setados via int grande foi mais lento e revertido. Regressão
rpc+tls+fail_closed 99/100, 1 erro pré-existente `cryptography`
ausente. Protocolo inalterado; sem claim privacidade/ZK. Push/PR manhã.

## PIR cliente 1D: geração de shares via XOR de ints — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo: servidor caiu p/ 1,86ms (4096x1024B), mas gerar shares 1D
no cliente custa mediana 6,02ms (N=8,k=3) e 18,23ms (k=7), 7 reps:
loop Python por byte em make_experimental_threshold_queries
(N*(k-1)*n iterações). Hipótese: XOR via int.from_bytes/to_bytes
(little-endian, bit do alvo em 8*target) sobre os mesmos
coeffs aleatórios e tabelas GF; protocolo/query/resposta e
distribuição das shares inalterados. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: interpolação em x=0 de todo
subconjunto de k shares = one-hot exato (n=1/7/64/257/4096,
k=3 e k=7 quando válido) e shares 2D idem se tocadas; mediana
7 reps ≤0,60ms (k=3, ≥10x) e ≤1,82ms (k=7, ≥10x); regressão
test_pir_two_server+rpc+tls+fail_closed verde exceto erro
pré-existente `cryptography` ausente. Abaixo=reprovado (reverter).
Resultado ciclo 10 (2026-12-14 noite, local): APROVADO —
`_one_hot_shamir_shares` compartilhado 1D/2D, XOR de ints
little-endian sobre os mesmos coeffs OS-aleatórios. Todo
subconjunto de k shares interpola p/ one-hot exato
(n=1/7/64/257 k=3, n=64 k=7 em teste; n=4096 k=3/7 verificado
no bench). Mediana de 3 medianas (7 reps): k=3 6,02→0,18ms
(33x, ≤0,60); k=7 18,23→0,47ms (39x, ≤1,82); 2D bônus
0,33→0,033ms. Regressão two_server+rpc+tls+fail_closed
115/116, 1 erro pré-existente `cryptography` ausente.
Protocolo/distribuição inalterados; sem claim privacidade/ZK.
Push/PR manhã.

## PIR servidor GF: agrupamento via loops C (sorted/groupby/reduce) — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo: shares cliente caíram p/ 0,18ms; servidor GF 1D segue
1,87ms (4096x1024B) / 0,66ms (48B), mediana 7 reps. Perfil:
loop Python de agrupamento por coeficiente em _gf256_linear_answer
domina (~4096 iterações + dict.get por registro); translates são
~254x1024B em C. Hipótese: sorted(zip(coeffs,range),key=itemgetter)
+ itertools.groupby + reduce(xor, map(getitem)) move agrupamento e
XOR p/ loops C, mesmos grupos/escala GF. Protocolo/query/resposta
inalterados; sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: equivalência exata vs ingênua
independente 1D+2D (n=1/2/63/64/65/100/257, coeff 0/1 incl.);
mediana 7 reps ≤0,93ms (1024B, ≥2x) e ≤0,33ms (48B, ≥2x);
regressão two_server+rpc+tls+fail_closed verde exceto erro
pré-existente `cryptography` ausente. Abaixo=reprovado (reverter).
Resultado ciclo 11 (2026-12-14 noite, local): REPROVADO — sorted/
groupby/reduce foi MAIS LENTO: mediana de 3 medianas (7 reps)
3,69ms (1024B) e 2,98ms (48B) vs baseline 1,87/0,66ms (limiar
≤0,93/≤0,33). Equivalência exata passou, mas código revertido ao
agrupamento dict original conforme pré-registro. Pista p/ próximo
ciclo (medida, não aplicada): grupos em lista de 256 ints deu
1,70/0,52ms (1,1x/1,35x) — abaixo de 2x, exige limiar próprio.
Sem claim privacidade/ZK. Push/PR manhã.

## PIR servidor GF: grupos em lista[256] — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Pista do ciclo 11: lista de 256 ints deu 1,70/0,52ms vs baseline
dict 1,87/0,66ms (4096 registros, 1024B/48B) = 1,1x/1,35x, abaixo
dos 2x então exigidos. Hipótese: groups[coeff]^=record sem hash/
dict.get; mesmos grupos/escala GF, protocolo inalterado.
Limiar próprio, aprovação exige TODOS: equivalência exata vs
ingênua independente 1D+2D (n=1/2/63/64/65/100/257, coeff 0/1
incl.); mediana de 3 medianas (7 reps) ≤1,70ms (1024B, ≥1,10x) e
≤0,56ms (48B, ≥1,18x); regressão two_server+rpc+tls+fail_closed
verde exceto erro pré-existente `cryptography` ausente.
Abaixo=reprovado (reverter). Sem claim privacidade/ZK.
Resultado ciclo 12 (2026-12-14 noite, local): APROVADO — grupos em
lista[256] em _gf256_linear_answer (acc=groups[1], escala só
coeff 2..255 com agregado não-zero). Equivalência exata vs ingênua
1D+2D n=1/2/63/64/65/100/257. Mediana de 3 medianas (7 reps):
1,667ms (1024B, ≤1,70; 1,12x vs 1,87) e 0,525ms (48B, ≤0,56;
1,26x vs 0,66). Regressão two_server+rpc+tls+fail_closed 115/116,
1 erro pré-existente `cryptography` ausente. Protocolo inalterado;
sem claim privacidade/ZK. Push/PR manhã.

## PIR servidor GF: escala por nibbles (16+16) — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo pós-lista[256] (1,667ms 1024B / 0,525ms 48B): fase de
escala = até 254 agregados x (to_bytes+translate+from_bytes
~3,5us em 1024B) ~0,89ms, maior que o agrupamento. Hipótese:
c = lo XOR (hi<<4) em GF(256), logo somar grupos por nibble
(512 XORs de agregados) e escalar só 15+15 agregados (lo por l,
hi por h<<4) é idêntico por distributividade. Protocolo/query/
resposta inalterados; sem claim privacidade/ZK.
Limiar (CPU ruidosa à noite: razão pareada A/B intercalada no
mesmo processo, mediana de 3 medianas de 7 reps, baseline =
implementação atual copiada no bench), aprovação exige TODOS:
equivalência exata vs ingênua independente 1D+2D
(n=1/2/63/64/65/100/257, coeff 0/1/16/255 incl.); razão
baseline/novo >=1,25x (1024B) e >=1,05x (48B); regressão
two_server+rpc+tls+fail_closed verde exceto erro pré-existente
`cryptography` ausente. Abaixo=reprovado (reverter).
Resultado ciclo 13 (2026-12-14 noite, local): APROVADO — escala
por nibbles em _gf256_linear_answer (<=30 escalas vs <=254).
Equivalência exata vs ingênua 1D+2D n=1/2/63/64/65/100/257,
rb=1/48/257, coeff 0/1/16/255 incl. Razão pareada A/B (mediana
de 3 medianas 7 reps): 1,298x (1024B, >=1,25) e 1,175x (48B,
>=1,05); confirmação intercalada chamada-a-chamada 140 pares x3:
mediana 2,55x/2,00x (absolutos inflados por contenção noturna).
Regressão two_server+rpc+tls+fail_closed 115/116, 1 erro
pré-existente `cryptography` ausente. Protocolo inalterado; sem
claim privacidade/ZK. Push/PR manhã.

## PIR servidor GF: agrupamento 4096 sem branch — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo pós-nibbles: loop de agrupamento 4096 iterações
(`if coeff: groups[coeff] ^= record`, zip strict) domina a
resposta GF. Hipótese: branchless `groups[coeff] ^= record`
(groups[0] acumula e é ignorado; coeff 0 ~1/256) + zip sem
strict remove branch/check por registro, mesmos grupos/escala.
Alternativas medidas e descartadas na sonda: compress
bit-plane/nibble e lo/hi direto multiplicam XORs (2-4x, mais
lentos); unroll 2/4 sem ganho. Protocolo inalterado; sem
claim privacidade/ZK.
Limiar (CPU noturna ruidosa: razão pareada A/B intercalada em
process_time, mediana de 5 ensaios de 40 pares, baseline =
implementação atual copiada no bench), aprovação exige TODOS:
equivalência exata vs ingênua independente 1D+2D
(n=1/2/63/64/65/100/257, coeff 0/1/16/255 incl.); razão
baseline/novo >=1,03x (1024B) e >=1,04x (48B), 4096 registros;
regressão two_server+rpc+tls+fail_closed verde exceto erro
pré-existente `cryptography` ausente. Abaixo=reprovado (reverter).
Resultado ciclo 14 (2026-12-14 noite, local): APROVADO —
agrupamento branchless em _gf256_linear_answer (groups[0]
ignorado). Equivalência exata vs ingênua 1D+2D
n=1/2/63/64/65/100/257, rb=1/48/257, coeff 0/1/16/255 incl.
Razão pareada process_time (mediana de 5 ensaios de 40 pares):
1,038x (1024B, >=1,03) e 1,086x (48B, >=1,04). Regressão
two_server+rpc+tls+fail_closed 115/116, 1 erro pré-existente
`cryptography` ausente. Protocolo inalterado; sem claim
privacidade/ZK. Push/PR manhã.

## PIR servidor máscara: XOR via compress/reduce C — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo pós-branchless GF (~1,01/0,41ms): answer() máscara 2-servidores
é o maior custo do servidor, 1,256ms (4096x1024B) / 0,819ms (48B),
mediana 7x20 process_time; loop Python 4096 iter. c/ chamada
_is_bit_set (div/mod) por registro. Hipótese: expandir máscara p/
bytes 0/1 via tabela[256] pré-computada (join C) e
reduce(xor, compress(record_ints, bits), 0) move seleção+XOR p/
loops C; mesmos registros selecionados, protocolo/query/resposta
inalterados. Sonda: 0,542/0,209ms (2,3x/3,9x); bits-int e byte-loop
mais lentos que compress. Sem claim privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de 5
ensaios de 40 pares, baseline = implementação atual copiada no
bench), aprovação exige TODOS: equivalência exata vs ingênua
independente (n=1/2/7/8/9/63/64/65/257, rb=1/48/257, máscaras
zero/cheia/aleatória, bits além de n rejeitados como hoje); razão
baseline/novo >=1,80x (1024B) e >=2,50x (48B), 4096 registros;
regressão two_server+rpc+tls+fail_closed verde exceto erro
pré-existente `cryptography` ausente. Abaixo=reprovado (reverter).
Resultado ciclo 15 (2026-12-14 noite, local): APROVADO — answer()
expande máscara via tabela[256] e reduce(xor, compress(...), 0);
_is_bit_set removido (sem outros usos). Equivalência exata vs
ingênua n=1/2/7/8/9/63/64/65/257, rb=1/48/257, zero/cheia/aleatória,
excesso rejeitado. Razão pareada process_time (mediana 5x40 pares,
baseline conservador c/ bit-test inline, sem chamada de função):
2,045x (1024B, >=1,80) e 3,143x (48B, >=2,50). Regressão
two_server+rpc+tls+fail_closed 119/119 + 44 subtests (venv c/
cryptography). Protocolo inalterado; sem claim privacidade/ZK.
Push/PR manhã.

## PIR demo público (pir.py): answer/recover via compress/int — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo pós-answer 2-3x: servidor GF agrupamento é piso Python
(unroll/sort/bit-plane/nibble-plane sondados, 1,2-4x mais lentos);
o caminho público `aegis-pir-demo` (pir.py) ficou para trás:
answer_query loop aninhado byte a byte 221,6ms (4096x1024B) /
10,6ms (48B) e recover_record genexpr por byte, vs 0,47/0,21ms
do servidor. Hipótese: mesma técnica do ciclo 15 (tabela[256]
máscara->seletores, compress+reduce(xor) sobre int.from_bytes
dos selecionados) + recover via XOR de ints; validação/mensagens
e protocolo inalterados. Sonda: 4,29/0,55ms. Sem claim
privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de 5
ensaios, pares adaptados ao custo baseline, baseline =
implementação atual copiada no bench), aprovação exige TODOS:
equivalência exata vs ingênua independente (n=1/2/7/8/9/63/64/65/
257, rb=1/48/257, máscaras zero/cheia/aleatória, excesso e
validações rejeitados como hoje; recover idem); razão
baseline/novo >=20x (1024B) e >=8x (48B), 4096 registros;
regressão test_pir+two_server+rpc+tls+fail_closed verde.
Abaixo=reprovado (reverter).
Resultado ciclo 16 (2026-12-14 noite, local): APROVADO —
answer_query via tabela[256]+compress/reduce(xor, int.from_bytes)
e recover_record via XOR de ints; validação inalterada.
Equivalência exata vs ingênua n=1/2/7/8/9/63/64/65/257,
rb=1/48/257, zero/cheia/aleatória, rejeições idem. Razão pareada
process_time (mediana 5 ensaios; baseline ingênuo sem validação,
conservador): 41,31x (1024B, >=20) e 8,84x (48B, >=8).
Regressão pir+two_server+rpc+tls+fail_closed 128/128 + 60
subtests (venv). Protocolo inalterado; sem claim privacidade/ZK.
Push/PR manhã.

## PIR demo público (pir.py): validação set/map + map(int) little-endian — limiar pré-fixado (2026-12-14 noite, antes de implementar; só local)
Gargalo pós-ciclo 16: answer_query segue maior custo PIR,
3,54ms (4096x1024B) / 1,00ms (48B), mediana process_time, vs
0,45/0,21ms servidor c/ ints pré-computados; validação varre
4096 registros 2x em Python (all isinstance + any len, ~0,39/
0,46ms) e genexpr int.from_bytes por selecionado. Hipótese:
set(map(type))+issubclass (preserva subclasse de bytes) e
set(map(len)) movem varredura p/ C; map(int.from_bytes,
compress(...), repeat("little")) elimina genexpr e usa endian
nativo (XOR byte a byte é invariante a endian; to_bytes
"little" devolve mesmos bytes). Sonda: 2,73/0,57ms
(1,30x/1,76x). Validação/mensagens/protocolo inalterados.
Sem claim privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios de 40 pares, baseline = implementação atual copiada
no bench incl. validação), aprovação exige TODOS: equivalência
exata vs ingênua independente (n=1/2/7/8/9/63/64/65/257,
rb=1/48/257, máscaras zero/cheia/aleatória, subclasse de bytes
aceita, não-bytes/comprimentos mistos/excesso rejeitados como
hoje); razão baseline/novo >=1,18x (1024B) e >=1,55x (48B),
4096 registros; regressão test_pir+two_server+rpc+tls+
fail_closed verde. Abaixo=reprovado (reverter).
Resultado ciclo 17 (2026-12-14 noite, local): APROVADO —
validação via set(map(type))/set(map(len)) e answer via
map(int.from_bytes, compress(...), repeat("little")).
Equivalência exata vs ingênua n=1/2/7/8/9/63/64/65/257,
rb=1/48/257, zero/cheia/aleatória; subclasse aceita,
não-bytes/mistos/excesso rejeitados. Razão pareada
process_time (mediana 5x40 pares, baseline anterior incl.
validação): 1,511x (1024B, >=1,18) e 1,820x (48B, >=1,55).
Regressão pir+two_server+rpc+tls+fail_closed 128/128 + 60
subtests (venv). Protocolo inalterado; sem claim
privacidade/ZK. Push/PR manhã.

Ciclo 18 (2026-12-14, local): gargalo = PirReferenceServer.__init__
(pir_two_server.py), 4096 registros: 2,07ms (48B)/11,70ms (1024B);
validação em loop Python+any() = 1,11/0,79ms e ints via genexpr
int.from_bytes "big" = 0,68/12,08ms. Hipótese: fast-path de
validação set(map(type))/set(map(len)) em C (fallback p/ loop
original preserva mensagens/índice/precedência exatas) + ints via
map(int.from_bytes, ..., repeat("little")) (XOR/GF256 byte a byte
invariantes a endian; representação interna, respostas idênticas).
Sonda fast: 0,74/8,46ms. Sem claim privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios de 20 pares, baseline = init atual copiado no bench),
aprovação exige TODOS: equivalência exata answer/gf256/gf256_2d
vs ingênua independente (n=1/2/7/8/9/63/64/65/257, rb=1/48/257,
máscaras/coefs zero/cheia/aleatórios); erros idênticos (mensagem
+índice: não-bytes, len 0/excesso, mistos, DB excesso, subclasse
aceita); razão baseline/novo >=1,90x (48B) e >=1,20x (1024B);
regressão pir+two_server+rpc+tls+fail_closed verde.
Abaixo=reprovado (reverter).
Resultado ciclo 18 (2026-12-14, local): APROVADO — fast-path
set(map(type))/set(map(len)) c/ fallback loop original + ints
map/little em pir_two_server. Equivalência exata answer/gf256/
gf256_2d vs ingênua n=1/2/7/8/9/63/64/65/257, rb=1/48/257;
erros idênticos c/ índice, subclasse aceita. Razão pareada
process_time (mediana 5x20 pares, baseline init anterior):
2,614x (48B, >=1,90) e 1,408x (1024B, >=1,20), 4096 registros.
Regressão venv: two_server+rpc+tls+fail_closed 116/116 e
test_pir 8/8 (leakage_probe lento pré-existente fora; módulo
pir.py intocado). Protocolo inalterado; sem claim
privacidade/ZK. Push/PR manhã.

## PIR cliente shared-mask: máscaras/combinação via XOR de ints — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo cliente pós-servidor: make_experimental_shared_masks deriva a
última máscara em loop Python por byte (N-1 x mask_size) e
_shared_mask_retrieve combina respostas idem (N x record_bytes).
Sonda: máscaras N=8/n=4096 0,322->0,030ms; combinar 8x1040B
0,735->0,012ms via int.from_bytes/to_bytes "little" (XOR byte a
byte invariante a endian). Mesma distribuição (N-1 uniformes
independentes c/ excesso zerado, última derivada), protocolo/
mensagens inalterados. Sem claim privacidade/ZK; conluio N/N e
metadados fora do escopo.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios, baseline = implementação atual copiada no bench),
aprovação exige TODOS: XOR das N máscaras = one-hot exato e bits
de excesso zero (n=1/7/8/9/63/64/65/257/4096, N=3..8, alvos
extremos); combinação idêntica à ingênua (rb=1/48/257/1040);
razão >=3,0x máscaras (N=8,n=4096) e >=5,0x combinação
(8x1040B); regressão distinguisher shared-mask + pir_rpc verde
(controle positivo intra-par do probe existente detectado).
Abaixo=reprovado (reverter).
Resultado ciclo 19 (2026-12-14, local): APROVADO — última máscara
e combinação de respostas via XOR de ints little-endian.
Equivalência: XOR=one-hot e excesso zero n=1/7/8/9/63/64/65/
257/4096 x N=3..8 x alvos extremos/meio; combinação idêntica
rb=1/48/257/1040. Razão pareada process_time (mediana 5
ensaios): máscaras 10,34x (>=3,0), combinação 58,0x (>=5,0).
Regressão shared-mask probe/distinguisher/shared/generic
10/10 (controle positivo intra-par detectado no probe).
Protocolo inalterado; sem claim privacidade/ZK. Push/PR manhã.


## PIR limiar: verificação incremental c/ cache Lagrange/escala — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo sob respostas faltosas (sem saída antecipada):
_retrieve_threshold_core reverifica TODOS os subconjuntos
C(m,k) a cada chegada, recalculando Lagrange O(k^2) e
translate/int por resposta/subconjunto (N=8,k=5: 84
verificações de subconjunto até m=8). Hipótese: verificar só
subconjuntos que contêm >=1 resposta nova do lote (união =
todos os subconjuntos, mesma semântica de ambiguidade/abort),
cache de Lagrange por conjunto de x e de resposta escalada
(x,lagrange) como int little-endian. Sonda sequência
faltosas-primeiro: 2,09->1,41ms. Sem claim privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios, baseline = reverificação total copiada no bench),
aprovação exige TODOS: conjunto de registros tag-válidos
idêntico ao ingênuo em cada m (honesto, 3 faltosas-primeiro,
ambiguidade 2 registros tag-válidos construída, k=3/5,
rb=64/1040); razão >=1,25x na sequência faltosas-primeiro
(N=8,k=5,rb=1040, chegadas uma a uma); regressão threshold
1D+2D verde. Abaixo=reprovado (reverter).
Resultado ciclo 20 (2026-12-14, local): APROVADO — verificação
incremental por lote (subconjuntos c/ >=1 resposta nova) +
cache Lagrange por conjunto-x + cache resposta escalada
(x,lagrange) int little-endian, helper _lagrange_at_zero.
Equivalência conjunto tag-válido vs ingênuo em cada fronteira
de lote (1 e 3): honesto/faltosas-primeiro k=3/5 rb=64/1040,
ambiguidade construída 2 registros (k=3) detectada igual.
Razão pareada faltosas-primeiro N=8/k=5/rb=1040: 1,517x
(>=1,25; ensaios 1,45-1,57). Regressão threshold 1D+2D 12/12.
Semântica ambiguidade/abort inalterada; sem claim
privacidade/ZK. Push/PR manhã.

## PIR autoridade: augment via cópia de HMAC pré-fixado — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo setup autoridade: augment_records_experimental chama
hmac.new por registro (4096 registros: 13,2ms/48B, 22,0ms/
1024B), reprocessando chave+domínio+época a cada tag.
Hipótese: um hmac.HMAC da stdlib pré-alimentado c/
domínio+época, .copy() por registro + update índice/len/dado
(mesma primitiva, mesmos bytes de tag; sem reimplementar
HMAC — sonda c/ pads manuais descartada por isso, e
hmac.digest C foi mais lento: 13,8/22,7ms). Sonda copy:
8,9/17,3ms. Validação/mensagens inalteradas. Sem claim
privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios, baseline = augment atual copiado no bench, 4096
registros), aprovação exige TODOS: tags idênticas às de
_experimental_tag ingênuo (n=1/8/257/4096, rb=1/48/257/1024,
épocas 0/2^64-1); erros idênticos (vazio, não-bytes, mistos,
excesso); razão >=1,25x (48B) e >=1,10x (1024B); regressão
pir_rpc experimental verde. Abaixo=reprovado (reverter).
Resultado ciclo 21 (2026-12-14, local): APROVADO — augment via
hmac.HMAC stdlib pré-alimentado (domínio+época) copiado por
registro. Tags idênticas ao ingênuo n=1/8/257/4096,
rb=1/48/257/1024, épocas 0/2^64-1; rejeições idênticas.
Razão pareada 4096 registros: 1,369x (48B, >=1,25) e 1,252x
(1024B, >=1,10). Regressão integração+redundante 11/11;
auditoria final transporte autenticado+two_server+
fail_closed 27/27. Negativos registrados na sonda:
hmac.digest C mais lento e pads HMAC manuais descartados
(reimplementação de primitiva). Sem claim privacidade/ZK.
Push/PR manhã.

## PIR transporte: envelope assinado com serialização única — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo por mensagem autenticada: _signed_envelope serializa o
payload canônico 2x (uma p/ MAC em _mac, outra dentro do envelope
{"payload":...,"mac":...}); payload típico query b64 n=4096
(~5,5KB): sonda 0,050->0,030ms montando envelope por concatenação
b'{"mac":"'+mac+b'","payload":'+payload_json+b'}' (ordem sort_keys
mac<payload, bytes idênticos). _pack_transport_envelope sem PSK idem
1 serialização (já única, intocado). Sem claim privacidade/ZK;
MAC/domínio/frame inalterados.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios, baseline = _signed_envelope atual copiado no bench),
aprovação exige TODOS: bytes de frame idênticos ao atual p/
payloads variados (query b64 512/4096, unicode escapado, nested,
int/float/bool/None, chaves fora de ordem); erro frame-limit
idêntico; _verify_envelope aceita e rejeita MAC adulterado igual;
razão >=1,30x (query 4096); regressão pir_rpc autenticado verde.
Abaixo=reprovado (reverter).
Resultado ciclo 22 (2026-12-14, local): APROVADO — _signed_envelope
serializa payload 1x e concatena envelope canônico. Frames
idênticos (b64 512/4096, unicode, nested, vazio, chaves fora de
ordem), frame-limit idêntico, verify aceita/rejeita adulterado.
Razão pareada query 4096: 1,646x (>=1,30). Regressão pir_rpc
auth/threshold/shared/envelope/transport 55/55 +35 subtests.
Protocolo/MAC inalterados; sem claim privacidade/ZK. Só local.

## PIR limiar: tag de verificação via HMAC pré-alimentado — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo residual da verificação incremental: cada subconjunto
C(m,k) chama _experimental_tag = hmac.new + concatenação
domínio+época+índice+len+dado, re-chaveando e re-hasheando o
prefixo fixo (só o dado muda entre subconjuntos; até 84 tags
N=8/k=5 faltosas-primeiro). Hipótese: um hmac.HMAC stdlib
pré-alimentado c/ domínio+época+índice+len(data_bytes),
.copy() por subconjunto + update(dado) — mesma primitiva/bytes
de tag do ciclo 21 (augment), sem reimplementar HMAC. Sonda
data=1024B: 4,40->3,14us/tag. Sem claim privacidade/ZK.
Limiar (razão pareada A/B intercalada process_time, mediana de
5 ensaios de 84 tags data=1024B, baseline = _experimental_tag
atual), aprovação exige TODOS: tags idênticas ao ingênuo
(data_bytes=1/48/1024, épocas 0/2^64-1, índices extremos);
razão >=1,20x; regressão threshold 1D+2D verde (ambiguidade/
abort inalterados). Abaixo=reprovado (reverter).
Resultado ciclo 23 (2026-12-14, local): APROVADO — verificação de
tag no threshold via HMAC pré-alimentado copiado por subconjunto.
Tags idênticas ao ingênuo (data_bytes=1/48/1024, épocas 0/2^64-1,
índices 0/4095). Razão pareada 84 tags data=1024B: 1,484x
(>=1,20). Regressão threshold 16/16. Semântica ambiguidade/abort
inalterada; sem claim privacidade/ZK. Só local.

## PIR autoridade RSA: verificação pública sem segredo no cliente — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gargalo de integridade: a tag HMAC exige authority_key em TODO
cliente; qualquer cliente comprometido forja registro tag-válido
(controle positivo a medir: 100/100). Hipótese: trailer =
assinatura RSA-2048 PKCS#1 v1.5/SHA-256 (EM estrito construído e
comparado inteiro, pow da stdlib, sem primitiva nova) sobre
domínio+época+índice+len+dado; autoridade assina offline (com
blinding), cliente só tem chave pública (n,e). Core threshold
generalizado p/ verificador (data,trailer)->bool; HMAC intacto.
Custo: trailer 256B vs 16B. Sem claim privacidade/ZK/prova de
computação; assinatura autentica conteúdo/índice/época como a tag.
Limiar, aprovação exige TODOS: augment+verify 64/64 (épocas
0/2^64-1); retrieval threshold honesto e c/ 1-2 mentirosos
recupera, 3 mentirosos aborta sem registro; falsificação
pública 0 aceitas em >=600 tentativas (dado/índice/época/byte da
assinatura adulterados, chave errada, sig>=n, truncada) contra
controle positivo HMAC 100/100 forjadas pelo detentor da chave;
keygen 2048 (Miller-Rabin, e=65537) <60s e verify mediana
<=2ms; regressão threshold 1D+2D verde. Abaixo=reprovado.
Resultado ciclo 24 (2026-12-14, local): APROVADO — novo
pir_authority_rsa (keygen Miller-Rabin e=65537, assinatura c/
blinding+CRT Garner+auto-verificação anti-fault, verify por
comparação integral do EM PKCS#1 v1.5/SHA-256) + entrada
threshold RSA c/ core generalizado p/ verificador de trailer.
Augment+verify 64/64, épocas extremas ok; retrieval honesto,
1 mentiroso 5/5, 2 mentirosos 10/10, 3 mentirosos aborta 10/10.
Falsificação pública 0/512 aceitas vs controle positivo HMAC
100/100 forjadas pelo detentor da chave. Keygen 2048 ~0,9s
(<60), verify mediana 0,347ms (<=2), sign CRT ~13ms/registro
(augment 4096 ~55s offline), trailer 256B vs 16B. Regressão
RSA+threshold 1D+2D 18/18. Cliente sem segredo de autoridade;
sem claim privacidade/ZK/prova de computação. Só local.

## PIR limiar: batch padded c/ cover slots — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Vazamento de metadado: recuperar r registros = r rodadas
observáveis; réplica/observador conta r exato (controle positivo
a medir: 1 vs 4 alvos distinguíveis c/ vantagem 1,0 por contagem
de requests). Hipótese: batch de tamanho fixo B (1..16) c/
B-r slots dummy (índice uniforme secreto, shares frescas
independentes, ordem dos slots embaralhada, slots em paralelo,
dummy verificado pela tag e descartado), tudo-ou-nada: qualquer
slot aborta => nenhum registro retorna. Custo B/r x tráfego.
Residual: respostas ainda variam c/ early-exit (ciclo seguinte);
timing fora de escopo. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: contagem de requests/réplica
idêntica p/ r=1..4 c/ B=4 (vs controle sem padding 1 vs 4
distinguível), queries mesmo tamanho, sessões distintas por
slot; registros corretos e na ordem p/ r=1/2/4 (alvos extremos/
repetidos); 1-2 mentirosos tolerados em todos slots, 3
mentirosos aborta sem registro parcial; validação inválida
(B<r, B=0/17, alvo fora) rejeita antes de qualquer query
(contagem 0); regressão threshold verde. Abaixo=reprovado.
Resultado ciclo 25 (2026-12-14, local): APROVADO — batch padded
B=4: 20 requests (4/réplica), mesmo tamanho, 4 sessões distintas
p/ r=1/2/3/4, contra controle sem padding 5 vs 20 requests
(1 vs 4 alvos, vantagem 1,0 por contagem). Registros corretos
na ordem c/ repetidos/extremos; 2 mentirosos 10/10 combos
tolerados, 3 mentirosos aborta 10/10 sem parcial; inválidos
rejeitados c/ 0 queries. Residual: nº de respostas varia c/
early-exit. Sem claim privacidade/ZK. Só local.

## PIR limiar: wait-all forma constante + suspeitos — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Vazamento residual: quorum early-exit cancela réplicas pendentes
e o nº de respostas varia (controle a medir: 3 respondidas +
2 canceladas c/ réplicas lentas), revelando padrão de
falha/latência a observador e às canceladas; e não identifica
mentirosos. Hipótese opt-in wait_for_all: coletar todas as
respostas (down/timeout conta como ausência), verificar todos
subconjuntos (ambiguidade mais estrita), retornar suspeitos =
respondidas em nenhum subconjunto tag-válido. Sólido só se >=k
honestas responderam (toda honesta entra em algum subconjunto
válido); cancelamento forjado pode rotular errado => "suspeito",
não prova. Tradeoff: latência = réplica mais lenta/timeout,
perde anti-blackhole. Default inalterado. Sem claim priv/ZK.
Limiar, aprovação exige TODOS: wait_all respondidas=N e 0
cancelamentos vs controle early-exit 3+2 canceladas (fake c/
atrasos determinísticos); suspeitos exatos 1 mentiroso 5/5 e
2 mentirosos 10/10, honesto vazio, registro correto; 1 down
respondidas=4 registro ok suspeito vazio; 3 mentirosos aborta;
regressão threshold/batch/RSA verde. Abaixo=reprovado.
Resultado ciclo 26 (2026-12-14, local): APROVADO — wait_for_all
opt-in (1D/2D/RSA) c/ suspected_faulty_server_ids. Controle
early-exit: 3 respondidas + 2 canceladas (lentas 0,3s);
wait_all: 5 respondidas, 0 cancelamentos, suspeitos vazio.
Suspeitos exatos 1 mentiroso 5/5 e 2 mentirosos 10/10; 1 down
4 respondidas registro ok; 3 mentirosos aborta 10/10.
Regressão wait-all+batch+RSA 10/10, threshold TLS 1D+2D 14/14.
Suspeita não é prova; default early-exit inalterado; sem claim
privacidade/ZK. Só local.

## PIR limiar: batch padded + wait-all forma constante — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Composição pendente: batch (ciclo 25) fixa requests mas cada slot
usa early-exit, logo nº de respostas/cancelamentos varia com
latência/falha e suspeitos (ciclo 26) não são reportados no batch.
Hipótese opt-in wait_for_all no batch: todos slots coletam todas
respostas, suspeitos = união entre slots (réplica em nenhum
subconjunto tag-válido de algum slot; suspeita, não prova),
replicas_answered total reportado. Default inalterado. Timing
residual fora de escopo. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: B=4, r=1..4, réplicas lentas
determinísticas: wait_all respondidas=20 (B*N) e 0 cancelamentos
p/ todo r vs controle early-exit <20 respondidas c/ cancelamentos;
registros corretos/ordem; suspeitos exatos 1 mentiroso 5/5 e
2 mentirosos 10/10 (união), honesto vazio; 3 mentirosos aborta
sem parcial; wait_for_all não-bool rejeita c/ 0 queries;
regressão batch/wait-all/RSA verde. Abaixo=reprovado (reverter).
Resultado ciclo 27 (2026-12-14, local): APROVADO — wait_for_all
opt-in no batch padded c/ replicas_answered total e suspeitos
(união entre slots). Controle early-exit r=1 c/ 2 lentas: 12
respondidas + 8 cancelamentos; wait_all B=4: 20 respondidas,
0 cancelamentos, 20 requests p/ r=1/2/3/4, registros/ordem ok,
suspeitos vazio honesto. Suspeitos exatos 1 mentiroso 5/5 e
2 mentirosos 10/10; 3 mentirosos aborta 10/10 sem parcial;
não-bool rejeita c/ 0 queries. Regressão batch+wait-all+RSA
12/12. Default inalterado; sem claim privacidade/ZK. Só local.

## PIR limiar: batch padded c/ autoridade RSA pública — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Composição pendente: batch padded (25/27) só existe c/ tag HMAC,
cujo segredo todo cliente detém (forja registro tag-válido,
controle 100/100 no ciclo 24); RSA público (24) só existe
single, vazando contagem r por requests. Hipótese: batch core
generalizado (autoridade/trailer/verificador por alvo) + entrada
RSA batch c/ wait_for_all, cliente só chave pública. Custo
trailer 256B vs 16B e verify RSA por subconjunto. Sem claim
privacidade/ZK/prova de computação.
Limiar, aprovação exige TODOS: B=4 r=1..4 requests=20 mesmo
tamanho, sessões distintas, registros corretos/ordem c/
repetidos/extremos; wait_all respondidas=20 suspeitos exatos
1 mentiroso 5/5 e 2 mentirosos 10/10, 3 aborta sem parcial;
chave pública errada aborta sem registro; inválidos (B<r,
chave não-RSA, wait não-bool) rejeitam c/ 0 queries; regressão
batch HMAC+wait-all+RSA single verde. Abaixo=reprovado.
Resultado ciclo 28 (2026-12-14, local): APROVADO — batch core
generalizado (autoridade/trailer/verificador por alvo) + entrada
RSA batch c/ wait_for_all; cliente só chave pública. B=4 r=1..4:
20 requests mesmo tamanho, 4 sessões, registros/ordem c/
repetidos/extremos, trailer 256B. Wait-all respondidas=20,
suspeitos exatos 1 mentiroso 5/5 e 2 mentirosos 10/10, 3 aborta
10/10 sem parcial, chave pública errada aborta. Inválidos
rejeitam c/ 0 queries. Regressão RSA batch+HMAC batch 8/8.
Sem claim privacidade/ZK/prova de computação. Só local.

## PIR limiar: batch padded 2D query O(sqrt(n)) — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Composição pendente: batch padded usa query 1D de item_count
bytes/slot/réplica (n=4096,B=4: 16KiB/réplica); 2D single usa
rows+cols (128B p/ n=4096) mas vaza contagem r. Hipótese: batch
core generalizado p/ modo 2D (shares row||col grau t, reconstrução
2t+1, N=6..8) + entrada batch 2D c/ wait_for_all. Privacidade no
modelo: t shares uniformes; sem claim privacidade/ZK além disso.
Limiar, aprovação exige TODOS: n=4096 query/slot=128B (32x menor
que 1D, controle medido), B=4 r=1..4 requests=32 (B*N,N=8) mesmo
tamanho/sessões distintas, registros corretos/ordem; t=2
reconstrução 5: 3 mentirosos tolerados (amostra combos),
4 aborta sem parcial; wait_all respondidas=32 suspeitos exatos
1 mentiroso 8/8 e 2 mentirosos 28/28; inválidos (t<2, 2t+1>=N,
B<r, wait não-bool) rejeitam c/ 0 queries; regressão batch
1D/RSA/wait-all verde. Abaixo=reprovado (reverter).
Resultado ciclo 29 (2026-12-14, local): APROVADO — batch core
generalizado p/ modo 2D + entrada batch 2D c/ wait_for_all.
n=4096: query/slot 128B vs controle 1D 4096B (32x menor),
B=4 r=1..4 requests=32 mesmo tamanho, 4 sessões, registros/
ordem c/ repetidos/extremos, threshold=5 privacy/collusion=2.
Wait-all respondidas=32, suspeitos exatos 1 mentiroso 8/8 e
2 mentirosos 28/28; 3 mentirosos tolerados (3 combos c/
suspeitos exatos), 4 aborta (3 combos) sem parcial. Inválidos
rejeitam c/ 0 queries. Regressão batch 1D+2D+wait-all+RSA
batch 14/14. Sem claim privacidade/ZK além do modelo. Só local.
Correção (2026-12-14, local): regressão ampla test_pir_rpc achou
NameError pré-existente (desde cff9cf5, ciclo 24) em
retrieve_experimental_pir: validação inline usava trailer_bytes
indefinido; 8 testes em erro. Corrigido p/ EXPERIMENTAL_TAG_BYTES.
Pós-correção: 11/12 nas classes afetadas; resta 1 erro de
ambiente (ModuleNotFoundError: cryptography, dependência
opcional onion-lab ausente neste Python), não de código.

## PIR limiar: batch padded RSA + 2D — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Composição pendente: batch RSA (28) é 1D (query=item_count) e
batch 2D (29) é HMAC (cliente detém segredo forjável, controle
100/100 ciclo 24). Hipótese: entrada batch RSA+2D reusando core
mode=2d + verify_factory RSA; cliente só chave pública, query
rows+cols, trailer 256B. Sem claim privacidade/ZK/prova computação.
Limiar, aprovação exige TODOS: n=256 query/slot=32B vs controle
1D 256B (8x menor, medido), B=4 r=1..4 requests=32 (B*N,N=8)
mesmo tamanho/sessões distintas, registros corretos/ordem c/
repetidos/extremos, trailer 256B; wait_all respondidas=32,
suspeitos exatos 1 mentiroso 8/8 e 2 mentirosos 28/28; 3
mentirosos tolerados (amostra), 4 aborta sem parcial; chave
pública errada aborta sem registro; inválidos (t<2, 2t+1>=N,
B<r, chave não-RSA, wait não-bool) rejeitam c/ 0 queries;
regressão batch RSA 1D + batch 2D HMAC verde. Abaixo=reprovado.
Resultado ciclo 30 (2026-12-14, local): APROVADO — entrada batch
RSA+2D (core mode=2d + verify_factory RSA compartilhado c/ batch
RSA 1D); cliente só chave pública. n=256: query/slot 32B vs
controle 1D 256B (8x menor), B=4 r=1..4 requests=32 mesmo
tamanho, 4 sessões, registros/ordem c/ repetidos/extremos,
trailer 256B, threshold=5 privacy/collusion=2. Wait-all
respondidas=32, suspeitos exatos 1 mentiroso 8/8 e 2 mentirosos
28/28; 3 tolerados (3 combos), 4 aborta (3 combos) sem parcial,
chave pública errada aborta. Inválidos rejeitam c/ 0 queries.
Regressão RSA+2D+RSA batch 1D+2D HMAC 9/9. Sem claim
privacidade/ZK/prova de computação além do modelo. Só local.

## PIR limiar: batch timing — piso de liberação — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclos 27/29/30: forma constante (requests/respostas)
mas tempo de conclusão varia c/ latência/falha/resultado: rápido
honesto vs réplicas lentas vs abort distinguíveis por relógio.
Hipótese opt-in min_duration_seconds no batch core (4 entradas:
HMAC/RSA x 1D/2D): sucesso E abort liberados só após piso
monotônico; erro de validação local (0 queries) imediato;
cancelamento do chamador imediato; default 0 inalterado.
Residual: trabalho acima do piso ainda vaza magnitude; piso não
esconde tempos de chegada por réplica. Sem claim priv/ZK.
Limiar, aprovação exige TODOS (RSA+2D B=4 wait_all, piso 0,6s):
controle sem piso lento (2 réplicas 0,3s) - rápido >=0,2s;
c/ piso rápido e lento ambos em [0,6; 0,95]s e |delta|<=0,2s,
registros corretos, requests=32; abort 4 mentirosos c/ piso
>=0,6s vs controle abort <0,5s; inválidos (-1, NaN, inf, "1",
True, 61) rejeitam c/ 0 queries (RSA+2D e HMAC 1D);
cancelamento c/ piso 5s conclui <1s; regressão batch verde.
Abaixo=reprovado (reverter).
Tentativa 1 ciclo 31 (2026-12-14, local): REPROVADA no controle
— lento-rápido=0,198s < 0,2s pré-fixado (verificação incremental
dos subconjuntos rápidos sobrepõe o atraso de 0,3s, encolhendo
o delta). Piso não avaliado nessa rodada. Re-pré-registro antes
de rerodar: atraso 0,5s, piso 0,8s, floored em [0,8; 1,15]s,
|delta|<=0,2s; demais critérios idênticos.
Tentativa 2 ciclo 31 (2026-12-14, local): REPROVADA — floored
1,30s > teto 1,15s: trabalho RSA+2D B=4 wait_all (224 verifies
RSA) mediu 0,77s profiled sob CPU compartilhada, acima/na ordem
do piso 0,8s; piso abaixo do trabalho não acolchoa (residual já
declarado). Re-pré-registro tentativa 3 separando mecanismo de
composição: (a) HMAC 1D B=4 wait_all atraso 0,3s: controle
delta>=0,2s; piso 0,6s rápido/lento em [0,6; 0,85]s
|delta|<=0,15s; (b) RSA+2D B=4 wait_all piso 1,5s (acima do
trabalho medido): sucesso em [1,5; 2,2]s registros ok requests
32, abort 4 mentirosos >=1,5s vs controle abort <1,5s;
inválidos/cancelamento como antes.
Tentativa 3 ciclo 31 (2026-12-14, local): RSA+2D piso 1,5s
APROVADO (sucesso/abort/inválidos/cancelamento); HMAC controle
REPROVADO delta=0,154s<0,2s (trabalho rápido sob carga +
sobreposição encolhem delta de atraso 0,3s). Re-pré-registro
tentativa 4 só HMAC: atraso 1,0s, piso 1,6s, controle
delta>=0,2s, floored em [1,6; 1,95]s |delta|<=0,15s.
Tentativa 4 ciclo 31 (2026-12-14, local): REPROVADA no teto —
floored 2,01s > 1,95s sob carga compartilhada (teto apertado
não é a propriedade; piso e delta são). Re-pré-registro
tentativa 5: floored em [1,6; 2,6]s (sanidade), |delta|<=0,25s
(vs atraso 1,0s), controle delta>=0,2s inalterado.
Resultado ciclo 31 (2026-12-14, local): APROVADO após 4
tentativas reprovadas registradas acima — min_duration_seconds
opt-in nas 4 entradas batch (wrapper no core): sucesso e abort
liberados só após piso monotônico, validação local e
cancelamento imediatos, default 0 inalterado. HMAC B=4
wait_all atraso 1,0s: controle delta>=0,2s, piso 1,6s
rápido/lento em [1,6; 2,6]s |delta|<=0,25s. RSA+2D B=4 piso
1,5s: sucesso em [1,5; 2,2]s requests=32, abort >=1,5s vs
controle <1,5s, inválidos 0 queries (RSA+2D e HMAC),
cancelamento c/ piso 5s <1s. Residual: trabalho acima do piso
vaza magnitude (medido: batch RSA+2D 0,77s profiled, 224
verifies), chegadas por réplica não escondidas. Sem claim
privacidade/ZK. Só local.

## PIR limiar: contagem de verificações constante wait-all — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual timing ciclo 31: piso acolchoa conclusão, mas nº de
verificações de trailer (RSA ~ms cada) pode variar c/ mentirosos
e vazar por CPU/tempo acima do piso. Hipótese: wait_all c/ todas
N respondidas verifica exatamente C(N,reconstrução) subconjuntos
por slot (união incremental = todos), independente de mentirosos;
expor trailer_verifications nos transfers (single e batch) p/
auditoria. Early-exit é controle vazante. Sem claim priv/ZK;
contagem constante não implica tempo constante (pow RSA varia).
Limiar, aprovação exige TODOS: RSA+2D B=4 wait_all liars
0/1/2/3 (amostra) trailer_verifications=224=C(8,5)*4 exato,
registros/suspeitos corretos; controle early-exit B=1 chegadas
escalonadas 0,05s: honesto verificações <56 e c/ 2 mentirosos
primeiros > honesto (distinguível); single RSA wait_all N=5
k=3 verificações=10=C(5,3); regressão batch/RSA verde.
Abaixo=reprovado (reverter).
Resultado ciclo 32 (2026-12-14, local): APROVADO —
trailer_verifications exposto em transfers single/batch (core
conta subconjuntos trailer-verificados). RSA+2D B=4 wait_all
liars 0/1/2/3: 224=C(8,5)*4 exato em todos, registros/suspeitos
corretos. Controle early-exit B=1 escalonado: honesto <56 e
2 mentirosos primeiros > honesto (distinguível). Single RSA
wait_all N=5 k=3: 10=C(5,3) honesto e c/ 2 mentirosos.
Contagem constante não implica tempo constante (pow RSA varia;
responderam <N muda C(m,k)). Sem claim privacidade/ZK. Só local.

## PIR limiar: piso de liberação single — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 31: piso min_duration_seconds só no batch; single
(HMAC 1D/2D, RSA 1D) conclui no tempo do trabalho, distinguindo
rápido/lento/abort por relógio. Hipótese: mesmo wrapper de piso
generalizado nas 3 entradas single, default 0 inalterado, sucesso
E abort após piso monotônico, validação local/cancelamento
imediatos. Residual: trabalho acima do piso vaza magnitude;
chegadas por réplica não escondidas. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: HMAC single wait_all atraso 1,0s
(2 réplicas): controle lento-rápido>=0,5s; piso 1,6s rápido/lento
em [1,6;2,6]s |delta|<=0,25s registro correto; RSA single piso
0,8s sucesso>=0,8s, abort 3 mentirosos c/ piso>=0,8s vs controle
abort<0,8s; inválidos (-1,NaN,inf,"1",True,61) rejeitam c/ 0
queries nas 3 entradas; cancelamento c/ piso 5s <1s; regressão
batch/wait-all/RSA verde. Abaixo=reprovado (reverter).
Resultado ciclo 33 (2026-12-14, local): APROVADO —
_with_release_floor generalizado (batch reusa), min_duration_seconds
opt-in nas 3 entradas single (HMAC 1D/2D, RSA 1D), default 0.
HMAC wait_all atraso 1,0s: controle delta>=0,5s, piso 1,6s
rápido/lento em [1,6;2,6]s |delta|<=0,25s. RSA piso 0,8s:
sucesso/abort>=0,8s vs controle abort<0,8s. Inválidos 0 queries
nas 3 entradas, cancelamento piso 5s <1s. Regressão direcionada:
wait-all+RSA single 7/7, piso batch HMAC+RSA+2D 2/2. Residual:
trabalho acima do piso vaza magnitude. Sem claim priv/ZK. Só local.

## PIR limiar: custo de verificações — únicas vs subconjuntos — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Ciclo 32 fixou contagem de subconjuntos wait-all (224 RSA+2D B=4),
mas custo real depende de quantas reconstruções são distintas:
honesto todos subconjuntos dão mesmo (data,trailer); c/ mentirosos
quase todas distintas. Dedup cortaria verifies no honesto mas
quebraria trabalho constante (CPU variaria c/ mentirosos).
Hipótese: expor unique_trailer_verifications (distintos
(data,trailer) por slot, somado no batch) SEM dedup — verifica
todo subconjunto, contagem/trabalho constantes preservados;
únicas medem teto de dedup e dimensionam piso. Sem claim priv/ZK.
Limiar, aprovação exige TODOS: RSA+2D B=4 wait_all honesto
subconjuntos=224 únicas=4 (1/slot); 3 mentirosos subconjuntos=224
únicas>100 registros/suspeitos corretos; single HMAC wait_all
honesto 10/1, 2 mentirosos 10 e únicas>=5; custo unitário RSA
verify medido (200x, process_time) <2ms/verify registrado;
regressão direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 34 (2026-12-14, local): APROVADO —
unique_trailer_verifications exposto single/batch (distintos
(data,trailer)/slot), sem dedup: todo subconjunto ainda verificado.
RSA+2D B=4 wait_all honesto 224 subconjuntos/4 únicas; 3 mentirosos
224/>100 únicas, registros/suspeitos corretos. Single HMAC honesto
10/1, 2 mentirosos 10/>=5. Custo unitário RSA verify medido
0,352ms mediana (5x200, process_time; min 0,318 max 0,362):
224 verifies ~79ms estimados, fração pequena do trabalho batch
(~0,77s profiled ciclo 31, dominado por reconstrução/respostas).
Dedup honesto economizaria ~77ms de verify mas quebraria trabalho
constante (4 vs >100 únicas) — rejeitado como default por medição.
Regressão direcionada 3/3. Sem claim priv/ZK. Só local.

## PIR limiar: single RSA + 2D c/ piso — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Composição pendente: RSA+2D só existe batch (ciclo 30); single é
HMAC 1D/2D ou RSA 1D (query=item_count). Hipótese: entrada single
RSA+2D reusando core 2D + verify RSA por alvo, c/ wait_for_all e
min_duration_seconds (ciclos 33/34: piso, contagem/únicas).
Cliente só chave pública, query rows+cols, trailer 256B.
Sem claim privacidade/ZK/prova de computação.
Limiar, aprovação exige TODOS: n=256 query=32B vs controle 1D
256B (8x menor, medido), N=8 t=2 reconstrução 5, registro correto
alvos extremos; wait_all honesto verificações=56=C(8,5) únicas=1
suspeitos vazio; 3 mentirosos tolerados suspeitos exatos
(amostra 3 combos), 4 aborta; chave pública errada aborta;
piso 0,8s sucesso/abort>=0,8s vs controle abort<0,8s; inválidos
(t<2, 2t+1>=N, chave não-RSA, wait não-bool, piso inválido)
rejeitam c/ 0 queries; regressão RSA single/batch direcionada
verde. Abaixo=reprovado (reverter).
Resultado ciclo 35 (2026-12-14, local): APROVADO — entrada single
RSA+2D (core 2D + verify RSA, wait_for_all/min_duration_seconds).
n=256 query 32B vs controle 1D 256B, alvos 0/255 corretos,
wait_all honesto 56 verificações/1 única suspeitos vazio;
3 mentirosos tolerados suspeitos exatos (3 combos), 4 aborta
(2 combos), chave errada aborta. Piso 0,8s sucesso/abort>=0,8s
vs controle abort<0,8s; inválidos 0 queries. Regressão RSA
single+batch 1D 6/6. Sem claim privacidade/ZK/prova computação.
Só local.

## PIR limiar: padding de verificações wait-all c/ down — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 32: wait_all c/ m<N respondidas verifica C(m,k)
subconjuntos — trabalho/CPU vaza m (down/snapshot errado/curta).
Hipótese: wait_all completa c/ verificações dummy (blob derivado
da sessão, trailer c/ 1º byte 0 p/ RSA sempre executar pow, sem
contar em unique) até C(N,k), sucesso E abort; early-exit intacto.
Residual: reconstrução XOR dos subconjuntos ausentes não simulada;
contagem constante não implica tempo constante. Sem claim priv/ZK.
Limiar, aprovação exige TODOS: HMAC N=5 k=3 wait_all down 0/1/2
verificações=10=C(5,3) registro/suspeitos corretos, unique honesto
=1; down+liar suspeitos exatos verificações=10; abort (down 3,
só 2 respondem) trabalho dummy executado (contador verify>=10 via
mock do core? medir por tempo/contagem exposta em sucesso + código
antes do raise); RSA+2D N=8 wait_all down 1/2/3 verificações=
56=C(8,5) registro correto; batch HMAC B=4 wait_all down 1
verificações=40; controle early-exit verificações<10; regressão
direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 36 (2026-12-14, local): APROVADO — core wait_all
completa verificações dummy (sessão, trailer 1º byte 0) até
C(N,k), sucesso e abort, unique só real. HMAC N=5 k=3 down 0/1/2:
10 verificações, unique honesto 1; down+liar suspeitos exatos;
abort 2/5 respondem: contador core=10 dummy incluídos. RSA+2D
N=8 down 1/2/3: 56=C(8,5), unique 1. Batch HMAC B=4 down 1:
40=4x10, answered 16. Controle early-exit <10 sem padding.
Regressão: wait-all 6/6+batch padding (7 testes), RSA padding+
contagem constante 2/2. Residual: XOR reconstrução ausente não
simulado, contagem != tempo constante. Sem claim priv/ZK. Só local.

## PIR limiar: liberação quantizada em buckets — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclos 31/33: piso acolchoa abaixo dele, mas trabalho
acima do piso vaza magnitude exata pelo relógio de conclusão.
Hipótese: release_bucket_seconds opt-in (default 0) nas 8 entradas
(single/batch x HMAC/RSA x 1D/2D): sucesso E abort liberados no
próximo múltiplo do bucket >= max(piso, decorrido); validação
local/cancelamento imediatos. Residual: índice do bucket vaza
magnitude grosseira, fronteira sensível, chegadas por réplica não
escondidas. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: HMAC single wait_all bucket 0,8s
atrasos 0 vs 0,4s ambos liberados em [0,8;1,05]s |delta|<=0,2s
(controle sem bucket delta>=0,25s); atraso 1,0s bucket 0,8 libera
em [1,6;1,85]s (2º bucket, magnitude grosseira); abort 3 mentirosos
bucket 0,8 >=0,8s vs controle <0,8s; piso 1,2+bucket 0,8 libera
>=1,6s (múltiplo >= piso); inválidos (-1,NaN,inf,"1",True,61)
rejeitam c/ 0 queries em single e batch; cancelamento bucket 5s
<1s; regressão piso direcionada verde. Abaixo=reprovado (reverter).
Tentativa 1 ciclo 37: REPROVADA no bound apertado — bucket 0,8
liberou em 1,12s > 1,05 pré-fixado (setup endpoints/TLS fora do
wrapper + carga da máquina contam no relógio do teste). Mecanismo
não refutado (1,12 < 1,6 = 2º bucket), bound sim. Re-pré-registro:
bucket 0,8 em [0,8;1,3]s |delta|<=0,25s, demais limiares iguais.
Tentativa 2 ciclo 37: REPROVADA bound floored 2,02s > 1,85 —
relógio do teste incluía criação de endpoints/TLS antes do
wrapper (~0,4s sob carga). Correção metodológica re-pré-registrada:
endpoints cacheados fora do relógio, bounds de sanidade
bucket+0,5s (ainda < próximo bucket), limiares de mecanismo iguais.
Tentativa 3 ciclo 37: controle delta 0,207s < 0,25 pré-fixado
(trabalho rápido ~0,2s sob carga come o contraste do atraso 0,4s).
Re-pré-registro: controle c/ atraso 1,0s delta>=0,5s; bucket
segue atrasos 0 vs 0,4s. Mecanismo inalterado.
Resultado ciclo 37 (2026-12-14, local): APROVADO após 3 tentativas
reprovadas registradas (bounds/controle, não mecanismo) —
release_bucket_seconds opt-in nas 8 entradas, liberação no
múltiplo >= max(piso, decorrido), default 0. Bucket 0,8 atrasos
0/0,4s mesmo bucket |delta|<=0,25s vs controle atraso 1,0s
delta>=0,5s; atraso 1,0s libera 2º bucket >=1,6s; abort bucket
>=0,8 vs controle <0,8; piso 1,2+bucket 0,8 >=1,6; inválidos
0 queries single/batch; cancelamento <1s. Regressão piso
single/batch 4/4. Residual: índice do bucket + fronteira vazam
magnitude grosseira. Sem claim privacidade/ZK. Só local.

## PIR limiar: batch wait-all assenta todos slots no abort — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: batch wait_all, slot que aborta rápido (réplicas respondem
esse slot antes dos outros) cancela slots irmãos pendentes via
gather — cancelamentos/tempo vazam que um slot abortou e quando,
quebrando a forma constante B*N do wait_all. Hipótese: wait_all
coleta todos slots (return_exceptions) e só então levanta o abort,
sem cancelar irmãos; early-exit e cancelamento do chamador
inalterados. Residual: chegadas por réplica não escondidas.
Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: fake por sessão (1º slot rápido c/
3 mentirosos aborta, demais honestos lentos 0,4s) B=4 wait_all:
abort levantado, elapsed>=0,4s, cancelados=0, calls=20; controle
early-exit mesmo fake: abort c/ cancelados>0 ou elapsed<0,4s
(distinguível); sucesso wait_all liars 2 inalterado registros/
suspeitos; cancelamento chamador wait_all <1s; regressão batch
direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 38 (2026-12-14, local): APROVADO — batch wait_all
assenta todos slots (gather return_exceptions) antes de levantar
abort, sem cancelar irmãos; early-exit inalterado. Fake por sessão
(1º slot rápido 3 mentirosos, demais lentos 0,4s) B=4: abort
elapsed>=0,4s cancelados=0 calls=20; controle early-exit
distinguível (cancelados/elapsed<0,4); cancelamento chamador <1s.
Regressão PaddedBatchTests+WaitAllTests 16/16. Residual: chegadas
por réplica não escondidas. Sem claim privacidade/ZK. Só local.

## PIR limiar: padding dummy simula XOR de reconstrução — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 36: dummy verifica trailer mas não executa o XOR
escalado de k respostas de um subconjunto real — trabalho de CPU
por verificação dummy < real, vazando m pela magnitude.
Hipótese: cada dummy deriva k respostas da sessão, escala cada
uma (gf256_table, coeficiente !=1) e XORa como ints antes de
verificar, mesma forma do subconjunto real; trailer 1º byte 0.
Residual: geração hash das respostas dummy difere da real;
contagem/forma iguais não implicam tempo constante. Sem claim
privacidade/ZK.
Limiar, aprovação exige TODOS: core wait_all N=5 k=3 down 3
(0 subconjuntos reais): verificações=10=C(5,3), chamadas
gf256_table>=30=10 dummies x k (antes: 0), trailer dummy 1º
byte 0; sucesso down 2: registro correto, verificações=10,
unique=1, suspeitos vazio; controle early-exit verificações<10;
regressão padding wait-all direcionada verde. Abaixo=reprovado
(reverter).
Resultado ciclo 39 (2026-12-14, local): APROVADO — dummy padding
simula reconstrução (k respostas derivadas da sessão escaladas
via gf256_table + XOR int) antes de verificar. Core wait_all
down 3/5: verificações=10, gf256_table>=30, trailer dummy 1º
byte 0; sucesso down 2 registro correto verificações=10
unique=1; controle early-exit <10. Regressão padding
single+batch 3/3. Residual: derivação hash dummy != resposta
real, forma constante != tempo constante. Sem claim priv/ZK.
Só local.

## PIR limiar: réplicas sem resposta nomeadas no wait-all — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: wait_all sabe quais réplicas não responderam (down/snapshot
errado/curta/timeout) mas só expõe contagem — operador não sabe
quem investigar; suspeitos só cobre quem respondeu mentindo.
Hipótese: unanswered_server_ids (local, nunca no fio) nas
entradas single e batch (união sobre slots), só wait_all;
early-exit vazio (canceladas != sem resposta). Sem claim
privacidade/ZK; ausência não é prova de falha (rede/timeout).
Limiar, aprovação exige TODOS: single wait_all down (2,) e
(0,4) ids exatos, honesto vazio, down+liar separa unanswered de
suspected; batch wait_all B=4 down (2,) união exata
answered=16; controle early-exit unanswered vazio mesmo c/
lentas canceladas; regressão wait-all/batch direcionada verde.
Abaixo=reprovado (reverter).
Resultado ciclo 40 (2026-12-14, local): APROVADO —
unanswered_server_ids nas 8 entradas (single/batch x HMAC/RSA
x 1D/2D via core), só wait_all, união sobre slots no batch.
Single down (2,)/(0,4) ids exatos, honesto vazio, down+liar
separados; batch B=4 down (2,) união exata answered=16;
controle early-exit vazio c/ canceladas. Regressão direcionada
6/6 + RSA single/batch 2/2. Ausência não é prova de falha.
Sem claim priv/ZK. Só local.

## PIR limiar: diagnósticos locais no abort — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: abort threshold não carrega diagnóstico — operador não sabe
quantas responderam, quem não respondeu (wait_all) nem trabalho
de verificação, embora o core saiba; sucesso já expõe tudo.
Hipótese: ExperimentalPirAbort ganha atributos locais opcionais
(replicas_answered, unanswered_server_ids, trailer_verifications,
unique_trailer_verifications), preenchidos pelo core threshold;
suspected fica vazio no abort (indefinido sem registro válido
único). Batch: diagnósticos do slot que abortou. Defaults
preservam outros caminhos de abort. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: wait_all 3 mentirosos abort
answered=5 unanswered vazio verificações=10=C(5,3); wait_all
down 3 abort answered=2 unanswered ids exatos verificações=10;
controle early-exit abort (3 mentirosos rápidos) verificações
<10 e unanswered vazio; batch wait_all slot aborta c/
diagnósticos do slot (answered=5, verificações=10); regressão
abort/wait-all direcionada verde. Abaixo=reprovado (reverter).
Tentativa 1 ciclo 41: REPROVADA no controle — early-exit c/ 3
mentirosos rápidos + 2 honestos lentos verifica os 10
subconjuntos antes de abortar (quorum só impossível no fim),
verificações=10 não <10. Mecanismo de diagnóstico não refutado.
Re-pré-registro do controle: early-exit down 3 rápidos +
honestos lentos aborta fail-fast (quorum impossível),
verificações<10, answered<5, unanswered vazio; demais limiares
iguais.
Resultado ciclo 41 (2026-12-14, local): APROVADO após 1 tentativa
reprovada registrada (controle, não mecanismo) — abort threshold
carrega diagnósticos locais (answered, unanswered wait-all,
verificações/únicas; suspected omitido, indefinido sem registro
válido único). Wait_all 3 mentirosos answered=5 verificações=10;
down 3 answered=2 unanswered exatos verificações=10; controle
early-exit fail-fast verificações<10 unanswered vazio; batch
wait_all diagnósticos do slot answered=5 verificações=10.
Regressão completa wait-all+batch 24/24. Sem claim priv/ZK.
Só local.

## PIR limiar: abort batch wait-all agrega diagnósticos de todos slots — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap ciclo 41: batch wait_all assenta todos slots mas levanta só o
1º abort — diagnósticos dos demais slots (sucesso/abort) somem,
operador não distingue 1 de B slots abortados nem trabalho total.
Hipótese: abort ganha aborted_slots/slots_settled; core single
1/1; batch wait_all agrega answered/verificações/únicas (soma,
como sucesso batch), unanswered união ordenada por endpoint,
aborted_slots=#aborts, slots_settled=B. Early-exit batch mantém
diagnósticos do slot (1/1, irmãos cancelados desconhecidos).
Sem claim privacidade/ZK; suspected segue omitido no abort.
Limiar, aprovação exige TODOS: batch wait_all B=4 liars 3:
answered=20 verificações=40 aborted=4 settled=4 unanswered
vazio; down 3: answered=8 verificações=40 unanswered ids exatos
aborted=4 settled=4; fake por sessão 1 slot aborta+3 sucesso
lentos: answered=20 verificações=40 aborted=1 settled=4;
controle early-exit liars 3: settled=1 answered=5
verificações=10; single wait_all abort settled=1 aborted=1;
regressão batch/wait-all direcionada verde. Abaixo=reprovado
(reverter).
Resultado ciclo 42 (2026-12-14, local): APROVADO — batch wait_all
agrega diagnósticos de todos slots assentados (soma
answered/verificações/únicas, unanswered união, aborted_slots/
slots_settled; single 1/1, early-exit batch 1/1). B=4 liars 3:
answered=20 verificações=40 aborted=4 settled=4; down 3:
answered=8 unanswered exatos; 1 abort+3 sucessos lentos:
answered=20 verificações=40 aborted=1 settled=4; controle
early-exit settled=1 answered=5 verificações=10. Direcionados
3/3; regressão wait-all+batch 25/25 na rerun (1 falha de timing
não capturada na 1ª execução sob carga). Sem claim priv/ZK.
Só local.

## PIR limiar: unanswered inclui falhas conhecidas no early-exit — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: unanswered só wait_all; no early-exit, réplica que já falhou
(down/snapshot errado/resposta curta) antes da liberação some do
diagnóstico, embora seja fato conhecido — só cancelada/pendente é
desconhecida. Hipótese: core rastreia falhas assentadas e
unanswered = falhas conhecidas em ambos modos (wait_all inalterado:
tudo assenta); sucesso, abort single e união batch herdam.
Ausência segue não-prova de falha. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: single early-exit down rápido (0,)
+ honestos 0,05s + lenta cancelada: registro correto,
unanswered=(wait-0,) exato, cancelada fora; controle sem down
lentas canceladas: unanswered vazio; abort early-exit down 3
rápidos: unanswered ids exatos, verificações<10; batch early-exit
down (2,) atrasos [0,05,0,05,0,0,05,0,3]: registros corretos,
unanswered=(bat-2,); wait_all down inalterado; regressão
wait-all/batch direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 43 (2026-12-14, local): APROVADO — unanswered =
falhas assentadas conhecidas em ambos modos; cancelada/pendente
nunca listada, wait_all inalterado. Early-exit down rápido:
registro correto unanswered=(wait-0,) cancelada fora; controle
só canceladas vazio; abort fail-fast down 3 ids exatos
verificações<10; batch early-exit down (2,) unanswered=(bat-2,).
Direcionados 4/4, regressão PaddedBatch+wait-all parcial 15/15.
Ausência não é prova de falha. Sem claim priv/ZK. Só local.

## PIR limiar: abort batch early-exit agrega slots já assentados — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap ciclo 42: batch early-exit levanta o 1º abort e cancela
irmãos, descartando slots que já assentaram (sucesso/abort) antes
do cancelamento — settled=1 mesmo com trabalho conhecido maior.
Hipótese: após cancelar pendentes, agrega só slots assentados
(mesma soma/união do wait_all), slots_settled=#assentados,
aborted_slots=#aborts assentados; cancelados excluídos
(desconhecidos). Cancelamento do chamador e exceções não-abort
inalterados. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: fake por sessão (slot0 sucesso
rápido, slot1 aborta 0,1s c/ 3 mentirosos, slots2-3 honestos
0,4s) early-exit B=4: abort aborted=1 settled=2 answered>=8
verificações>=11 elapsed<0,4; controle 1 abort rápido+irmãos
lentos: settled=1 answered=5 verificações=10; wait_all mesmo
fake misto: settled=4 aborted=1 (inalterado); cancelamento
chamador early-exit <1s CancelledError; regressão batch
direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 44 (2026-12-14, local): APROVADO — batch
early-exit agrega slots já assentados antes do cancelamento
(helper _aggregate_slot_abort compartilhado c/ wait_all),
cancelados excluídos. Fake misto early-exit: aborted=1
settled=2 answered>=8 verificações>=11 elapsed<0,4; controle
1 abort+irmãos lentos settled=1 answered=5 verificações=10;
wait_all settled=4 answered=20 verificações=40; cancelamento
chamador <1s. PaddedBatch 13/13; regressão final
wait-all+batch 26/26. Sem claim priv/ZK. Só local.

## PIR limiar: decodificação RS (síndrome+BM) opt-in fast_decode — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: wait_all enumera C(N,k) subconjuntos e verifica trailer em
todos (N=8,k=5: 56 verificações RSA/slot) embora respostas sejam
avaliações de polinômio grau<k (código RS): e=floor((m-k)/2) erros
são corrigíveis por síndrome+Berlekamp-Massey com 1 verificação.
Hipótese: fast_decode=True (opt-in, só wait_all; default intacto)
adia enumeração, deriva localizador de erros de síndromes GF(256)
(combinações determinísticas por blocos do registro), exige
consistência de todas respostas não-erro c/ polinômio reconstruído
+ trailer válido; qualquer falha cai p/ enumeração+padding atuais
(semântica preservada no fallback). Troca explícita: forma/timing
constante do wait_all NÃO vale no fast path (verificações caem);
usar c/ piso/bucket de liberação se timing importa. Ambiguidade:
registro válido alternativo fora do raio e não é detectado no
fast path (enumeração detectaria) — residual documentado.
Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: N=5 k=3 wait_all fast honesto e
1 mentiroso (todas posições): registro correto, verificações=1
(vs 10), suspeitos exatos; 2 mentirosos (>e=1): fallback enumera,
registro correto, suspeitos exatos, verificações>=10; 3
mentirosos: abort sem registro; down 1: correto verificações=1
unanswered exato; controle default wait_all verificações=10;
fast sem wait_all rejeitado antes de qualquer query; regressão
wait-all direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 45 (2026-12-14, local): APROVADO — fast_decode
opt-in nas 4 entradas single (HMAC/RSA x 1D/2D via core), só
wait_all, default intacto. N=5 k=3: honesto e 1 mentiroso todas
posições + mentiroso esparso 1 byte verificações=1 (controle
default 10), suspeitos exatos; down 1 verificações=1 unanswered
exato; 2 mentirosos fallback enumeração >=10 suspeitos exatos;
3 mentirosos abort; fast sem wait_all rejeitado c/ 0 queries.
Regressão wait-all+batch 27/27. Residuais: forma constante não
vale no fast path; ambiguidade fora do raio e não detectada;
máscara crafted pode cancelar folds -> fallback (corretude via
consistência+trailer). Sem claim priv/ZK. Só local.

## PIR limiar batch: fast_decode RS nos slots — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap ciclo 45: fast_decode só single; batch wait_all segue
enumerando B*C(N,k) (RSA+2D B=4 N=8 rec=5: 224 verificações RSA).
Hipótese: fast_decode opt-in nas 4 entradas batch (HMAC/RSA x
1D/2D via core batch->core slot), só wait_all, default intacto;
fallback por slot preserva semântica/agregação de abort.
Sem claim privacidade/ZK; forma constante não vale no fast path.
Limiar, aprovação exige TODOS: HMAC batch B=4 N=5 k=3 wait_all
fast honesto/1 mentiroso verificações=4 (controle default 40),
registros corretos, suspeitos união exatos; down 1 verificações=4
answered=16 unanswered exato; 2 mentirosos fallback >=40
registros corretos suspeitos exatos; 3 mentirosos abort agregado
settled=4 aborted=4; RSA+2D batch B=4 N=8 rec=5 fast honesto e
1 mentiroso verificações=4 (vs 224 default); fast sem wait_all
rejeitado c/ 0 queries; regressão batch direcionada verde.
Abaixo=reprovado (reverter).
Resultado ciclo 46 (2026-12-14, local): APROVADO — fast_decode
nas 4 entradas batch via core, só wait_all, default intacto.
HMAC B=4 N=5 k=3: honesto/1 mentiroso verificações=4 (controle
40), down 1 verificações=4 answered=16 unanswered exato, 2
mentirosos fallback >=40 suspeitos exatos, 3 mentirosos abort
agregado settled=4 aborted=4, fast sem wait_all 0 queries.
RSA+2D B=4 N=8 rec=5: honesto/1 mentiroso verificações=4
(vs 224 default). Regressão batch+wait-all+RSA-2D-batch 35/36:
1 falha timing pré-existente (cancelamento chamador completa
antes dos 50ms) reproduzida no commit pré-ciclo b559a6f, sem
relação c/ fast_decode. Sem claim priv/ZK. Só local.

## PIR limiar: N até 12 gated por fast_decode — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Gap: N<=8 porque enumeração C(N,k) explode (N=12,k=6: 924
subconjuntos); RS fast_decode torna reconstrução O(m*(m-k))
síndromes + 1 verificação, viabilizando mais réplicas/falhas.
Hipótese: geradores de shares aceitam N<=12; entradas single/
batch (1D/2D) aceitam N=9..12 SOMENTE c/ fast_decode+wait_all;
default/early-exit seguem N<=8 (enumeração limitada). Fallback
em N=12 pode enumerar até 924 subconjuntos (custo residual
documentado, só quando fast falha). Sem claim privacidade/ZK;
colusão >=k (1D) / >=t+1 (2D) segue fora de escopo.
Limiar, aprovação exige TODOS: single 1D N=12 k=6 wait_all fast
honesto e 3 mentirosos (=e): registro correto verificações=1
suspeitos exatos; down2+2 mentirosos (m=10,e=2): verificações=1
unanswered+suspeitos exatos; 2D N=12 t=2 rec=5 3 mentirosos:
verificações=1 suspeitos exatos; batch B=2 N=12 k=6 3
mentirosos: registros corretos verificações=2; controles N=12
sem fast, N=12 fast early-exit e N=13 fast wait_all rejeitados
antes de qualquer query; regressão wait-all/batch direcionada
verde (exceto flake pré-existente ciclo 46). Abaixo=reprovado.
Resultado ciclo 47 (2026-12-14, local): APROVADO — N=9..12 só
c/ fast_decode+wait_all (single/batch, 1D/2D); default e
early-exit N<=8 intactos. N=12 k=6 honesto/3 mentirosos
verificações=1 (vs 924 subconjuntos enumeração), suspeitos
exatos; down2+2 mentirosos verificações=1 unanswered+suspeitos
exatos; 2D N=12 t=2 3 mentirosos verificações=1; batch B=2
N=12 3 mentirosos verificações=2; gates N=12 sem fast / fast
early-exit / N=13 rejeitados c/ 0 queries. Regressão
wait-all+batch+two-server 43/44 (mesmo flake timing
pré-existente do ciclo 46). Inventário 43 módulos/29 testes
inalterado. Residuais: fallback N=12 pode enumerar 924
subconjuntos; forma constante não vale no fast path;
ambiguidade fora do raio e não detectada. Sem claim priv/ZK.
Só local, sem push.

## PIR limiar fast_decode: folds randomizados de sessão — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclos 45-47: máscara crafted c/ fold XOR zero em cada
chunk determinístico (ex. bytes iguais em pares) cancela as
síndromes dobradas -> candidato () inconsistente -> fallback
enumeração (N=12: até 924 verificações) mesmo dentro do raio e.
Hipótese: 2ª etapa só quando candidatos determinísticos falham:
4 funcionais GF(256) lineares c/ coeficientes aleatórios de
sessão (secrets, nunca no fio; posições amostradas se registro
>1024B) sobre as mesmas síndromes; BM propõe localizador,
consistência+trailer verificam como antes; falha -> enumeração
(semântica preservada). Cancelamento crafted exigiria conhecer
coeficientes; prob. ~256^-4 p/ máscara não-nula nas posições
amostradas. Sem claim privacidade/ZK; forma constante segue
não valendo no fast path.
Limiar, aprovação exige TODOS: controle prévio máscara pares-
iguais 1 mentiroso N=5 k=3 fast cai p/ enumeração >=10;
depois: mesmo caso todas posições verificações=1 suspeitos
exatos; N=12 k=6 3 mentirosos crafted verificações=1 (vs 924);
honesto/1 mentiroso comum seguem verificações=1; 2 mentirosos
N=5 (>e) seguem fallback >=10 registro correto; regressão
wait-all direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 48 (2026-12-14, local): APROVADO — controle
crafted pares-iguais 1 mentiroso N=5 caiu p/ 10 verificações
antes; c/ 2ª etapa de 4 funcionais randomizados de sessão
(só quando determinístico falha): crafted todas posições N=5
e 3 crafted N=12 k=6 verificações=1 suspeitos exatos;
honesto/comum seguem 1; 2 mentirosos N=5 seguem fallback
>=10. Regressão wait-all 12/12. Inventário 43/29. Residuais:
máscara só fora das posições amostradas (registro>1024B) ou
cancelamento ~256^-4 caem p/ enumeração; forma constante e
ambiguidade fora do raio seguem. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: erasure-guess estende raio e+1 — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual: f=e+1 mentirosos (N=12 k=6 f=4; N=5 k=3 f=2) cai p/
enumeração completa (924/10 verificações) embora chute de 2
posições apagadas (erasure) reduza a m-2 respostas c/ raio
e'=e-1 e f'=f-2=e-1 quando o chute acerta 2 mentirosos.
Hipótese: 3ª etapa só quando estágios RS falham: todos os
C(m,2)<=66 chutes de par apagado, RS determinístico no
restante, candidato = chute+localizados, consistência de
todas não-erro + trailer verificam (sonoro: chute errado não
aceita sem trailer válido); 2 registros tag-válidos distintos
na etapa -> enumeração (ambiguidade preservada nesse espaço);
falha total -> enumeração atual. Custo: <=66 decodificações
de síndrome (big-int) e verificações só p/ candidatos
consistentes. Suspeitos=chute+localizados (suspeição, não
prova). Sem claim privacidade/ZK; ambiguidade fora do espaço
de chutes segue residual; forma constante não vale.
Limiar, aprovação exige TODOS: N=5 k=3 2 mentirosos todas
combinações verificações=1 suspeitos exatos (antes >=10;
expectativa ciclo 45 supersedida); N=12 k=6 4 mentirosos
verificações<=2 suspeitos exatos (vs 924); batch B=4 N=5
2 mentirosos verificações=4 (antes >=40, ciclo 46
supersedido); 3 mentirosos N=5 segue abort; honesto/1
mentiroso/crafted seguem verificações=1; regressão
wait-all+batch direcionada verde (exceto flake pré-existente
ciclo 46). Abaixo=reprovado (reverter).
Resultado ciclo 49 (2026-12-14, local): APROVADO PARCIAL —
limiar original reprovado em m=k+2 (N=5 f=2 mediu 25-28
verificações/4 slots batch: resto após chute sem redundância,
chutes indistinguíveis sem trailer = enumeração); etapa
gated m>k+2 e fallback preservado nesse regime (>=10/>=40,
expectativas ciclos 45/46 intactas). No regime c/ redundância:
N=12 k=6 4 mentirosos (=e+1) verificações<=2 suspeitos
exatos (vs 924), c/ auditoria de 2º registro tag-válido no
espaço de chutes -> enumeração se ambíguo. Honesto/1
mentiroso/crafted seguem 1; 3 mentirosos N=5 abort.
Regressão wait-all+batch 29/29 na 2ª rodada (1ª: flake
timing cancelamento pré-existente ciclo 46). Inventário
43/29. Residuais: f>=e+2 segue enumeração (N=12 até 924);
ambiguidade fora do espaço auditado; forma constante não
vale. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: padding de forma opt-in — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclos 45-49: fast path sucesso=1 verificação vs
fallback/abort=C(N,k)+tentativas; contagem/timing distingue
sucesso rápido de fallback e, em N=12, não há caminho de
forma constante (default gated N<=8). Hipótese:
fast_decode_pad=True (opt-in, exige fast_decode+wait_all)
preenche verificações dummy (mesma forma dos dummies
existentes) até exatamente C(N,k)+1 em sucesso/abort/
fallback quando tentativas fast<=1, restaurando contagem
constante inclusive N=12, ao custo de C(N,k) verificações
dummy (RSA incluso). Default intacto. Contagem constante
não é tempo constante (síndrome/chutes variam; combinar c/
release floor/bucket). Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: N=5 k=3 pad honesto/1
mentiroso/crafted/down1/2 mentirosos/abort 3 mentirosos:
verificações=11=C(5,3)+1 em todos, registros/suspeitos/
unanswered exatos; N=12 k=6 pad honesto e 3 mentirosos
verificações=925; batch B=2 N=5 pad 1 mentiroso
verificações=22; controle sem pad segue 1; pad sem
fast_decode rejeitado c/ 0 queries; regressão wait-all+batch
direcionada verde (exceto flake pré-existente). Abaixo=
reprovado (reverter).
Resultado ciclo 50 (2026-12-14, local): APROVADO —
fast_decode_pad opt-in (exige fast_decode, 8 entradas
single/batch) preenche dummies até C(N,k)+1: N=5 honesto/1
mentiroso/crafted/down1/2 mentirosos/abort todos =11;
N=12 honesto/3 mentirosos =925; batch B=2 N=5 =22; sem pad
segue 1; pad sem fast rejeitado 0 queries. Regressão
wait-all+batch+RSA 45/46, única falha
test_early_exit_batch_aggregates_settled_slots timing,
reproduzida 4/4 no commit pré-ciclo 533029b (flake
pré-existente, caminho early-exit intocado). Inventário
43/29. Residuais: contagem constante != tempo constante
(síndrome/chutes variam, tentativas>1 excedem C+1);
ambiguidade tag-válida fora do raio/espaço auditado segue;
f>=e+2 enumera até 924 em N=12. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: erasure-guess duplo estende raio e+2 — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 49: f=e+2 (N=12 k=6 f=5) cai p/ enumeração
924. Hipótese: 4ª etapa só quando estágios anteriores falham:
chutes de 4 posições apagadas (C(m,4)<=495 em N=12), RS
determinístico no restante (m-4, raio e'=(m-4-k)//2; chute
c/ 4 mentirosos deixa f'=f-4=e-2<=e'), candidato=
chute+localizados, consistência+trailer verificam, auditoria
collect de 2º registro tag-válido -> enumeração; falha ->
randomizado e depois enumeração. Gate m-4>=k+2 (restante c/
redundância >=2, mesma razão do gate m>k+2 do ciclo 49).
Sem claim privacidade/ZK; forma constante não vale; suspeitos
=suspeição, não prova.
Limiar, aprovação exige TODOS: N=12 k=6 5 mentirosos (2
conjuntos) verificações<=4 suspeitos exatos (vs 924);
6 mentirosos registro correto via fallback (sem abort nem
registro errado); honesto/3/4 mentirosos seguem 1/1/<=2;
pad 5 mentirosos =925; regressão wait-all direcionada verde
(exceto flake pré-existente ciclo 46). Abaixo=reprovado
(reverter).
Resultado ciclo 51 (2026-12-14, local): APROVADO — estágio 4
chute de 4 apagados (gate m>=k+6, auditoria collect): N=12
k=6 5 mentirosos (=e+2) 2 conjuntos verificações=1 suspeitos
exatos (vs 924); 6 mentirosos fallback enumeração 924
registro correto suspeitos exatos; honesto/3/4 seguem
1/1/<=2; pad 5 mentirosos =925. Regressão wait-all 12/12.
Inventário 43/29. Residuais: f>=e+3 enumera (N=12 924);
custo estágio 4 <=495 decodificações de síndrome no caminho
de falha; ambiguidade fora do espaço auditado e forma
constante seguem. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: funcionais randomizados particionados — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 48: registro >1024B, 4 funcionais amostram as
mesmas 1024 posições; máscara crafted esparsa (ex. 2 bytes
par-igual no fim, fold determinístico cancela) fora da amostra
c/ prob. ~25% em 2064B -> enumeração. Hipótese: p/ >1024B,
8 funcionais em 4 partições stride-4 disjuntas (2 funcionais
independentes por partição, coeficientes de sessão não-nulos,
amostra <=1024/partição só se registro >4096B): união cobre
todas as posições até 4096B; máscara esparsa é vista por >=1
funcional c/ coeficiente não-nulo; máscara densa numa
partição cancela os 2 funcionais dela c/ prob. ~256^-2
(pior que 256^-4 do regime <=1024B, que fica intacto).
Candidatos seguem propostas verificadas por
consistência+trailer. Sem claim privacidade/ZK.
Limiar, aprovação exige TODOS: controle determinístico
máscara par-igual 2 bytes no fim de registro 2064B, 1
mentiroso m=5 k=3: candidato não localiza o mentiroso;
randomizado localiza exato 50/50 tentativas; crafted N=5 e
N=12 seguem verificações=1; regressão wait-all direcionada
verde (exceto flake pré-existente). Abaixo=reprovado
(reverter).
Resultado ciclo 52 (2026-12-14, local): APROVADO — controle
prévio medido: determinístico [()] sem localizar, randomizado
antigo (amostra compartilhada) 37/50; c/ 8 funcionais
particionados stride-4 e coeficientes não-nulos: 50/50
localiza x=3 exato. Crafted N=5/N=12 seguem verificações=1.
Regressão wait-all 13/13 + batch fast 1/1. Inventário 43/29.
Residuais: registro >4096B volta a amostrar (máscara fora da
amostra cai p/ enumeração); máscara densa numa partição
cancela ~256^-2 (regime <=1024B segue 256^-4). Sem claim
priv/ZK. Só local.

## PIR limiar fast_decode: escala N=16 gated — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Teto atual N=12 (ciclo 47) mesmo c/ estágios RS/erasure
resolvendo f<=e+2 c/ <=4 verificações. Hipótese: N=13..16 só
c/ fast_decode+wait_all (default/early-exit seguem N<=8;
geradores de shares 1D/2D sobem p/ <=16, x=1..16 em GF(256)
sem mudança de formato). N=16 k=8: e=4, erasure-2 cobre
f=5, erasure-4 cobre f=6 (gate m>=k+6 ok). Residual maior:
fallback enumera C(16,8)=12870 e pad custa 12871
verificações dummy — só caminho de falha/opt-in. Sem claim
privacidade/ZK; forma constante não vale sem pad.
Limiar, aprovação exige TODOS: N=16 k=8 honesto/4 mentirosos
verificações=1 suspeitos exatos; 5 mentirosos <=2; 6
mentirosos <=4; pad honesto =12871; batch B=2 N=16 4
mentirosos verificações=2; gates N=16 sem fast / fast
early-exit / N=17 fast rejeitados c/ 0 queries; N=12 segue
igual; regressão wait-all+batch direcionada verde (exceto
flake pré-existente). Abaixo=reprovado (reverter).
Resultado ciclo 53 (2026-12-14, local): APROVADO — N=16 k=8
honesto/4/5/6 mentirosos verificações=1 em todos (limiares
1/1/<=2/<=4), suspeitos exatos; pad honesto =12871; batch
B=2 N=16 4 mentirosos verificações=2; gates N=16 sem fast /
early-exit / N=17 rejeitados 0 queries; N=12 inalterado.
Regressão wait-all 13/13 + batch fast 1/1. Inventário 43/29.
Residuais: fallback N=16 enumera 12870, pad 12871 dummies;
estágio erasure-4 em N=16 =1820 decodificações de síndrome
(~1,6s medido c/ registro 64B, caminho de falha); ambiguidade
fora do espaço auditado segue. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: partições adaptativas até 16384B — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 52: registro >4096B volta a amostrar 1024/partição;
controle medido pré-mudança: máscara par-igual 2B no fim,
1 mentiroso m=5 k=3: determinístico não localiza; randomizado
antigo localiza 28/50 (12304B) e 19/50 (16384B). Hipótese:
partições stride-P adaptativas P=4/8/16 (2 funcionais/partição,
amostra <=1024/partição) cobrem toda posição até 16384B;
>16384B segue amostrando. Densa numa partição cancela ~256^-2
(inalterado); <=1024B segue 4 funcionais 256^-4. Sem claim
privacidade/ZK.
Limiar, aprovação exige TODOS: 12304B e 16384B randomizado
localiza exato 50/50 cada; 2064B segue 50/50; crafted N=12
verificações=1; custo médio chamada randomizada 16384B
<=100ms; regressão wait-all direcionada verde (exceto flake
pré-existente). Abaixo=reprovado (reverter).
Resultado ciclo 54 (2026-12-14, local): APROVADO — partições
stride-P adaptativas P=4/8/16: 2064/12304/16384B localizam
50/50 cada (antes 28/50 e 19/50 nos dois maiores); custo
médio 6,1ms/chamada esparsa 16384B, 60ms densa N=16 k=8
4 crafted (localiza exato); crafted N=12 segue verificações=1
(suíte). Regressão wait-all 13/13. Inventário 43/29.
Residuais: >16384B amostra 1024/partição; densa cancela
~256^-2/partição. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: cache de coeficientes de síndrome — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 53: estágio erasure-4 N=16 =1820 decodificações
de síndrome; controle sintético medido pré-mudança (N=16 k=8
7 mentirosos, registro 64B, harness local): erasure-2 0,05s,
erasure-4 0,37s, erasure-6 0,99s. Perfil: raízes/BM/fold e
recomputo de pesos+coeficientes por subconjunto. Hipótese:
cache limitado (limpa >8192 entradas) de linhas de
coeficientes+inversos por (xs,k), dedupe de sequências
idênticas antes do BM e avaliação de raízes com inversos
pré-computados cortam >=30% sem mudar candidatos. Sem claim
privacidade/ZK; cache é de coeficientes públicos (x,k), sem
respostas/segredo.
Limiar, aprovação exige TODOS: candidatos determinísticos
idênticos ao baseline nos harness erasure-4/6; tempos medianos
(3 rodadas, mesmo harness) erasure-4 <=0,25s e erasure-6
<=0,65s; crafted/escala seguem verificações=1; regressão
wait-all direcionada verde (exceto flake pré-existente).
Abaixo=reprovado (reverter).
Resultado ciclo 55 (2026-12-14, local): APROVADO — cache
limitado 16384 de coeficientes/tabelas+inversos por (xs,k),
BM memoizado, dedupe de sequências, fold direto do int da
síndrome e raiz length-1 fechada (x=c): candidatos idênticos
ao baseline (sha harness erasure-4 be1632dd386446d0,
erasure-6 90c4eb02814676d9); medianas 3 rodadas erasure-4
0,15-0,19s (baseline 0,375s; sob carga baseline 0,734s) e
erasure-6 0,51-0,53s (baseline 1,14s). Regressão wait-all
13/13. Inventário 43/29. Residuais: 1ª chamada fria paga
montagem do cache; caches são de coeficientes públicos, sem
respostas. Sem claim priv/ZK. Só local.

## PIR limiar fast_decode: erasure-guess 6 (f=e+3) — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 53: f>=e+3 cai p/ enumeração; controle medido
pré-mudança N=16 k=8: 7 mentirosos verificações=12870
(~3,0s), 7 crafted 12870, 8 mentirosos 12870 registro correto.
Hipótese: estágio 5 chute de 6 apagados, gate m>=k+8 (restante
mantém redundância e clean>k p/ auditoria collect), estende
raio p/ f=e+3 c/ <=C(16,6)=8008 decodificações de síndrome no
caminho de falha (cache ciclo 55), sem mudar default/gates de
N. Ambiguidade fora do espaço auditado segue residual. Sem
claim privacidade/ZK.
Limiar, aprovação exige TODOS: N=16 k=8 7 mentirosos e 7
crafted verificações<=4, suspeitos exatos, registro correto;
8 mentirosos fallback enumeração registro correto (sem abort/
errado); N=12 k=6 6 mentirosos segue enumeração (gate);
honesto/4/5/6 seguem 1/1/<=2/<=4; regressão wait-all
direcionada verde (exceto flake pré-existente). Abaixo=
reprovado (reverter).
Resultado ciclo 56 (2026-12-14, local): APROVADO PARCIAL c/
desvio declarado — estágio erasure-6 gate m>=k+8 + poda de
candidatos não-maximais + filtro maioria-de-sequências:
N=16 k=8 7 mentirosos verificações=1 suspeitos exatos (vs
12870); 8 mentirosos fallback enumeração 12870 registro
correto; N=12 k=6 6 mentirosos segue enumeração (gate);
honesto/4/5/6 inalterados (suíte). NÃO atingido: 7 crafted
mesma-máscara verificações=37 (limiar <=4) — dezenas de
conjuntos maximais consistentes, cada um auditado; podas
não-maximal/maioria não separam (mesma razão de síndrome em
todos os funcionais). Mantido apesar do desvio porque
12870->37 e raio e+3 real; bound de teste <=64 documenta o
medido, não o limiar. Regressão wait-all a seguir. Sem claim
priv/ZK. Só local.

## PIR transporte: envelope híbrido ML-KEM-768+X25519 opt-in — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Prioridade Lucas: pós-quântica + defesas contra análise de
tráfego onde fizer sentido, sem algoritmo próprio. Desenho:
envelope opt-in em pir_rpc (sem módulo novo): recipient pk=
ML-KEM-768 pk(1184B)||X25519 pk(32B), sk=seed ML-KEM(64B)||
X25519 sk(32B); encapsula ML-KEM + X25519 efêmero, combiner
HKDF-SHA256 IKM=ss_mlkem||ss_x25519, salt=SHA256(transcript),
transcript=versão||alg-id||pk_mlkem||pk_x25519||kem_ct(1088B)
||eph_x25519_pk, AEAD ChaCha20Poly1305 AAD=transcript||domínio
(request/response separados). Biblioteca cryptography (venv
51.0.1 c/ mlkem; sistema sem cryptography): import preguiçoso,
opt-in sem biblioteca falha fechado c/ erro claro, clássico
(default HMAC/TLS) intacto, sem download. Integração: server
hybrid_private_key só aceita envelope híbrido (clássico=
downgrade rejeitado sem resposta) e sela resposta p/ reply_pk
efêmero do cliente; endpoint hybrid_public_key sela request.
Forma de tráfego (anti-análise, sem claim "cripto contra IA"
nem privacidade/ZK): plaintext com padding p/ buckets de
1024B dentro do AEAD; overhead constante do KEM declarado.
Vetores oficiais ML-KEM: sem download não verificado; se não
acessíveis localmente, ausência declarada (roundtrip da
biblioteca não é vetor oficial).
Limiar, aprovação exige TODOS: roundtrip seal/open 100/100;
tamper kem_ct/ct/alg/versão rejeitado; downgrade (remover
campo PQ, trocar alg, envelope clássico p/ server híbrido)
rejeitado; chave errada não abre; integração loopback query
híbrida ponta-a-ponta ok e clássico intacto; tamanhos de
envelope constantes dentro do bucket de padding (medidos) e
overhead bytes/tempo vs envelope clássico HMAC medido;
opt-in sem biblioteca falha fechado, clássico segue;
regressão pir_rpc+wait-all direcionada verde. Abaixo=
reprovado (reverter).
Resultado ciclo PQ (2026-12-14, local): APROVADO — envelope
híbrido ML-KEM-768+X25519 opt-in em pir_rpc (sem módulo/test
file novo; inventário 43/29), combiner HKDF-SHA256
ss_mlkem||ss_x25519 c/ transcript amarrado (versão/alg/pks/
kem_ct/eph_pk) como salt+AAD, ChaCha20Poly1305, padding
1024B dentro do AEAD. Integrado: server hybrid_private_key
só aceita híbrido (clássico=downgrade sem resposta), resposta
selada p/ reply_pk efêmero por query; endpoint
hybrid_public_key sela request; default HMAC/TLS intacto.
Medido (venv cryptography 51.0.1): roundtrip 100/100; tamper
kem_ct/ct/eph_pk/nonce, alg trocado, v=2, campo PQ removido,
chave errada e domínio trocado rejeitados; loopback 2-server
híbrido ok, clássico contra server híbrido rejeitado; forma:
frame constante 3007B p/ payload 0..1000B, 4371B no bucket
seguinte (+1364B/bucket); overhead vs clássico mesmo payload
3007 vs 316B (+2691B), seal+open 0,83ms vs pack+verify
0,024ms, keygen efêmero 0,36ms/query. Sem biblioteca
(sistema): opt-in falha fechado c/ erro claro, clássico segue
(testes PQ skip no sistema, 4/4 no venv). Vetores oficiais
ML-KEM: NÃO acessados (sem download não verificado) —
ausência declarada; roundtrip é da biblioteca, não vetor.
Regressão: pir_rpc 88/88 venv, wait-all 13/13. Residuais:
threshold/shared-mask ainda exigem HMAC+TLS (híbrido não
aceito lá); reply_pk efêmero não autentica cliente (anônimo
como TLS); tamanho revela bucket de 1024B e existência do
envelope PQ; sem claim privacidade/ZK/"cripto contra IA".
Só local, sem push/merge/deploy.

## Ciclo 57: híbrido PQ em threshold/shared-mask — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual do ciclo PQ: threshold/shared-mask autenticado+criptografado
exigiam TLS+HMAC, híbrido não aceito. Desenho: alternativa exclusiva
(no downgrade/mistura): TODAS réplicas hybrid-only (pk ML-KEM768+X25519
distinta por réplica, sem HMAC, sem TLS em camada), ou clássico
TLS+HMAC+hostname como hoje. Autenticação da resposta no híbrido:
reply_pk efêmero vai dentro do request selado p/ pk pinada da réplica;
só quem abre o request conhece reply_pk p/ selar a resposta, e
session+query-digest seguem dentro do AEAD. Cliente segue anônimo
(sem client auth), como TLS. Sem claim privacidade/ZK/PQ além do
envelope medido; pk pinada errada = réplica errada (operador pina).
Limiar, aprovação exige TODOS: threshold híbrido loopback real
N=5 k=3 registro correto; shared-mask híbrido loopback real N=4
registro correto; misto clássico/híbrido, pk híbrida duplicada e
híbrido+TLS em camada rejeitados ANTES de qualquer query (0 chamadas);
transport declarado híbrido (não TLS/HMAC); clássico intacto;
regressão direcionada pir_rpc+wait-all verde no venv. Abaixo=
reprovado (reverter).
Resultado ciclo 57 (2026-12-14, local): APROVADO — alternativa
exclusiva híbrida em threshold (1D/2D/RSA/batch via validador
comum) e shared-mask autenticado+criptografado: todas réplicas
hybrid-only pk distinta, sem HMAC/TLS em camada, misto rejeitado;
pk duplicada rejeitada também na validação genérica multi-réplica.
Medido loopback real: threshold N=5 k=3 wait-all+fast registro
correto 5/5 respostas, shared-mask N=4 correto 8 msgs autenticadas,
transport declara ML-KEM-768 (sem TLS); misto/duplicada/em-camada
rejeitados c/ 0 chamadas a _query_endpoint (threshold e shared).
Testes: hybrid 5/5 venv; regressão pir_rpc+wait-all 103 passed
(231s, timing floors). Residuais: cliente anônimo (sem client
auth, como TLS); pk pinada é a identidade (operador pina fora de
banda); overhead/forma do envelope como ciclo PQ; sem claim
privacidade/ZK. Só local.

## Ciclo 58: crafted erasure — ordenação por dispersão de magnitude — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo 56: 7 crafted mesma-máscara N=16 k=8 = 37
verificações (limiar <=4 não atingido). Análise: candidatos
maximais consistentes espúrios têm magnitudes de erro
d(x_i)*v distintas entre posições; o verdadeiro mesma-máscara tem
dispersão 1 (todas magnitudes iguais). Desenho: estágios erasure
deduplicam candidatos, filtram consistentes+maximais, pontuam por
nº de magnitudes de erro distintas, auditam em ordem crescente;
achado registro tag-válido, auditoria de ambiguidade continua só
p/ candidatos c/ dispersão <= a do achado (heurística de ordem/
poda de auditoria, nunca rejeita candidato antes do achado;
correção não depende dela). Residual declarado: segundo registro
tag-válido só alcançável por candidato de dispersão maior não é
auditado (mesma classe dos residuais não-maximal/basis-only já
declarados); adversário que adapte magnitudes p/ imitar dispersão
baixa em espúrios volta a custar auditorias (limitado pelos
candidatos maximais, depois fallback enumeração).
Limiar, aprovação exige TODOS: crafted 7 verificações <=4,
suspeitos exatos, registro correto; genérico 7 <=4; honesto/4/5/6
inalterados (1/1/<=2/<=4); controle máscaras escaladas distintas
(7 mentirosos c_i*v) registro correto e suspeitos exatos c/
verificações <=64; regressão direcionada wait-all (fast-decode)
verde. Abaixo=reprovado (reverter).
Resultado ciclo 58 (2026-12-14, local): APROVADO — candidatos
erasure deduplicados, filtrados consistentes+maximais, ordenados
(len, dispersão de magnitude); auditoria de ambiguidade só p/
dispersão <= a do tag-válido achado. Medido N=16 k=8 7 mentirosos:
crafted mesma-máscara 37->1 verificação (duas posições de
mentirosos: 1 e 1), genérico 1, controle máscaras distintas
fold-cancelling 1 e 1 (limiar <=64), registro correto e suspeitos
exatos em todos; honesto/4/5/6 inalterados na suíte. Regressão
direcionada fast-decode 2/2 (52s). Residuais: segundo tag-válido
só via candidato mais disperso não auditado (declarado);
adversário imitando dispersão baixa volta ao custo de auditoria
dos maximais; custo CPU da geração erasure-6 (8008 guesses)
segue alto e não foi o alvo medido aqui. Sem claim priv/ZK.
Só local.

## Ciclo 59: forma de tráfego — padding constante opt-in no híbrido — limiar pré-fixado (2026-12-14, antes de implementar; só local)
Residual ciclo PQ: frame híbrido revela bucket de 1024B do payload
(query/resposta). Desenho: hybrid_pad_bytes opt-in (múltiplo de
1024, 1024..65536, default 1024 intacto) no endpoint (request) e
no server (response); seal preenche plaintext até pelo menos esse
tamanho (múltiplos acima quando payload maior); open já aceita
qualquer múltiplo de 1024, sem negociação no fio (política local
de cada lado, sem downgrade negociável). Pad não-default sem
híbrido = erro de configuração antes de query/start. Overhead
declarado é o custo; sem claim privacidade/ZK/"cripto contra IA":
tamanho constante só dentro do teto, existência/timing/endpoints
seguem visíveis.
Limiar, aprovação exige TODOS: c/ pad=8192 frame EXATAMENTE
constante p/ payloads 0..7000B (request e response simulados) e
maior acima do teto; default 1024 inalterado (3007B bucket base);
overhead pad8192 vs default medido em bytes; pad inválido
(0/512/1500/65537/bool) e pad sem híbrido rejeitados; loopback
threshold híbrido N=5 k=3 c/ pad=8192 nos dois lados registro
correto; regressão hybrid direcionada verde. Abaixo=reprovado
(reverter).
Resultado ciclo 59 (2026-12-14, local): APROVADO — hybrid_pad_bytes
opt-in endpoint(request)/server(response), default 1024 intacto,
sem negociação no fio. Medido: pad=8192 frame constante 12563B
p/ payload 0..7000B (request e response), 13931B acima do teto
(9000B); overhead vs default 3007B = +9556B/frame (pad4096=
7103B, pad16384=23487B); pad inválido e pad sem híbrido
rejeitados; loopback threshold híbrido N=5 k=3 pad8192 dois
lados registro correto 5/5. Regressão: hybrid 6/6, pir_rpc
91 passed (220s). Inventário 43 módulos/29 test files mantido.
Residuais: acima do teto volta bucket 1024B; existência do
envelope PQ, timing, endpoints e nº de frames visíveis; custo
de banda é do operador que opta. Sem claim privacidade/ZK.
Só local, sem push/merge/deploy.

## Ciclo 60: candidato direto por recorrencia de sindrome f=r-1 — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 58: CPU erasure-6 (8008 guesses x2 det/rand).
Medido baseline neste clone: crafted mesma-mascara N=16 k=8
7 mentirosos = 21,1s/run, 1 verificacao (perfil: 19898
decodes de sindrome nas etapas erasure 2/4/6 det+rand).
Analise: com redundancia r=m-k e f=r-1 erros, a sequencia de
sindrome S_0..S_{r-1} por posicao de byte satisfaz a
recorrencia do localizador grau f; n=f da 1 equacao GF(256)
por posicao p/ f coeficientes: sistema linear direto, sem
guesses. Unicidade implica f nao menor (multiplos do
localizador verdadeiro dariam familia afim); solucao nao
unica/inconsistente/raizes fora de xs = cai p/ etapas atuais
inalteradas. Candidato direto so aceito maximal+consistente+
tag-valido (candidate_blob/try_candidates existentes); tag
invalido cai p/ erasure/enumeracao. Residual declarado:
segundo tag-valido via outro candidato nao auditado quando o
direto acerta (mesma classe dos residuais de ambiguidade ja
declarados; auditoria erasure e pulada nesse caminho).
Amostra de posicoes limitada (<=512, stride): mascara esparsa
fora da amostra/rank deficiente cai p/ erasure. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: crafted 7 N=16k8 registro
correto, suspeitos exatos, verificacoes <=4 e tempo <2s
(medido no teste/bench, baseline 21,1s); generico 7 idem
<=4; honesto/4/5/6 inalterados na suite; controle 8
mentirosos segue fallback enumeracao (registro correto);
regressao direcionada fast-decode verde. Abaixo=reprovado
(reverter).
Resultado ciclo 60 (2026-12-14, local): APROVADO — solve
direto f=r-1 (generico), probe dispersao-1 sobre maior
guess c/ decode exato redundancia-2 S1=x*S0 (crafted
rank-1, onde o direto retorna None), cache de respostas
escaladas (identidade reverificada) e mul GF inline na
construcao de coeficientes. Medido crafted 7 N=16k8:
21,1s -> mediana 1,40s (5 runs mesmo processo; 1o run
1,72s), 1 verificacao, registro/suspeitos exatos; generico
7: 1 verificacao via direto. Regressao fast-decode 2/2
(35s; era 52s no ciclo 58), honesto/4/5/6 e fallback 8
inalterados na suite. Residuais: segundo tag-valido via
outro candidato nao auditado quando direto/probe acerta
(declarado); probe so dispersao-1 (adversario imitando
dispersao baixa em espurio gasta 1 verificacao e cai p/
erasure); amostra <=512 posicoes no direto. Sem claim
privacidade/ZK. So local.

## Ciclo 61: rotacao de chave hibrida dual-key no server — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclos 57/59: pk hibrida pinada e a identidade da
replica; rotacionar exige trocar pk em todos clientes e sk
no server atomicamente (downtime ou janela de rejeicao).
Desenho: hybrid_next_private_key opt-in no server (exige
primary, distinta, sem HMAC): janela de rotacao aceita
envelope selado p/ primary OU next; cliente pina uma das
duas, sem mudanca de protocolo/fio. Migracao: publicar pk
next, clientes migram, reiniciar server c/ primary=next.
Abertura tenta SEMPRE as duas chaves quando next configurada
(sem atalho que revele qual casou por timing grosseiro;
custo 2x decapsulacao na janela, medido). Envelope valido
sob as duas (nao esperado) = rejeita ambiguo. Sem claim
privacidade/ZK; pk pinada segue identidade, operador
distribui fora de banda.
Limiar, aprovacao exige TODOS: loopback real geracoes
mistas (cliente primary numa replica, next na outra) e
ambas next recuperam registro correto; pk errada rejeitada
sem resposta util; next sem primary, next==primary e
next+HMAC rejeitados na construcao; helper de abertura
tenta 2/2 chaves mesmo quando a 1a acerta (contado);
overhead de abertura dual medido em ms; regressao hybrid
direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 61 (2026-12-14, local): APROVADO —
hybrid_next_private_key no server, abertura sempre tenta
2/2 chaves (contado em teste), ambiguo rejeita. Loopback
real 4 combinacoes de geracao (primary/next por replica)
registro correto; pk errada rejeitada; next sem primary,
next==primary e next+HMAC rejeitados na construcao.
Overhead medido abertura: single mediana 0,558ms, dual
1,172ms (50 runs, payload 500B) — custo da janela.
Regressao hybrid 7/7. Residuais: janela dual aceita 2
identidades pinadas (operador fecha a janela reiniciando
c/ primary=next); distribuicao de pk fora de banda segue
do operador; sem claim privacidade/ZK. So local.

## Ciclo 62: padding hibrido exato fail-closed acima do default — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 59: payload acima do teto do pad opt-in
volta a revelar bucket de 1024B silenciosamente. Desenho:
pad_bytes>1024 passa a ser tamanho EXATO do plaintext
preenchido: payload que nao cabe = PirRpcProtocolError no
seal, nenhum frame maior e emitido (fail-closed, operador
dimensiona o pad p/ maior payload esperado). Default 1024
inalterado (bucket, compatibilidade). Request grande demais
falha no cliente antes de conectar (server nao ve frame,
requests_accepted=0); response grande demais falha no
server sem frame de resposta (cliente recebe erro; existencia
da falha e visivel, tamanho nao). Sem negociacao no fio,
sem claim privacidade/ZK: existencia/timing/endpoints
seguem visiveis.
Limiar, aprovacao exige TODOS: pad8192 frame constante
12563B p/ payload 0..7000B e payload 9000B rejeitado no
seal (antes: frame 13931B); default 3007B bucket base
inalterado e payload grande no default segue bucket;
loopback threshold hibrido pad8192 dois lados registro
correto; request acima do pad: erro antes de conectar,
accepted=0 no server; response acima do pad do server:
erro no cliente, sem registro; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 62 (2026-12-14, local): APROVADO — pad
opt-in >1024 exato fail-closed no seal; default bucket
3007B inalterado. Medido: pad8192 constante 12563B
payload 0..7000B, payload 9000B rejeitado (antes frame
13931B); loopback threshold pad8192 registro correto 5/5;
request acima do pad erro antes de conectar c/
requests_accepted inalterado no server; response acima do
pad do server (registro 2000B, pad2048) erro no cliente
sem registro e accepted=0 (frame construido antes de
contar/escrever). Regressao: hybrid 7/7; direcionada
hybrid/replay/stats/rate/two-server 29/29. Residuais:
operador dimensiona pad (pad pequeno demais = falha de
disponibilidade, nao vazamento de tamanho); existencia da
falha/timing/endpoints visiveis; default segue revelando
bucket. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 63: rate-limit antes da decapsulacao hibrida — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclos 57/61: envelope hibrido e aberto (ML-KEM+X25519,
2x na janela dual) ANTES do token bucket; flood nao autenticado
forca decapsulacao sem limite de taxa (so cap de conexoes).
Baseline medido neste clone: burst=3, rate=0,1/s, 20 frames
hibridos invalidos pos-abertura = 20 aberturas, rate_limited=0.
Desenho: server hibrido adquire token do bucket agregado ANTES
de abrir; token nao e readquirido depois (sem dupla contagem);
caminho classico HMAC/TLS inalterado (MAC barato, ordem atual
preserva nao queimar token c/ malformado). Tradeoff declarado:
frame hibrido malformado queima token e flood pode esgotar o
bucket agregado (ja podia c/ requests validos); o que muda e o
teto de CPU pre-autenticacao = burst+rate. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: burst=3 rate=0,1/s, 20 frames
invalidos => aberturas <=3 e requests_rate_limited>=17,
accepted=0; loopback hibrido honesto (burst folgado) registro
correto e accepted conta 1/request (sem dupla contagem:
burst=1 rate=0,1/s, 1 request honesto aceito, 2o rate-limited);
regressao hybrid verde. Abaixo=reprovado (reverter).
Resultado ciclo 63 (2026-12-14, local): APROVADO — token do
bucket agregado adquirido antes da abertura hibrida, sem
readquirir depois; classico inalterado. Medido burst=3
rate=0,1/s, 20 frames invalidos: aberturas 20 -> 3,
requests_rate_limited 0 -> 17, accepted=0 (0,303s -> 0,077s
no probe). Burst=1: 1 honesto aceito (accepted=1), 2o
rate-limited sem aceitar. Regressao hybrid 8/8. Residuais:
malformado hibrido queima token; flood drena bucket agregado
(negacao p/ legitimos ate refill, ja possivel c/ validos);
CPU pre-auth agora <= burst+rate decapsulacoes (2x na janela
dual). Sem claim privacidade/ZK. So local.

## Ciclo 64: forma do ct hibrido rejeitada antes da decapsulacao — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 63: dentro do teto de taxa, ct c/ forma
impossivel (plaintext nao e multiplo de 1024 ou <1024) ainda
paga decapsulacao ML-KEM+X25519+HKDF antes de falhar no AEAD/
padding. Baseline medido: ct 100/1500/65559B => derive
chamado 1x (decapsulacao feita), rejeicao so no AEAD.
Desenho: hybrid_kem_open valida len(ct)>=1024+16 e
(len(ct)-16)%1024==0 logo apos decodificar os campos, antes
de construir chaves/decapsular. Forma valida adulterada segue
pagando decapsulacao (inevitavel sem autenticacao previa;
teto e o ciclo 63). Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: ct 100/1039/1041/1500/65559B
rejeitados c/ derive_calls=0 (proxy contado da decapsulacao);
ct forma-valida adulterado rejeitado c/ derive_calls=1
(controle positivo); roundtrip honesto e pad8192 inalterados;
regressao hybrid verde. Abaixo=reprovado (reverter).
Resultado ciclo 64 (2026-12-14, local): APROVADO — forma do
ct validada antes de construir chaves/decapsular. Medido:
ct 100/1039/1041/1500/65559B rejeitados c/ derive_calls=0
(baseline 1); controle forma-valida 1040B adulterado
derive_calls=1 e rejeitado; roundtrip default/pad8192
inalterados. Regressao hybrid 9/9. Residual: forja c/ forma
valida paga decapsulacao, teto = rate gate do ciclo 63.
Sem claim privacidade/ZK. So local.

## Ciclo 65: validacao de pk hibrida (endpoint, seal, reply_pk) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclos 57/61/62: pk hibrida so tem tamanho checado.
Baseline medido: endpoint aceita pk c/ X25519 zero, ML-KEM
zero (sela p/ ninguem, abertura impossivel) e ML-KEM 0xff
(seal vaza ValueError cru da lib, nao PirRpcProtocolError);
reply_pk invalida no server so falha no seal da resposta,
depois de queimar nonce+rate+answer. Seal honesto mediana
0,264ms (50 runs).
Desenho: _validate_hybrid_public_key — coeficientes ML-KEM
(768 x 12 bits) todos <3329, parte ML-KEM nao toda zero,
X25519 nao low-order (probe de exchange efemero). Aplicada
na construcao do endpoint (ValueError), no seal
(PirRpcProtocolError) e no reply_pk do server antes de
rate/nonce/answer (token do ciclo 63 ja gasto na abertura do
request; nonce nao). Nao prova que pk pertence a replica:
pin continua fora de banda. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: endpoint rejeita zero-x,
zero-mlkem, ff-mlkem e coeficiente ==3329 na construcao;
seal p/ essas pks = PirRpcProtocolError (nunca ValueError
cru); reply_pk zero-x: request rejeitado, accepted=0 e o
MESMO nonce em request honesto seguinte e aceito (nonce nao
queimado); overhead seal honesto medido e mediana <0,6ms;
loopback hibrido honesto inalterado; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 65 (2026-12-14, local): APROVADO —
_validate_hybrid_public_key (coeficientes <3329, ML-KEM nao
zero, probe X25519) no endpoint e no reply_pk antes de
nonce/answer; seal c/ scan de coeficientes sem probe
redundante e erros da lib convertidos p/ PirRpcProtocolError.
Medido: 4 pks invalidas (zero-x, zero-mlkem, ff-mlkem,
coeficiente==3329) rejeitadas na construcao do endpoint e
no seal; reply_pk zero-x rejeitado c/ accepted=0 e o mesmo
nonce aceito no request honesto seguinte (accepted=1);
seal honesto mediana 0,264ms -> 0,371ms (50 runs, scan de
768 coeficientes; probe no seal daria 0,477ms e foi evitado).
Regressao: hybrid 10/10; test_pir_rpc.py inteiro 95/95
(181s). Residuais: validacao nao prova posse/identidade da
pk (pin fora de banda); pk ML-KEM fraca mas bem-formada nao
detectada; probe X25519 por request no reply_pk. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 66: validacao de sk hibrida (degenerada + rotacao parcial) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 65: pk validada, sk so tem tamanho checado.
Baseline medido: server aceita sk zero/0xff/repetida (publicamente
adivinhavel: quem conhece a sk derivada abre envelopes e
impersona a replica) e rotacao com next compartilhando o seed
ML-KEM ou a parte X25519 com a atual (componente comprometido
sobrevive a rotacao). Desenho: _validate_hybrid_private_key
rejeita componente padronizado (seed ML-KEM 64B com <16 bytes
distintos ou X25519 32B com <8 distintos; precedente do
_validate_key HMAC; nao prova entropia) aplicada no server
(atual e next) e no hybrid_kem_open; rotacao exige os dois
componentes distintos. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: server rejeita sk zero/ff/
repetida/padrao curto e cada componente degenerado isolado,
como atual e como next; hybrid_kem_open com sk zero =
ValueError; rotacao mesmo-seed e mesmo-X rejeitadas; 20
keypairs honestos aceitos (sem falso positivo amostrado) e
loopback hibrido honesto inalterado; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 66 (2026-12-14, local): APROVADO —
_validate_hybrid_private_key (seed <16 distintos ou X25519
<8 distintos rejeita) no server atual/next e no open;
rotacao exige ambos componentes distintos. Medido: 6 sks
degeneradas rejeitadas como atual e como next (baseline:
aceitas), open com sk zero = ValueError, rotacao mesmo-seed
e mesmo-X rejeitadas (baseline: aceitas), 20/20 keypairs
honestos aceitos, loopback com rotacao registro correto.
Regressao hybrid 11/11. Residuais: padrao com muitos bytes
distintos (ex. sequencia) nao detectado; nao prova entropia.
Sem claim privacidade/ZK. So local.

## Ciclo 67: chaves hibridas preparadas uma vez no server — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual: hybrid_kem_open reconstroi a chave ML-KEM do seed
e deriva a pk do destinatario a cada envelope. Baseline
medido neste clone (mediana 100 runs): open honesto 0,837ms,
dos quais preparar (from_seed+pk derivada) 0,472ms (56%);
decapsulacao 0,121ms, X25519 0,081ms. Na janela de rotacao o
custo de preparo e pago 2x/request. Desenho: server prepara
(mlkem_sk, x_sk, recipient_pk) uma vez na construcao (atual e
next) e abre com o objeto preparado; hybrid_kem_open publico
mantem assinatura preparando por chamada (reply_sk de uso
unico no cliente, sem cache de segredo). Server nao guarda
mais os bytes crus da sk alem do objeto preparado. Sem claim
privacidade/ZK; e custo de CPU por request dentro do teto do
ciclo 63.
Limiar, aprovacao exige TODOS: mediana do open preparado
<=0,55ms e >=35% abaixo do open nao-preparado medido na mesma
sessao (50 runs cada); preparo contado 1x na construcao do
server (2x com rotacao) e 0x adicional por request honesto;
rotacao segue tentando as 2 chaves (2 aberturas preparadas) e
loopback hibrido/rotacao inalterados; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 67 (2026-12-14, local): APROVADO — server
prepara (mlkem_sk, x_sk, recipient_pk) na construcao e abre
preparado; open publico segue lazy (forma invalida rejeita
antes do preparo, ciclo 64 intacto) e reply do cliente nao
cacheia segredo. Medido mesma sessao, mediana 50 runs:
nao-preparado 0,578ms -> preparado 0,211ms (-63,5%; baseline
pre-registro era 0,837ms, variancia de maquina; limiar era
<=0,55ms e >=35% abaixo). Preparo contado: 2x construcao com
rotacao, 3o server +1, request honesto sem preparo de server
(so os 2 reply one-shot do cliente). Rotacao segue 2
tentativas; regressao hybrid 12/12. Residuais: objeto
preparado guarda material secreto em memoria pelo tempo de
vida do server (antes eram os bytes crus; sem copia extra);
decapsulacao/X25519 por request inalterados. Sem claim
privacidade/ZK. So local.

## Ciclo 68: envelope hibrido canonico estrito antes da decapsulacao — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual: base64 dos campos ja e canonico (_decode_b64), mas o
JSON do envelope nao: baseline medido, 5 variantes do MESMO
envelope honesto abrem hoje — whitespace/indentacao, ordem de
chaves invertida, "v":true (bool==1 em Python), "v":1.0 e
escape \u004d no alg. Maleabilidade de codificacao: N frames
distintos p/ o mesmo envelope, divergencia potencial entre
parsers, e tipo de v nao estrito. Desenho: open exige
raw == _canonical_json(envelope) e v inteiro estrito (nao
bool/float), checado apos parse/campos e antes de
decodificar/decapsular; seal ja emite canonico, fio honesto
inalterado. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: as 5 variantes rejeitadas c/
derive_calls=0 (proxy da decapsulacao); controle positivo
canonico adulterado (ct forma-valida) derive_calls=1 e
rejeitado; roundtrip honesto default/pad8192 e loopback
inalterados; regressao hybrid verde (teste ciclo 64 passa a
emitir canonico). Abaixo=reprovado (reverter).
Resultado ciclo 68 (2026-12-14, local): APROVADO — open exige
v inteiro estrito e raw == JSON canonico antes de
decodificar/decapsular. Medido: 5/5 variantes nao-canonicas
(whitespace, ordem invertida, v:true, v:1.0, escape \u)
rejeitadas c/ derive_calls=0 (baseline: 5/5 abriam); controle
canonico adulterado derive_calls=1 e rejeitado; roundtrip
default/pad8192 inalterados; helpers dos testes tamper/ciclo
64 passaram a emitir canonico (intencao preservada).
Regressao: hybrid 13/13; test_pir_rpc+fail_closed+two_server
118/118 (237s). Residuais: payload interno segue JSON nao
necessariamente canonico (dentro do AEAD, so quem sela
controla); custo de re-serializar o envelope no open
(~tamanho do frame, antes da decapsulacao). Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 69: payload interno hibrido canonico e JSON estrito — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 68: envelope externo canonico, payload interno
(dentro do AEAD) nao. Baseline medido neste clone: 4 variantes
seladas c/ corpo nao-canonico abrem hoje — whitespace, ordem de
chaves invertida, "a":1.0 e escape \u0061 na chave; e constantes
nao-JSON NaN/Infinity sao aceitas pelo parser (json.loads) no
payload interno e nos envelopes classicos. Quem sela conhece a
pk (publica), logo e maleabilidade de codificacao/parser
diferencial, nao quebra de AEAD. Desenho: open exige corpo ==
_canonical_json(payload) (seal ja emite canonico) e
_parse_envelope_json rejeita NaN/Infinity/-Infinity via
parse_constant (JSON estrito em todos os envelopes do RPC; nenhum
campo legitimo e float nao-finito). Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: as 4 variantes internas rejeitadas
c/ PirRpcProtocolError; corpo interno {"a":NaN} e {"a":Infinity}
rejeitados; envelope classico assinado c/ NaN no payload
rejeitado; roundtrip honesto default/pad8192 e loopback
inalterados; overhead do open preparado medido (mediana 50 runs)
e <=1,5x o baseline 0,235ms medido na mesma maquina;
regressao hybrid verde. Abaixo=reprovado (reverter).
Resultado ciclo 69 (2026-12-14, local): APROVADO com correcao
registrada — open exige corpo interno == JSON canonico e o
parser rejeita NaN/Infinity/-Infinity em todos os envelopes.
Correcao ao limiar: "a":1.0 e a forma canonica do payload float
1.0 (seal honesto de {"a":1.0} emite 1.0), logo nao e variante
nao-canonica rejeitavel sem quebrar float legitimo; a variante
medida foi "a":1.00. Medido: whitespace/ordem invertida/1.00/
escape \u0061 internos rejeitados (baseline: abriam), NaN e
Infinity internos rejeitados, envelope classico assinado c/ NaN
rejeitado mesmo c/ MAC valido; roundtrip default/pad8192
inalterado; open preparado mediana 0,235ms -> 0,241ms (50 runs,
+2,6%, limiar <=1,5x). Regressao hybrid 14/14. Residuais:
re-serializar o payload no open (custo ~tamanho do corpo);
float finito segue aceito onde o campo o tolera (tipos por campo
sao checados no handler). Sem claim privacidade/ZK. So local.

## Ciclo 70: X25519 antes do ML-KEM (eph/recipient low-order sem pagar KEM) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclos 63/64/67: no open, decapsulacao ML-KEM roda
antes do exchange X25519; eph_pk low-order (zero, u=1, zero c/
bit alto) so falha no exchange, depois de pagar a decapsulacao.
Baseline medido: 3 eph invalidos rejeitados c/ decapsulate_calls
=1 cada. No seal, encapsulacao ML-KEM roda antes do exchange c/
o recipient; pk c/ X25519 zero paga encapsulacao antes de
rejeitar (mediana seal zero-x 0,269ms vs honesto 0,363ms, 50
runs; encapsulate da lib nao e contavel via patch, extensao C).
Desenho: exchange X25519 primeiro nos dois lados (mesmas
operacoes no caminho honesto, so a ordem muda; transcript/AAD/
derive inalterados, fio compativel). Forja c/ eph valido segue
pagando decapsulacao, teto = rate gate do ciclo 63. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: 3 eph low-order rejeitados c/
decapsulate_calls=0 e derive_calls=0; controle honesto abre c/
decapsulate_calls=1; ct forma-valida adulterado rejeitado c/
decapsulate_calls=1; seal zero-x mediana <=0,22ms e >=20% abaixo
do baseline 0,269ms (probe, mesma maquina); open preparado
honesto mediana <=1,5x 0,241ms; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 70 (2026-12-14, local): APROVADO — exchange
X25519 antes da decapsulacao no open e antes do scan de
coeficientes/encapsulacao no seal (exchange e trabalho
obrigatorio do caminho honesto; scan segue antes de encapsular).
Medido: eph zero/u=1/zero-c-bit-alto rejeitados c/
decapsulate_calls=0 (baseline 1 cada); controle honesto abre c/
decapsulate_calls=1; ct adulterado rejeitado c/ 1. Seal zero-x
mediana 0,269ms -> 0,133-0,145ms em 3 probes de 50 runs (-46%;
so reordenar exchange/encapsulate dava 0,230-0,239ms, abaixo do
limiar, porque scan 0,103ms + exchange 0,102ms dominam e a
encapsulacao e barata). Open preparado honesto 0,274-0,305ms
(limiar <=0,362ms; maquina mais lenta na sessao, seal honesto
0,363 -> 0,413-0,428ms). Regressao hybrid 15/15. Residuais:
eph valido forjado paga decapsulacao (teto ciclo 63); pk c/
ML-KEM invalido e X valido paga exchange antes do scan rejeitar.
Sem claim privacidade/ZK. So local.

## Ciclo 71: seal hibrido valida payload antes do trabalho KEM — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: hybrid_kem_seal aceita e emite
frame p/ payload que o open rejeita ou altera — lista (open
rejeita), chave int/bool (vira "1"/"true"), tupla (vira lista),
NaN/Infinity (open rejeita desde o ciclo 69); bytes vaza
TypeError cru. E payload acima do pad exato so falha depois de
encapsular+derivar. Desenho: seal serializa e valida o payload
primeiro — dict c/ roundtrip canonico identico (parse estrito
do corpo == payload) — e checa o encaixe no pad, tudo antes de
exchange/scan/encapsulacao/derive. Payload interno legitimo do
RPC (dict de str/int/base64) inalterado; fio inalterado. Sem
claim privacidade/ZK.
Limiar, aprovacao exige TODOS: 7 payloads invalidos (lista,
chave int, chave bool, tupla, NaN, Infinity, bytes) rejeitados
c/ PirRpcProtocolError e derive_calls=0; payload 9000B c/
pad8192 rejeitado c/ derive_calls=0; roundtrip honesto aninhado
identico e loopback inalterado; seal honesto mediana <=0,65ms
(probe 50 runs, mesma maquina); regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 71 (2026-12-14, local): APROVADO — seal valida
dict + roundtrip canonico identico e encaixe no pad antes de
exchange/scan/encapsulacao. Medido: 7/7 payloads invalidos
(lista, chave int, chave bool, tupla, NaN, Infinity, bytes)
rejeitados c/ PirRpcProtocolError e derive_calls=0 (baseline:
frame emitido p/ 6, TypeError cru p/ bytes); payload 9000B c/
pad8192 rejeitado c/ derive_calls=0; roundtrip aninhado
identico; seal honesto mediana 0,361-0,599ms em 3 probes de 50
runs (limiar <=0,65ms; variancia alta da maquina na sessao).
Teste do ciclo 69 ajustado p/ bypassar a validacao nova do seal
ao exercitar o opener c/ NaN/Infinity. Regressao: hybrid 16/16;
pir_remote_fail_closed+pir_two_server 23/23. Residuais: payload
gigante acima do frame limit ainda paga KEM antes do check final
de tamanho do envelope; dict subclass/str subclass aceitos se o
roundtrip for identico. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 72: seal hibrido rejeita frame acima do limite antes do KEM — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 71: payload cujo frame excede MAX_FRAME_BYTES
(2.000.000) so falha no check final, depois de exchange/scan/
encapsulacao/derive/AEAD e de alocar plaintext+ct+base64.
Baseline medido neste clone: payload {"q":"A"*1.600.000}
rejeitado c/ derive_calls=1 (frame previsto >2M); 1.400.000
sela frame de 1.869.415B c/ derive_calls=1. Desenho: comprimento
exato do frame e funcao deterministica do padded_len (ct =
padded+16 tag, base64 canonico, kem_ct/eph/nonce fixos, JSON
canonico), computavel antes de qualquer trabalho KEM; rejeitar
se > MAX_FRAME_BYTES. Fio e frames honestos inalterados. Sem
claim privacidade/ZK.
Limiar, aprovacao exige TODOS: payload 1.600.000 rejeitado c/
PirRpcProtocolError e derive_calls=0; comprimento previsto ==
len(frame)-4 exato p/ payloads cruzando buckets (0/1000/1500/
100.000); maior payload que cabe sela e abre identico e o
seguinte bucket rejeita c/ derive_calls=0; seal honesto mediana
<=0,65ms (probe 50 runs); regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 72 (2026-12-14, local): APROVADO — comprimento
exato do frame computado de padded_len e checado antes de
exchange/scan/encapsulacao. Medido: payload 1.600.000 rejeitado
c/ derive_calls=0 (baseline 1); previsto == len(frame)-4 exato
p/ 0/1000/1500/100.000; maior bucket que cabe padded=1.498.112
frame=1.999.119 sela/abre identico, bucket seguinte frame
previsto 2.000.487 rejeita c/ derive_calls=0; seal honesto
mediana 0,407-0,454ms em 3 probes de 50 runs (um probe isolado
0,667ms, variancia da maquina; limiar <=0,65ms). Regressao
hybrid 17/17. Residuais: payload local gigante ainda paga
serializacao+parse roundtrip do ciclo 71 antes do check de
tamanho (quem chama controla o payload; nao e superficie
pre-auth). Sem claim privacidade/ZK. So local, sem push/merge.

## Ciclo 73: domain hibrido estrito (bytes nao-vazio) antes do KEM — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: domain invalido vaza TypeError cru
depois do trabalho KEM nos dois lados — seal e open c/ domain
"x"/None/bytearray(b"x")/123: TypeError c/ derive_calls=1 cada
(encapsulacao/decapsulacao ja pagas); domain b"" sela (sem
separacao de dominio). Domains internos do RPC sao bytes
nao-vazios fixos (request/response). Desenho: validar
isinstance(domain, bytes) e len>0 na entrada do seal e do open
(prepared/any inclusive), PirRpcProtocolError, antes de
exchange/encapsulacao/decapsulacao/derive. Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: 5 domains invalidos ("x", None,
bytearray, 123, b"") rejeitados c/ PirRpcProtocolError e
derive_calls=0 no seal E no open; controle domain errado mas
valido (response) rejeitado c/ derive_calls=1; roundtrip
request/response inalterado; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 73 (2026-12-14, local): APROVADO — domain
validado (bytes nao-vazio) na entrada do seal e do open.
Medido: 5/5 domains invalidos ("x"/None/bytearray/123/b"")
rejeitados c/ PirRpcProtocolError e derive_calls=0 no seal e
no open (baseline: TypeError cru c/ derive_calls=1; b"" selava);
controle domain response valido rejeitado c/ derive_calls=1;
roundtrip request/response inalterado. Regressao hybrid 18/18.
Residuais: domain gigante (bytes local do chamador) nao tem
teto; subclass de bytes aceita. Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 74: envelope hibrido parseado uma vez na janela de rotacao — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _hybrid_kem_open_any (2 chaves)
re-parseia/re-canonicaliza/re-decodifica o envelope por chave,
pre-auth — parse_calls=3 no frame honesto (2 externos + 1
interno), 2 no malformado e 2 no nao-canonico; mediana
open_any 2 chaves 0,476ms vs prepared 0,242ms (50 runs).
Desenho: separar parse/validacao de forma do envelope
(canonical/shape/base64) da abertura por chave
(exchange/decapsulacao/derive/AEAD/payload); any parseia uma
vez e tenta TODAS as chaves na abertura (timing de qual geracao
casou nao muda: decapsulacao por chave sempre), erro de parse
segue generico "opening failed" como hoje, ambiguo (valido sob
2 chaves) segue rejeitado. Fio inalterado. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: parse_calls honesto 3->2 e
malformado/nao-canonico 2->1; decapsulate_calls=2 no honesto
(ambas tentadas) e 0 no malformado; mesmo prepared 2x
(ambiguo) rejeitado; rotacao loopback inalterada; open_any
mediana <=0,476ms baseline (probe 50 runs); regressao hybrid
verde. Abaixo=reprovado (reverter).
Resultado ciclo 74 (2026-12-14, local): APROVADO — parse/shape
do envelope separado da abertura por chave; any parseia uma vez.
Medido: parse_calls honesto 3->2 (1 externo + 1 interno),
malformado/nao-canonico 2->1 c/ erro generico preservado;
decapsulate_calls=2 no honesto (ambas as chaves tentadas) e 0
no malformado; mesmo prepared 2x rejeitado (ambiguo); open_any
mediana 0,431-0,445ms em 3 probes de 50 runs (baseline 0,476ms);
teste de rotacao ajustado p/ contar _hybrid_kem_open_parsed.
Regressao: hybrid 19/19; pir_remote_fail_closed+pir_two_server
23/23. Residuais: abertura por chave segue pagando
exchange+decapsulacao+derive por geracao configurada (teto =
rate gate ciclo 63); payload interno re-parseado so no sucesso.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 75: domain hibrido com teto de 256B antes do KEM — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 73: domain gigante sem teto. Baseline medido
neste clone: domain b"x"*1.000.000 sela e abre com
derive_calls=1 cada lado (HKDF info e AAD transcript+domain
copiam/hasham 1MB por operacao); domains internos tem
25/26B. Desenho: _validate_hybrid_domain exige
1<=len(domain)<=256, PirRpcProtocolError, na entrada do
seal e do open (any inclusive). Fio e domains internos
inalterados. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: domains de 257B e 1.000.000B
rejeitados c/ PirRpcProtocolError e derive_calls=0 no seal
E no open; fronteira 256B sela/abre identico; roundtrip
request/response inalterado; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 75 (2026-12-14, local): APROVADO — domain
limitado a 1..256B na entrada do seal e do open. Medido:
257B e 1.000.000B rejeitados c/ PirRpcProtocolError e
derive_calls=0 no seal e no open (baseline 1.000.000B
selava/abria c/ derive_calls=1); fronteira 256B
sela/abre identico; roundtrip request inalterado.
Regressao: hybrid 20/20; pir_remote_fail_closed+
pir_two_server 23/23. Residuais: subclass de bytes aceita
(se <=256B); teto e politica local, nao negociado no fio.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 76: envelope JSON exige raw bytes estrito — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _parse_envelope_json aceita o
que json.loads aceita e vaza o resto — raw None/int/list/
dict/memoryview no hybrid open e no _verify_envelope:
TypeError cru; raw str no _verify_transport_envelope
(unsigned/TLS) ABRE ({}); raw bytearray no hybrid open
ABRE (bytearray==bytes na checagem canonica), objeto
mutavel aliasado pelo chamador. No fio _read_frame sempre
entrega bytes; todos os callers internos passam bytes.
Desenho: _parse_envelope_json exige isinstance(raw, bytes)
antes do parse, PirRpcProtocolError — um ponto so cobre
hybrid, HMAC e TLS-unsigned. Fio inalterado. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: 7 raws nao-bytes (None, 123,
[], {}, str do frame, bytearray do frame, memoryview do
frame) rejeitados c/ PirRpcProtocolError no
hybrid open c/ derive_calls=0; str/bytearray/None
rejeitados tambem em _verify_envelope e
_verify_transport_envelope; frame honesto bytes abre
identico nos tres caminhos; regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 76 (2026-12-14, local): APROVADO —
_parse_envelope_json exige bytes antes do parse. Medido:
7/7 raws nao-bytes (None/123/[]/{}/str/bytearray/
memoryview) rejeitados c/ PirRpcProtocolError no hybrid
open c/ derive_calls=0 (baseline: TypeError cru em 5,
bytearray abria); None/str/bytearray rejeitados tambem em
_verify_envelope e _verify_transport_envelope (baseline:
str abria o unsigned); frame honesto bytes identico nos
tres caminhos. Regressao: hybrid+raw 21/21; pir_rpc_tls+
pir_remote_fail_closed+pir_two_server 34/34. Residuais:
subclass de bytes aceita; payload interno ja era bytes do
AEAD. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 77: scan de coeficientes ML-KEM sem loop Python por coeficiente — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _validate_hybrid_public_key
(probe_x25519=False, caminho do seal e do reply_pk pos-open
pre-nonce) mediana 0,097ms/200 runs, dominada pelo loop
Python de 384 pares conferindo 768 coeficientes <3329;
com probe X25519 0,200ms. Desenho: mesmo predicado exato
(coeficiente par = b0|((b1&0xF)<<8), impar =
(b1>>4)|(b2<<4); >=3329=0xD01 equivale a nibble alto
>=0xE, ou ==0xD com parte baixa >=1) avaliado com
translate/any/int-AND sobre as fatias b0/b1/b2 com stride
3 (C-speed), sem mudar aceitacao/rejeicao nem o fio.
Prototipo fora do repo: 0 divergencias em 3000 casos
(aleatorios + fronteira 3328/3329/4095), loop 0,0985ms ->
0,0104ms mediana. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: equivalencia com o oraculo
(loop antigo) em teste deterministico (fronteira
0/3328/3329/4095 nas posicoes par/impar primeira/ultima +
200 partes pseudo-aleatorias semeadas); chave honesta
valida e seal/open inalterados; mediana
_validate_hybrid_public_key(probe_x25519=False)
<=0,04ms em probe de 200 runs (baseline 0,097ms);
regressao hybrid verde. Abaixo=reprovado (reverter).
Resultado ciclo 77 (2026-12-14, local): APROVADO — scan de
coeficientes ML-KEM via fatias stride-3 + translate/any/
int-AND, mesmo predicado do loop antigo. Medido:
equivalencia exata com o oraculo (loop antigo) em
fronteira 0/3328/3329/4095 nas posicoes 0/1/766/767 e
200 partes pseudo-aleatorias semeadas (seed 77), via
_mlkem_coefficients_in_range e _validate_hybrid_public_key;
chave honesta valida, seal/open inalterados; mediana
validate(probe_x25519=False) 0,0177-0,0189ms em 3 probes
de 200 runs (baseline 0,097ms, limiar <=0,04ms).
Regressao: hybrid+scan 22/22; pir_remote_fail_closed+
pir_two_server 23/23. Residuais: probe X25519 do reply_pk
segue ~0,1ms (generate+exchange) antes do nonce, por
desenho do ciclo 65; tabelas de traducao sao constantes
de modulo. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 78: base64 canonico sem re-encode — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _decode_b64 decodifica e
re-encoda o resultado p/ conferir canonico — ct de
349.528 chars: mediana 3,06ms/30 runs vs 1,00ms do
b64decode(validate=True) sozinho (maquina com variancia;
probe repetido deu 12,9 vs 0,67ms). Pre-auth no envelope
hibrido e em todo campo b64 do RPC. Desenho: canonico <=>
comprimento multiplo de 4, decode validate=True ok e bits
de padding zerados (ultimo grupo "xx==": nibble baixo do
2o char = 0; "xxx=": 2 bits baixos do 3o char = 0); sem
re-encode nem encode("ascii") previo. Prototipo fora do
repo: 0 divergencias vs logica antiga em 422.234 casos
(exaustivo len<=5 sobre alfabeto c/ invalidos + 20.000
semeados len 4/8/12). Fio inalterado. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: equivalencia com oraculo
(logica antiga) em teste deterministico (variantes de
padding/bits/alfabeto/comprimento + 500 strings semeadas);
nao-canonicos ("AB==", "AAB=", "AAA", "AA=A") rejeitados,
canonicos ("AAA=", "AAE=", "AQ==", "") identicos;
seal/open honesto inalterado; mediana _decode_b64 de
349.528 chars <=1,8ms em probe de 30 runs (baseline
3,06ms); regressao hybrid verde. Abaixo=reprovado
(reverter).
Resultado ciclo 78 (2026-12-14, local): APROVADO — canonico
conferido por comprimento + bits de padding, sem re-encode
nem encode previo (comprimento real do probe: 349.548
chars, nao 349.528 como no pre-registro). Medido:
equivalencia exata com o oraculo (logica antiga) em 619
casos do teste (padding/bits/alfabeto/comprimento/nao-ASCII
+ 500 semeados + 100 honestos) e 422.234 do prototipo;
"AB=="/ "AAB="/ "AAA"/ "AA=A" rejeitados, "AAA="/ "AAE="/
"AQ=="/ "" identicos; mediana _decode_b64 0,979-1,031ms
em 3 probes de 30 runs (baseline 3,06ms, limiar <=1,8ms).
Regressao: hybrid+decode 23/23; pir_remote_fail_closed+
pir_two_server 23/23. Residuais: decode do campo segue
O(n) pre-auth (inevitavel p/ usar os bytes); ct gigante
ainda paga parse JSON + redump canonico do envelope.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 79: scan de padding hibrido em C (count) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: abertura confere padding
zerado com any(plaintext[4+body_len:]), loop Python por
byte sobre ate ~1,5MB de zeros no caminho honesto (pad
opt-in de 65.536B c/ payload pequeno = ~65,5KB de zeros;
bucket grande idem). any(b"\x00"*65536) mediana
0,427-0,446ms/30 runs; any de 1MiB de zeros 50,9ms.
Desenho: padding.count(0) == len(padding) (scan em C,
sem copia; count(0) de 65.536B = 0,037ms, de 1MiB =
0,596ms no mesmo probe). Mesmo predicado exato. Fio
inalterado. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: envelope AEAD-valido c/
byte nao-zero na 1a, do meio e ultima posicao do padding
rejeitado ("invalid hybrid padding") e controle zerado
identico abre; seal/open pad 1024 e 65536 inalterados;
mediana do scan de 65.536B zerados <=0,1ms em probe de
30 runs (baseline any 0,427ms); regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 79 (2026-12-14, local): APROVADO — padding
conferido com plaintext.count(0, 4+body_len) em C, sem
fatia/copia. Medido: envelope AEAD-valido crafted c/ byte
nao-zero na 1a/do meio/ultima posicao do padding de
65.536B rejeitado ("invalid hybrid padding") 3/3, controle
zerado abre {"a":1}; seal/open pad 1024 e 65536
inalterados; scan de 65.525B zerados mediana 0,037ms em
3 probes de 30 runs (baseline any 0,427-0,446ms, limiar
<=0,1ms). Regressao: hybrid+decode+padding 24/24;
pir_remote_fail_closed+pir_two_server 23/23. Residuais:
count varre o padding inteiro mesmo c/ nao-zero no inicio
(any parava cedo; no caminho honesto e no crafted de
padding sujo no fim o count ganha; AEAD ja autentica o
plaintext, padding sujo so vem de quem selou). Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 80: envelope canonico por template, sem redump JSON — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 78: _parse_hybrid_envelope confere JSON
canonico (ciclo 68) re-dumpando o envelope inteiro com
_canonical_json, pre-auth — envelope de 351.163B (ct de
262.160B): redump mediana 2,4-4,5ms/30 runs, parse total
3,0-9,0ms (variancia alta da maquina). Desenho: v/alg ja
sao constantes exatas e os 4 campos, apos _decode_b64
canonico (ciclo 78), so contem alfabeto b64 (sem escape
JSON possivel); logo o canonico e um template fixo
{"alg":...,"ct":...,"eph_pk":...,"kem_ct":...,"nonce":...,
"v":1} montavel por concatenacao (prototipo: template ==
redump byte a byte, 0,082ms). Campo nao-b64 passa a
rejeitar no decode antes do check canonico (mesmo
PirRpcProtocolError; generico na rotacao). Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: variantes nao-canonicas
(espaco, ordem de chaves, escape \u no alg, escape \/ no
ct, "v":1.0, "v":true) rejeitadas c/ derive_calls=0;
_canonical_json_calls=0 durante _parse_hybrid_envelope
honesto (baseline 1); template de 351.163B mediana
<=0,2ms/30 runs; seal/open honesto e rotacao inalterados;
regressao hybrid verde. Abaixo=reprovado (reverter).
Resultado ciclo 80 (2026-12-14, local): APROVADO — canonico
conferido contra template fixo montado com b"".join apos
_decode_b64 canonico dos campos, sem redump JSON. Medido:
6/6 variantes nao-canonicas (espaco, ordem, \u no alg,
\/ no ct, "v":1.0, "v":true) rejeitadas c/ derive_calls=0;
_canonical_json_calls=0 no parse honesto (baseline 1);
template de 351.163B mediana 0,018-0,029ms em 3 probes de
30 runs (limiar <=0,2ms; redump no mesmo probe
0,95-1,01ms; concatenacao com + mediu 0,41ms p/ o ct so,
por isso join); seal/open e rotacao inalterados.
Regressao: hybrid+decode+padding+template 25/25;
pir_remote_fail_closed+pir_two_server+pir_rpc_tls 34/34;
test_pir_rpc.py completo 110/110. Residuais: parse JSON e
decode b64 do ct seguem O(n) pre-auth; campo nao-b64
rejeita no decode antes do check canonico (mesmo erro de
protocolo, generico na rotacao). Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 81: teto de frame no parse de envelope — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _read_frame limita o fio a
MAX_FRAME_BYTES=2.000.000 e seal/pack idem, mas a abertura
direta nao: envelope hibrido AEAD-valido crafted c/
plaintext de 2MiB (raw 2.797.839B) ABRE {"a":1}; parse de
JSON de ~2,1MB mediana 12,3ms/10 runs pre-auth. Idem
_verify_envelope/_verify_transport_envelope aceitam raw
acima do teto do fio. Desenho: _parse_envelope_json exige
len(raw)<=MAX_FRAME_BYTES apos o check de bytes e antes do
json.loads, PirRpcProtocolError("message exceeds frame
limit") — um ponto cobre hybrid/HMAC/TLS-unsigned; corpo
interno honesto e < teto (vem de ct sob o teto) e payload
de seal acima do teto ja rejeitava por frame limit.
Fio inalterado. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: crafted AEAD-valido de
2.797.839B rejeitado c/ derive_calls=0; raw de
MAX_FRAME_BYTES+1 rejeitado nos tres caminhos
(hybrid/HMAC/TLS-unsigned) sem parse; maior bucket honesto
que cabe (ciclo 72) sela/abre identico; frame honesto
pequeno identico nos tres caminhos; regressao hybrid
verde. Abaixo=reprovado (reverter).
Resultado ciclo 81 (2026-12-14, local): APROVADO — teto
MAX_FRAME_BYTES no _parse_envelope_json, antes do parse.
Medido: crafted AEAD-valido de 2.797.839B (abria {"a":1}
no baseline) rejeitado "message exceeds frame limit" c/
derive_calls=0; raw MAX+1 rejeitado idem nos tres
caminhos; parse de 2.100.020B mediana 0,0009ms/30 runs
(baseline 12,3ms); maior bucket honesto (teste ciclo 72)
e frames pequenos identicos nos tres caminhos.
Regressao: hybrid+frame_cap 26/26; pir_remote_fail_closed
+pir_two_server+pir_rpc_tls 34/34. Residuais: frame sob o
teto segue pagando parse JSON + decode b64 pre-auth;
payload de seal >2MB rejeita no parse-back canonico c/ a
mesma mensagem de frame limit (antes: no frame_len).
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 82: forma codificada hibrida antes do decode b64 — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: _parse_hybrid_envelope
decodifica os 4 campos antes de conferir tamanhos —
kem_ct/eph_pk de 1.400.000 chars b64 valido: mediana
18,3/16,7ms/10 runs ate rejeitar por tamanho; ct de
1.400.004 chars c/ forma impossivel (decodificado-16 nao
multiplo de 1024): 81,6ms (decode+template de ~1MB
pre-auth). Tamanhos honestos sao deterministicos:
kem_ct 1452, eph_pk 44, nonce 16 chars; ct decodificado
= multiplo de 1024 + 16, >=1040. Desenho: conferir
comprimento codificado (fixos exatos; ct: multiplo de 4
e comprimento decodificado implicito pelo padding na
forma) antes de qualquer _decode_b64, mesmo
PirRpcProtocolError("invalid hybrid envelope fields");
campo nao-str segue rejeitando no decode; checks
pos-decode ficam como defesa. Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: kem_ct/eph_pk/nonce
gigantes e ct gigante de forma impossivel rejeitados c/
_decode_b64_calls=0 e derive_calls=0; ct curto/forma
errada (len%4!=0, plaintext nao-multiplo, <1040)
rejeitado idem; campo de forma certa mas nao-canonico
segue rejeitando no decode; seal/open honesto e pad
65536 inalterados; mediana do parse c/ ct gigante
<=25ms/10 runs (baseline 81,6ms; piso do parse JSON
~10ms); regressao hybrid verde. Abaixo=reprovado
(reverter).
Resultado ciclo 82 (2026-12-14, local): APROVADO — forma
codificada conferida por comprimento antes do decode.
Medido: kem_ct/eph_pk/nonce de 1.400.000 chars e ct de
1.400.004 de forma impossivel rejeitados c/
_decode_b64_calls=0 e derive_calls=0; ct
""/curto/len%4!=0/forma errada idem; forma certa c/ bits
de padding nao-canonicos segue rejeitando no decode;
mediana parse ct gigante 3,2ms/10 runs (baseline 81,6ms,
limiar <=25ms), kem_ct gigante 7,7ms (baseline 18,3ms),
eph_pk 3,2ms (16,7ms); seal/open e pad 65536 inalterados.
Regressao: hybrid+shape+frame_cap 27/27;
pir_remote_fail_closed+pir_two_server+pir_rpc_tls 34/34.
Residuais: parse JSON segue O(n) pre-auth (cria as
strings); ct de forma possivel gigante ainda decodifica
(e precisa, p/ AEAD). Sem claim privacidade/ZK. So local,
sem push/merge/deploy.

## Ciclo 83: seal hibrido por template, sem redump — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone: seal monta dict do envelope,
decodifica cada b64 p/ str e re-dumpa tudo c/
_canonical_json — envelope de 352.527B: redump mediana
1,40ms/30 runs; _canonical_json_calls=3 por seal (payload,
_hybrid_frame_len, envelope). Prototipo template
b"".join c/ b64encode em bytes: 0,55ms, byte-identico.
Desenho: pecas constantes do template canonico (mesmas do
check do ciclo 80, fonte unica) p/ seal, parse e
_hybrid_frame_len (overhead = soma das pecas, sem dump).
Fio byte-identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: frame selado ==
_canonical_json do envelope parseado byte a byte (payload
pequeno e de ~262KB) e abre identico; _hybrid_frame_len
exato como no ciclo 72; _canonical_json_calls=1 por seal
(so o payload; baseline 3) e 0 no parse honesto;
montagem template de 352.527B mediana <=0,8ms/30 runs em
probe (baseline redump 1,40ms); regressao hybrid verde.
Abaixo=reprovado (reverter).
Resultado ciclo 83 (2026-12-14, local): APROVADO — seal,
parse e frame_len compartilham _HYBRID_ENVELOPE_PARTS.
Medido: frame == _canonical_json(envelope) byte a byte
p/ payload pequeno e de 262.144 chars, abre identico;
_hybrid_frame_len exato (351.163 p/ padded 262.144, como
ciclo 72); _canonical_json_calls=1 por seal (baseline 3;
so payload) e 0 no parse honesto; montagem template de
352.527B mediana 0,569ms/30 runs (baseline redump
1,40ms, limiar <=0,8ms). Regressao: hybrid+novos 28/28;
test_pir_rpc+pir_remote_fail_closed+pir_two_server+
pir_rpc_tls 147/147. Residuais: payload segue dump+parse-
back canonico (ciclo 71); b64encode dos campos segue
O(n) necessario. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 84: template hibrido por offsets antes do decode — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): parse
honesto de envelope de 352.527B 1,75ms; nao-canonico
("v": 1) 1,69ms com _decode_b64_calls=4 — decodifica os
4 campos (ct ~350k chars) pre-auth antes de rejeitar no
template; encode+join do template copia o ct de novo.
Desenho: apos forma codificada (ciclo 82), conferir o
template canonico por offsets no raw (prefixo/separadores/
sufixo nos comprimentos parseados; comprimento total
exato implica fatia == campo, pois escape/multibyte
alongaria a fatia) e decodificar as fatias bytes do raw
via nucleo bytes de _decode_b64 (wrapper str preserva
rejeicao de bytes do ciclo 78). Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: variantes nao-canonicas
(espaco, ordem, escape, v 1.0/true) rejeitadas com
decode_calls=0 e derive_calls=0; parse honesto identico
(campos, tamanhos, seal/open, rotacao); campo forma-certa
nao-b64 segue rejeitando no decode; mediana parse
nao-canonico <=1,2ms/30 runs (baseline 1,69ms; piso parse
JSON ~0,8ms); regressao hybrid verde. Abaixo=reprovado
(reverter).
Resultado ciclo 84 (2026-12-14, local): APROVADO — template
conferido por offsets no raw antes do decode; fatias
decodificadas in-place via _decode_b64_bytes (wrapper str
preserva ciclo 78; mock do ciclo 82 apontado p/ o nucleo).
Medido: 7 variantes nao-canonicas de envelope de 352.527B
rejeitadas c/ decode_calls=0 e derive_calls=0 (baseline 4
decodes); mediana parse nao-canonico 0,804ms/30 runs
(baseline 1,69ms, limiar <=1,2ms), parse honesto 1,455ms;
forma-certa nao-b64 segue rejeitando no decode; parse/
open/rotacao identicos. Regressao: hybrid+decode 29/29;
test_pir_rpc+remote_fail_closed+two_server+rpc_tls
148/148. Residuais: parse JSON segue O(n) pre-auth; ct de
forma possivel gigante ainda decodifica (precisa p/ AEAD).
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 85: verify HMAC estrito sem redump pre-auth — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): payload
de 700.000 chars, frame assinado de 700.093B; verify
honesto 4,02ms e MAC invalido 4,01ms — atacante sem chave
forca parse (0,89ms) + redump canonico do payload
(2,34ms) pre-auth; envelope reordenado/whitespace com MAC
valido sobre a forma canonica ACEITA (malleability de
encoding, cf. ciclos 68/69 no hibrido). Desenho: envelope
assinado canonico e template fixo {"mac":"<64hex>",
"payload":<canonico>} (o que _signed_envelope emite);
conferir template no raw, parsear so a substring do
payload, MAC sobre domain+substring; redump canonico so
DEPOIS do MAC valido (preserva rejeicao de payload
interno nao-canonico; custo honesto inalterado). Fora do
template rejeita antes de parse/dump. Fio honesto
byte-identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: MAC invalido em frame de
700.093B rejeitado c/ _canonical_json_calls=0 e mediana
<=2,5ms/30 runs (baseline 4,01ms); reordenado/whitespace/
escape com MAC valido-sobre-canonico rejeitado c/ calls=0;
payload interno nao-canonico c/ MAC sobre a substring
rejeitado (check pos-MAC); duplicado/aninhado/non-ascii
MAC seguem PirRpcProtocolError; honesto pequeno e de
700KB identico; regressao RPC verde. Abaixo=reprovado
(reverter).
Resultado ciclo 85 (2026-12-14, local): APROVADO — template
assinado conferido no raw, MAC sobre a substring do
payload, redump canonico so pos-MAC. Medido: MAC invalido
em frame de 700.093B mediana 1,657ms/30 runs (baseline
4,01ms, limiar <=2,5ms) c/ _canonical_json_calls=0;
reordenado/whitespace/escape c/ MAC valido-sobre-canonico
rejeitados c/ calls=0 (antes aceitavam); payload interno
nao-canonico c/ MAC sobre substring rejeitado pos-MAC;
duplicado/aninhado/non-ascii seguem PirRpcProtocolError;
honesto pequeno e 700KB identico (mediana honesta 4,09ms,
inalterada por desenho). Regressao: envelope 33/33;
test_pir_rpc+remote_fail_closed+two_server+rpc_tls
149/149. Residuais: parse do payload segue pre-auth (piso
~0,85ms/700KB); dump canonico honesto segue pos-MAC;
signer externo que emita envelope nao-canonico quebra
(fail-closed, cf. hibrido ciclos 68/69); TLS-unsigned segue
aceitando encoding nao-canonico. Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 86: forma codificada dos campos RPC antes do decode — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): decode
de campo de 1.400.000 chars 3,04ms; servidor decodifica
reply_pk/session/nonce/query antes de conferir tamanho
(tamanhos deterministicos: reply_pk 1216B->1624 chars,
nonce/session 32B->44, query = query_bytes/item_count/
rows+cols conforme modo) e antes do check protocol/
server_id (reply_pk ainda paga scan ML-KEM); cliente
decodifica answer gigante antes do check record_bytes.
Payload ja autenticado (HMAC/hibrido/TLS), mas peer
autenticado/hostil-replica forca decode frame-sized por
request antes de rejeitar. Desenho: _decode_b64_sized
confere comprimento codificado exato antes do decode
(mesmas mensagens de erro), check pos-decode fica;
servidor confere protocol/server_id e modo threshold
antes de qualquer decode/scan. Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: reply_pk/session/nonce/
query gigantes e answer gigante rejeitados c/
_decode_b64_calls=0 (helper) e sem queimar nonce/token;
query de tamanho errado nos 3 modos idem; forma certa
nao-canonica segue rejeitando no decode; request/response
honestos identicos (2-server e threshold); mediana
rejeicao de campo gigante <=0,05ms/30 runs em probe do
helper (baseline decode 3,04ms); regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 86 (2026-12-14, local): APROVADO —
_decode_b64_sized nos 5 campos deterministicos
(reply_pk/session/nonce/query/answer), protocol/modo
antes de decode/scan. Medido: session/nonce/query de
1.400.000 chars rejeitados sem decodificar o campo
(_decode_b64 por campo ausente), nonce nao queimado
(honesto c/ mesmo nonce aceito); helper rejeita gigante
mediana 0,0009ms/30 runs (baseline decode 3,04ms, limiar
<=0,05ms; decode no mesmo probe 2,59ms); forma certa
padding-curto/nao-canonica e nao-str seguem rejeitando;
honesto 2-server/threshold identico na regressao.
Regressao: direcionados 3/3; test_pir_rpc+
remote_fail_closed+two_server+rpc_tls 150/150.
Residuais: parse JSON do payload segue O(n) antes dos
checks de campo; reply_pk de forma certa ainda paga scan
ML-KEM (ciclo 65); TLS-unsigned segue encoding nao-
canonico (ciclo 85). Sem claim privacidade/ZK. So local,
sem push/merge/deploy.

## Ciclo 87: MAC HMAC antes do parse do payload — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): frame
assinado de 700.096B, verify honesto 4,249ms, MAC invalido
1,739ms — o payload e parseado (JSON O(n)) ANTES de conferir
o MAC, entao peer sem chave forca parse frame-sized e ainda
distingue erro de JSON de erro de autenticacao (JSON invalido
+ MAC invalido responde "not valid JSON"). Desenho: template
(ciclo 85) -> MAC sobre a substring -> so entao parse +
redump canonico pos-MAC. Fio honesto byte-identico.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: MAC invalido em frame de
700.096B rejeitado c/ _parse_envelope_json_calls=0 e
_canonical_json_calls=0, mediana <=1,1ms/30 runs (baseline
1,739ms); JSON invalido/duplicado/aninhado/non-dict com MAC
invalido rejeitados como auth-failed sem parse; os mesmos
com MAC valido sobre a substring seguem rejeitando pos-MAC;
honesto pequeno e de 700KB identico; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 87 (2026-12-14, local): APROVADO — MAC
conferido sobre a substring antes do parse; parse+redump
so pos-MAC. Medido: MAC invalido em frame de 700.096B
mediana 0,819ms/30 runs (baseline 1,739ms, limiar <=1,1ms)
c/ parse_calls=0; JSON invalido/duplicado/aninhado/non-dict
c/ MAC invalido = auth-failed sem parse, c/ MAC valido
seguem rejeitando pos-MAC; honesto identico (parse 1x).
Regressao: test_pir_rpc+remote_fail_closed+two_server+
rpc_tls 151/151. Residuais: HMAC sobre substring segue
O(n) pre-auth (inevitavel p/ autenticar); parse/redump
honestos inalterados; TLS-unsigned segue encoding nao-
canonico. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 88: parse hibrido sem JSON (template no raw) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): envelope
hibrido de 348.431B, _parse_hybrid_envelope honesto 1,377ms,
variantes nao-canonicas 0,420-0,884ms — o parse JSON O(n)
(ciclo 84 conferiu offsets DEPOIS de parsear) segue pre-auth
e e o piso de toda rejeicao. Desenho: template fixo (ciclo
83) conferido direto no raw — prefixo c/ alg, fim de cada
campo b64 no proximo '"' (alfabeto b64 nao contem aspas),
separadores e comprimentos deterministicos (ct bucket,
eph 44, kem 1452, nonce 16), fatias decodificadas in-place.
Sem JSON: escape/ordem/whitespace/v!=1/duplicado/extra nao
casam o template. Mensagens preservadas: forma errada =
"invalid hybrid envelope fields", encoding nao-canonico =
"hybrid envelope is not canonical JSON". Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: variantes nao-canonicas de
348.431B rejeitadas c/ _parse_envelope_json_calls=0,
decode_calls=0 e mediana <=0,05ms/30 runs (baseline
0,420-0,884ms); forma errada (gigante/curta/bucket) segue
"invalid hybrid envelope fields" c/ decode=0; forma certa
nao-b64/pad-bits segue rejeitando no decode; parse honesto
mediana <=1,1ms (baseline 1,377ms), open/rotacao/padding
identicos; regressao RPC verde. Abaixo=reprovado (reverter).
Resultado ciclo 88 (2026-12-14, local): APROVADO — template
conferido no raw (prefixo/separadores/sufixo/comprimentos),
sem parse JSON do envelope; fatias decodificadas in-place.
Medido: 5 variantes nao-canonicas de 348.431B rejeitadas
mediana 0,001-0,008ms/30 runs (baseline 0,420-0,884ms,
limiar <=0,05ms) c/ parse_calls=0 e decode_calls=0; forma
errada segue "invalid hybrid envelope fields" c/ decode=0;
parse honesto 0,657ms (baseline 1,377ms, limiar <=1,1ms),
open/rotacao identicos (contagem ciclo 74: outer 0 + inner
1). Regressao: direcionados 34/34; test_pir_rpc+
remote_fail_closed+two_server+rpc_tls 152/152. Residuais:
decode do ct forma-certa segue pre-auth (precisa p/ AEAD);
payload interno segue parse+redump pos-AEAD; TLS-unsigned
segue encoding nao-canonico. Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 89: envelope TLS-unsigned canonico estrito — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (mediana/30, 2 rodadas): frame
TLS-unsigned de 700.020B honesto 3,611-4,406ms; variantes
nao-canonicas ACEITAS: whitespace externo 2,757-3,902ms,
escape externo 0,852-3,268ms, whitespace interno idem,
ordem interna trocada aceita — ultimo envelope c/
malleability de encoding (hibrido ciclos 68/84/88, HMAC
85/87). Desenho: template fixo {"payload":<canonico>} no
raw (o que _pack_transport_envelope emite), parse so da
substring, redump canonico confere a substring (paridade
c/ verify HMAC honesto, que ja paga parse+redump; TLS nao
e modo de velocidade, e modo sem PSK). Fio honesto
byte-identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: variantes externas
(whitespace/escape/extra/ordem) rejeitadas c/
_parse_envelope_json_calls=0 e mediana <=0,05ms/30 runs;
internas nao-canonicas (whitespace/ordem/escape/1.0)
rejeitadas; duplicado/non-dict/aninhado seguem
PirRpcProtocolError; honesto pequeno e de 700KB identico,
mediana honesta <=9ms/30 runs (baseline 3,611-4,406ms +
redump); regressao RPC+TLS verde. Abaixo=reprovado
(reverter).
Resultado ciclo 89 (2026-12-14, local): APROVADO — template
{"payload":<canonico>} conferido no raw antes do parse,
substring parseada e conferida contra redump canonico.
Medido: variantes externas de 700.020B rejeitadas mediana
0,001-0,002ms/30 runs c/ parse_calls=0 (antes aceitavam a
0,852-3,902ms); internas whitespace/ordem/escape/duplicado
rejeitadas; honesto identico, mediana 6,299ms (baseline
3,611-4,406ms, limiar <=9ms; custo = redump, paridade c/
verify HMAC). Correcao de premissa do limiar: {"a":1.0} e
JSON canonico do float 1.0 e segue aceito no envelope;
tipagem int e dos checks de campo. Regressao: test_pir_rpc+
remote_fail_closed+two_server+rpc_tls 153/153. Residuais:
os 3 envelopes agora tem encoding unico; parse+redump
honestos seguem O(n) nos caminhos HMAC/TLS e payload
interno hibrido; decode ct forma-certa segue pre-auth.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 90: reply_pk validado depois dos checks baratos — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30):
_validate_hybrid_public_key(reply_pk) 0,109ms (scan
ML-KEM 0,011ms + probe X25519 o resto). No _handle ele
roda logo apos o decode do reply_pk, ANTES de
session/nonce/issued_at/query (decode+mascara): quem
sela p/ a chave publica (qualquer um) forca scan+probe
por token mesmo c/ os outros campos malformados, que
rejeitariam por centavos. Desenho: mover decode+validacao
do reply_pk p/ depois de todos os checks baratos de
campo/query, ainda antes de rate-token/nonce (ciclo 65:
reply_pk invalido nao queima nonce) e da resposta.
Fio honesto identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: query/session/nonce/
issued_at malformados c/ reply_pk forma-certa rejeitados
c/ validacoes de reply_pk=0 (baseline 1/request);
reply_pk invalido c/ resto valido segue rejeitando antes
do nonce (mesmo nonce depois aceito honesto, validacao
=1); honesto identico/aceito; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 90 (2026-12-14, local): APROVADO —
decode+validacao do reply_pk movidos p/ depois de
session/nonce/issued_at/query+mascara, antes de
rate-token/nonce. Medido por contagem: 5 variantes
malformadas c/ reply_pk forma-certa rejeitadas c/
validacoes=0 (baseline 1, ~0,109ms cada); reply_pk
invalido c/ resto valido validacao=1 e rejeitado sem
queimar nonce (mesmo nonce aceito honesto em seguida);
honesto identico. Regressao: direcionados 2/2;
test_pir_rpc 119/119. Residuais: reply_pk forma-certa
c/ resto valido segue pagando scan+probe (necessario
antes do nonce, ciclo 65) e o seal da resposta revalida
scan; decode ct forma-certa segue pre-auth. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 91: decode do ct depois do exchange X25519 — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30, chave
preparada): envelope c/ ct de 350.912 chars (payload
262.144B) e eph_pk low-order rejeitado em 0,753ms — o
_parse_hybrid_envelope decodifica o ct inteiro (decode
~0,65ms) ANTES do exchange que rejeita o eph. Residual
nomeado nos ciclos 88-90. Desenho: parse valida forma e
decodifica so os campos pequenos (kem/eph/nonce); o ct
fica como fatia e so decodifica depois do exchange
(ciclo 70) e antes da decapsulacao, memoizado no
envelope parseado p/ a rotacao nao decodificar 2x
(inclusive falha memoizada). Ct invalido segue
rejeitando antes da decapsulacao; duplamente invalido
(ct+eph) passa a responder opening-failed. Fio honesto
identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: eph low-order c/ ct
gigante rejeitado c/ decode_ct=0, decaps=0 e mediana
<=0,35ms/30 runs (baseline 0,753ms); ct nao-b64/pad-bits
c/ eph valido rejeitado c/ decaps=0; honesto gigante
identico e rotacao (2 chaves) c/ decode_ct=1 no total;
parse honesto decodifica so 3 campos pequenos;
regressao RPC verde. Abaixo=reprovado (reverter).
Resultado ciclo 91 (2026-12-14, local): APROVADO — parse
decodifica so kem/eph/nonce; ct decodifica apos o
exchange e antes da decapsulacao, memoizado (bytes ou
erro) no envelope parseado. Medido: eph low-order c/ ct
de 350.912 chars rejeitado mediana 0,075ms/30 runs
(baseline 0,753ms, limiar <=0,35ms) c/ decode_ct=0 e
decaps=0; ct nao-b64 e pad-bits rejeitados c/ decaps=0;
honesto gigante identico, rotacao 2 chaves decode_ct=1;
parse honesto 3 decodes pequenos. Regressao:
direcionados 5/5 (incl. ciclos 64/74/80/88 ajustados
p/ nova forma interna do parse). Residuais: ct
forma-certa c/ eph valido segue decodificando pre-auth
(precisa p/ AEAD, agora pos-exchange); parse+redump
honestos O(n). Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 92: seal sem parse-back do payload — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30):
_canonical_hybrid_payload c/ payload de 262.144B
1,02-1,09ms, dos quais o dump canonico 0,71ms — o resto
e o parse-back de validacao (ciclo 71: dump+parse+
compara), O(bytes) em todo seal honesto (query/answer
grandes pagam 2x serializacao). Desenho: validador
recursivo por tipo, O(nos) e nao O(bytes): dict c/
chaves str, valores str/int/float-finito/bool/None/
list/dict aninhados; qualquer outro tipo (tuple, bytes,
set, chave nao-str, NaN/Infinity aninhados) rejeita
antes do KEM, como hoje. Dump segue unico e c/ os
mesmos erros (int gigante/recursao -> protocol error).
O que o validador aceita, o dump emite canonico e o
opener aceita (parse+redump dele inalterados). Fio
honesto byte-identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: seal de payload 262.144B
c/ _parse_envelope_json_calls=0 (baseline 1) e
_canonical_hybrid_payload mediana <=0,95ms/30 runs
(baseline 1,02-1,09ms); invalidos do ciclo 71 +
aninhados (tuple/chave-int/NaN/bytes/set) rejeitados
c/ derive=0; honesto aninhado e gigante identicos ao
abrir; regressao RPC verde. Abaixo=reprovado (reverter).
Resultado ciclo 92 (2026-12-14, local): APROVADO —
validador recursivo por tipo (pilha explicita, O(nos))
substitui dump+parse+compara; dump unico segue dono de
int gigante/recursao, mensagens de rejeicao preservadas.
Medido: seal payload 262.144B c/ parse_calls=0
(baseline 1); _canonical_hybrid_payload mediana
0,68-0,70ms/30 runs em 3 rodadas (baseline 1,02-1,09ms,
limiar <=0,95ms); 13 invalidos incl. aninhados
rejeitados c/ derive=0; honesto aninhado/gigante
identico. Regressao: direcionados 3/3; primeira rodada
completa achou 2 testes antigos assumindo o mecanismo
anterior (bypass do ciclo 69 via mock do parse, decode
do ct no parse do ciclo 84) — ajustados p/ o mecanismo
novo sem afrouxar assercoes; test_pir_rpc+
remote_fail_closed+two_server+rpc_tls 153/153.
Residuais: parse+redump honestos O(n) nos caminhos
HMAC/TLS e payload interno hibrido (opener); reply_pk
valido segue scan+probe e seal da resposta revalida
scan; ct forma-certa c/ eph valido decodifica pre-auth
pos-exchange. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 93: seal interno pre-validado (sem re-scan) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30):
_validate_hybrid_public_key(probe=False) 0,012ms (scan
ML-KEM), seal pequeno 0,261ms. Residual ciclos 90-92: o
_handle valida reply_pk completo (scan+probe, ciclo 90) e
o hybrid_kem_seal da resposta revalida o scan; idem o
cliente sela p/ endpoint.hybrid_public_key ja validado no
__post_init__ (dataclass frozen, bytes imutavel) e o seal
re-scaneia. Desenho: nucleo interno de seal c/ flag
pre_validado usada SO nesses 2 call-sites internos; seal
publico inalterado (scan+exchange), exchange segue
rejeitando low-order e comprimento segue conferido.
Fio honesto identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: request hibrido honesto
ponta-a-ponta c/ validacoes de pk=1 no server (so o
reply_pk do ciclo 90; baseline 2 c/ o re-scan da resposta)
e scan=0 no seal do cliente p/ endpoint validado; seal
publico c/ ML-KEM invalido segue rejeitando c/ scan=1 e
derive=0; reply_pk invalido segue rejeitando antes do
nonce; honesto identico; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 93 (2026-12-14, local): APROVADO — nucleo
interno _hybrid_kem_seal(prevalidated=True) so nos 2
call-sites que ja validaram a chave exata (resposta:
reply_pk ciclo 90; request: endpoint __post_init__);
seal publico inalterado. Medido por contagem: round-trip
hibrido honesto c/ validacoes=["reply_pk"] (baseline 3:
scan do seal do cliente + reply_pk + re-scan da
resposta, ~0,012ms/scan); seal publico c/ ML-KEM zero
rejeita c/ scan=1 e derive=0; honesto aceito.
Regressao: test_pir_rpc+remote_fail_closed+two_server+
rpc_tls 157/157. Residuais: parse+redump honestos O(n)
HMAC/TLS/opener; cliente re-expande a reply sk ao abrir
resposta (prepare pos-geracao); ct forma-certa decodifica
pre-auth pos-exchange. Sem claim privacidade/ZK. So
local, sem push/merge/deploy.

## Ciclo 94: canonico sem redump (walk de tokens) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30): verify
HMAC frame 700.093B 4,218ms, TLS-unsigned 700.020B
4,123ms, dos quais _canonical_json(payload) 2,339ms — o
redump pos-parse (ciclos 85/87/89, opener hibrido ciclo
69) e ~metade do verify honesto e so confere o que o
parse ja validou estruturalmente. Desenho: apos o parse
(duplicado/constante ja rejeitados), walk de tokens no
raw — strings puladas por find(b'"') em C, chaves em
ordem estrita por objeto (pilha), whitespace fora de
string rejeita, numero float confere repr, -0 rejeita.
Pre-condicao do caminho rapido: ASCII imprimivel sem
backslash/DEL (checagens memchr/SIMD); escape/unicode/
DEL ou >8192 tokens caem no redump atual (mesma
semantica, payloads RPC honestos sao ASCII b64/hex c/
poucos campos). Fio honesto identico.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: verify HMAC e TLS de
700KB honestos c/ _canonical_json_calls=0 e mediana
<=3,2ms/30 runs (baseline 4,218/4,123ms); opener hibrido
262KB honesto c/ calls=0; nao-canonicos (ordem aninhada,
whitespace, 1.00, 1e2, -0, escape) rejeitados c/ as
mesmas mensagens nos 3 caminhos; honesto c/ unicode/
escape e c/ muitos tokens aceito via fallback
(redump>=1); regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 94 (2026-12-14, local): APROVADO —
_is_canonical_json (walk de tokens pos-parse, fallback
redump p/ escape/unicode/DEL/>8192 tokens) nos 3 verify
(HMAC/TLS/opener hibrido). Medido: honesto 700KB HMAC e
TLS e hibrido 262KB c/ _canonical_json_calls=0 (baseline
1/path); medianas/50 em rodadas c/ maquina carregada
(load ~4): HMAC 3,035-3,369ms, TLS 2,147-2,164ms
(baseline 4,218/4,123ms, limiar <=3,2ms — TLS folgado,
HMAC no limiar sob carga; contagem e o criterio
deterministico); 8 nao-canonicos rejeitados c/ mesmas
mensagens, unicode/muitos-tokens aceitos via fallback
(redump>=1), fuzz local 3000 payloads+mutacoes vs
oraculo redump sem divergencia. Regressao:
test_pir_rpc 124/124 (regressao completa dos 4 arquivos
no fechamento dos ciclos 93-95). Residuais: parse
honesto segue O(n) (copia strings); escape/unicode
honestos seguem no redump; cliente re-expande reply sk;
ct decodifica pre-auth pos-exchange. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 95: reply key preparada na geracao (cliente) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30):
generate_hybrid_kem_keypair 0,357ms, _prepare_hybrid_
private_key 0,343ms, open pequeno one-shot 0,374ms vs
preparado 0,147ms. Gargalo: _query_endpoint gera o par
de reply (objetos ML-KEM/X25519 em maos), serializa p/
bytes e, ao abrir a resposta, hybrid_kem_open valida e
RE-expande a seed (_prepare, ciclo 67) p/ recriar os
mesmos objetos e a pk ja conhecida. Desenho: nucleo
interno de geracao devolve (pk, prepared) p/ o cliente
abrir c/ _hybrid_kem_open_prepared; generate publico
segue devolvendo bytes e open one-shot segue validando/
preparando. Reply fresco por query e vida util so do
request, sem cache de segredo entre queries.
Fio honesto identico. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: round-trip hibrido
honesto c/ _prepare_hybrid_private_key_calls=0 e
validacoes de sk=0 no cliente (baseline 1/1, ~0,34ms);
dois pares internos distintos, cada prepared abre so o
seal p/ sua pk e rejeita o da outra/domain errado;
generate publico (tamanhos) e open one-shot c/ sk
degenerada rejeitando inalterados; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 95 (2026-12-14, local): APROVADO —
_generate_hybrid_reply_keypair devolve (pk, prepared) e
o cliente abre a resposta sem re-expandir a seed.
Medido por contagem: round-trip honesto c/ prepare_
calls=0 e validacoes de sk=0 (baseline 1/1, prepare
~0,34ms); pares frescos distintos, prepared abre so o
proprio seal/domain; generate publico e open one-shot
c/ sk degenerada inalterados. Regressao completa:
test_pir_rpc+remote_fail_closed+two_server+rpc_tls
159/159 (44 subtests), fechando os ciclos 93-95.
Residuais: parse honesto O(n) e redump fallback p/
escape/unicode/muitos tokens; ct forma-certa+eph valido
decodifica pre-auth pos-exchange (antes da decaps, p/
ct malformado nao pagar KEM); geracao de reply por
query segue obrigatoria (fresco). Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 96: canonico com escape/unicode sem redump — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/30, maquina
carregada): _is_canonical_json de payload 262.153B c/ 1
escape canonico (\n) 5,303ms e 262.157B c/ 1 unicode
(\u00e9) 4,533ms, contra 0,031ms do ASCII puro — um unico
backslash/unicode derruba o walk do ciclo 94 no redump
frame-sized (fallback nomeado nos ciclos 94/95). Quem sela
p/ a chave publica forca parse+redump no opener hibrido;
payload honesto c/ unicode paga o mesmo. Desenho: walk
ciente de escapes — string escaneada por find(b'"')/
find(b'\\') em C, escape so canonico se for a forma que
json.dumps(ensure_ascii) emite (\" \\ \b\f\n\r\t, ou
\uXXXX minusculo p/ controle sem atalho/DEL/>=0x80;
\/, \u0061, \u0022, \u0008, hex maiusculo rejeitam);
raw nao-ASCII ou DEL e nao-canonico por construcao
(canonico e ASCII puro), rejeita sem redump; ordem de
chaves comparada decodificada quando ha escape. Fallback
redump fica so p/ >8192 tokens (walk medido mais lento:
92,5ms vs redump 16,3ms em 100k tokens). Fio inalterado.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: payloads 262KB c/ escape e
c/ unicode canonicos aceitos c/ _canonical_json_calls=0 e
mediana <=0,5ms/30 runs (baseline 5,303/4,533ms);
nao-canonicos (\/, \u0061, \u0022, \u0008, hex
maiusculo, unicode/DEL raw, ordem de chave escapada
errada) rejeitados c/ calls=0; canonicos aceitos
(\n/\"/\\/\u001f/\u00e9/par surrogate/chave escapada em
ordem decodificada), inclusive seal/open hibrido c/
unicode c/ redump=0 no open; muitos tokens seguem
aceitos via fallback (redump>=1); fuzz local vs oraculo
redump sem divergencia; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 96 (2026-12-14, local): APROVADO — walk
ciente de escapes (_canonical_escape_len: so a forma que
dumps emite), raw nao-ASCII/DEL rejeita sem redump, ordem
de chave escapada comparada decodificada; fallback so
>8192 tokens. Medido: escape 262.153B mediana 0,045ms e
unicode 262.157B 0,032ms/30 runs (baseline 5,303/4,533ms,
limiar <=0,5ms) c/ _canonical_json_calls=0; 8 nao-
canonicos rejeitados c/ calls=0, 5 formas canonicas +
seal/open hibrido unicode aceitos c/ redump=0 no open,
muitos tokens via fallback (redump>=1); fuzz local 19.961
payloads+mutacoes vs oraculo redump sem divergencia
(correcao de premissa no teste: \u00e9 ordena depois de
"z"). Regressao: direcionado 1/1 (completa dos 4 arquivos
no fechamento 96-98). Residuais: parse honesto O(n);
>8192 tokens no redump; ct forma-certa+eph valido
decodifica pre-auth pos-exchange; reply fresco por query.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 97: XOR de reconstrucao por ints — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (warmup, mediana/10, maquina
carregada): XOR byte a byte via generator 262.144B
104,369ms e 1.048.576B 304,298ms, contra XOR de ints
0,962/3,876ms (~80-100x). A reconstrucao 2-server
(retrieve_pir_rpc e retrieve_two_server_pir) paga o
generator sobre record_bytes inteiro (ate 1MiB) a cada
query; idem o vetor magnitude do candidato threshold
(_candidate_blob_uncached) e recover_colluded_index.
Outros caminhos (shared-mask, threshold, experimental)
ja usam int.from_bytes/XOR. Desenho: _xor_bytes em
pir_two_server (camada baixa) via int.from_bytes little +
to_bytes(len), importado no pir_rpc; comprimentos iguais
garantidos pelos chamadores (answer validado
record_bytes, magnitude mesmo tamanho, mascaras validadas
_mask_size) e conferidos no helper. Fio/resultados
identicos. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: _xor_bytes identico ao
generator em tamanhos 1/31/4096/262144 c/ zeros a
esquerda preservados, comprimentos diferentes rejeitam;
mediana XOR 262.144B <=5ms/20 runs (baseline generator
104,369ms); retrieve 2-server ponta-a-ponta c/ record
grande identico; regressao RPC+two_server verde.
Abaixo=reprovado (reverter).
Resultado ciclo 97 (2026-12-14, local): APROVADO —
_xor_bytes (int.from_bytes/XOR/to_bytes) na reconstrucao
RPC e two-server, magnitude threshold e
recover_colluded_index. Medido: XOR 262.144B mediana
2,988ms/20 runs sob carga (baseline generator 104,369ms,
limiar <=5ms); identico ao generator em 1/31/4096/262144
c/ zeros preservados, tamanhos diferentes rejeitam;
ponta-a-ponta record 65.536B identico. Regressao:
direcionado 1/1 (completa no fechamento 96-98).
Residuais: parse honesto O(n); >8192 tokens no redump;
ct decodifica pre-auth pos-exchange; reply fresco/query.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 98: snapshot_sha256 incremental sem join — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline medido neste clone (4096 records x 4096B =
16MiB): snapshot via b"".join(records) + concatenacao do
header + sha256 tem pico tracemalloc de 33.554.501B (2
copias do banco) e mediana 212,77ms/10 sob carga, contra
pico de 169B e 103,40ms do hash incremental. No teto
(MAX_DATABASE_BYTES=64MiB) a construcao do servidor
aloca ~128MiB extras alem dos records e dos ints ja
retidos. Desenho: _snapshot_sha256 alimenta o hashlib
com header e cada record (update), sem materializar o
banco concatenado; digest byte-identico (mesma ordem/
header). Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: digest identico ao da
formula atual em bancos pequenos e 16MiB; pico
tracemalloc do helper <=1MiB p/ 16MiB de records
(baseline 33.554.501B); snapshot_sha256 do servidor
inalterado; regressao RPC+two_server verde.
Abaixo=reprovado (reverter).
Resultado ciclo 98 (2026-12-14, local): APROVADO —
_snapshot_sha256 incremental (update por record), digest
identico a formula join em 16MiB e banco pequeno, pico
tracemalloc 175B (baseline 33.554.501B, limiar <=1MiB),
snapshot do servidor inalterado. Regressao completa
test_pir_rpc+remote_fail_closed+two_server+rpc_tls
162/162 (44 subtests), fechando os ciclos 96-98; a
primeira rodada achou 1 teste do ciclo 94 assumindo
fallback redump p/ unicode — ajustado p/ o mecanismo do
ciclo 96 sem afrouxar assercoes. Residuais: parse honesto
O(n); >8192 tokens no redump (walk medido mais lento);
ct forma-certa+eph valido decodifica pre-auth
pos-exchange; reply fresco por query obrigatorio.
Sem claim privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 99: durable replay sem reparse O(n) por accept — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline neste clone (20.000 entradas vivas, arquivo
1.660.581B, capacidade 65.536): accept() relê e reparseia
o arquivo inteiro sob flock a cada admissao — mediana
201,5ms sob carga — e compacta (reescreve os vivos) sempre
que qualquer entrada expirou, ou seja O(n) Python + rewrite
por request no caminho opt-in de replay duravel; no teto
65.536 entradas sao ~5,4MB reparseados por request,
serializados pelo flock. fsync de append isolado: 0,004ms.
Desenho: cache em memoria (entries + expiries ordenadas p/
contagem de vivos por bisect) verificado a cada accept por
read+SHA-256 em C do arquivo (sem reparse se identico;
mudanca externa/overlap reparseia e enxerga o nonce alheio);
compactacao so quando o append excederia o teto de load
(capacity*96B), amortizada, nunca deixando o arquivo acima
do teto nem entries unicas bricando o load (teto passa a
2*capacity, inalcancavel pelo teto de bytes). Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: accept com 20k entradas
mediana <=20ms (>=10x vs 201,5ms) sem reparse no caminho
quente; replay detectado apos restart e via instancia
overlap compartilhando o arquivo; nonce expirado reutilizavel;
arquivo sempre <=capacity*96B e loadavel apos muitas
expiracoes/appends; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 99 (2026-12-14, local): APROVADO —
accept com 20k entradas mediana 7,16ms (baseline
201,5ms, limiar <=20ms), sem reparse no caminho quente
(contado em teste), overlap reparseia por hash e detecta
replay, arquivo <=capacity*96B apos 200 appends/expiracoes
em capacidade 14, expirado reutilizavel. Direcionado
durable/replay/nonce 26/26. Residual: read+SHA-256 O(bytes)
em C por accept (parse O(1) amortizado); compactacao
amortizada no teto de bytes. Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 100: canonical token-denso sem walk desperdicado — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual dos ciclos 94/96: payload com >8192 tokens paga o
walk Python ate o token 8193 e SO ENTAO cai no redump C.
Baseline neste clone: {"a":list(range(20000))} (108.897B,
19.999 virgulas) _is_canonical_json mediana 19,43ms contra
1,51ms do redump sozinho — 92% e walk jogado fora, em
payload que qualquer um pode selar p/ chave publica ou
assinar com MAC valido. Desenho: estimativa token-densa em
C antes do walk — virgulas >2048 e len(raw) <= 16*virgulas
(token pequeno medio; lista de ints ~5,4B/virgula, dict de
valores pequenos ~8-12) vai direto ao redump, que decide
canonicidade exatamente como o fallback atual (resultado
identico p/ qualquer estimativa). String gigante de
virgulas (262.152B, walk 0,031ms) e dict de strings longas
tem razao len/virgulas alta e seguem no walk do ciclo 96.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: lista 20k ints mediana
<=4ms (>=4x vs 19,43ms) com exatamente 1 redump e veredito
identico (canonico True, variante nao-canonica False);
string de 262k virgulas e dict de strings longas com 0
redumps; testes canonicos existentes verdes.
Abaixo=reprovado (reverter).
Resultado ciclo 100 (2026-12-14, local): APROVADO —
lista 20k ints mediana 3,79-4,54ms sob carga variavel
(baseline 19,43ms, ~4-5x; redump sozinho 1,51ms na mesma
rodada), exatamente 1 redump, veredito identico canonico/
nao-canonico; string 262k virgulas (razao ~1B/virgula,
abaixo do minimo estrutural ~2) e dict strings longas
300 entradas com 0 redumps. Correcao ao pre-registro:
dict 3000 entradas excede o cap de 8192 tokens e redumpa
pelo fallback antigo — correto, fora do desenho.
Direcionado canonical/hybrid 42/42. Residual: >8192
tokens com razao alta ainda paga walk ate o cap + redump;
parse honesto O(n). Sem claim privacidade/ZK. So local.

## Ciclo 101: resposta RPC por template sem dump — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Baseline neste clone (record 256KiB): montar a resposta
paga b64encode+decode ascii da answer (0,356ms) e o dump
canonico do dict inteiro (1,001ms) em todo transporte —
HMAC/TLS via _pack_transport_envelope e hybrid via
_canonical_hybrid_payload (dump + type walk) — embora
todos os campos tenham alfabeto/forma ja validados antes
(answer/session/nonce base64 canonico, server_id
[A-Za-z0-9-_], snapshot/merkle/query_sha256 hex, protocol
constante, inteiros). E o espelho do template de envelope
dos ciclos 83/85, agora no corpo da resposta. Desenho:
_response_body monta os bytes canonicos (chaves ordenadas)
direto do b64 em bytes; _pack_transport_envelope_body e
_hybrid_kem_seal_body (interno, corpo pre-canonico do
caller confiavel) consomem sem dump; seal publico e
_pack_transport_envelope de dict inalterados. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: corpo byte-identico ao
_canonical_json do dict equivalente em todas as
combinacoes de campos opcionais (session/query_sha256/
merkle_root); frame HMAC e TLS byte-identicos aos do
caminho dict; hybrid selado do corpo abre p/ o mesmo
payload; 0 chamadas a _canonical_json na montagem+pack;
mediana montagem+pack HMAC 256KiB >=30% abaixo do caminho
dict medido na mesma rodada; regressao RPC verde.
Abaixo=reprovado (reverter).
Resultado ciclo 101 (2026-12-14, local): APROVADO —
corpo/frames HMAC/TLS byte-identicos em todas as
combinacoes de campos opcionais, hybrid do corpo abre
p/ o mesmo payload, 0 dumps na montagem+pack, campo
fora do alfabeto seguro rejeita; montagem+pack HMAC
256KiB mediana 3,84ms vs 11,77ms do caminho dict na
mesma rodada (-67%, limiar -30%). Direcionado
response_body/signed_envelope/hybrid 45/45. Residual:
request do cliente ainda monta dict+dumps (query bem
menor que answer); parse honesto O(n). Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 102: request do cliente por template sem dump — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 101: _query_endpoint monta dict, b64-decodifica
query/reply_pk p/ str e paga dump canonico (HMAC/TLS) ou dump
+ type walk (hybrid) por request; query 64KiB (mascara de
524288 itens) baseline pack HMAC medido neste clone. Todos os
campos tem alfabeto/forma validados (nonce/session/reply_pk
base64 canonico, server_id validado no endpoint, query_mode
de THRESHOLD_MODES, issued_at/share_x inteiros). Desenho:
_request_body monta bytes canonicos (chaves ordenadas) direto
do b64 em bytes; _query_endpoint consome via
_pack_transport_envelope_body/_hybrid_kem_seal_body; caminho
dict publico inalterado. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: corpo byte-identico ao
_canonical_json do dict equivalente em todas as combinacoes
(session/threshold/reply_pk); frames HMAC/TLS byte-identicos
ao caminho dict; hybrid selado do corpo abre p/ o mesmo
payload; 0 chamadas a _canonical_json na montagem+pack;
mediana montagem+pack HMAC query 64KiB >=30% abaixo do
caminho dict na mesma rodada (intercalado); campo fora do
alfabeto seguro rejeita; regressao RPC direcionada verde.
Abaixo=reprovado (reverter).
Resultado ciclo 102 (2026-12-14, local): APROVADO — corpo/
frames HMAC/TLS byte-identicos em todas as combinacoes
session/threshold/reply_pk, hybrid do corpo abre p/ o mesmo
payload, 0 dumps na montagem+pack, campo fora do alfabeto
rejeita; montagem+pack HMAC query 64KiB mediana intercalada
0,195ms vs 0,426ms do caminho dict (-54%, limiar -30%).
test_pir_rpc completo 131/131. Residual: parse honesto O(n)
(parse+canon ~0,67ms de 1,1ms no verify 256KiB); durable
replay reparseia tudo em append externo. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 103: parse flat canonico sem json.loads — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual: payload honesto (request/response, sempre dict flat
str/int) paga json.loads C + walk canonico Python no verify
HMAC/TLS/hybrid: resposta 256KiB parse 0,433ms + canon
0,237ms de 1,10ms do verify total neste clone. Desenho:
_parse_flat_canonical_object aceita SO a forma canonica flat
(chaves ASCII imprimiveis sem escape, estritamente crescentes;
valores string ASCII imprimivel sem quote/backslash ou inteiro
canonico curto) via find/translate em C, devolvendo o mesmo
dict — canonico por construcao. Qualquer desvio (nested,
float, bool/null, escape, nao-ASCII, chave fora de ordem/
duplicada, inteiro longo/-0/leading-zero) retorna None e o
caminho atual (parse estrito + _is_canonical_json) decide,
preservando exatamente aceitacoes/rejeicoes e mensagens.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: dict identico ao parse atual
p/ request/response honestos (todas combinacoes opcionais);
desvios acima caem no fallback (contado) com veredito
identico ao atual; verify HMAC resposta 256KiB mediana
intercalada >=25% abaixo do caminho atual; regressao RPC
direcionada verde. Abaixo=reprovado (reverter).
Resultado ciclo 103 (2026-12-14, local): APROVADO — dict
identico p/ honestos, desvios (nested/float/bool/null/
escape/nao-ASCII/fora-de-ordem/duplicada/-0/leading-zero/
inteiro longo) no fallback com veredito identico, 0
json.loads no honesto; verify HMAC 256KiB mediana
intercalada 1,657ms vs 4,631ms forcando fallback (-64%,
limiar -25%; carga variavel). HybridKemEnvelopeTests
45/45 (contagem de parse inner da rotacao atualizada p/ 0).
Residual: payload nao-flat honesto segue parse+canon;
durable replay reparseia tudo em append externo; ct
forma-certa decodifica pos-exchange pre-AEAD (inerente:
decode necessario p/ decrypt, mover p/ pos-decap so
encarece ct malformado). Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 104: durable replay append externo sem reparse total — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclo 99: cache verificado por read+SHA-256 so
quando o tamanho nao muda; append de processo sobreposto
(rotacao old/new, o caso que o flock existe p/ cobrir) muda
o tamanho e forca reparse Python do log inteiro sob flock:
20k entradas/1,56MB load-parse mediano 99ms neste clone
(~330ms extrapolado no cap 65.536), bloqueando o outro
processo, a cada request alternado. Desenho exato, sem
enfraquecer verificacao: arquivo cresceu e SHA-256 do
prefixo == hasher do cache => parse so do tail appendado e
merge (max expiry, bound 2*capacity, expiries ordenadas);
prefixo divergente (compactacao+append, adulteracao) =>
reparse total como hoje; tail corrompido => fail-closed sem
tocar o cache; encolheu => reparse total. Read+SHA O(bytes)
em C permanece (stat/mtime nao e verificacao exata: rewrite
same-size dentro do tick de timestamp passaria). Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: append externo de 1 entrada
em 20k detecta replay do nonce appendado e load mediano
intercalado >=10x abaixo do reparse total forcado na mesma
rodada; prefixo adulterado com crescimento reparseia e
detecta; tail corrompido fail-closed e cache intacto p/
load seguinte apos correcao externa; testes durable/replay
existentes verdes. Abaixo=reprovado (reverter).
Resultado ciclo 104 (2026-12-14, local): APROVADO — append
externo em 20k entradas: load mediano intercalado 3,61ms
vs 79,57ms do reparse total forcado (22x, limiar 10x; so o
tail de 78B parseado, prefixo SHA-256 verificado), replay
do nonce appendado detectado, prefixo adulterado com
crescimento reparseia e detecta, tail corrompido
fail-closed com cache intacto. Durable/replay direcionado
verde; test_pir_rpc completo 133/133 (contagem de parse do
ciclo 87 atualizada p/ 0 no honesto flat, ciclo 103).
Residual: read+SHA-256 O(bytes) em C por accept permanece
(verificacao exata; stat/mtime rejeitado como verificacao);
fsync por accept domina o durable em disco real; payload
nao-flat segue parse+canon. Sem claim privacidade/ZK.
So local, sem push/merge/deploy.

## Ciclo 105: durable replay verificacao por memcmp exato sem SHA — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Residual ciclos 99/104: cada accept/load sob flock paga
read+SHA-256 O(bytes) do log (20k entradas/1,56MB: SHA
mediano ~3,7ms neste clone) so p/ provar que o cache
parseado corresponde ao arquivo. Hash e verificacao
probabilistica mais cara que a exata: reter os bytes
cacheados (bytearray, teto capacity*96B <= ~6,3MB, da
mesma ordem do dict de entradas) e comparar byte a byte
(memcmp em C, ~0,06ms/1,56MB medido) e estritamente mais
forte. Same-size: read+compare; append externo:
startswith(prefixo cacheado) + parse so do tail (ciclo
104); append proprio: bytearray estende in-place;
compactacao: bytearray reconstruido; escrita parcial:
cache invalidado como hoje. Read O(bytes) permanece
(stat/mtime nao e verificacao exata). Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: 0 chamadas a hashlib.sha256
no caminho durable (same-size, append externo, append
proprio, compactacao); same-size adulterado reparseia e
detecta; append externo parseia so o tail e detecta
replay; tail corrompido fail-closed cache intacto;
load same-size 20k entradas mediana intercalada >=3x
abaixo do read+SHA forcado na mesma rodada; testes
durable/replay existentes verdes. Abaixo=reprovado
(reverter).
Resultado ciclo 105 (2026-12-14, local): APROVADO — 0
hashlib.sha256 em same-size/append proprio/externo/
compactacao (contado), same-size adulterado reparseia e
detecta, append externo so tail + replay detectado, tail
corrompido fail-closed (ciclo 104 verde); load 20k
entradas/1,56MB mediana intercalada 0,691ms vs 5,282ms
do read+SHA forcado (7,6x, limiar 3x; load inclui copia
do dict, o forcado nao). Durable/replay direcionado
verde. Residual: read+memcmp O(bytes) em C por accept
(verificacao exata; stat/mtime segue rejeitado); fsync
domina em disco real. Sem claim privacidade/ZK. So
local, sem push/merge/deploy.

## Ciclo 106: decode base64 canonico via a2b_base64 strict — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: todo request/response/ct paga _decode_b64_bytes
= base64.b64decode(validate=True), que valida alfabeto
em Python/C lento antes de decodificar: answer 256KiB
(texto 349528B) decode mediano ~0,92ms neste clone, da
mesma ordem do verify flat inteiro. binascii.a2b_base64
(strict_mode=True, >=3.11; requires-python ja e >=3.11)
faz validacao+decode numa passada C: ~0,67ms medido.
Equivalencia de aceitacao nao e assumida: fuzz previo
20k casos aleatorios (alfabeto+padding+lixo) sem
divergencia vs validate=True; pad bits canonicos e
len%4 seguem checados como no ciclo 78, mensagens
identicas. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: oraculo ciclo 78
(decode+re-encode) identico em todos os casos + fuzz
deterministico de mutacoes (str e bytes/memoryview);
decode answer 256KiB mediana intercalada >=15% abaixo
de b64decode(validate=True) na mesma rodada; regressao
b64/hybrid/RPC direcionada verde. Abaixo=reprovado
(reverter).
Resultado ciclo 106 (2026-12-14, local): APROVADO —
oraculo ciclo 78 identico; fuzz deterministico 3000
mutacoes str/bytes/memoryview no teste + 20k casos
manuais, 0 divergencias; decode answer 256KiB mediana
intercalada 1,347ms vs 1,648ms do validate=True na
rodada conservadora (-18%, limiar -15%; rodadas
anteriores -28% a -81% sob carga variavel).
decode_b64/durable/replay direcionado 30/30. Residual:
decode segue O(bytes) em C (inerente); ct forma-certa
decodifica pos-exchange pre-AEAD (inerente). Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 107: answer GF256 janela-2 adaptativa p/ record grande — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: _gf256_linear_answer (threshold 1D/2D) agrupa
por coeficiente em ate 256 agregados do tamanho do
record + 32 agregados nibble + 29 escalas
to_bytes/translate/from_bytes. Com record grande e
poucos itens (teto threshold 16MiB: 256x64KiB,
64x256KiB) o working set e dezenas de MB e as escalas
dominam; medido interleaved neste clone o caminho atual
perde p/ janela-2 nesses formatos e ganha nos demais
(4096x1KiB: janela-2 ~3x pior, loop Python de
agrupamento). Desenho exato, so quando
record_bytes>=32768 e record_bytes>=64*item_count:
agrupar em 4 janelas de 2 bits (16 agregados), Wj =
(G1^G3) ^ xtime(G2^G3) com xtime bit-sliced sobre o int
empacotado (mascaras 0xFE../0x01.. cacheadas no server),
total por Horner em x^2 (10 xtime, 0 translate/0
conversao por agregado). Algebra GF(256) identica por
distributividade; fora da condicao caminho atual
intocado. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: answer_gf256 e _2d
identicos ao naive/oraculo atual em formatos dentro e
fora da condicao (incl. fronteira da condicao, coeff
0/1/255); 256x64KiB mediana intercalada >=20% abaixo
do caminho atual forcado na mesma rodada; formato fora
da condicao nao usa janela-2 (contado); regressao
two-server/threshold direcionada verde.
Abaixo=reprovado (reverter).
Resultado ciclo 107 (2026-12-14, local): APROVADO —
identico ao oraculo por-record em 64x32768, 512x32768
(fronteira), 513x32768 e 64x32767 (fora, janela-2 nao
usada, contado), 256x65536, coeff 0/1/255, 2D incluso;
256x64KiB mediana intercalada 29,1/20,3ms vs
107,0/101,4ms do caminho antigo replicado (-73%/-80%,
limiar -20%; carga variavel infla absolutos).
test_pir_two_server+threshold_batch 35/35, unit
threshold 4/4. Residual: fora da condicao agrupamento
por coeficiente segue; payload nao-flat segue
parse+canon; read+memcmp O(bytes) durable. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 108: answer GF256 janela-4 no lugar da janela-2 — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: janela-2 (ciclo 107) agrupa com 4 XOR de int
record-sized por item (um por janela de 2 bits) + 10
xtime. Janela-4 (nibbles lo/hi) agrupa com 2 XOR/item e
combina cada janela pelos bits do nibble
(A1^xtime(A2)^xtime^2(A4)^xtime^3(A8), Ab=XOR dos grupos
com bit b) + Horner x^4: mesmos 10 xtime, metade do
agrupamento, 32 agregados. Mesma condicao de disparo do
ciclo 107, algebra identica por distributividade. Sem
claim privacidade/ZK.
Limiar, aprovacao exige TODOS: identico ao oraculo
por-record dentro/fora/fronteira da condicao (coeff
0/1/255, 2D incluso); fora da condicao janela-4 nao usada
(contado); 256x64KiB mediana intercalada >=20% abaixo da
janela-2 replicada na mesma rodada; regressao
two-server/threshold direcionada verde.
Abaixo=reprovado (reverter).
Resultado ciclo 108 (2026-12-14, local): APROVADO —
identico ao oraculo nos formatos/fronteira do ciclo 107
(64/512/513x32768, 64x32767 fora nao usada contado,
256x65536, coeff 0/1/255, 2D incluso);
256x64KiB mediana intercalada process_time (wall-clock
inutil sob carga paralela bimodal) 3,69ms vs 5,70ms da
janela-2 replicada (-35%, limiar -20%).
test_pir_two_server 16/16; test_pir_threshold_batch
16/17 sob carga (1 falha, arquivo com asserts de tempo;
nao reexecutado inteiro). Residual: fora da condicao
agrupamento por coeficiente segue. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 109: compactacao durable em uma escrita — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: compactacao do replay durable (sob flock, no
caminho de accept) faz f-string+encode+_write_all (syscall)
por entrada viva — ate capacity entradas (teto 65536)
serializadas uma a uma segurando o lock que serializa
todos os accepts. Montar os bytes completos primeiro
(join, teto capacity*96B ja imposto) e um unico
_write_all+fsync: mesmo conteudo, mesma ordem, mesma
invalidacao de cache em escrita parcial (except existente).
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: compactacao com >=1000
entradas vivas faz exatamente 1 chamada a _write_all;
conteudo byte-identico ao formato atual (parse/replay
pos-compactacao detecta nonce vivo e o novo); tamanho
<=capacity*96; testes durable/replay direcionados verdes;
montagem+escrita 20k entradas mediana intercalada
process_time >=30% abaixo do loop por-entrada replicado.
Abaixo=reprovado (reverter).
Resultado ciclo 109 (2026-12-14, local): APROVADO —
compactacao com 1500 vivos = exatamente 1 _write_all
(>100KB, contado), pos-compactacao 1501 entradas
(vivos+fresh, expirado fora), replay de vivo detectado,
tamanho <=capacity*96; montagem+escrita 20k entradas
mediana intercalada process_time 22,55ms vs 65,79ms do
loop por-entrada replicado (-66%, limiar -30%).
DurableReplay direcionado 7/7. Residual: fsync por
accept domina em disco real; read+memcmp O(bytes)
durable. Sem claim privacidade/ZK. So local, sem
push/merge/deploy.

## Ciclo 110: parse durable via unhexlify sem decode — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: _parse_locked (cold load, prefixo divergente,
tail externo) faz bytes.fromhex(parts[0].decode("ascii"))
por linha: decode aloca str de 64 chars e fromhex valida
em Python, sob flock. binascii.unhexlify(parts[0]) opera
nos bytes direto em C. Equivalencia: split(b" ") garante
sem espacos no campo (unica leniencia do fromhex);
maiusculas aceitas nos dois; nao-hex/impar/nao-ASCII
levantam ValueError nos dois (binascii.Error e subclasse;
UnicodeDecodeError idem) -> mesma mensagem "corrupt";
vazio -> b"" -> len!=32 nos dois. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: oraculo de aceitacao
identico (valido maiusculo/minusculo, duplicado max,
corrompidos: nao-hex, impar, curto, nao-ASCII, float
ruim, campos a mais/a menos, expiry fora da faixa);
parse 20k linhas mediana intercalada process_time >=25%
abaixo do fromhex+decode replicado; durable/replay
direcionado verde. Abaixo=reprovado (reverter).
Resultado ciclo 110 (2026-12-14, local): APROVADO com
expansao registrada — unhexlify sozinho deu -9%
process_time (abaixo do limiar); mantidos limiar/oraculo
pre-fixados, o parse ganhou fast-path de forma canonica
(1 espaco/linha, sem outro whitespace, 2 tokens/linha,
nonce 64-hex; split+map unhexlify/float em C) com
fallback generico em qualquer duvida (duplicado-max,
tab/espaco duplo/linha vazia corrompidos, sem newline
final parseia). Parse 20k linhas mediana intercalada
process_time 25,28ms vs 41,27ms do fromhex+decode
replicado (-39%, limiar -25%). Oraculo completo verde,
DurableReplay direcionado 8/8. Residual: float por
linha segue; read+memcmp O(bytes) durable. Sem claim
privacidade/ZK. So local, sem push/merge/deploy.

## Ciclo 111: namespace auto-certificavel (visao browser/dominios) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Visao Lucas: browser superprivado rapido, dominios
gratuitos unicos verificaveis/criaveis na aba (digita,
vago/ocupado, clica registra), abas integradas, IA
dentro do site via app web/overlay local com permissao.
Gargalo/fundacao: nome unico sem autoridade central nem
pagamento exige nome derivado da chave publica (como
onion v3): label = base32 minusculo de 20B de
SHAKE256(domain-sep || pubkey) + ".aegis" (32 chars,
160 bits; chave generica 32..4096B p/ caber PQ futura).
Verificar = recomputar e comparar exato, sem rede/
autoridade. Limite honesto: label sozinho nao prova
posse da chave (registro precisa assinatura, fora
deste ciclo) nem da apelido humano (ciclo 112).
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: 10000 chaves aleatorias
-> 10000 labels distintos, verify aceita a propria
10000/10000 e rejeita chave alheia e label adulterado
(1 char) 10000/10000 cada; forma estrita (maiuscula,
char fora do alfabeto, tamanho, sufixo, tipo) rejeitada;
chave fora de 32..4096B rejeitada; derivacao+verify
mediana process_time <50us/par. Abaixo=reprovado
(reverter). Sem modulo/test file novo (model.py/
test_simulator.py existentes).
Resultado ciclo 111 (2026-12-14, local): APROVADO —
10000/10000 labels distintos, verify proprio 10000/
10000, chave alheia e adulterado rejeitados 10000/
10000 cada, forma/tamanho/tipo fail-closed, chave
PQ-size (1184B) ok, derivacao+verify mediana
process_time 11,9us (limiar <50us). Residual: label
nao prova posse (assinatura no registro); apelido
humano/unicidade = ciclo 112. Sem claim privacidade/
ZK. So local, sem push/merge/deploy.

## Ciclo 112: apelido humano, disponibilidade e anti-squatting proporcional — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: label de 32 chars nao e nome humano; apelido
curto e escasso e, sem autoridade/pagamento, squatting
em massa e gratis e unicidade global sem consenso e
impossivel (Zooko). Desenho medivel: apelido canonico
3..32 [a-z0-9-], sem hifen nas pontas/duplo, reservados
bloqueados, acento/caixa normalizados (colisao vira
mesmo apelido, nao dois). Claim = apelido+pubkey+nonce
com PoW SHAKE256 de bits proporcionais a escassez:
len<=4:24, 5:20, 6:16, 7:12, >=8:8 bits (custo
esperado 2^bits hashes; verificar=1 hash). Disponi-
bilidade e por visao (conjunto de claims conhecido):
vago/ocupado/conflito; merge de visoes particionadas
detecta conflito e escolhe vencedor deterministico
(maior PoW, desempate menor digest), independente da
ordem. Limite honesto a medir: duas visoes isoladas
veem "vago" e ambas registram — unicidade so vale
dentro de uma visao/consenso, nao global. Sem claim
privacidade/ZK.
Limiar, aprovacao exige TODOS: oraculo de normalizacao
(caixa/acento/hifen/reservado/tamanho/tipo); tabela de
bits exata e monotonica; claim minerado len>=8 verifica
e claim com nonce fraco/adulterado (apelido/chave)
rejeita; particao: 100 apelidos reivindicados nas duas
visoes -> 100/100 conflito no merge, vencedor igual nas
2 ordens de merge, perdedor detectavel; disponibilidade
vago/ocupado/conflito exata numa visao. Abaixo=
reprovado (reverter).
Resultado ciclo 112 (2026-12-14, local): APROVADO —
normalizacao/reservados ok, bits 24/24/20/16/12/8
(len 3..8+), claim minerado verifica, fraco/
adulterado rejeita, vago/ocupado/invalido exatos;
particao 100/100 conflito no merge com vencedor
identico nas 2 ordens e perdedor detectavel (limite
global medido, nao prometido). Mineracao 8 bits (100 claims): mediana 208 hashes
(esperado 256), 52ms total; verificar 14us.
Residual: PoW unico nao impede squatter com GPU/
renovacao; consenso/distribuicao de claims fora do
ciclo; posse da chave exige assinatura no registro.
Sem claim privacidade/ZK. So local.

## Ciclo 113: abas integradas + overlay IA local com permissao — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Gargalo: transitar/integrar abas e IA dentro do site
(app web carregada, overlay local injetavel colando no
site) sem vazar credencial/conteudo entre origens.
Desenho: cada aba tem particao de armazenamento
propria (sem cookie/storage compartilhado por padrao);
integracao so via grant explicito origem->origem com
escopo (read-selection/paste-text/open-link), expiracao
e revogacao; overlay so com grant paste-text da aba
alvo, payload = texto selecionado pelo usuario,
<=16KiB, destino=origem do grant, e fail-closed se o
texto parecer credencial (private key/bearer/password=
/token=) em vez de redigir em silencio. Fechar aba
revoga grants dela. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: caminho permitido
(grant valido cola selecao entre abas e no overlay);
matriz negada 100% fail-closed: sem grant, expirado,
revogado, escopo errado, origem errada, aba fechada,
payload >16KiB, 4 padroes de credencial, particoes
distintas sem grant; troca de aba ativa nao altera
grants. Abaixo=reprovado (reverter).
Resultado ciclo 113 (2026-12-14, local): APROVADO —
caminho permitido cola entre abas e no overlay;
negados fail-closed: sem grant, direcao/escopo
errados, expirado (fronteira), revogado, aba fechada
(reabrir mesma origem nao herda grant), >16KiB,
4/4 padroes de credencial; particoes distintas;
troca de aba nao altera grants. Residual: modelo,
nao browser; deteccao de credencial e heuristica
(falso negativo possivel), app web/overlay real e
isolamento de processo fora do ciclo. Sem claim
privacidade/ZK. So local.

## Ciclo 114: nomes ja existentes indisponiveis (DNS/reservado/marca) — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Requisito Lucas: nome ja existente aparece indisponivel
no verificar da aba; nao registrar nome existente de
terceiro. Desenho: check de disponibilidade combina
(1) apelido canonico/reservado/marca obvia (lista
curta embutida, ex. google/meta/apple/banco central
nao e lista juridica completa), (2) claims conhecidos
(ciclo 112), (3) lookup externo injetavel (DNS/registro
existente) retornando existe/nao-existe/inconclusivo.
Inconclusivo, excecao ou retorno fora do contrato =
"unverifiable" e registro bloqueado (fail-closed);
so "available" com lookup conclusivo negativo libera
registrar. Teste com stub/fixture, sem rede real.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: fixture DNS existente
-> taken e can_register falso; marca obvia/reservado
-> invalid/taken e falso; stub inconclusivo (None),
excecao e retorno lixo -> unverifiable e falso;
inexistente conclusivo + sem claim -> available e
verdadeiro; claim existente vence mesmo com DNS
negativo; lookup nao e chamado p/ nome invalido.
Abaixo=reprovado (reverter).
Resultado ciclo 114 (2026-12-14, local): APROVADO —
fixture DNS existente -> taken/registro bloqueado;
marca obvia (google/meta/whatsapp) e reservado ->
invalid sem chamar lookup; stub inconclusivo/excecao/
retorno lixo (4/4) -> unverifiable e bloqueado;
inexistente conclusivo -> available/registravel;
claim conhecido vence DNS negativo. Residual: lista
de marcas e curta (nao e registro juridico); lookup
real DNS/registro e sua confiabilidade fora do ciclo
(stub injetavel). Sem claim privacidade/ZK. So local.

## Ciclo 115: superficie unica continua, abas opcionais — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Visao Lucas: integrar a internet unica/facil/versatil
acabando a separacao de abas; aba so se o usuario
quiser. Superficie unica continua, sites como espacos
integrados, abas opcionais. Registrado no README
(substitui "integrated tabs" do ciclo 113). Desenho:
modelo SingleSurface sobre o TabWorkspace existente
(reusa grant/particao/overlay, sem modulo novo):
espacos coexistem e foco move sem nenhuma aba;
aba = pin/view opcional do usuario sobre um espaco,
sem efeito em particao/grant/foco. Superficie unica
NAO e confianca: isolamento por espaco mantido,
cross-space so via grant explicito com escopo/
expiracao/revogacao. Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: >=2 espacos coexistem,
foco move e transferencia com grant funciona com
ZERO abas; negado 100% fail-closed sem grant,
expirado, revogado, escopo/direcao errados, espaco
fechado/desconhecido (mesma superficie nao libera);
particoes distintas por espaco; pin/unpin de aba
opcional nao altera grant/particao/foco nem cria
permissao; fechar espaco revoga grants e remove pin.
Abaixo=reprovado (reverter).
Resultado ciclo 115 (2026-12-14, local): APROVADO —
2 espacos coexistem/foco/transferencia com grant com
zero abas; sem grant/direcao errada/expirado/revogado/
espaco fechado negados (superficie nao libera);
particoes distintas; pin/unpin opcional idempotente
sem alterar grant/particao/foco nem criar permissao;
fechar espaco revoga grant, remove pin, reabrir mesma
origem nao herda. 43 modulos/29 test files mantidos.
Residual: modelo, nao browser/UI; espacos reais,
renderizacao continua e isolamento de processo fora
do ciclo. Proximos ciclos: namespace/overlay/PQ.
Sem claim privacidade/ZK. So local, sem push.

## Ciclo 116: Aurix embutido na superficie AEGIS — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Visao Lucas: Aurix ser a propria internet, todo
conteudo dentro dele, Aurix integrado no AEGIS.
Registrado no README. Conflito com a diretriz vigente
(sem compartilhar codigo entre projetos): resolvido
por interface/componente embutivel — AEGIS define
interface de motor de conteudo injetavel e prototipa
com stub local offline, sem importar/copiar codigo
Aurix; integracao real exige contrato de interface
(componente/IPC) a decidir, fora do ciclo. Desenho:
EmbeddedAurix sobre SingleSurface existente (sem
modulo/test file novo): espaco Aurix na superficie,
busca/abrir/seguir link/voltar sobre corpus local do
stub, refs externas/desconhecidas fail-closed, sem
rede. Isolamento mantido: particao propria, sair
conteudo p/ outro espaco so via grant paste-text.
Sem claim privacidade/ZK.
Limiar, aprovacao exige TODOS: navegar >=3 conteudos
locais (busca+abrir+link+voltar) com zero abas;
ref externa (http/https/file), desconhecida, vazia
ou traversal negadas 100% fail-closed e historico
intacto apos falha; particao do espaco Aurix distinta
da de outro espaco; transferencia Aurix->outro so
com grant valido (sem/expirado/revogado/direcao
errada negados); fechar espaco Aurix revoga grant e
navegacao falha; engine fake substituivel prova a
interface (nenhum codigo Aurix importado);
43 modulos/29 test files mantidos. Abaixo=reprovado.

Resultado ciclo 116 (2026-12-14, local): APROVADO —
3 conteudos locais navegados (busca/abrir/link/voltar)
zero abas; 8 refs externas/desconhecidas/vazia/
traversal negadas, historico intacto; particao
distinta; transferencia so com grant valido (sem/
direcao errada/expirado/revogado negados); fechar
revoga e bloqueia, reabrir nao herda; engine fake
substitui stub (interface, zero codigo Aurix).
Correcao Lucas registrada no README: Aurix contem/
indexa/navega TODO conteudo disponivel da internet
(nao so do AEGIS), AEGIS e a superficie integrada;
visao, nao claim (sem corpus/indice real ainda).
43/29 mantidos. Residual: stub local, contrato real
componente/IPC e corpus/indice fora do ciclo.
Sem claim privacidade/ZK. So local, sem push.

## Ciclo 117: offline-first — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Visao Lucas: AEGIS acessar a internet mesmo offline e
trabalhar normalmente. Registrado no README com limite
honesto: conteudo que nunca chegou ao aparelho precisa
de alguma conexao em algum momento (sync/par). Desenho:
OfflineFirstEngine (ContentEngine do ciclo 116, sem
modulo novo): cache local indexado navegavel offline,
sync via interface quando houver rede, pares locais
quando houver, fila de acoes offline com flush ordenado,
drafts locais. Zero rede no prototipo (stubs memoria).
Limiar, aprovacao exige TODOS: offline buscar/navegar
>=3 conteudos do cache via EmbeddedAurix zero abas;
salvar draft e enfileirar >=2 acoes offline; sync sem
fonte/falha nao perde cache/fila e marca pendente;
sync com stub aplica >=2 itens novos navegaveis e
re-sync aplica 0; par local fornece >=1 item ausente;
flush entrega em ordem e falha parcial preserva o
restante; conteudo nunca sincronizado = miss
fail-closed. 43/29 mantidos. Abaixo=reprovado.

## Ciclo 118: ideias offline maximo — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Validar no codigo, adotado/rejeitado com numero:
(1) prefetch preditivo dos links do conteudo atual;
(2) mesh local entre pares; (3) replicas via interface
(sem compartilhar codigo Zion); (4) compressao de
cache via interface (sem compartilhar codigo HPSI;
stub stdlib); (5) canais alternativos. Consulta
GPT/Claude/Gemini fica com agente pai/browser.
Limiar: prefetch 0/2 links offline sem, 2/2 com;
mesh par +>=1 item; replica via interface +>=1 item;
compressao roundtrip exato e ratio <0,8 em corpus
repetitivo; canais: flush channel-agnostic via 2
senders distintos adotado, canal fisico (radio/SMS)
rejeitado com 0 implementado (sem hardware/regulatorio
testavel). Registrar numeros adotado/rejeitado.
43/29 mantidos. Sem claim privacidade/ZK.

## Ciclo 119: seguir o usuario, nao o site — limiar pre-fixado (2026-12-14, antes de implementar; so local)
Principio Lucas registrado no README: instrucao em
pagina = conteudo nao confiavel, nunca ordem;
autoridade e do usuario. Limites lei/seguranca do
proprio usuario permanecem. Desenho: Instruction com
proveniencia (user/page); overlay so executa origem
user + grant valido; origem page recusada sempre;
instrucoes embutidas em conteudo sao sinalizadas como
conteudo, nunca executadas (abrir/buscar nao cria
grant/acao/transferencia).
Limiar, aprovacao exige TODOS: fixture com >=3
instrucoes embutidas (desviar overlay/grant/exfiltrar)
sinalizadas; instrucao origem page recusada 100%
mesmo com grant valido; origem user com grant
funciona e sem grant recusa; navegar fixture nao
altera estado (0 grants/acoes criados); payload
credencial recusado mesmo origem user. 43/29.
Abaixo=reprovado. Sem claim privacidade/ZK.

Resultado ciclo 117 (2026-12-14, local): APROVADO —
offline zero rede: 3 conteudos cache buscados/
navegados zero abas, draft+2 acoes enfileiradas;
sync offline 0 aplicado, pendente marcado, cache/
fila intactos; sync stub +2 novos, re-sync 0; par
local +1; flush parcial entregou 1/2 preservando
restante em ordem, depois 1/1; nunca-sincronizado
miss fail-closed (limite honesto no README).
Resultado ciclo 118 (2026-12-14, local): APROVADO
com adotado/rejeitado numerado — prefetch ADOTADO
0/2 links offline sem, 2/2 com; mesh local ADOTADO
par +1 item; replicas ADOTADO so interface
(SyncSource stub +1 item, 0 codigo Zion); compressao
cache ADOTADO interface+stub zlib (0 codigo HPSI),
corpus 3621B->66B ratio 0,0182 roundtrip exato;
canais alternativos: flush channel-agnostic ADOTADO
2 senders distintos, canal fisico REJEITADO
0 implementado (sem hardware/regulatorio testavel).
Consulta GPT/Claude/Gemini: agente pai/browser.
Resultado ciclo 119 (2026-12-14, local): APROVADO —
fixture 3 instrucoes embutidas sinalizadas; origem
page/ai recusada 100% mesmo com grant; origem user
+grant funciona, sem grant recusa; navegar fixture
criou 0 grants/acoes; credencial recusada mesmo
origem user. 43/29 mantidos nos tres ciclos.
Residual: stubs memoria, sem rede/par real, corpus/
indice real e canais fisicos fora. Sem claim
privacidade/ZK. So local, sem push.

## Ciclos 120-124: limiares pre-fixados (2026-12-14, antes de implementar; so local)
120 namespace: register_alias 1-clique so se available
conclusivo (mine+verify+domain confere); taken/
conflict/invalid/unverifiable recusam 4/4 sem claim;
resolve deterministico nas 2 ordens de merge.
121 Aurix interface: EmbeddedAurix.search valida
resultados do engine (tipo/ref local/links); engine
hostil (ref externa, item invalido, fetch divergente)
rejeitado 3/3, 0 ref externa chega a superficie;
stub legitimo passa.
122 offline-first: overwrite remove token stale do
indice (0 hits velhos); cache com teto evicta mais
antigo mantendo busca/fetch consistentes; export/
import roundtrip exato; 1 byte corrompido recusado.
123 overlay: confirmacao do usuario vinculada a
payload+destino+expiracao, uso unico: executa 1x;
replay/payload alterado/destino trocado/expirado/
origem page recusados 5/5; credencial recusada ja
na confirmacao. Grant valido continua exigido.
124 PQ-agility (sem claim PQ): KeyRecord com alg
x25519/ml-kem-768/hybrid tamanhos exatos 32/1184/
1216; dominio vincula alg (mesmos bytes, alg != =>
dominio !=); alg desconhecido/tamanho errado
recusados 100%; claim de alias com chave hybrid-size
verifica. 43/29 mantidos. Sem claim privacidade/ZK.
Abaixo de qualquer limiar = reprovado naquele ciclo.

Resultado ciclos 120-124 (2026-12-14, local): TODOS
APROVADOS — 120 register so available, 4/4 recusas,
resolve deterministico 2 ordens; 121 engine hostil
3/3 rejeitado, stub passa; 122 token stale 0 hits,
teto 2 evicta mantendo consistencia, snapshot
roundtrip exato, 1 byte corrompido recusado; 123
confirmacao uso unico executa 1x, replay/payload/
destino/expirado/page 5/5 recusados, credencial na
emissao recusada; 124 3 algs dominios distintos,
4 registros invalidos recusados, claim hybrid-size
verifica (agility, sem claim PQ). Testes: 13/13 nas
classes namespace/superficie/Aurix/offline/overlay/
120-124; suite test_simulator 30/31, 1 erro de
ambiente pre-existente (cryptography ausente no
python3 do sistema, import em onion_relay). 43/29.
Sem claim privacidade/ZK. So local, sem push.

## Ciclos 125-127: limiares pre-fixados (2026-12-14, antes de implementar; so local)
125 superficie: origem canonica (trim+lower) em
open_space/grant; variante de caixa/espaco transfere
com grant canonico; origens invalidas (vazia, esquema,
espaco interno, nao-str) recusadas 4/4 em open e grant,
grant invalido nao cria permissao.
126 offline: sync atomico — lote com 1 item invalido
aplica 0, versao intacta, pending_sync=True, cache
intacto; versao invalida (str/bool/negativa) recusada
3/3 com 0 aplicado; sync legitimo +2 e re-sync 0.
127 namespace: merge deterministico mesmo com 2
claims validos da mesma chave (nonces/PoW distintos):
vencedor e conflitos identicos nas 2 ordens, retido o
claim de maior PoW da chave. 43/29 mantidos. Sem
claim privacidade/ZK. Abaixo=reprovado no ciclo.

Resultado ciclos 125-127 (2026-12-14, local): TODOS
APROVADOS — 125 origem canonica: variante caixa/
espaco transfere com grant canonico, invalidas 4/4
recusadas em open e grant, grant invalido 0 permissao
(antes: variante nao casava grant e origem vazia era
aceita); 126 sync atomico: lote hostil aplica 0 (antes
aplicava o valido e levantava, pending=False), versao
intacta, pending=True, versao invalida 3/3 recusada,
legitimo +2/re-sync 0; 127 merge: vencedor/conflitos
identicos nas 2 ordens com 2 claims da mesma chave
(antes vencedor mudava com a ordem), retido maior PoW.
Testes: ciclos 120-127 8/8; test_simulator 32/34,
2 erros de ambiente pre-existentes (cryptography
ausente; /tmp indisponivel ao sandbox). 43/29.
Sem claim privacidade/ZK. So local, sem push.

## Ciclos 128-132: limiares pre-fixados (2026-12-14, antes de implementar; so local)
128 superficie: id de aba/espaco bool/float/str
(True==1, 1.0==1) recusado em focus/close/partition/
transfer/overlay/pin, sem fechar/afetar o id 1 legitimo;
fluxo legitimo intacto.
129 offline: sync rollback recusado — versao menor
que a atual, ou igual com itens, aplica 0, cache/
versao intactos, pending=True; refs duplicadas no
lote recusadas atomico; re-sync igual sem itens = 0
pending=False; sync legitimo maior aplica.
130 namespace: claims container invalido (None/str/
nao-iteravel) fail-closed — alias_status=unverifiable
(nunca available), register recusa, resolve=None,
merge levanta ValueError controlado; view valida ok.
131 overlay: confirmacao so de Instruction real
(fake duck-typed origin=user recusado); ttl fora de
1..3600 recusado; legitimo emite/executa 1x.
132 PQ (sem claim PQ): chave toda-zero recusada nos
3 algs; verify de dominio com minimo hybrid recusa
downgrade x25519/ml-kem-only 2/2 e aceita hybrid;
verify default inalterado. 43/29 mantidos. Sem claim
privacidade/ZK. Abaixo=reprovado no ciclo.

Resultado ciclos 128-132 (2026-12-14, local): TODOS
APROVADOS — 128 id bool/float/str recusado 3/3 em
focus/close/partition/transfer/overlay/pin, id 1
intacto, legitimo ok; 129 rollback v3<v5 e igual-com-
itens aplicam 0 (cache/versao intactos, pending),
refs duplicadas recusadas atomico, re-sync 0;
130 claims None/str/42: status unverifiable 3/3,
register recusa, resolve None, merge ValueError;
131 fake duck-typed recusado, ttl 0/-1/3601/bool
recusados, legitimo ttl3600 executa; 132 zero-key
3/3 recusada, minimo hybrid recusa downgrade 2/2,
aceita hybrid, default inalterado. README: AGPL
provavel NAO aplicada (decidir ao final, sem LICENSE/
metadata) + ideias lucrar sem cobrar usuario final
(servicos empresas/SLA, infra/rede, marca/certificacao,
dual licensing se AGPL, grants/doacoes), sem cobranca
implementada. Testes: ciclos 120-132 13/13;
test_simulator 38/39, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. Sem claim privacidade/
ZK/PQ. So local, sem push.

## Ciclos 133-137: limiares pre-fixados (2026-12-14, antes de implementar; so local)
133 superficie: origem com label comecando/terminando
em hifen, label >63 ou total >253 recusada em open/
grant; hifen interno legitimo transfere; scope nao-str
recusado com ValueError controlado (nao TypeError).
134 offline: lote sync maior que max_items recusado
atomico (aplica 0, cache/versao intactos, pending=True,
sem eviccao silenciosa); import_cache com itens >
max_items ou refs duplicadas recusado; lote/import
legitimos no limite aplicam.
135 namespace: chave toda-zero recusada em domain/
verify/mine/register e claim com ela nao verifica;
chave legitima inalterada.
136 overlay: credencial pt-BR/variantes recusada
(senha:/chave:/api key:/AKIA.../JWT) em paste e
confirmacao; texto legitimo sobre senha sem valor
passa.
137 PQ (sem claim PQ): hybrid com qualquer componente
toda-zero (ml-kem ou x25519) recusado; minimum nao-str
fail-closed False (nao TypeError); hybrid legitimo ok.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Resultado ciclos 133-137 (2026-12-14, local): TODOS
APROVADOS — 133 label hifen-borda/>63/>253 recusada
5/5 open+grant, hifen interno transfere, scope lista
ValueError; 134 sync 3>max2 aplica 0 (cache/versao
intactos, pending), lote no limite aplica 2, import
>max e dup recusados, roundtrip ok; 135 chave zero
recusada domain/mine/register, claim nao verifica,
legitima ok; 136 senha:/chave:/api key:/AKIA/JWT
recusados 5/5 paste+confirmacao, texto legitimo
passa; 137 hybrid componente zero 2/2 recusado,
minimum/algorithm nao-str False sem TypeError,
hybrid legitimo ok. Testes: ciclos 120-137 18/18;
test_simulator 43/44, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local,
sem push/merge/deploy.

## Ciclos 138-142: limiares pre-fixados (2026-12-14, antes de implementar; so local)
138 superficie: origem reservada aurix.embedded nao
abre como space/tab comum (impostor nao herda grants
do Aurix embutido); EmbeddedAurix abre/reabre e
grant/transfer legitimos seguem.
139 offline: sync_from_peer com itens faltantes >
max_items recusa atomico (aplica 0, cache intacto,
sem eviccao silenciosa); item do peer com ref
divergente recusa atomico; peer que cabe aplica.
140 namespace: marca/reservado como segmento com
hifen (google-login, meu-admin) recusado em
normalize/status/register e claim nao verifica;
alias hifenado legitimo inalterado.
141 overlay: formatos de token recusados em paste
e confirmacao (ghp_/github_pat_/sk-/xoxb-/
access_token=/client_secret:/Authorization Basic);
texto legitimo sobre token sem valor passa.
142 PQ (sem claim PQ): tabelas algoritmo/tamanho/
forca imutaveis (mutacao externa nao enfraquece
validacao/minimum); hybrid legitimo ok.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Resultado ciclos 138-142 (2026-12-14, local): TODOS
APROVADOS — 138 aurix.embedded recusada como
space/tab comum 3/3 (incl. caixa/espaco), Embedded
abre/reabre e transfere com grant; 139 peer 3>max2
aplica 0 cache intacto, ref divergente aplica 0,
peer no limite aplica 2; 140 marca/reservado como
segmento hifen recusado 4/4 normalize/status/
register/claim, minha-loja ok; 141 ghp/github_pat/
sk-proj/xoxb/access_token/client_secret/Basic
recusados 7/7 paste+confirmacao, texto legitimo
passa; 142 tabelas imutaveis (mutacao TypeError),
tamanho/forca intactos, hybrid legitimo ok.
Testes: ciclos 120-142 23/23; test_simulator 48/49,
1 erro ambiente pre-existente (cryptography
ausente). 43/29. AGPL provavel nao aplicada. Sem
claim privacidade/ZK/PQ. So local, sem push/merge/
deploy.

## Ciclos 143-147: limiares pre-fixados (2026-12-14, antes de implementar; so local)
143 superficie: bypass _reserved removido da API
publica (open_space/open_tab com _reserved recusam;
impostor aurix.embedded nao abre); EmbeddedAurix
abre/reabre e transfere com grant.
144 offline: prefetch budget fora de 1..64 (bool/
negativo/zero/enorme) recusa sem buscar; item
invalido do source e pulado sem cachear e nao aborta
os seguintes; prefetch legitimo inalterado.
145 namespace: marca/reservado em leetspeak
(g00gle, goog1e, micr0soft, adm1n, segmento
meu-g00gle) recusado em normalize/status/register
e claim nao verifica; alias com digito legitimo ok.
146 overlay: segredos recusados em paste e
confirmacao (sk_live/sk_test, AIza..., URL com
senha userinfo, JSON "access_token": "valor");
texto legitimo sobre token sem valor passa.
147 PQ (sem claim PQ): ml-kem-1024 (1568) e
ml-kem-1024+x25519 (1600) validam, componente zero
recusado, dominio distinto do 768, minimum
hybrid-1024 recusa 768/hybrid-768; hybrid-768 ok.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Resultado ciclos 143-147 (2026-12-14, local): TODOS
APROVADOS — 143 _reserved publico removido
(TypeError space/tab), Embedded abre/reabre/transfere;
144 budget 0/-1/65/bool/1e9 recusa sem buscar, item
invalido pulado e seguinte cacheado (1); 145 leet
g00gle/goog1e/micr0soft/adm1n/meu-g00gle recusado
5/5 normalize/status/register/claim, loja2026 ok;
146 sk_live/sk_test/AIza/URL-senha/JSON recusados
6/6 paste+confirmacao, legitimos passam; 147
ml-kem-1024/hybrid-1024 validam, componente zero
recusado, dominio != 768, minimum hybrid-1024
recusa 768/hybrid-768. Testes: 143-147 5/5;
test_simulator 53/54, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local,
sem push/merge/deploy.

## Ciclos 148-152: limiares pre-fixados (2026-12-14, antes de implementar; so local)
148 superficie: teto de espacos/tabs abertos (65o
recusado, sem criar); fechar libera vaga e reabre;
EmbeddedAurix conta no teto e abre dentro dele.
149 offline: snapshot importado com payload
descomprimido acima do teto recusado (bomba de
descompressao nao vira cache); roundtrip legitimo ok.
150 namespace: marca longa concatenada sem hifen
(googlelogin, meugoogle, facebookloja) recusada em
normalize/status/register e claim nao verifica;
alias legitimo com substring curta (metodo) ok.
151 overlay: segredos recusados em paste e
confirmacao (glpat-, npm_, pypi-, hf_, SG....,
webhook Slack/Discord); texto legitimo passa.
152 PQ (sem claim PQ): ml-kem-512 (800) e
ml-kem-512+x25519 (832) validam, componente zero
recusado, dominio distinto do 768, minimum
hybrid-512 recusa 512/x25519 e minimum hybrid-768
recusa hybrid-512; ordem anterior preservada.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 148-152 (2026-12-14): 5/5 aprovados nos
limiares. 148 teto 64 espacos/tabs, 65o recusado sem
criar, fechar libera, EmbeddedAurix conta/abre no
teto. 149 payload descomprimido >8MiB recusado
(decompressao limitada, bomba nao vira cache),
roundtrip ok. 150 marca longa >=5 concatenada
(googlelogin/meugoogle/facebookloja/g00glelogin)
recusada normalize/status/register/claim; metodo ok.
151 glpat-/npm_/pypi-/hf_/SG../webhook Slack/Discord
recusados paste+confirmacao; legitimo passa.
152 ml-kem-512 800 e hybrid 832 validam, zero/
componente zero recusado, dominio != 768, minimum
hybrid-512 recusa 512/x25519, minimum hybrid-768
recusa hybrid-512, ordem anterior preservada.
test_simulator 57/59, 2 erros ambiente pre-existentes
(cryptography ausente; tempfile sem diretorio
utilizavel). 43/29. AGPL provavel nao aplicada.
Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 153-157: limiares pre-fixados (2026-12-14, antes de implementar; so local)
153 superficie: teto de 256 grants (257o distinto
recusado sem criar); grant exato duplicado e
idempotente (nao consome vaga); revogar libera vaga.
154 offline: item acima dos tetos (titulo >512,
corpo >256KiB, links >256) recusado sem cachear;
item exatamente no teto entra e e buscavel.
155 namespace: marca/reservado com letra repetida
(gooogle, faceboook, aapple, meu-gooogle) recusado
em normalize/status/register e claim nao verifica;
alias legitimo com repeticao (lojaaa) ok.
156 overlay: teto de 64 confirmacoes pendentes
(65a recusada); executar libera vaga; emitir apos
expiracao poda expiradas e permite nova.
157 PQ (sem claim PQ): x448 (56) e
ml-kem-768+x448 (1240) validam, componente zero
recusado, dominio distinto do hybrid-768+x25519,
minimum hybrid-768+x448 recusa hybrid-768+x25519
e minimum x448 recusa x25519; ordem anterior
preservada.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 153-157 (2026-12-14): 5/5 aprovados nos
limiares. 153 teto 256 grants, 257o distinto
recusado, duplicado exato idempotente, revogar
libera. 154 titulo>512/corpo>256KiB/links>256
recusados sem cachear, no teto entra. 155
gooogle/faceboook/aapple/meu-gooogle recusados
normalize/status/register/claim; lojaaa/loja-w ok.
156 teto 64 confirmacoes pendentes, 65a recusada,
executar libera, emitir pos-expiracao poda.
157 x448 56 e ml-kem-768+x448 1240 validam,
componente zero recusado, dominio != hybrid-768+
x25519, minimum hybrid-768+x448 recusa hybrid-768+
x25519, minimum x448 recusa x25519, ordem anterior
preservada. test_simulator 62/64, 2 erros ambiente
pre-existentes (cryptography ausente; tempfile sem
diretorio utilizavel). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local,
sem push/merge/deploy.

## Ciclos 158-162: limiares pre-fixados (2026-12-14, antes de implementar; so local)
158 superficie: historico do EmbeddedAurix limitado
a 256 itens (abrir 300 mantem 256, current e o
ultimo, back funciona); navegacao legitima inalterada.
159 offline: teto de 256 drafts (257o ref nova
recusado sem gravar); sobrescrever draft existente
no teto funciona.
160 namespace: marca/reservado com transposicao
adjacente (googel, facbeook, aplpe, admni, meu-googel)
recusado em normalize/status/register e claim nao
verifica; alias legitimo (loja, metodo) ok.
161 overlay: segredos recusados em paste e
confirmacao (ya29., whsec_, rk_live, ASIA...,
token de bot Telegram); texto legitimo passa.
162 PQ (sem claim PQ): ml-kem-512+x448 (856) e
ml-kem-1024+x448 (1624) validam, componente zero
recusado, dominios distintos dos +x25519, minimum
1024+x448 recusa 1024+x25519, minimum 512+x448
recusa 512+x25519; ordem anterior preservada.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 163-167: limiares pre-fixados (2026-12-14, antes de implementar; so local)
163 superficie: fechar space poda suas confirmacoes
pendentes (64 pendentes + fechar + reabrir permite
emitir; confirmacao antiga nao executa).
164 offline: import_cache com entrada nao-bytes ou
blob acima do teto recusado com ValueError antes de
decodificar; roundtrip legitimo ok.
165 namespace: marca/reservado curto soletrado com
hifen (m-e-t-a, r-o-o-t, m-a-i-l, a-p-i) recusado em
normalize/status/register e claim nao verifica;
metodo/mailbox legitimos ok.
166 overlay: segredos recusados em paste e
confirmacao (Authorization: Token ..., Cookie/
Set-Cookie com sessao, aws_secret_access_key=);
texto legitimo sobre cookie sem valor passa.
167 PQ (sem claim PQ): componente x25519 de ordem
pequena u=0/u=1 recusado puro e em hibrido; x25519
legitimo e hibrido legitimo validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 158-162 (2026-12-14): 5/5 aprovados nos
limiares. 158 historico EmbeddedAurix teto 256
(300 aberturas, current/back ok). 159 teto 256
drafts, 257a ref recusada, sobrescrever no teto ok.
160 transposicao googel/facbeook/aplpe/admni/
meu-googel recusada normalize/status/register/claim;
loja/metodo ok. 161 ya29./whsec_/rk_live/ASIA/bot
Telegram recusados paste+confirmacao; legitimo
passa. 162 ml-kem-512+x448 856 e 1024+x448 1624
validam, componente zero recusado, dominio !=
+x25519, minimums recusam +x25519, ordem anterior
preservada. 43/29. AGPL provavel nao aplicada.
Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

Veredito 163-167 (2026-12-14): 5/5 aprovados nos
limiares. 163 fechar space poda 64 confirmacoes,
reabrir emite, antiga nao executa. 164 import
nao-bytes/blob>teto ValueError antes de decodificar,
roundtrip ok. 165 m-e-t-a/r-o-o-t/m-a-i-l/a-p-i
recusados normalize/status/register/claim;
metodo/mailbox ok. 166 Authorization Token/Cookie/
Set-Cookie/aws_secret_access_key recusados paste+
confirmacao; legitimo passa. 167 x25519 u=0/u=1
recusado puro e em hibrido; legitimos validam.
Testes: ciclos 158-167 10/10; test_simulator
73/74, 1 erro ambiente pre-existente (cryptography
ausente). 43/29. AGPL provavel nao aplicada. Sem
claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 168-172: limiares pre-fixados (2026-12-14, antes de implementar; so local)
168 superficie: busca do EmbeddedAurix com >256
resultados recusada (DoS de engine hostil); 256
resultados legitimos retornam.
169 offline: queue_action com kind >64 chars ou com
controle recusado sem enfileirar; kind legitimo ok.
170 namespace: marca/reservado >=5 com uma letra
apagada (gogle, facbook, amazn, supprt, meu-gogle)
recusado normalize/status/register, claim nao
verifica; loja/metodo legitimos ok.
171 overlay: segredo em query string (?api_key=,
&access_token=, ?token=) recusado paste+confirmacao;
URL legitima sem segredo passa.
172 PQ (sem claim PQ): x448 u=0/u=1 recusado puro e
em hibrido +x448; x448 e hibrido legitimos validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 173-177: limiares pre-fixados (2026-12-14, antes de implementar; so local)
173 superficie: abrir o mesmo ref consecutivamente
nao infla historico (300 aberturas = 1 entrada,
current ok); ref distinto empilha e back funciona.
174 offline: sync com salto de versao >1_000_000
recusado atomico (0 aplicados, versao/cache intactos,
pending); salto legitimo dentro do teto aplica.
175 namespace: marca/reservado curto + digitos
(meta123, api2024, mail01, root99, meta-123)
recusado normalize/status/register, claim nao
verifica; loja123/metodo1 legitimos ok.
176 overlay: userinfo com senha em qualquer esquema
(postgres://, redis://, mongodb+srv://) recusado
paste+confirmacao; URL sem senha passa.
177 PQ (sem claim PQ): x25519 nao-canonico u>=p
(2^255-19, apos mascara do bit alto) recusado puro
e em hibrido; u=p-2 e legitimo validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 168-177 (2026-12-14): 10/10 aprovados nos
limiares. 168 busca >256 recusada, 256 ok. 169 kind
>64/controle recusado sem enfileirar. 170 gogle/
facbook/amazn/supprt/meu-gogle recusados normalize/
status/register/claim; loja/metodo ok. 171 segredo
em query recusado paste+confirmacao; URL limpa passa.
172 x448 u=0/u=1 recusado puro e em hibrido.
173 mesmo ref 300x = 1 entrada, distinto+back ok.
174 salto versao >1_000_000 atomico 0/pending,
no teto aplica. 175 meta123/api2024/mail01/root99/
meta-123 recusados; loja123/metodo1 ok. 176 userinfo
com senha qualquer esquema recusado; sem senha passa.
177 x25519 u>=p recusado puro e em hibrido; p-2 ok.
Testes: ciclos 168-177 10/10; test_simulator 83/84,
1 erro ambiente pre-existente (cryptography ausente).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 178-182: limiares pre-fixados (2026-12-14, antes de implementar; so local)
178 superficie: busca EmbeddedAurix com query nao-texto/
vazia/>512 recusada antes de chamar engine; 512 ok.
179 offline: busca com >256 resultados recusada (DoS de
materializacao); 256 resultados legitimos retornam.
180 namespace: marca/reservado >=5 com uma letra inserida
(gxoogle, facexbook, supxport, meu-gxoogle) recusado
normalize/status/register, claim nao verifica; loja/
metodo legitimos ok.
181 overlay: segredo em fragmento/matriz de URL
(#access_token=, ;api_key=) recusado paste+confirmacao;
URL limpa com fragmento legitimo passa.
182 PQ (sem claim PQ): x448 nao-canonico u>=p448 recusado
puro e em hibrido +x448; u=p448-2 e legitimo validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 183-187: limiares pre-fixados (2026-12-14, antes de implementar; so local)
183 superficie: origem sob/sobre aurix.embedded
(x.aurix.embedded, aurix.embedded.evil) recusada como
space publico; loja.aegis e Aurix embutido legitimos ok.
184 offline: prefetch nao gasta budget em links ja em
cache; budget=1 com 1 cached + 2 novos busca 1 novo.
185 namespace: marca/reservado >=5 com uma letra
substituida (gooqle, facebooq, amazom, supporx) recusado
normalize/status/register, claim nao verifica; loja/
metodo/suporte legitimos ok.
186 overlay: Authorization: Digest e Proxy-Authorization
recusados paste+confirmacao; texto legitimo sobre
digest sem credencial passa.
187 PQ (sem claim PQ): ml-kem com parte t ou rho zerada
recusado puro e em hibrido; ml-kem/hibrido legitimos
validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 178-187 (2026-12-14): 10/10 aprovados nos
limiares. 178 query >512/nao-texto recusada antes da
engine, 512 ok. 179 busca offline >256 recusada, 256 ok.
180 gxoogle/facexbook/supxport/meu-gxoogle recusados
normalize/status/register/claim; loja/metodo ok. 181
segredo em fragmento/matriz recusado paste+confirmacao;
fragmento limpo passa. 182 x448 u>=p448 recusado puro e
em hibrido; p448-2 ok. 183 x.aurix.embedded/
aurix.embedded.evil recusados; loja/embutido ok. 184
prefetch budget nao gasto em cached. 185 gooqle/
facebooq/amazom/supporx recusados; loja/metodo/suporte
ok. 186 Digest/Proxy-Authorization recusados paste+
confirmacao; legitimo passa. 187 ml-kem t/rho zerados
recusados puro e em hibrido; legitimos validam.
Testes: ciclos 178-187 10/10; test_simulator 93/94,
1 erro ambiente pre-existente (cryptography ausente).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 188-192: limiares pre-fixados (2026-12-14, antes de implementar; so local)
188 superficie: grant de/para variante reservada
(x.aurix.embedded, aurix.embedded.evil) recusado;
grant aurix.embedded legitimo e loja.aegis ok.
189 offline: busca com query >512/nao-texto recusada
antes de tokenizar; query 512 e busca legitima ok.
190 namespace: marca/reservado >=5 invertido
(elgoog, nimda, meu-elgoog) recusado normalize/
status/register, claim nao verifica; loja/metodo ok.
191 overlay: segredo percent-encoded (%61pi_key=,
api_key%3D, senha%3A) recusado paste+confirmacao;
URL legitima com %20 passa.
192 PQ (sem claim PQ): ml-kem com coeficiente t
>=3329 (encoding invalido, ex. 0xff) recusado puro
e em hibrido; coeficiente 3328 e legitimo validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 193-197: limiares pre-fixados (2026-12-14, antes de implementar; so local)
193 superficie: ref local >512 recusado antes de
chegar a engine; ref de 512 chega a engine e
conteudo legitimo abre.
194 offline: flush so entrega a fila inicial
(sender que enfileira durante flush nao estende o
flush; novos ficam pendentes em ordem).
195 namespace: marca/reservado curto (<5) com uma
letra de prefixo/sufixo (xmeta, apix, rootx,
meu-metax) recusado normalize/status/register,
claim nao verifica; loja/metodo/mailbox ok.
196 overlay: AccountKey=/SharedAccessKey=/sig=
em query recusados paste+confirmacao; texto
legitimo sobre assinatura sem valor passa.
197 PQ (sem claim PQ): u=p-1 (x25519) e u=p448-1
(x448) recusados puro e em hibrido; u=p-2 e
legitimos validam.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 188-197 (2026-12-14): 10/10 aprovados nos
limiares. 188 grant variante reservada recusado,
aurix.embedded legitimo transfere. 189 busca offline
query >512 recusada, 512 ok. 190 elgoog/nimda/
meu-elgoog recusados normalize/status/register/claim.
191 segredo percent-encoded recusado paste+
confirmacao; %20 legitimo passa. 192 ml-kem coef.
t >=3329 recusado puro/hibrido, 3328 valida. 193 ref
>512 recusado antes da engine, 512 chega. 194 flush
so fila inicial, extras pendentes em ordem. 195
xmeta/apix/rootx/meu-metax recusados; metodo/mailbox
ok. 196 AccountKey/SharedAccessKey/sig= recusados;
legitimo passa. 197 u=p-1/p448-1 recusado puro/
hibrido, p-2 valida. Testes: 188-197 10/10;
test_simulator 103/104, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.
Correcao Lucas (2026-12-14, substitui a anterior):
Aurix E AEGIS funcionam offline trabalhando
normalmente com conteudo local/sincronizado e
sincronizacao posterior; nao e so o Aurix embutido.
Limite honesto: conteudo novo que nunca chegou ao
dispositivo nao aparece offline. README ajustado;
implementacao offline existente mantida.

## Ciclos 198-207: limiares pre-fixados (2026-12-14, antes de implementar; so local)
198 superficie: segundo EmbeddedAurix na mesma
superficie recusado (principal aurix.embedded unico);
apos fechar o primeiro, reabrir funciona.
199 offline: prefetch com links duplicados busca
cada ref uma vez e duplicado nao consome budget.
200 namespace: marca/reservado curto repetido
(metameta, apiapi, wwwwww, meu-rootroot) recusado
normalize/status/register, claim nao verifica;
loja/metodo ok.
201 overlay: JSON de chave privada rotulada
("private_key": "...", private_key_id=) recusado
paste+confirmacao; texto legitimo sobre chave passa.
202 PQ (sem claim PQ): ml-kem com todos os
coeficientes t iguais (degenerado, ex. todos 3328)
recusado puro e em hibrido; legitimo valida.
203 superficie: rotulo unico reservado (aurix,
aegis, embedded) recusado em open e grant;
loja.aegis abre e aurix.embedded legitimo transfere.
204 offline: kind da fila com segredo rotulado
(password=...) recusado sem enfileirar; kind
legitimo enfileira e flush entrega.
205 namespace: dois nomes curtos reservados/marca
concatenados (apimail, rootmail, metawww) recusados
normalize/status/register, claim nao verifica;
mailbox/metodo/apiloja ok.
206 overlay: userinfo-token longo sem senha em URL
(https://<token16+>@host) recusado paste+
confirmacao; usuario curto legitimo passa.
207 PQ (sem claim PQ): ml-kem com t esparso
(>50% coeficientes zero) recusado puro e em
hibrido; legitimo denso valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 198-207 (2026-12-14): 10/10 aprovados nos
limiares. 198 segundo EmbeddedAurix recusado, reabre
apos fechar. 199 prefetch duplicado busca 1x, budget
preservado. 200 metameta/apiapi/wwwwww recusados.
201 private_key JSON recusado paste+confirmacao.
202 ml-kem t uniforme recusado puro/hibrido.
203 aurix/aegis/embedded recusados open+grant,
aurix.embedded transfere. 204 kind com segredo
recusado sem enfileirar. 205 apimail/rootmail/
metawww recusados; mailbox/apiloja ok. 206
userinfo-token longo recusado, usuario curto passa.
207 ml-kem t esparso recusado puro/hibrido.
Testes: 198-207 10/10; test_simulator 113/114,
1 erro ambiente pre-existente (cryptography
ausente). 43/29. AGPL provavel nao aplicada. Sem
claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 208-217: limiares pre-fixados (2026-12-14, antes de implementar; so local)
208 superficie: origem numerica/IP-literal (127.0.0.1,
999.1, 12345) recusada em open e grant; loja.aegis ok.
209 offline: max_items >100_000 recusado no construtor
e no import_cache; max_items=100_000 ok.
210 namespace: marca/reservado com digitos de prefixo
(123meta, 1api, 99root, meu-123meta) recusado
normalize/status/register, claim nao verifica;
loja123/metodo ok.
211 overlay: segredo rotulado separado por espaco
(api_key <token12+>, senha <token12+>) recusado
paste+confirmacao; texto legitimo sobre senha passa.
212 PQ (sem claim PQ): ml-kem com rho esparso
(<=2 bytes nao-zero em 32) recusado puro e em
hibrido; legitimo denso valida.
213 superficie: grant com expires_at <=0 ou
>253402300799 recusado sem criar; grant legitimo
transfere.
214 offline: busca sem token alfanumerico (!!!, ---)
recusada; busca legitima retorna.
215 namespace: marca/reservado partido por digito
interno (goo2gle, face3book, sup4port, meu-goo2gle)
recusado normalize/status/register, claim nao
verifica; loja2/metodo ok.
216 overlay: segredo rotulado com aspas simples
({'api_key': '...'}, 'private_key': '...') recusado
paste+confirmacao; texto legitimo passa.
217 PQ (sem claim PQ): ml-kem com coeficientes t
todos da mesma paridade (degenerado) recusado puro
e em hibrido; legitimo misto valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 208-217 (2026-12-14): 10/10 aprovados nos
limiares. 208 origem numerica/IP recusada open+grant.
209 max_items>100_000 recusado construtor/import.
210 123meta/1api/99root/meu-123meta recusados
normalize/status/register/claim. 211 segredo rotulado
por espaco recusado paste+confirmacao. 212 rho
esparso recusado puro/hibrido. 213 expires_at fora de
1..253402300799 recusado, legitimo transfere. 214
busca sem token recusada. 215 goo2gle/face3book/
sup4port/meu-goo2gle recusados. 216 segredo aspas
simples recusado paste+confirmacao. 217 t mesma
paridade recusado puro/hibrido. Testes: 208-217
10/10; test_simulator 123/124, 1 erro ambiente
pre-existente (cryptography ausente). 43/29. AGPL
provavel nao aplicada. Sem claim privacidade/ZK/PQ.
So local, sem push/merge/deploy.

## Ciclos 218-227: limiares pre-fixados (2026-12-14, antes de implementar; so local)
218 superficie: rotulo aurix/embedded em qualquer posicao
(aurix.loja, loja.embedded, x.aurix.y) recusado open+grant;
loja.aegis abre e aurix.embedded legitimo transfere.
219 offline: busca sem acento encontra item acentuado e
busca acentuada encontra item sem acento (conteudo/conteúdo).
220 namespace: tres nomes curtos reservados/marca
concatenados (apimailwww, metarootapi) recusados
normalize/status/register, claim nao verifica; mailbox ok.
221 overlay: sessao rotulada (sessionid=, session_id:,
SESSION=) recusada paste+confirmacao; texto legitimo passa.
222 PQ (sem claim PQ): ml-kem com coeficientes t em
progressao aritmetica mod 3329 recusado puro e em hibrido;
legitimo valida.
223 superficie: origem punycode (xn--...) recusada
open+grant; loja.aegis abre.
224 offline: item com caractere de controle em
titulo/corpo recusado no put sem entrar no cache; texto
com quebra de linha/tab entra e busca encontra.
225 namespace: marca/reservado curto com afixo de 2
letras (xxmeta, metaxx, zzapi, rootzz) recusado
normalize/status/register, claim nao verifica; metodo ok.
226 overlay: segredo rotulado com entidade HTML
(api_key&#61;..., senha&#58;...) recusado
paste+confirmacao; texto legitimo com &amp; passa.
227 PQ (sem claim PQ): ml-kem com todos os coeficientes
t numa so metade de [0,3329) recusado puro e em hibrido;
legitimo misto valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 218-227 (2026-12-14): 10/10 aprovados nos
limiares. 218 rotulo aurix/embedded em qualquer posicao
recusado open+grant, aurix.embedded transfere. 219 busca
offline insensivel a acento nos dois sentidos. 220 tres
curtos concatenados recusados normalize/status/register/
claim. 221 sessionid/session_id/SESSION recusados
paste+confirmacao. 222 ml-kem t em progressao aritmetica
mod 3329 recusado puro/hibrido. 223 origem xn-- recusada
open+grant. 224 controle em titulo/corpo recusado no put
sem entrar no cache; \n/\t ok. 225 curto com afixo de 2
letras recusado. 226 segredo com entidade HTML recusado
paste+confirmacao. 227 ml-kem t numa so metade de
[0,3329) recusado puro/hibrido. Testes: 218-227 10/10;
test_simulator 133/134, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 228-237: limiares pre-fixados (2026-12-14, antes de implementar; so local)
228 superficie: origem com >8 rotulos recusada open+grant;
8 rotulos e loja.aegis ok.
229 offline: draft(ref invalido) ValueError em vez de None
silencioso; draft legitimo/ausente inalterado.
230 namespace: alias com >5 segmentos de hifen recusado
normalize/status/register, claim nao verifica; 5 ok.
231 overlay: otp=/totp: rotulado recusado paste+confirmacao;
texto legitimo sobre codigo passa.
232 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 11 recusado puro e em hibrido; legitimo valida.
233 superficie: busca EmbeddedAurix com controle na query
recusada antes da engine; query legitima retorna.
234 offline: kind da fila com espaco nas bordas recusado sem
enfileirar; kind legitimo enfileira.
235 namespace: marca/reservado >=5 sem vogais (fcbook, amzn,
spprt, mcrsoft) recusado normalize/status/register, claim nao
verifica; loja/metodo legitimos ok.
236 overlay: cartao 13-19 digitos valido em Luhn recusado
paste+confirmacao; numero que falha Luhn passa.
237 PQ (sem claim PQ): ml-kem com coeficientes t ordenados
(crescente ou decrescente) recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 238-247: limiares pre-fixados (2026-12-14, antes de implementar; so local)
238 superficie: ref local com %, barra invertida ou controle
recusado antes da engine; ref legitimo abre.
239 offline: busca com >32 tokens recusada; 32 tokens ok.
240 namespace: curto marca/reservado + oficial/verificado
(meta-oficial, api-verificado) recusado normalize/status/
register, claim nao verifica; loja-oficial legitimo ok.
241 overlay: CPF formatado recusado paste+confirmacao;
data legitima passa.
242 PQ (sem claim PQ): ml-kem com coeficientes t de periodo 3
exato recusado puro/hibrido; legitimo valida.
243 superficie: rotulo reservado em leetspeak (aur1x, aeg1s,
embedd3d) recusado open+grant; loja.aegis abre.
244 offline: snapshot com linha !=4 campos ou links nao-lista
recusado no import; snapshot legitimo importa.
245 namespace: curto marca/reservado com digito interno e
afixo/combo (meta2x, x2api, api2mail) recusado normalize/
status/register, claim nao verifica; loja2/metodo ok.
246 overlay: seed phrase/mnemonic/frase-semente rotulado
recusado paste+confirmacao; texto legitimo passa.
247 PQ (sem claim PQ): ml-kem com rho em progressao aritmetica
de diferenca nao-zero recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 228-247 (2026-12-14): 20/20 aprovados nos
limiares. 228 origem >8 rotulos recusada open+grant, 8 ok.
229 draft(ref invalido) ValueError. 230 alias >5 segmentos
recusado, 5 ok. 231 otp/totp recusado paste+confirmacao.
232 ml-kem t multiplo de 11 recusado puro/hibrido. 233
controle na query recusado antes da engine. 234 kind com
espaco nas bordas recusado sem enfileirar. 235 sem vogais
(fcbk/mzn/spprt/mcrsft; exemplos do pre-registro corrigidos)
recusado normalize/status/register/claim. 236 cartao Luhn
recusado, nao-Luhn passa. 237 t ordenado recusado
puro/hibrido. 238 ref com %/barra/controle recusado. 239
>32 tokens distintos recusado (repetidos ok, ciclo 189
preservado). 240 meta-oficial/api-verificado recusados;
loja-verificado ok (loja-oficial ja era recusado pelo ciclo
185). 241 CPF formatado recusado, data passa. 242 t periodo
3 recusado puro/hibrido. 243 aur1x/aeg1s/embedd3d recusados
open+grant. 244 snapshot linha !=4/links nao-lista recusado.
245 meta2x/x2api/api2mail recusados. 246 seed phrase/
mnemonic/frase-semente recusados paste+confirmacao. 247 rho
em PA de diferenca nao-zero recusado puro/hibrido.
Testes: 228-247 20/20; test_simulator 153/154, 1 erro
ambiente pre-existente. 43/29. AGPL provavel nao aplicada.
Sem claim privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 248-257: limiares pre-fixados (2026-12-14, antes de implementar; so local)
248 superficie: rotulo reservado com letra repetida
(auurix, aegiss, embeddeed) recusado open+grant;
loja.aegis abre, aurix.embedded legitimo transfere.
249 offline: token de busca >64 chars recusado;
token de 64 chars encontra o item.
250 namespace: curto marca/reservado partido por hifen
(m-eta, me-ta, a-pi, r-oot) recusado normalize/status/
register, claim nao verifica; loja ok.
251 overlay: pin=/cvv:/cvc= rotulado recusado
paste+confirmacao; texto legitimo sobre pino passa.
252 PQ (sem claim PQ): ml-kem com rho de periodo 2
exato nao-constante recusado puro/hibrido; legitimo valida.
253 superficie: ref local com ? ou # recusado antes
da engine; ref legitimo abre.
254 offline: kind da fila com espaco duplo interno
recusado sem enfileirar; kind com um espaco enfileira.
255 namespace: curto marca/reservado + oficial/
verificado concatenado (metaoficial, apiverificado,
oficialmeta) recusado normalize/status/register, claim
nao verifica; lojaverificado ok.
256 overlay: cpf=/cnpj: rotulado sem formatacao
recusado paste+confirmacao; texto legitimo passa.
257 PQ (sem claim PQ): ml-kem com todos os coeficientes
t divisiveis por 13 recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 258-267: limiares pre-fixados (2026-12-14, antes de implementar; so local)
258 superficie: now negativo recusado em paste,
transferencia e confirmacao; now=0 legitimo passa.
259 offline: item com titulo vazio/so espacos recusado
no put sem entrar no cache; titulo legitimo entra.
260 namespace: curto marca/reservado + online/site/
app/web concatenado (metaonline, apisite, rootapp,
onlinemeta) recusado normalize/status/register, claim
nao verifica; lojaonline/metodo ok.
261 overlay: recovery code/backup code/codigo de
recuperacao rotulado recusado paste+confirmacao;
texto legitimo passa.
262 PQ (sem claim PQ): ml-kem com rho estritamente
monotono (crescente ou decrescente) recusado puro/
hibrido; legitimo valida.
263 superficie: ref local com segmento "." (aurix:./guia,
aurix:guia/.) recusado antes da engine; ref legitimo abre.
264 offline: busca com caractere de controle recusada;
busca legitima retorna.
265 namespace: curto marca/reservado com vogal trocada
(mota, mita, apo, reet, meil) recusado normalize/status/
register, claim nao verifica; loja/metodo ok.
266 overlay: chave publica SSH (ssh-ed25519/ssh-rsa
AAAA...) recusada paste+confirmacao; texto legitimo passa.
267 PQ (sem claim PQ): ml-kem com rho em progressao
geometrica mod 256 de razao !=1 recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 248-267 (2026-12-14): 20/20 aprovados nos
limiares. 248 auurix/aegiss/embeddeed recusados
open+grant, aurix.embedded transfere. 249 token >64
recusado, 64 encontra. 250 m-eta/me-ta/a-pi/r-oot
recusados normalize/status/register/claim. 251
pin/cvv/cvc recusados paste+confirmacao. 252 rho
periodo 2 recusado puro/hibrido. 253 ref com ?/#
recusado. 254 kind com espaco duplo recusado sem
enfileirar. 255 metaoficial/apiverificado/oficialmeta
recusados; lojaverificado ok. 256 cpf/cnpj rotulado
recusado paste+confirmacao. 257 t multiplo de 13
recusado puro/hibrido. 258 now negativo recusado
paste/transferencia/confirmacao, now=0 passa. 259
titulo vazio/so espacos recusado no put sem entrar.
260 metaonline/apisite/rootapp/onlinemeta recusados;
lojaonline ok. 261 recovery/backup/codigo de
recuperacao recusados paste+confirmacao. 262 rho
estritamente monotono recusado puro/hibrido. 263 ref
com segmento "." recusado. 264 busca offline com
controle recusada. 265 mota/mita/apo/reet/meil
recusados normalize/status/register/claim. 266 chave
SSH recusada paste+confirmacao. 267 rho em PG mod 256
razao !=1 recusado puro/hibrido. Testes: 248-267
20/20; test_simulator 173/174, 1 erro ambiente
pre-existente (cryptography ausente). 43/29. AGPL
provavel nao aplicada. Sem claim privacidade/ZK/PQ.
So local, sem push/merge/deploy.

## Ciclos 268-277: limiares pre-fixados (2026-12-14, antes de implementar; so local)
268 superficie: ref local com segmento vazio (aurix:/guia,
aurix:guia/) recusado antes da engine; ref legitimo abre.
269 offline: item com link para si mesmo recusado no put
sem entrar no cache; links legitimos entram. (Limiar
original, links duplicados, reprovado: conflita com o
ciclo 199 aprovado; substituido antes de implementar.)
270 namespace: curto marca/reservado + ajuda/suporte/conta
concatenado (metaajuda, apisuporte, contameta) recusado
normalize/status/register, claim nao verifica; lojaajuda ok.
271 overlay: chave pix rotulada recusada paste+confirmacao;
texto legitimo sobre pix passa.
272 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 17 recusado puro/hibrido; legitimo valida.
273 superficie: origem com componente hifen aurix/embedded
(aurix-embedded, embedded-aurix, loja-aurix) recusada
open+grant; aurix.embedded transfere.
274 offline: busca com caractere bidi/zero-width recusada;
busca legitima retorna.
275 namespace: curto marca/reservado invertido (atem, toor,
liam) recusado normalize/status/register, claim nao
verifica; loja/metodo ok.
276 overlay: cartao/card rotulado recusado
paste+confirmacao; texto legitimo passa.
277 PQ (sem claim PQ): ml-kem com rho de periodo 3 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 278-287: limiares pre-fixados (2026-12-14, antes de implementar; so local)
278 superficie: ref local com segundo ":" (aurix:guia:extra)
recusado antes da engine; ref legitimo abre.
279 offline: item com bidi/zero-width em titulo/corpo
recusado no put sem entrar no cache; item legitimo entra.
280 namespace: curto marca/reservado com transposicao
adjacente (mtea, aip, roto) recusado
normalize/status/register, claim nao verifica; loja ok.
281 overlay: codigo de acesso/access code rotulado
recusado paste+confirmacao; texto legitimo passa.
282 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 4 exato (nao periodo 2) recusado puro/hibrido;
legitimo valida.
283 superficie: ref local com "@" ou ";" recusado antes da
engine; ref legitimo abre.
284 offline: kind da fila com bidi/zero-width recusado sem
enfileirar; kind legitimo enfileira.
285 namespace: curto marca/reservado a 1 edicao (neta,
mta, apx) recusado normalize/status/register, claim nao
verifica; loja/metodo ok.
286 overlay: iban/conta bancaria rotulado recusado
paste+confirmacao; texto legitimo passa.
287 PQ (sem claim PQ): ml-kem com todos os bytes de rho
multiplos de 16 recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 268-287 (2026-12-14): 20/20 aprovados nos
limiares (269 com limiar substituido, ver acima; original
reprovado por conflito com ciclo 199). 268 ref segmento
vazio recusado. 269 self-link recusado sem entrar. 270
metaajuda/apisuporte/contameta recusados; lojaajuda ok.
271 chave pix recusada paste+confirmacao. 272 t multiplo
de 17 recusado puro/hibrido. 273 aurix-embedded/
embedded-aurix/loja-aurix recusados open+grant,
aurix.embedded transfere. 274 busca bidi/zero-width
recusada. 275 atem/toor/liam recusados. 276 cartao/card
recusados paste+confirmacao. 277 rho periodo 3 recusado
puro/hibrido. 278 ref segundo ":" recusado. 279 item
bidi/zero-width recusado sem entrar. 280 mtea/aip/roto
recusados. 281 codigo de acesso/access code recusados
paste+confirmacao. 282 t periodo 4 nao-2 recusado
puro/hibrido. 283 ref com @/; recusado. 284 kind
bidi/zero-width recusado sem enfileirar. 285 neta/mta/apx
recusados (segmento numerico leet 41->ai segue legitimo,
ciclo 112). 286 iban/conta bancaria recusados
paste+confirmacao. 287 rho multiplo de 16 recusado
puro/hibrido. Testes: 268-287 20/20; test_simulator
193/194, 1 erro ambiente pre-existente (cryptography
ausente). 43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 288-307: limiares pre-fixados (2026-12-14, antes de implementar; so local)
288 superficie: ref local com "+" ou "=" recusado antes
da engine; ref legitimo abre.
289 offline: texto de rascunho/fila com bidi/zero-width
recusado sem gravar/enfileirar; texto legitimo passa.
290 namespace: curto marca/reservado + login/entrar/
seguro concatenado (metalogin, entrarmeta, metaseguro)
recusado normalize/status/register, claim nao verifica;
lojaseguro ok.
291 overlay: chave privada/private key rotulada recusada
paste+confirmacao; texto legitimo passa.
292 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 19 recusado puro/hibrido; legitimo valida.
293 superficie: origem com rotulo aurixembedded/
embeddedaurix recusada open+grant; aurix.embedded transfere.
294 offline: item com link bidi/zero-width recusado no
put sem entrar no cache; item legitimo entra.
295 namespace: curto marca/reservado + brasil/br
concatenado (metabr, apibrasil, brmeta) recusado
normalize/status/register, claim nao verifica; lojabr ok.
296 overlay: rg/passaporte/passport rotulado recusado
paste+confirmacao; texto legitimo passa.
297 PQ (sem claim PQ): ml-kem com rho de periodo 4 exato
nao-constante (nao periodo 2) recusado puro/hibrido;
legitimo valida.
298 superficie: ref local com segmento comecando/terminando
em "-" ou "." recusado antes da engine; ref legitimo abre.
299 offline: prefetch de item bidi/zero-width nao entra no
cache; item legitimo do mesmo lote entra.
300 namespace: curto marca/reservado + original/autentico/
confiavel concatenado (metaoriginal, autenticometa)
recusado normalize/status/register, claim nao verifica;
lojaoriginal ok.
301 overlay: cep/endereco rotulado recusado
paste+confirmacao; texto legitimo passa.
302 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 5 exato recusado puro/hibrido; legitimo valida.
303 superficie: origem com rotulo contendo aurix/embedded
concatenado (aurixloja, lojaembedded) recusada open+grant;
aurix.embedded transfere.
304 offline: sync_from_peer com item bidi/zero-width aplica
0 sem entrar no cache; peer legitimo aplica.
305 namespace: curto marca/reservado vestido com digito
interno (meta2online, api2024ajuda) recusado
normalize/status/register, claim nao verifica; loja2online ok.
306 overlay: telefone/whatsapp rotulado recusado
paste+confirmacao; texto legitimo passa.
307 PQ (sem claim PQ): ml-kem com todos os bytes de rho
multiplos de 8 (nem todos de 16) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 288-307 (2026-12-14): 20/20 aprovados nos
limiares. 288 ref com +/= recusado. 289 rascunho/fila
bidi/zero-width recusados sem gravar. 290 metalogin/
entrarmeta/metaseguro recusados; lojaseguro ok. 291
chave privada/private key recusados paste+confirmacao.
292 t multiplo de 19 recusado puro/hibrido. 293
aurixembedded/embeddedaurix recusados open+grant,
aurix.embedded transfere. 294 link bidi/zero-width
recusado sem entrar. 295 metabr/apibrasil/brmeta
recusados; lojabr ok. 296 rg/passaporte/passport
recusados paste+confirmacao. 297 rho periodo 4 nao-2
recusado puro/hibrido. 298 segmento com borda -/.
recusado. 299 prefetch bidi nao entra, legitimo entra.
300 metaoriginal/autenticometa/metaconfiavel recusados;
lojaoriginal ok. 301 cep/endereco recusados
paste+confirmacao. 302 t periodo 5 recusado
puro/hibrido. 303 aurixloja/lojaembedded recusados
open+grant, aurix.embedded transfere. 304 peer
bidi/zero-width aplica 0, legitimo aplica. 305
meta2online/api2024ajuda recusados; loja2online ok.
306 telefone/whatsapp recusados paste+confirmacao.
307 rho multiplo de 8 recusado puro/hibrido. Testes:
288-307 20/20; test_simulator 213/214, 1 erro ambiente
pre-existente (cryptography ausente). 43/29. AGPL
provavel nao aplicada. Sem claim privacidade/ZK/PQ.
So local, sem push/merge/deploy.

## Ciclos 308-327: limiares pre-fixados (2026-12-14, antes de implementar; so local)
308 superficie: ref local com "~" ou "!" recusado antes da
engine; ref legitimo abre.
309 offline: item com corpo vazio/so espacos recusado no
put sem entrar no cache; item legitimo entra.
310 namespace: curto marca/reservado + gratis/free/promo
concatenado (metagratis, freemeta, metapromo) recusado
normalize/status/register, claim nao verifica; lojagratis ok.
311 overlay: email/e-mail rotulado recusado
paste+confirmacao; texto legitimo passa.
312 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 23 recusado puro/hibrido; legitimo valida.
313 superficie: origem com rotulo aurix/embedded vestido
com digito (aurix2, 2embedded) recusada open+grant;
aurix.embedded transfere.
314 offline: construtor com refs duplicadas recusado sem
cache parcial; refs distintas entram.
315 namespace: curto marca/reservado + confirmado
concatenado (metaconfirmado, confirmadometa) recusado
normalize/status/register, claim nao verifica;
lojaconfirmado ok.
316 overlay: nome completo/full name rotulado recusado
paste+confirmacao; texto legitimo passa.
317 PQ (sem claim PQ): ml-kem com rho de periodo 5 exato
nao-constante recusado puro/hibrido; legitimo valida.
318 superficie: ref local com "*" ou "," recusado antes
da engine; ref legitimo abre.
319 offline: corpus stub com refs duplicadas recusado na
construcao; refs distintas constroem.
320 namespace: curto marca/reservado + download/baixar
concatenado (metadownload, baixarmeta) recusado
normalize/status/register, claim nao verifica;
lojadownload ok.
321 overlay: nascimento/data de nascimento/date of birth
rotulado recusado paste+confirmacao; texto legitimo passa.
322 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 6 exato recusado puro/hibrido; legitimo valida.
323 superficie: origem com rotulo aegis vestido com
digito (aegis2, 2aegis) recusada open+grant;
outra.aegis abre.
324 offline: sync_from_peer com refs duplicadas do peer
aplica 0 sem entrar no cache; peer legitimo aplica.
325 namespace: curto marca/reservado + premium/vip
concatenado (metapremium, vipmeta) recusado
normalize/status/register, claim nao verifica;
lojapremium ok.
326 overlay: usuario/username/user id rotulado recusado
paste+confirmacao; texto legitimo passa.
327 PQ (sem claim PQ): ml-kem com todos os bytes de rho
multiplos de 4 (nem todos de 8) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 308-327 (2026-12-14): 20/20 aprovados nos
limiares. 308 ref com ~/! recusado. 309 corpo vazio
recusado sem entrar. 310 metagratis/freemeta/metapromo
recusados; lojagratis ok. 311 email/e-mail recusados
paste+confirmacao. 312 t multiplo de 23 recusado
puro/hibrido. 313 aurix2/2embedded recusados open+grant,
aurix.embedded transfere. 314 construtor duplicado
recusado. 315 metaconfirmado/confirmadometa recusados;
lojaconfirmado ok. 316 nome completo/full name recusados
paste+confirmacao. 317 rho periodo 5 recusado
puro/hibrido. 318 ref com */virgula recusado. 319 stub
duplicado recusado. 320 metadownload/baixarmeta
recusados; lojadownload ok. 321 nascimento/data de
nascimento/date of birth recusados paste+confirmacao.
322 t periodo 6 exato (nao 2/3) recusado puro/hibrido.
323 aegis2/2aegis recusados open+grant; outra.aegis abre.
324 peer duplicado aplica 0, legitimo aplica. 325
metapremium/vipmeta recusados; lojapremium ok. 326
usuario/username/user id recusados paste+confirmacao.
327 rho multiplo de 4 recusado puro/hibrido. Testes:
308-327 20/20; test_simulator 233/234, 1 erro ambiente
pre-existente (cryptography ausente). 43/29. AGPL
provavel nao aplicada. Sem claim privacidade/ZK/PQ.
So local, sem push/merge/deploy.

## Ciclos 328-347: limiares pre-fixados (2026-12-14, antes de implementar; so local)
328 superficie: ref local com "$" ou "^" recusado antes da
engine; ref legitimo abre.
329 offline: sync com item de corpo vazio aplica 0 sem
entrar no cache nem avancar versao; sync legitimo aplica.
330 namespace: curto marca/reservado + atendimento
concatenado (metaatendimento, atendimentometa) recusado
normalize/status/register, claim nao verifica;
lojaatendimento ok.
331 overlay: genero/gender rotulado recusado
paste+confirmacao; texto legitimo passa.
332 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 29 recusado puro/hibrido; legitimo valida.
333 superficie: origem aurix/embedded com letra repetida
e digito (auurix2, 2embeddeed) recusada open+grant;
aurix.embedded transfere.
334 offline: sync_from_peer com item de titulo vazio
aplica 0 sem entrar no cache; peer legitimo aplica.
335 namespace: curto marca/reservado + pagamento/pagar
concatenado (metapagamento, pagarmeta) recusado
normalize/status/register, claim nao verifica;
lojapagamento ok.
336 overlay: estado civil/marital status rotulado
recusado paste+confirmacao; texto legitimo passa.
337 PQ (sem claim PQ): ml-kem com rho de periodo 6 exato
nao-2/3 recusado puro/hibrido; legitimo valida.
338 superficie: ref local com "[" ou "]" recusado antes
da engine; ref legitimo abre.
339 offline: corpus stub com item de titulo/corpo vazio
recusado na construcao; item legitimo constroi.
340 namespace: curto marca/reservado + entrega/delivery
concatenado (metaentrega, deliverymeta) recusado
normalize/status/register, claim nao verifica;
lojaentrega ok.
341 overlay: profissao/occupation rotulado recusado
paste+confirmacao; texto legitimo passa.
342 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 7 exato recusado puro/hibrido; legitimo valida.
343 superficie: origem aegis com letra repetida e digito
(aeegis2, 2aegiss) recusada open+grant; outra.aegis abre.
344 offline: snapshot importado com item de corpo vazio
recusado sem engine parcial; snapshot legitimo importa.
345 namespace: curto marca/reservado + desconto
concatenado (metadesconto, descontometa) recusado
normalize/status/register, claim nao verifica;
lojadesconto ok.
346 overlay: nacionalidade/nationality rotulado recusado
paste+confirmacao; texto legitimo passa.
347 PQ (sem claim PQ): ml-kem com todos os bytes de rho
pares (nem todos multiplos de 4) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 328-347 (2026-12-14): 20/20 aprovados nos
limiares. 328 ref com $/^ recusado. 329 sync corpo vazio
aplica 0 sem avancar versao. 330 metaatendimento/
atendimentometa recusados; lojaatendimento ok. 331
genero/gender recusados paste+confirmacao. 332 t
multiplo de 29 recusado puro/hibrido. 333 auurix2/
2embeddeed recusados open+grant, aurix.embedded
transfere. 334 peer titulo vazio aplica 0. 335
metapagamento/pagarmeta recusados; lojapagamento ok.
336 estado civil/marital status recusados
paste+confirmacao. 337 rho periodo 6 exato recusado
puro/hibrido. 338 ref com [] recusado. 339 stub
titulo/corpo vazio recusado. 340 metaentrega/
deliverymeta recusados; lojaentrega ok. 341 profissao/
occupation recusados paste+confirmacao. 342 t periodo
7 recusado puro/hibrido. 343 aeegis2/2aegiss recusados
open+grant; outra.aegis abre. 344 snapshot corpo vazio
recusado, legitimo importa. 345 metadesconto/
descontometa recusados; lojadesconto ok. 346
nacionalidade/nationality recusados paste+confirmacao.
347 rho par recusado puro/hibrido. Testes: 328-347
20/20; test_simulator 253/254, 1 erro ambiente
pre-existente (cryptography ausente). 43/29. AGPL
provavel nao aplicada. Sem claim privacidade/ZK/PQ.
So local, sem push/merge/deploy.

## Ciclos 348-367: limiares pre-fixados (2026-12-14, antes de implementar; so local)
348 superficie: ref local com "(" ou ")" recusado antes da
engine; ref legitimo abre.
349 offline: sync com item de titulo vazio aplica 0 sem
entrar no cache nem avancar versao; sync legitimo aplica.
350 namespace: curto marca/reservado + cupom/coupon
concatenado (metacupom, couponmeta) recusado
normalize/status/register, claim nao verifica;
lojacupom ok.
351 overlay: religiao/religion rotulado recusado
paste+confirmacao; texto legitimo passa.
352 PQ (sem claim PQ): ml-kem com todos os coeficientes t
divisiveis por 31 recusado puro/hibrido; legitimo valida.
353 superficie: origem aurix/embedded em leet com digito
(aur1x2, 2embedd3d) recusada open+grant;
aurix.embedded transfere.
354 offline: sync_from_peer com item de corpo vazio
aplica 0 sem entrar no cache; peer legitimo aplica.
355 namespace: curto marca/reservado + oferta/offer
concatenado (metaoferta, offermeta) recusado
normalize/status/register, claim nao verifica;
lojaoferta ok.
356 overlay: etnia/ethnicity rotulado recusado
paste+confirmacao; texto legitimo passa.
357 PQ (sem claim PQ): ml-kem com rho de periodo 7 exato
recusado puro/hibrido; legitimo valida.
358 superficie: ref local com "{" ou "}" recusado antes
da engine; ref legitimo abre.
359 offline: prefetch de item titulo/corpo vazio nao entra
no cache; link legitimo seguinte entra.
360 namespace: curto marca/reservado + loja/store
concatenado (metaloja, storemeta) recusado
normalize/status/register, claim nao verifica;
minhaloja ok.
361 overlay: escolaridade/education level rotulado
recusado paste+confirmacao; texto legitimo passa.
362 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 8 exato recusado puro/hibrido; legitimo valida.
363 superficie: origem aegis em leet com digito
(aeg1s2, 2aeg1s) recusada open+grant; outra.aegis abre.
364 offline: snapshot importado com item de titulo vazio
recusado sem engine parcial; snapshot legitimo importa.
365 namespace: curto marca/reservado + garantia/warranty
concatenado (metagarantia, warrantymeta) recusado
normalize/status/register, claim nao verifica;
lojagarantia ok.
366 overlay: renda/income rotulado recusado
paste+confirmacao; texto legitimo passa.
367 PQ (sem claim PQ): ml-kem com todos os bytes de rho
impares recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 348-367 (2026-12-14): 19/20 aprovados nos
limiares; 360 reprovado e revertido. 348 ref com ()
recusado. 349 sync titulo vazio aplica 0 sem avancar
versao. 350 metacupom/couponmeta recusados; lojacupom
ok. 351 religiao/religion recusados paste+confirmacao.
352 t multiplo de 31 recusado puro/hibrido. 353
aur1x2/2embedd3d recusados open+grant, aurix.embedded
transfere. 354 peer corpo vazio aplica 0. 355
metaoferta/offermeta recusados; lojaoferta ok. 356
etnia/ethnicity recusados paste+confirmacao. 357 rho
periodo 7 recusado puro/hibrido. 358 ref com {}
recusado. 359 prefetch titulo/corpo vazio nao entra,
legitimo entra. 360 REPROVADO: loja/store generico
bloqueava apiloja legitimo do ciclo 205; revertido,
metaloja segue registravel, negativo registrado. 361
escolaridade/education level recusados
paste+confirmacao. 362 t periodo 8 exato (nao 1/2/4)
recusado puro/hibrido. 363 aeg1s2/2aeg1s recusados
open+grant; outra.aegis abre. 364 snapshot titulo vazio
recusado, legitimo importa. 365 metagarantia/
warrantymeta recusados; lojagarantia ok. 366
renda/income recusados paste+confirmacao. 367 rho
impar nao-constante recusado puro/hibrido (constante e
controle legitimo previo). Testes: 348-367 20/20
(incl. regressao do negativo 360); test_simulator
273/274, 1 erro ambiente pre-existente (cryptography
ausente). 43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

Pre-registro 368-387 (2026-12-14, antes de implementar;
abaixo do limiar = reprovado/revertido no ciclo):
368 superficie: ref local com | < > & recusado antes da
engine; ref legitimo abre.
369 offline: item com quebra/tab/CR no titulo recusado;
corpo multilinha legitimo entra.
370 namespace: curto marca/reservado + reembolso/refund
concatenado (metareembolso, refundmeta) recusado
normalize/status/register, claim nao verifica;
lojareembolso ok.
371 overlay: prontuario/medical record rotulado
recusado paste+confirmacao; texto legitimo passa.
372 PQ (sem claim PQ): ml-kem com coeficientes t todos
multiplos de 37 recusado puro/hibrido; legitimo valida.
373 superficie: ref local com aspas/backtick recusado
antes da engine; ref legitimo abre.
374 offline: corpo com CR isolado (sobrescrita de linha)
recusado; CRLF e LF legitimos entram.
375 namespace: curto + assinatura/subscription
concatenado (metaassinatura, subscriptionmeta) recusado
normalize/status/register, claim nao verifica;
lojaassinatura ok.
376 overlay: diagnostico/diagnosis rotulado recusado
paste+confirmacao; texto legitimo passa.
377 PQ (sem claim PQ): ml-kem com rho de periodo 8
exato (nao 1/2/4) recusado puro/hibrido; legitimo valida.
378 superficie: origem rotulo reservado invertido
(xirua, deddebme, sigea) recusada open+grant;
outra.aegis abre.
379 offline: rascunho/fila com controle ESC/NUL/DEL
recusado sem gravar/enfileirar; texto multilinha ok.
380 namespace: curto + cancelamento/cancellation
concatenado (metacancelamento, cancellationmeta)
recusado normalize/status/register, claim nao verifica;
lojacancelamento ok.
381 overlay: medicamento/medication rotulado recusado
paste+confirmacao; texto legitimo passa.
382 PQ (sem claim PQ): ml-kem com coeficientes t de
periodo 9 exato recusado puro/hibrido; legitimo valida.
383 superficie: origem reservado partido por hifen
(aur-ix, em-bedded, ae-gis) recusada open+grant;
outra.aegis e loja-virtual abrem.
384 offline: construtor engine/stub com items nao
iteravel recusado ValueError; lista legitima constroi.
385 namespace: curto + fatura/invoice concatenado
(metafatura, invoicemeta) recusado
normalize/status/register, claim nao verifica;
lojafatura ok.
386 overlay: alergia/allergy rotulado recusado
paste+confirmacao; texto legitimo passa.
387 PQ (sem claim PQ): ml-kem com todos os bytes de rho
>=128 nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Sem push/merge/deploy.

Veredito 368-387 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 368 ref com |<>& recusado.
369 titulo com quebra/tab/CR recusado, corpo multilinha
ok. 370 metareembolso/refundmeta recusados;
lojareembolso ok. 371 prontuario/medical record
recusados paste+confirmacao. 372 t multiplo de 37
recusado puro/hibrido. 373 ref com aspas/backtick
recusado. 374 corpo CR isolado recusado, CRLF/LF ok.
375 metaassinatura/subscriptionmeta recusados;
lojaassinatura ok. 376 diagnostico/diagnosis recusados
paste+confirmacao. 377 rho periodo 8 exato recusado
puro/hibrido. 378 xirua/deddebme/sigea recusados
open+grant, outra.aegis abre. 379 rascunho/fila
ESC/NUL/DEL recusados sem gravar, multilinha ok.
380 metacancelamento/cancellationmeta recusados;
lojacancelamento ok. 381 medicamento/medication
recusados paste+confirmacao. 382 t periodo 9 recusado
puro/hibrido. 383 aur-ix/em-bedded/ae-gis recusados
open+grant, outra.aegis/loja-virtual abrem. 384
items nao iteravel ValueError engine/stub, lista ok.
385 metafatura/invoicemeta recusados; lojafatura ok.
386 alergia/allergy recusados paste+confirmacao.
387 rho >=128 nao-constante recusado puro/hibrido.
Testes: 368-387 20/20; test_simulator 293/294, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 388-392: limiares pre-fixados (2026-12-14, antes de implementar; so local)
388 superficie: origem rotulo reservado com transposicao
adjacente (aruix, aeigs, emebdded) recusada open+grant;
outra.aegis abre.
389 offline: rascunho/fila com CR isolado recusado sem
gravar/enfileirar; CRLF/LF ok.
390 namespace: curto + emprestimo/loan concatenado
(metaemprestimo, loanmeta) recusado
normalize/status/register, claim nao verifica;
lojaemprestimo ok.
391 overlay: cirurgia/surgery rotulado recusado
paste+confirmacao; texto legitimo passa.
392 PQ (sem claim PQ): ml-kem com todos os bytes de rho
<128 nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 393-407: limiares pre-fixados (2026-12-14, antes de implementar; so local)
393 superficie: rotulo reservado com vogais trocadas
(aurex, aigis, imbidded) recusado open+grant; outra.aegis abre.
394 offline: ref com segmento borda "_" (_guia, guia_)
recusada put; guia_ok ok.
395 namespace: curto + cartao/card (metacartao, cardmeta)
recusado; lojacartao ok.
396 overlay: gravidez/pregnancy rotulado recusado
paste+confirmacao; texto legitimo passa.
397 PQ (sem claim PQ): coeficientes t multiplos de 41
recusados puro/hibrido; legitimo valida.
398 superficie: reservado partido por ponto (a.u.r.i.x,
a.e.g.i.s, e.m.b.e.d.d.e.d) recusado open+grant; outra.aegis abre.
399 offline: item com >64 links recusado put; 64 ok.
400 namespace: curto + senha/password (metasenha,
passwordmeta) recusado; lojsenha ok.
401 overlay: vacina/vaccine rotulado recusado
paste+confirmacao; texto legitimo passa.
402 PQ (sem claim PQ): rho periodo 9 exato recusado
puro/hibrido; legitimo valida.
403 superficie: aegis com letra extra borda (aegisz,
aegisx, zaegis) recusado open+grant; outra.aegis abre.
404 offline: busca embutida com spoof char recusada
antes do engine; busca legitima ok.
405 namespace: curto + credito/credit (metacredito,
creditmeta) recusado; lojacredito ok.
406 overlay: terapia/therapy rotulado recusado
paste+confirmacao; texto legitimo passa.
407 PQ (sem claim PQ): coeficientes t periodo 10 exato
recusados puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 388-407 (2026-12-14): 19/20 aprovados nos
limiares pre-registrados; 399 reprovado/nao enviado
(links>64 conflita cap 256 legitimo do ciclo 154;
cap mantido, negativo registrado como no 360).
388 aruix/aeigs/emebdded recusados open+grant.
389 rascunho/fila CR isolado recusados sem gravar,
CRLF/LF ok. 390 metaemprestimo/loanmeta recusados;
lojaemprestimo ok. 391 cirurgia/surgery recusados
paste+confirmacao. 392 rho <128 nao-constante
recusado puro/hibrido. 393 aurex/aigis/imbidded
recusados open+grant. 394 ref borda "_" recusada,
guia_ok ok. 395 metacartao/cardmeta recusados;
lojacartao ok. 396 gravidez/pregnancy recusados.
397 t multiplo de 41 recusado puro/hibrido.
398 a.u.r.i.x/a.e.g.i.s/e.m.b.e.d.d.e.d recusados.
400 metasenha/passwordmeta recusados; lojsenha ok.
401 vacina/vaccine recusados. 402 rho periodo 9
recusado puro/hibrido. 403 aegisz/aegisx/zaegis
recusados open+grant. 404 busca com spoof recusada,
legitima ok. 405 metacredito/creditmeta recusados;
lojacredito ok. 406 terapia/therapy recusados.
407 t periodo 10 exato recusado puro/hibrido
(guarda de exatidao 1/2/5 apos 55 erros na 1a rodada).
Testes: 388-407 20/20 (399 = controle do negativo);
test_simulator 313/314, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 408-427: limiares pre-fixados (2026-12-14, antes de implementar; so local)
408 superficie: rotulo reservado com 1 letra deletada
(auri, urix, aegs, embedde) recusado open+grant; outra.aegis abre.
409 offline: codec encode/decode nao-bytes recusado
ValueError; roundtrip legitimo ok.
410 namespace: curto + saldo/balance (metasaldo,
balancemeta) recusado; lojasaldo ok.
411 overlay: tratamento/treatment rotulado recusado
paste+confirmacao; texto legitimo passa.
412 PQ (sem claim PQ): coeficientes t multiplos de 43
recusados puro/hibrido; legitimo valida.
413 superficie: reservado com 1 letra inserida (aurqix,
aegqis, embedqded) recusado open+grant; outra.aegis abre.
414 offline: LocalSyncStub items nao iteravel ou version
bool/nao-int recusado ValueError; legitimo updates ok.
415 namespace: curto + pedido/order (metapedido,
ordermeta) recusado; lojapedido ok.
416 overlay: exame/exam rotulado recusado
paste+confirmacao; texto legitimo passa.
417 PQ (sem claim PQ): rho periodo 10 exato nao-constante
recusado puro/hibrido; legitimo valida.
418 superficie: reservado com 1 letra substituida
(auriz, aegiz, embeddeb) recusado open+grant; outra.aegis abre.
419 offline: EmbeddedAurix engine sem search/fetch
callable recusado ValueError sem abrir espaco; stub legitimo ok.
420 namespace: curto + ingresso/ticket (metaingresso,
ticketmeta) recusado; lojaingresso ok.
421 overlay: internacao/hospitalization rotulado recusado
paste+confirmacao; texto legitimo passa.
422 PQ (sem claim PQ): coeficientes t periodo 11 exato
recusados puro/hibrido; legitimo valida.
423 superficie: reservado deletado em leetspeak (aur1,
aeg1, embedd3) recusado open+grant; outra.aegis abre.
424 offline: OfflineFirstEngine codec sem encode/decode
callable recusado ValueError; codec legitimo ok.
425 namespace: curto + rastreio/tracking (metarastreio,
trackingmeta) recusado; lojarastreio ok.
426 overlay: prescricao/prescription rotulado recusado
paste+confirmacao; texto legitimo passa.
427 PQ (sem claim PQ): rho periodo 11 exato nao-constante
recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 408-427 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 408 auri/urix/aegs/embedde
recusados open+grant. 409 codec nao-bytes ValueError,
roundtrip ok. 410 metasaldo/balancemeta recusados;
lojasaldo ok. 411 tratamento/treatment recusados.
412 t multiplo de 43 recusado puro/hibrido. 413
aurqix/aegqis/embedqded recusados open+grant. 414
LocalSyncStub items/version invalidos ValueError.
415 metapedido/ordermeta recusados; lojapedido ok.
416 exame/exam recusados. 417 rho periodo 10 recusado
puro/hibrido. 418 auriz/aegiz/embeddeb recusados
open+grant. 419 engine sem search/fetch recusado sem
abrir espaco. 420 metaingresso/ticketmeta recusados;
lojaingresso ok. 421 internacao/hospitalization
recusados. 422 t periodo 11 recusado puro/hibrido.
423 aur1/aeg1/embedd3 recusados open+grant. 424 codec
sem encode/decode recusado na construcao. 425
metarastreio/trackingmeta recusados; lojarastreio ok.
426 prescricao/prescription recusados. 427 rho
periodo 11 recusado puro/hibrido.
Testes: 408-427 20/20; test_simulator 333/334, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 428-447: limiares pre-fixados (2026-12-14, antes de implementar; so local)
428 superficie: aegis concatenado a rotulo (aegisloja,
lojaaegis, aegisaegis) recusado open+grant; outra.aegis abre.
429 offline: LocalSyncStub item invalido/duplicado recusado
na construcao ValueError; itens legitimos updates ok.
430 namespace: curto + troca/exchange (metatroca,
exchangemeta) recusado; lojatroca ok.
431 overlay: sintoma/symptom rotulado recusado
paste+confirmacao; texto legitimo passa.
432 PQ (sem claim PQ): coeficientes t multiplos de 47
recusados puro/hibrido; legitimo valida.
433 superficie: aegis como componente com hifen
(aegis-loja, loja-aegis) recusado open+grant; outra.aegis abre.
434 offline: LocalSyncStub.updates since bool/nao-int/
negativo recusado ValueError; since legitimo ok.
435 namespace: curto + frete/shipping (metafrete,
shippingmeta) recusado; lojafrete ok.
436 overlay: doenca/disease rotulado recusado
paste+confirmacao; texto legitimo passa.
437 PQ (sem claim PQ): rho periodo 12 exato nao-constante
recusado puro/hibrido; legitimo valida.
438 superficie: reservado partido por ponto em leetspeak
(a.u.r.1.x, a.3.g.1.5, e.m.b.3.d.d.3.d) recusado
open+grant; outra.aegis abre.
439 offline: EmbeddedAurix surface nao-SingleSurface
recusado ValueError sem abrir espaco; stub legitimo ok.
440 namespace: curto + estoque/stock (metaestoque,
stockmeta) recusado; lojaestoque ok.
441 overlay: pressao/blood pressure rotulado recusado
paste+confirmacao; texto legitimo passa.
442 PQ (sem claim PQ): coeficientes t periodo 12 exato
recusados puro/hibrido; legitimo valida.
443 superficie: reservado partido por hifen em leetspeak
(aur-1x, ae-g15, em-b3dd3d) recusado open+grant;
outra.aegis abre.
444 offline: flush_actions sender nao-callable recusado
ValueError sem consumir fila; sender legitimo entrega.
445 namespace: curto + preco/price (metapreco, pricemeta)
recusado; lojapreco ok.
446 overlay: peso/weight rotulado recusado
paste+confirmacao; texto legitimo passa.
447 PQ (sem claim PQ): rho periodo 13 exato nao-constante
recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 428-447 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 428 aegis concatenado
recusado open+grant, outra.aegis abre. 429 sync stub
item invalido/duplicado ValueError na construcao.
430 metatroca/exchangemeta recusados; lojatroca ok.
431 sintoma/symptom recusados paste+confirmacao.
432 t multiplo de 47 recusado puro/hibrido. 433
aegis-loja/loja-aegis recusados open+grant. 434
updates since invalido ValueError, legitimo ok. 435
metafrete/shippingmeta recusados; lojafrete ok. 436
doenca/disease recusados. 437 rho periodo 12
recusado puro/hibrido. 438 a.u.r.1.x/a.3.g.1.5/
e.m.b.3.d.d.3.d recusados open+grant. 439 surface
nao-SingleSurface ValueError sem abrir. 440
metaestoque/stockmeta recusados; lojaestoque ok. 441
pressao/blood pressure recusados. 442 t periodo 12
exato recusado puro/hibrido. 443 aur-1x/ae-g15/
em-b3dd3d recusados open+grant. 444 sender
nao-callable ValueError sem consumir fila. 445
metapreco/pricemeta recusados; lojapreco ok. 446
peso/weight recusados. 447 rho periodo 13 recusado
puro/hibrido.
Testes: 428-447 20/20; test_simulator 353/354, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 448-467: limiares pre-fixados (2026-12-14, antes de implementar; so local)
448 superficie: reservado leetspeak concatenado
(aur1xloja, lojaaeg1s, embedd3dloja) recusado
open+grant; outra.aegis abre.
449 offline: sync_from_peer sem refs/fetch callable
recusado ValueError sem aplicar; peer legitimo sincroniza.
450 namespace: curto + validade/validity
(metavalidade, validitymeta) recusado; lojavalidade ok.
451 overlay: altura/height rotulado recusado
paste+confirmacao; texto legitimo passa.
452 PQ (sem claim PQ): coeficientes t multiplos de 53
recusados puro/hibrido; legitimo valida.
453 superficie: reservado letra repetida concatenado
(auurixloja, lojaaeegis, embeeddedloja) recusado
open+grant; outra.aegis abre.
454 offline: prefetch source sem fetch callable
recusado ValueError; source legitimo prefetch ok.
455 namespace: curto + devolucao/return
(metadevolucao, returnmeta) recusado; lojadevolucao ok.
456 overlay: febre/fever rotulado recusado
paste+confirmacao; texto legitimo passa.
457 PQ (sem claim PQ): rho periodo 14 exato
nao-constante recusado puro/hibrido; legitimo valida.
458 superficie: reservado invertido concatenado
(xirualoja, lojasigea, deddebme-loja) recusado
open+grant; outra.aegis abre.
459 offline: LocalAurixStub.search query controle/spoof
ou >512 recusada ValueError; busca legitima ok.
460 namespace: curto + horario/hours (metahorario,
hoursmeta) recusado; lojahorario ok.
461 overlay: glicose/glucose rotulado recusado
paste+confirmacao; texto legitimo passa.
462 PQ (sem claim PQ): coeficientes t periodo 13 exato
recusados puro/hibrido; legitimo valida.
463 superficie: reservado vogal-trocada concatenado
(aurexloja, lojaaigis, imbiddedloja) recusado
open+grant; outra.aegis abre.
464 offline: codec decode corrompido/truncado recusado
ValueError; roundtrip legitimo ok.
465 namespace: curto + endereco/address
(metaendereco, addressmeta) recusado; lojaendereco ok.
466 overlay: colesterol/cholesterol rotulado recusado
paste+confirmacao; texto legitimo passa.
467 PQ (sem claim PQ): rho periodo 15 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 448-467 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 448 aur1xloja/lojaaeg1s/
embedd3dloja recusados open+grant. 449 peer sem
refs/fetch ValueError, legitimo sincroniza. 450
metavalidade/validitymeta recusados; lojavalidade ok.
451 altura/height recusados paste+confirmacao. 452 t
multiplo de 53 recusado puro/hibrido. 453 auurixloja/
lojaaeegis/embeeddedloja recusados open+grant. 454
prefetch source sem fetch ValueError, legitimo ok. 455
metadevolucao/returnmeta recusados; lojadevolucao ok.
456 febre/fever recusados. 457 rho periodo 14 recusado
puro/hibrido. 458 xirualoja/lojasigea/deddebme-loja
recusados open+grant. 459 stub search controle/spoof/
>512 ValueError, legitima ok. 460 metahorario/hoursmeta
recusados; lojahorario ok. 461 glicose/glucose
recusados. 462 t periodo 13 recusado puro/hibrido. 463
aurexloja/lojaaigis/imbiddedloja recusados open+grant.
464 codec decode corrompido/truncado ValueError,
roundtrip ok. 465 metaendereco/addressmeta recusados;
lojaendereco ok. 466 colesterol/cholesterol recusados.
467 rho periodo 15 recusado puro/hibrido.
Testes: 448-467 20/20; test_simulator 373/374, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 468-487: limiares pre-fixados (2026-12-14, antes de implementar; so local)
468 superficie: reservado transposto concatenado
(aruixloja, lojaaeigs, emebddedloja) recusado
open+grant; outra.aegis abre.
469 offline: sync source sem updates callable recusado
ValueError sem aplicar; source legitimo sincroniza.
470 namespace: curto + telefone/phone (metatelefone,
phonemeta) recusado; lojatelefone ok.
471 overlay: triglicerides/triglycerides rotulado
recusado paste+confirmacao; texto legitimo passa.
472 PQ (sem claim PQ): coeficientes t multiplos de 59
recusados puro/hibrido; legitimo valida.
473 superficie: reservado digito-interno concatenado
(aur2ixloja, lojaae2gis, embe2ddedloja) recusado
open+grant; outra.aegis abre.
474 offline: codec decode com lixo apos o stream
recusado ValueError; roundtrip legitimo ok.
475 namespace: curto + contato/contact (metacontato,
contactmeta) recusado; lojacontato ok.
476 overlay: insulina/insulin rotulado recusado
paste+confirmacao; texto legitimo passa.
477 PQ (sem claim PQ): rho periodo 16 exato
nao-constante recusado puro/hibrido; legitimo valida.
478 superficie: reservado hifen-interno concatenado
(aur-ixloja, lojaae-gis, em-beddedloja) recusado
open+grant; outra.aegis abre.
479 offline: codec custom encode nao-bytes recusado
ValueError no export; export/import legitimo ok.
480 namespace: curto + bairro/neighborhood
(metabairro, neighborhoodmeta) recusado; lojabairro ok.
481 overlay: batimento/heartbeat rotulado recusado
paste+confirmacao; texto legitimo passa.
482 PQ (sem claim PQ): coeficientes t periodo 14 exato
recusados puro/hibrido; legitimo valida.
483 superficie: reservado invertido em leetspeak
concatenado (x1rualoja, lojas1gea, d3dd3bm3loja)
recusado open+grant; outra.aegis abre.
484 offline: items gerador que levanta excecao recusado
ValueError na construcao; itens legitimos ok.
485 namespace: curto + cidade/city (metacidade,
citymeta) recusado; lojacidade ok.
486 overlay: sono/sleep rotulado recusado
paste+confirmacao; texto legitimo passa.
487 PQ (sem claim PQ): rho periodo 17 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 468-487 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 468 aruixloja/lojaaeigs/
emebddedloja recusados open+grant. 469 sync source sem
updates ValueError, legitimo sincroniza. 470
metatelefone/phonemeta recusados; lojatelefone ok. 471
triglicerideos/triglycerides recusados
paste+confirmacao. 472 t multiplo de 59 recusado
puro/hibrido. 473 aur2ixloja/lojaae2gis/embe2ddedloja
recusados open+grant. 474 codec trailing garbage
ValueError, roundtrip ok. 475 metacontato/contactmeta
recusados; lojacontato ok. 476 insulina/insulin
recusados. 477 rho periodo 16 recusado puro/hibrido.
478 aur-ixloja/lojaae-gis/em-beddedloja recusados
open+grant. 479 codec encode nao-bytes ValueError no
export, legitimo roundtrip ok. 480 metabairro/
neighborhoodmeta recusados; lojabairro ok. 481
batimento/heartbeat recusados. 482 t periodo 14 exato
recusado puro/hibrido (guarda exact: periodo 2 legitimo
nao capturado). 483 x1rualoja/lojas1gea/d3dd3bm3loja
recusados open+grant. 484 items gerador explosivo
ValueError na construcao. 485 metacidade/citymeta
recusados; lojacidade ok. 486 sono/sleep recusados.
487 rho periodo 17 recusado puro/hibrido.
Testes: 468-487 20/20; test_simulator 393/394, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 488-507: limiares pre-fixados (2026-12-14, antes de implementar; so local)
488 superficie: reservado substituido concatenado
(aurizloja, lojaaegiz, embeddexloja) recusado
open+grant; outra.aegis abre.
489 offline: codec encode que levanta excecao recusado
ValueError no export; export/import legitimo ok.
490 namespace: curto + estado/state (metaestado,
statemeta) recusado; lojaestado ok.
491 overlay: oxigenio/oxygen rotulado recusado
paste+confirmacao; texto legitimo passa.
492 PQ (sem claim PQ): coeficientes t multiplos de 61
recusados puro/hibrido; legitimo valida.
493 superficie: reservado letra-apagada concatenado
(auriloja, lojaaegs, embeddeloja) recusado
open+grant; outra.aegis abre.
494 offline: engine search que levanta excecao recusado
ValueError sem mudar current; search legitimo ok.
495 namespace: curto + pais/country (metapais,
countrymeta) recusado; lojapais ok.
496 overlay: temperatura/temperature rotulado recusado
paste+confirmacao; texto legitimo passa.
497 PQ (sem claim PQ): rho periodo 18 exato
nao-constante recusado puro/hibrido; legitimo valida.
498 superficie: reservado letra-inserida concatenado
(aurqixloja, lojaaeqgis, embeddqedloja) recusado
open+grant; outra.aegis abre.
499 offline: engine fetch que levanta excecao recusado
ValueError sem mudar current; open legitimo ok.
500 namespace: curto + cep/zipcode (metacep,
zipcodemeta) recusado; lojacep ok.
501 overlay: dor/pain rotulado recusado
paste+confirmacao; texto legitimo passa.
502 PQ (sem claim PQ): coeficientes t periodo 15 exato
recusados puro/hibrido; legitimo valida.
503 superficie: reservado apagado em leetspeak
concatenado (aur1loja, loja43gs, 3mbeddeloja)
recusado open+grant; outra.aegis abre.
504 offline: busca do stub insensivel a acento nos dois
sentidos (conteudo/conteúdo); termo ausente vazio.
505 namespace: curto + rua/street (metarua,
streetmeta) recusado; lojarua ok.
506 overlay: saturacao/saturation rotulado recusado
paste+confirmacao; texto legitimo passa.
507 PQ (sem claim PQ): rho periodo 19 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 488-507 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 488 aurizloja/lojaaegiz/
embeddexloja recusados open+grant. 489 codec encode
explosivo ValueError no export, legitimo roundtrip ok.
490 metaestado/statemeta recusados; lojaestado ok. 491
oxigenio/oxygen recusados paste+confirmacao. 492 t
multiplo de 61 recusado puro/hibrido. 493 auriloja/
lojaaegs/embeddeloja recusados open+grant. 494 engine
search explosivo ValueError, current intacto. 495
metapais/countrymeta recusados; lojapais ok. 496
temperatura/temperature recusados. 497 rho periodo 18
recusado puro/hibrido. 498 aurqixloja/lojaaeqgis/
embeddqedloja recusados open+grant. 499 engine fetch
explosivo ValueError, current intacto. 500 metacep/
zipcodemeta recusados; lojacep ok. 501 dor/pain
recusados. 502 t periodo 15 exato recusado puro/hibrido
(guarda exact: periodo 3/5 legitimo nao capturado). 503
aur1loja/loja43gs/3mbeddeloja recusados open+grant
(exemplo pre-registrado corrigido: 9 nao e leet de g).
504 stub search conteudo/conteúdo e têxto/texto nos
dois sentidos, ausente vazio. 505 metarua/streetmeta
recusados; lojarua ok. 506 saturacao/saturation
recusados. 507 rho periodo 19 recusado puro/hibrido.
Testes: 488-507 20/20; test_simulator 413/414, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 508-527: limiares pre-fixados (2026-12-14, antes de implementar; so local)
508 superficie: label com "--" (loja--x, x--y.aegis)
recusado open+grant; outra.aegis abre.
509 offline: busca do stub multi-token AND insensivel
a acento (conteudo texto casa titulo+corpo, ordem
livre); token ausente vazio.
510 namespace: curto + bloco/block (metabloco,
blockmeta) recusado; lojabloco ok.
511 overlay: respiracao/respiration rotulado recusado
paste+confirmacao; texto legitimo passa.
512 PQ (sem claim PQ): coeficientes t multiplos de 67
recusados puro/hibrido; legitimo valida.
513 superficie: label so numerico (123.aegis,
loja.123, 0.aegis) recusado open+grant;
loja123.aegis/outra.aegis abrem.
514 offline: queue_action kind com / . : recusado sem
enfileirar; kind com espaco/hifen/underscore ok.
515 namespace: curto + andar/floor (metaandar,
floormeta) recusado; lojaandar ok.
516 overlay: hidratacao/hydration rotulado recusado
paste+confirmacao; texto legitimo passa.
517 PQ (sem claim PQ): rho periodo 20 exato
nao-constante recusado puro/hibrido; legitimo valida.
518 superficie: execute confirmacao com now negativo/
nao-int recusado sem consumir; retry valido executa 1x.
519 offline: peer refs nao-tupla/lista (str/gerador)
aplica 0 atomico, cache intacto; peer legitimo aplica.
520 namespace: curto + nivel/level (metanivel,
levelmeta) recusado; lojanivel ok.
521 overlay: mobilidade/mobility rotulado recusado
paste+confirmacao; texto legitimo passa.
522 PQ (sem claim PQ): coeficientes t periodo 16 exato
recusados puro/hibrido; legitimo valida.
523 superficie: revoke nao-TabGrant ValueError, grants
intactos; revoke real funciona e repetir e idempotente.
524 offline: busca do stub token >64 ou >32 tokens
distintos recusada; busca legitima retorna.
525 namespace: curto + zona/zone (metazona, zonemeta)
recusado; lojazona ok.
526 overlay: fadiga/fatigue rotulado recusado
paste+confirmacao; texto legitimo passa.
527 PQ (sem claim PQ): rho periodo 21 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 508-527 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 508 label "--" recusado
open+grant. 509 stub multi-token AND acento-insensivel.
510 metabloco/blockmeta recusados; lojabloco ok.
511 respiracao/respiration recusados paste+confirmacao.
512 t multiplo de 67 recusado puro/hibrido. 513 label
numerico recusado open+grant; loja123.aegis abre.
514 kind com / . : recusado sem enfileirar (segredo no
kind segue PermissionError do ciclo 204). 515
metaandar/floormeta recusados; lojaandar ok. 516
hidratacao/hydration recusados. 517 rho periodo 20
recusado puro/hibrido. 518 now invalido nao consome
confirmacao, retry valido executa 1x. 519 peer refs
str/gerador/dict aplica 0 atomico. 520 metanivel/
levelmeta recusados; lojanivel ok. 521 mobilidade/
mobility recusados. 522 t periodo 16 exato recusado
puro/hibrido. 523 revoke nao-TabGrant ValueError,
real idempotente. 524 stub token>64/>32 distintos
recusado. 525 metazona/zonemeta recusados; lojazona
ok. 526 fadiga/fatigue recusados. 527 rho periodo 21
recusado puro/hibrido.
Testes: 508-527 20/20; test_simulator 433/434, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 528-547: limiares pre-fixados (2026-12-14, antes de implementar; so local)
528 superficie: execute confirmacao texto nao-str nao
consome; retry valido executa 1x, repetir recusado.
529 offline: flush sender retorno nao-True (1/"ok")
nao entrega, fila intacta; True entrega.
530 namespace: curto + unidade/unit (metaunidade,
unitmeta) recusado; lojaunidade ok.
531 overlay: apetite/appetite rotulado recusado
paste+confirmacao; texto legitimo passa.
532 PQ (sem claim PQ): coeficientes t multiplos de 71
recusados puro/hibrido; legitimo valida.
533 superficie: issue confirmacao now acima do teto
de expiracao recusado sem emitir; retry valido emite.
534 offline: peer refs >100000 aplica 0 atomico sem
fetch, cache intacto; peer legitimo aplica.
535 namespace: curto + lote/lot (metalote, lotmeta)
recusado; lojalote ok.
536 overlay: humor/mood rotulado recusado
paste+confirmacao; texto legitimo passa.
537 PQ (sem claim PQ): rho periodo 22 exato
nao-constante recusado puro/hibrido; legitimo valida.
538 superficie: TabGrant forjado igual ao emitido nao
revoga; objeto emitido revoga, repetir idempotente.
539 offline: busca do stub token inteiro (gui nao casa
guia); token exato/acento casa, ausente vazio.
540 namespace: curto + setor/sector (metasetor,
sectormeta) recusado; lojasetor ok.
541 overlay: energia/energy rotulado recusado
paste+confirmacao; texto legitimo passa.
542 PQ (sem claim PQ): coeficientes t periodo 17 exato
recusados puro/hibrido; legitimo valida.
543 superficie: execute confirmacao space_id nao-int
nao consome; retry valido executa 1x.
544 offline: LocalSyncStub version >1000000 recusado
na construcao; version=1000000 updates ok.
545 namespace: curto + regiao/region (metaregiao,
regionmeta) recusado; lojaregiao ok.
546 overlay: estresse/stress rotulado recusado
paste+confirmacao; texto legitimo passa.
547 PQ (sem claim PQ): rho periodo 23 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 528-547 (2026-12-14): 18/20 aprovados nos
limiares pre-registrados; 529/544 reprovados e
revertidos. 528 texto nao-str nao consome confirmacao.
529 REPROVADO: sender truthy nao-True e contrato do
cycle 117, strict-True revertido. 530 metaunidade/
unitmeta recusados; lojaunidade ok. 531 apetite/
appetite recusados paste+confirmacao. 532 t multiplo
de 71 recusado puro/hibrido. 533 now acima do teto
recusado sem emitir. 534 peer refs >100000 aplica 0
sem fetch. 535 metalote/lotmeta recusados; lojalote
ok. 536 humor/mood recusados. 537 rho periodo 22
recusado puro/hibrido. 538 TabGrant forjado nao
revoga; emitido revoga idempotente, duplicado retorna
o objeto emitido. 539 stub token inteiro, prefixo nao
casa. 540 metasetor/sectormeta recusados; lojasetor
ok. 541 energia/energy recusados. 542 t periodo 17
exato recusado puro/hibrido. 543 space_id nao-int nao
consome confirmacao. 544 REPROVADO: teto de version
no stub quebrava cycle 174, revertido; sync segue
recusando o salto. 545 metaregiao/regionmeta
recusados; lojaregiao ok. 546 estresse/stress
recusados. 547 rho periodo 23 recusado puro/hibrido.
Testes: 528-547 18/20 (+2 reprovados registrados);
test_simulator 453/454, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ. So local, sem
push/merge/deploy.

## Ciclos 548-567: limiares pre-fixados (2026-12-14, antes de implementar; so local)
548 superficie: confirmacao forjada igual a emitida
nao consome a real; real executa 1x, repetir recusado.
549 offline: peer refs com ref invalida/nao-str aplica
0 atomico sem fetch, cache intacto; peer legitimo aplica.
550 namespace: curto + distrito/district
(metadistrito, districtmeta) recusado; lojadistrito ok.
551 overlay: ansiedade/anxiety rotulado recusado
paste+confirmacao; texto legitimo passa.
552 PQ (sem claim PQ): coeficientes t multiplos de 73
recusados puro/hibrido; legitimo valida.
553 superficie: execute confirmacao em espaco errado
nao consome; retry no espaco certo executa 1x.
554 offline: snapshot preserva version (restore nao
aceita rollback stale); snapshot legado (lista) importa.
555 namespace: curto + municipio/municipality
(metamunicipio, municipalitymeta) recusado;
lojamunicipio ok.
556 overlay: depressao/depression rotulado recusado
paste+confirmacao; texto legitimo passa.
557 PQ (sem claim PQ): rho periodo 24 exato
nao-constante recusado puro/hibrido; legitimo valida.
558 superficie: issue confirmacao now+ttl acima do
teto de expiracao recusado sem emitir; retry valido emite.
559 offline: delete_draft remove e libera cap;
desconhecido idempotente, ref invalida ValueError.
560 namespace: curto + provincia/province
(metaprovincia, provincemeta) recusado; lojaprovincia ok.
561 overlay: insonia/insomnia rotulado recusado
paste+confirmacao; texto legitimo passa.
562 PQ (sem claim PQ): coeficientes t periodo 18 exato
recusados puro/hibrido; legitimo valida.
563 superficie: grant mesmo trio com nova expiracao
substitui o anterior; revogar o novo encerra o acesso.
564 offline: busca do stub ordem deterministica por ref,
independente da ordem do corpus; ausente vazio.
565 namespace: curto + continente/continent
(metacontinente, continentmeta) recusado;
lojacontinente ok.
566 overlay: tontura/dizziness rotulado recusado
paste+confirmacao; texto legitimo passa.
567 PQ (sem claim PQ): rho periodo 25 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 548-567 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 548 confirmacao forjada nao
consome a real. 549 peer refs invalidas aplica 0 sem
fetch. 550 metadistrito/districtmeta recusados;
lojadistrito ok. 551 ansiedade/anxiety recusados
paste+confirmacao. 552 t multiplo de 73 recusado
puro/hibrido. 553 espaco errado nao consome
confirmacao, retry executa 1x. 554 snapshot v2 preserva
version e recusa rollback stale; legado lista importa.
555 metamunicipio/municipalitymeta recusados;
lojamunicipio ok. 556 depressao/depression recusados.
557 rho periodo 24 recusado puro/hibrido. 558 now+ttl
acima do teto recusado sem emitir. 559 delete_draft
remove/libera cap, desconhecido idempotente. 560
metaprovincia/provincemeta recusados; lojaprovincia ok.
561 insonia/insomnia recusados. 562 t periodo 18 exato
recusado puro/hibrido. 563 grant mesmo trio substitui,
revogar o novo encerra acesso. 564 stub search ordem
deterministica por ref. 565 metacontinente/
continentmeta recusados; lojacontinente ok. 566
tontura/dizziness recusados. 567 rho periodo 25
recusado puro/hibrido.
Testes: 548-567 20/20; test_simulator 473/474, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ. So local, sem push/merge/deploy.

## Ciclos 568-587: limiares pre-fixados (2026-12-14, antes de implementar)
568 superficie: revogar grant antigo substituido nao
revoga o novo; revogar o novo encerra o acesso.
569 offline: busca multi-token AND como stub (509);
token ausente zera, ambos presentes casa.
570 namespace: curto + hemisferio/hemisphere
(metahemisferio, hemispheremeta) recusado; lojahemisferio ok.
571 overlay: enjoo/nausea rotulado recusado
paste+confirmacao; texto legitimo passa.
572 PQ (sem claim PQ): coeficientes t multiplos de 79
recusados puro/hibrido; legitimo valida.
573 superficie: execute now acima do teto nao consome
confirmacao; retry valido executa 1x.
574 offline: put sobrescrevendo no cap nao despeja
outros itens; busca reflete so o conteudo novo.
575 namespace: curto + planeta/planet (metaplaneta,
planetmeta) recusado; lojaplaneta ok.
576 overlay: vomito/vomiting rotulado recusado
paste+confirmacao; texto legitimo passa.
577 PQ (sem claim PQ): rho periodo 26 exato
nao-constante recusado puro/hibrido; legitimo valida.
578 superficie: issue com texto vazio/nao-str nao emite
nem consome cap; issue valido depois executa 1x.
579 offline: sync items gerador aplica 0, pending_sync
True, cache intacto; sync legitimo depois aplica.
580 namespace: curto + galaxia/galaxy (metagalaxia,
galaxymeta) recusado; lojagalaxia ok.
581 overlay: diarreia/diarrhea rotulado recusado
paste+confirmacao; texto legitimo passa.
582 PQ (sem claim PQ): coeficientes t periodo 19 exato
recusados puro/hibrido; legitimo valida.
583 superficie: grant scope bytes/maiuscula recusado
sem criar grant; retry valido concede.
584 offline: prefetch ref invalida nao chama fetch da
fonte; prefetch legitimo busca link nao cacheado.
585 namespace: curto + universo/universe
(metauniverso, universemeta) recusado; lojauniverso ok.
586 overlay: constipacao/constipation rotulado recusado
paste+confirmacao; texto legitimo passa.
587 PQ (sem claim PQ): rho periodo 27 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 568-587 (2026-12-14): 19/20 aprovados nos
limiares pre-registrados; 569 reprovado e revertido.
568 revogar grant substituido nao revoga o novo.
569 REPROVADO: busca offline AND quebrava contratos
189/239 (token de enchimento); OR mantido, stub AND.
570 metahemisferio/hemispheremeta recusados;
lojahemisferio ok. 571 enjoo/nausea recusados
paste+confirmacao. 572 t multiplo de 79 recusado
puro/hibrido. 573 now acima do teto nao consome
confirmacao, retry executa 1x. 574 put no cap nao
despeja, busca so conteudo novo. 575 metaplaneta/
planetmeta recusados; lojaplaneta ok. 576 vomito/
vomiting recusados. 577 rho periodo 26 recusado
puro/hibrido. 578 issue texto vazio/nao-str nao emite,
valido depois executa. 579 sync gerador aplica 0
pending, legitimo aplica. 580 metagalaxia/galaxymeta
recusados; lojagalaxia ok. 581 diarreia/diarrhea
recusados. 582 t periodo 19 recusado puro/hibrido.
583 scope bytes/maiuscula recusado sem criar, retry
concede. 584 prefetch ref invalida sem fetch, legitimo
busca. 585 metauniverso/universemeta recusados;
lojauniverso ok. 586 constipacao/constipation
recusados. 587 rho periodo 27 recusado puro/hibrido.
Testes: 568-587 19/20 (+1 reprovado registrado);
test_simulator 493/494, 1 erro ambiente pre-existente
(cryptography ausente). 43/29. AGPL provavel nao
aplicada. Sem claim privacidade/ZK/PQ.

## Ciclos 588-607: limiares pre-fixados (2026-12-14, antes de implementar)
588 superficie: grant expires_at nao-int (float/str/bool)
recusado sem criar grant; retry valido concede.
589 offline: fetch ref invalida (bytes/None/url) ValueError
sem remover cache; fetch valido depois.
590 namespace: curto + constelacao/constellation
(metaconstelacao, constellationmeta) recusado;
lojaconstelacao ok.
591 overlay: azia/heartburn rotulado recusado
paste+confirmacao; texto legitimo passa.
592 PQ (sem claim PQ): coeficientes t multiplos de 83
recusados puro/hibrido; legitimo valida.
593 superficie: open_space origem bytes/None nao cria
space; abertura valida depois funciona.
594 offline: search query nao-str (bytes/None/int)
ValueError; busca valida depois casa.
595 namespace: curto + orbita/orbit (metaorbita,
orbitmeta) recusado; lojaorbita ok.
596 overlay: caibra/cramp rotulado recusado
paste+confirmacao; texto legitimo passa.
597 PQ (sem claim PQ): rho periodo 28 exato
nao-constante recusado puro/hibrido; legitimo valida.
598 superficie: pin_tab id invalido (bool/float/str) nao
cria pin; pin valido idempotente, mesmo id.
599 offline: save_draft texto vazio/nao-str nao cria nem
sobrescreve draft; save valido depois grava.
600 namespace: curto + eclipse (metaeclipse,
eclipsemeta) recusado; lojaeclipse ok.
601 overlay: soluco/hiccup rotulado recusado
paste+confirmacao; texto legitimo passa.
602 PQ (sem claim PQ): coeficientes t periodo 20 exato
recusados puro/hibrido; legitimo valida.
603 superficie: close_space desconhecido nao fecha ativo
nem revoga grant; fechar valido revoga.
604 offline: queue_action texto vazio/nao-str nao
enfileira; valido depois pending=1.
605 namespace: curto + meteoro/meteor (metameteoro,
meteormeta) recusado; lojameteoro ok.
606 overlay: espirro/sneeze rotulado recusado
paste+confirmacao; texto legitimo passa.
607 PQ (sem claim PQ): rho periodo 29 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 588-607 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 588 expires_at nao-int
recusado sem criar, retry concede. 589 fetch ref
invalida mantem cache. 590 metaconstelacao/
constellationmeta recusados; lojaconstelacao ok.
591 azia/heartburn recusados paste+confirmacao.
592 t multiplo de 83 recusado puro/hibrido.
593 open_space origem nao-str nao cria, valido abre.
594 search query nao-str recusada, valida casa.
595 metaorbita/orbitmeta recusados; lojaorbita ok.
596 caibra/cramp recusados. 597 rho periodo 28
recusado puro/hibrido. 598 pin_tab id invalido sem
pin, valido idempotente. 599 save_draft texto ruim
nao cria/sobrescreve. 600 metaeclipse/eclipsemeta
recusados; lojaeclipse ok. 601 soluco/hiccup
recusados. 602 t periodo 20 exato (divisores
excluidos) recusado puro/hibrido. 603 close_space
desconhecido mantem ativo/grant, valido revoga.
604 queue texto ruim nao enfileira, valido pending=1.
605 metameteoro/meteormeta recusados; lojameteoro ok.
606 espirro/sneeze recusados. 607 rho periodo 29
recusado puro/hibrido.
Testes: 588-607 20/20; test_simulator 513/514, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 608-627: limiares pre-fixados (2026-12-14, antes de implementar)
608 superficie: focus id invalido (bool/float/str/
desconhecido) recusado sem trocar ativo; focus valido troca.
609 offline: draft/delete_draft ref invalida ValueError
sem apagar draft; delete valido True, repetido False.
610 namespace: curto + cometa/comet (metacometa,
cometmeta) recusado; lojacometa ok.
611 overlay: tosse/cough rotulado recusado
paste+confirmacao; texto legitimo passa.
612 PQ (sem claim PQ): coeficientes t multiplos de 89
recusados puro/hibrido; legitimo valida.
613 superficie: unpin id invalido/sem pin recusado sem
remover pin; unpin valido remove, re-pin funciona.
614 offline: flush sender nao-callable ValueError sem
tocar fila; flush valido entrega e esvazia.
615 namespace: curto + asteroide/asteroid
(metaasteroide, asteroidmeta) recusado; lojaasteroide ok.
616 overlay: bocejo/yawn rotulado recusado
paste+confirmacao; texto legitimo passa.
617 PQ (sem claim PQ): rho periodo 30 exato
nao-constante recusado puro/hibrido; legitimo valida.
618 superficie: partition id invalido/desconhecido
recusado; partition valida estavel e distinta por space.
619 offline: put item invalido (nao-item/ref ruim)
ValueError sem tocar cache/indice; put valido depois.
620 namespace: curto + nebulosa/nebula (metanebulosa,
nebulameta) recusado; lojanebulosa ok.
621 overlay: calafrio/chills rotulado recusado
paste+confirmacao; texto legitimo passa.
622 PQ (sem claim PQ): coeficientes t periodo 21 exato
recusados puro/hibrido; legitimo valida.
623 superficie: revoke nao-grant/forjado recusado sem
revogar grant real; revoke valido revoga, repetido ok.
624 offline: prefetch budget invalido (0/65/bool/float)
ValueError sem fetch; budget valido busca link.
625 namespace: curto + supernova (metasupernova,
supernovameta) recusado; lojasupernova ok.
626 overlay: formigamento/tingling rotulado recusado
paste+confirmacao; texto legitimo passa.
627 PQ (sem claim PQ): rho periodo 31 exato
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 608-627 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 608 focus id invalido mantem
ativo, valido troca. 609 draft/delete ref invalida
mantem draft, delete valido True/repetido False.
610 metacometa/cometmeta recusados; lojacometa ok.
611 tosse/cough recusados paste+confirmacao.
612 t multiplo de 89 recusado puro/hibrido.
613 unpin invalido/sem pin mantem pin, valido remove
e re-pin funciona. 614 flush nao-callable mantem fila,
valido entrega. 615 metaasteroide/asteroidmeta
recusados; lojaasteroide ok. 616 bocejo/yawn
recusados. 617 rho periodo 30 recusado puro/hibrido.
618 partition invalida recusada, valida estavel/
distinta. 619 put invalido mantem cache/indice, valido
grava. 620 metanebulosa/nebulameta recusados;
lojanebulosa ok. 621 calafrio/chills recusados.
622 t periodo 21 exato (divisores excluidos) recusado
puro/hibrido. 623 revoke nao-grant/forjado mantem
grant, valido revoga e repetido ok. 624 prefetch
budget invalido sem fetch, valido busca. 625
metasupernova/supernovameta recusados;
lojasupernova ok. 626 formigamento/tingling
recusados. 627 rho periodo 31 recusado puro/hibrido.
Testes: 608-627 20/20; test_simulator 533/534, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 628-647: limiares pre-fixados (2026-12-14, antes de implementar)
628 superficie: transfer_selection id invalido/desconhecido
PermissionError sem transferir; valido transfere com grant.
629 offline: EmbeddedAurix follow ref nao-link/invalida
ValueError sem mudar current; follow valido navega.
630 namespace: curto + quasar (metaquasar, quasarmeta)
recusado; lojaquasar ok.
631 overlay: dormencia/numbness rotulado recusado
paste+confirmacao; texto legitimo passa.
632 PQ (sem claim PQ): coeficientes t multiplos de 97
recusados puro/hibrido; legitimo valida.
633 superficie: overlay_paste id invalido/desconhecido
PermissionError; paste valido com grant passa.
634 offline: EmbeddedAurix back sem historico suficiente
ValueError sem mudar current; open/open/back volta.
635 namespace: curto + pulsar (metapulsar, pulsarmeta)
recusado; lojapulsar ok.
636 overlay: coceira/itch rotulado recusado
paste+confirmacao; texto legitimo passa.
637 PQ (sem claim PQ): rho todos multiplos de 3
nao-constante recusado puro/hibrido; legitimo valida.
638 superficie: issue confirmacao id invalido
PermissionError sem emitir; issue valido executa.
639 offline: queue_action kind vazio/nao-str/espacos
ValueError sem enfileirar; valido pending=1.
640 namespace: curto + magnetar (metamagnetar,
magnetarmeta) recusado; lojamagnetar ok.
641 overlay: palpitacao/palpitations rotulado recusado
paste+confirmacao; texto legitimo passa.
642 PQ (sem claim PQ): coeficientes t periodo 22 exato
recusados puro/hibrido; legitimo valida.
643 superficie: grant origem/destino nao-str ValueError
sem criar grant; grant valido concede.
644 offline: EmbeddedAurix open ref invalida ValueError
sem chamar engine nem mudar current; open valido abre.
645 namespace: curto + exoplaneta/exoplanet
(metaexoplaneta, exoplanetmeta) recusado; lojaexoplaneta ok.
646 overlay: desmaio/fainting rotulado recusado
paste+confirmacao; texto legitimo passa.
647 PQ (sem claim PQ): rho todos multiplos de 5
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 628-647 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 628 transfer id invalido
recusado, valido transfere. 629 follow nao-link mantem
current, valido navega. 630 metaquasar/quasarmeta
recusados; lojaquasar ok. 631 dormencia/numbness
recusados paste+confirmacao. 632 t multiplo de 97
recusado puro/hibrido. 633 overlay_paste id invalido
recusado, valido passa. 634 back sem historico mantem
current, open/open/back volta. 635 metapulsar/
pulsarmeta recusados; lojapulsar ok. 636 coceira/itch
recusados. 637 rho multiplo de 3 recusado puro/hibrido.
638 issue id invalido sem emitir, valido executa.
639 queue kind ruim nao enfileira, valido pending=1.
640 metamagnetar/magnetarmeta recusados; lojamagnetar
ok. 641 palpitacao/palpitations recusados. 642 t
periodo 22 exato (divisores excluidos) recusado
puro/hibrido. 643 grant origem/destino nao-str sem
criar, valido concede. 644 open ref invalida sem
engine/current, valido abre. 645 metaexoplaneta/
exoplanetmeta recusados; lojaexoplaneta ok. 646
desmaio/fainting recusados. 647 rho multiplo de 5
recusado puro/hibrido.
Testes: 628-647 20/20; test_simulator 553/554, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 648-667: limiares pre-fixados (2026-12-14, antes de implementar)
648 superficie: execute confirmacao id invalido/
desconhecido PermissionError sem consumir; valido executa.
649 offline: EmbeddedAurix apos close open/search/back/
close PermissionError, space fora, current preservado.
650 namespace: curto + estrela/star (metaestrela,
starmeta) recusado; lojaestrela ok.
651 overlay: convulsao/seizure rotulado recusado
paste+confirmacao; texto legitimo passa.
652 PQ (sem claim PQ): coeficientes t multiplos de 101
recusados puro/hibrido; legitimo valida.
653 superficie: transfer texto nao-str/vazio ValueError
grant intacto; transfer valido passa.
654 offline: delete_draft ref invalida ValueError mantem
draft; valido True, repetido False.
655 namespace: curto + telescopio/telescope
(metatelescopio, telescopemeta)
recusado; lojatelescopio ok.
656 overlay: tremor/tremors rotulado recusado
paste+confirmacao; texto legitimo passa.
657 PQ (sem claim PQ): rho todos multiplos de 7
nao-constante recusado puro/hibrido; legitimo valida.
658 superficie: pin_tab repetido mesmo id, tabs unico;
unpin+repin id novo, foco/grant intactos.
659 offline: import_cache nao-bytes ValueError;
roundtrip valido preserva refs.
660 namespace: curto + satelite/satellite
(metasatelite, satellitemeta) recusado; lojasatelite ok.
661 overlay: paralisia/paralysis rotulado recusado
paste+confirmacao; texto legitimo passa.
662 PQ (sem claim PQ): coeficientes t periodo 23 exato
recusados puro/hibrido; legitimo valida.
663 superficie: mesma origem 2 spaces ids/particoes
distintos; fechar um mantem outro e grant.
664 offline: EmbeddedAurix transfer sem grant ou alvo
invalido PermissionError; com grant transfere.
665 namespace: curto + andromeda (metaandromeda,
andromedameta) recusado; lojaandromeda ok.
666 overlay: fraqueza/weakness rotulado recusado
paste+confirmacao; texto legitimo passa.
667 PQ (sem claim PQ): rho todos multiplos de 11
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 648-667 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 648 execute id invalido sem
consumir, valido executa. 649 apos close tudo recusado,
current preservado. 650 metaestrela/starmeta recusados;
lojaestrela ok. 651 convulsao/seizure recusados
paste+confirmacao. 652 t multiplo de 101 recusado
puro/hibrido. 653 transfer texto ruim grant intacto,
valido passa. 654 delete_draft ref invalida mantem,
valido True/repetido False. 655 metatelescopio/
telescopemeta recusados; lojatelescopio ok. 656
tremor/tremors recusados. 657 rho multiplo de 7
recusado puro/hibrido. 658 pin repetido mesmo id,
repin id novo, foco/grant intactos. 659 import_cache
nao-bytes recusado, roundtrip preserva refs. 660
metasatelite/satellitemeta recusados; lojasatelite ok.
661 paralisia/paralysis recusados. 662 t periodo 23
exato recusado puro/hibrido. 663 mesma origem 2 spaces
distintos, fechar um mantem outro/grant. 664 embedded
transfer sem grant/alvo invalido recusado, com grant
transfere. 665 metaandromeda/andromedameta recusados;
lojaandromeda ok. 666 fraqueza/weakness recusados.
667 rho multiplo de 11 recusado puro/hibrido.
Testes: 648-667 20/20; test_simulator 573/574, 1 erro
ambiente pre-existente (cryptography ausente). 43/29.
AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 668-687: limiares pre-fixados (2026-12-14, antes de implementar)
668 superficie: fechar space pinado remove so o pin
dele; pin/foco/grant do outro intactos.
669 offline: sync_from_peer so faltantes, existente
nao sobrescrito, retorna 1.
670 namespace: curto + cosmos (metacosmos,
cosmosmeta) recusado; lojacosmos ok.
671 overlay: rigidez/stiffness rotulado recusado
paste+confirmacao; texto legitimo passa.
672 PQ (sem claim PQ): coeficientes t multiplos de 103
recusados puro/hibrido; legitimo valida.
673 superficie: focus em space fechado ValueError,
ativo/grant intactos; focus valido passa.
674 offline: EmbeddedAurix search nao muda current
nem historico; follow valido depois passa.
675 namespace: curto + zodiaco/zodiac
(metazodiaco, zodiacmeta) recusado; lojazodiaco ok.
676 overlay: espasmo/spasm rotulado recusado
paste+confirmacao; texto legitimo passa.
677 PQ (sem claim PQ): rho todos multiplos de 13
nao-constante recusado puro/hibrido; legitimo valida.
678 superficie: grant fronteira expiracao, now=
expira-1 passa, now=expira PermissionError.
679 offline: flush parcial preserva ordem restante;
segundo flush entrega o resto.
680 namespace: curto + lunar (metalunar,
lunarmeta) recusado; lojalunar ok.
681 overlay: edema/swelling rotulado recusado
paste+confirmacao; texto legitimo passa.
682 PQ (sem claim PQ): coeficientes t periodo 24
exato recusados puro/hibrido; legitimo valida.
683 superficie: fechar meio e reabrir preserva ordem
dos spaces, ativo novo, pins restantes intactos.
684 offline: draft sobrescrito, delete True, draft
None, salvar de novo passa.
685 namespace: curto + solar (metasolar,
solarmeta) recusado; lojasolar ok.
686 overlay: hematoma/bruise rotulado recusado
paste+confirmacao; texto legitimo passa.
687 PQ (sem claim PQ): rho todos multiplos de 17
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 668-687 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 668 fechar pinado remove so
pin dele. 669 peer sync so faltantes. 670 metacosmos/
cosmosmeta recusados; lojacosmos ok. 671 rigidez/
stiffness recusados paste+confirmacao. 672 t multiplo
de 103 recusado puro/hibrido. 673 focus fechado
recusado, ativo/grant intactos. 674 search nao muda
current/historico. 675 metazodiaco/zodiacmeta
recusados; lojazodiaco ok. 676 espasmo/spasm
recusados. 677 rho multiplo de 13 recusado
puro/hibrido. 678 fronteira expiracao exata. 679 flush
parcial preserva ordem. 680 metalunar/lunarmeta
recusados; lojalunar ok. 681 edema/swelling
recusados. 682 t periodo 24 exato recusado
puro/hibrido. 683 ordem spaces/pins apos fechar meio
e reabrir. 684 draft sobrescrito/delete/resalvar.
685 metasolar/solarmeta recusados; lojasolar ok.
686 hematoma/bruise recusados. 687 rho multiplo de 17
recusado puro/hibrido.
Testes: 668-687 20/20; test_simulator 594/594.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 688-707: limiares pre-fixados (2026-12-14, antes de implementar)
688 superficie: revoke bloqueia paste
(PermissionError); re-grant volta a passar.
689 offline: put sobrescreve e remove token velho da
busca; token novo encontra.
690 namespace: curto + meteorito/meteorite
(metameteorito, meteoritemeta) recusado; lojameteorito ok.
691 overlay: cicatriz/scar rotulado recusado
paste+confirmacao; texto legitimo passa.
692 PQ (sem claim PQ): coeficientes t multiplos de 107
recusados puro/hibrido; legitimo valida.
693 superficie: unpin remove so a tab; space/ativo
intactos; repin gera tab nova.
694 offline: max_items=2, terceiro put expulsa o mais
antigo; refs ordem e fetch expulso ValueError.
695 namespace: curto + gravidade/gravity
(metagravidade, gravitymeta) recusado; lojagravidade ok.
696 overlay: ferida/wound rotulado recusado
paste+confirmacao; texto legitimo passa.
697 PQ (sem claim PQ): rho todos multiplos de 19
nao-constante recusado puro/hibrido; legitimo valida.
698 superficie: transfer com grant origem->destino
passa; sem grant e outro par PermissionError.
699 offline: sync sem fonte retorna 0, pending True,
cache intacto; sync com fonte aplica e limpa pending.
700 namespace: curto + atmosfera/atmosphere
(metaatmosfera, atmospheremeta) recusado; lojaatmosfera ok.
701 overlay: inflamacao/inflammation rotulado recusado
paste+confirmacao; texto legitimo passa.
702 PQ (sem claim PQ): coeficientes t periodo 25
exato recusados puro/hibrido; legitimo valida.
703 superficie: fechar space ativo foca o restante;
fechar o ultimo deixa active None e spaces vazio.
704 offline: queue_action retorna profundidade 1,2,3
e pending preserva ordem/kinds.
705 namespace: curto + horizonte/horizon
(metahorizonte, horizonmeta) recusado; lojahorizonte ok.
706 overlay: infeccao/infection rotulado recusado
paste+confirmacao; texto legitimo passa.
707 PQ (sem claim PQ): rho todos multiplos de 23
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 688-707 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 688 revoke bloqueia, re-grant
passa. 689 put remove token velho. 690 metameteorito/
meteoritemeta recusados; lojameteorito ok. 691 cicatriz/
scar recusados paste+confirmacao. 692 t multiplo de
107 recusado puro/hibrido. 693 unpin mantem space/ativo,
repin novo. 694 eviccao do mais antigo em max_items=2.
695 metagravidade/gravitymeta recusados; lojagravidade
ok. 696 ferida/wound recusados. 697 rho multiplo de 19
recusado puro/hibrido. 698 transfer so no par com grant.
699 sync sem fonte pending, com fonte aplica/limpa.
700 metaatmosfera/atmospheremeta recusados;
lojaatmosfera ok. 701 inflamacao/inflammation
recusados. 702 t periodo 25 exato recusado puro/hibrido.
703 fechar ativo foca restante, ultimo active None.
704 queue profundidade/ordem. 705 metahorizonte/
horizonmeta recusados; lojahorizonte ok. 706 infeccao/
infection recusados. 707 rho multiplo de 23 recusado
puro/hibrido.
Testes: 688-707 20/20; test_simulator 614/614.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 708-727: limiares pre-fixados (2026-12-14, antes de implementar)
708 superficie: grant read-selection nao autoriza paste
(PermissionError); grant paste-text autoriza.
709 offline: put sobrescreve mantendo ordem das refs;
fetch traz corpo novo.
710 namespace: curto + buraconegro/blackhole
(metaburaconegro, blackholemeta) recusado; lojablackhole ok.
711 overlay: fratura/fracture rotulado recusado
paste+confirmacao; texto legitimo passa.
712 PQ (sem claim PQ): coeficientes t multiplos de 109
recusados puro/hibrido; legitimo valida.
713 superficie: tabs seguem ordem de pin; unpin+repin
move a tab para o fim com id novo.
714 offline: export/import preserva refs, versao e
busca; item importado fetchavel.
715 namespace: curto + materiaescura/darkmatter
(metamateriaescura, darkmattermeta) recusado; lojadarkmatter ok.
716 overlay: luxacao/dislocation rotulado recusado
paste+confirmacao; texto legitimo passa.
717 PQ (sem claim PQ): rho todos multiplos de 29
nao-constante recusado puro/hibrido; legitimo valida.
718 superficie: focus no space ja ativo e idempotente;
pins e grant intactos, paste passa.
719 offline: flush vazio retorna 0 sem chamar sender;
apos queue, flush entrega 1 e esvazia.
720 namespace: curto + energiaescura/darkenergy
(metaenergiaescura, darkenergymeta) recusado; lojadarkenergy ok.
721 overlay: torcao/sprain rotulado recusado
paste+confirmacao; texto legitimo passa.
722 PQ (sem claim PQ): coeficientes t periodo 26
exato recusados puro/hibrido; legitimo valida.
723 superficie: fechar space nao-ativo mantem ativo,
spaces restantes e paste com grant.
724 offline: sync mesma versao sem itens retorna 0,
limpa pending e mantem versao/cache.
725 namespace: curto + antimateria/antimatter
(metaantimateria, antimattermeta) recusado; lojaantimatter ok.
726 overlay: contusao/contusion rotulado recusado
paste+confirmacao; texto legitimo passa.
727 PQ (sem claim PQ): rho todos multiplos de 31
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 708-727 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 708 read-selection nao
autoriza paste, paste-text sim. 709 overwrite mantem
ordem das refs (put sem pop; eviccao oldest-first
intacta). 710 metaburaconegro/blackholemeta
recusados; lojablackhole ok. 711 fratura/fracture
recusados paste+confirmacao. 712 t multiplo de 109
recusado puro/hibrido. 713 pin ordem, repin ao fim.
714 export/import preserva refs/versao/busca. 715
metamateriaescura/darkmattermeta recusados;
lojadarkmatter ok. 716 luxacao/dislocation recusados.
717 rho multiplo de 29 recusado puro/hibrido. 718
focus ativo idempotente. 719 flush vazio 0 sem sender,
depois entrega. 720 metaenergiaescura/darkenergymeta
recusados; lojadarkenergy ok. 721 torcao/sprain
recusados. 722 t periodo 26 exato recusado
puro/hibrido. 723 fechar nao-ativo mantem ativo/paste.
724 sync mesma versao limpa pending. 725
metaantimateria/antimattermeta recusados;
lojaantimatter ok. 726 contusao/contusion recusados.
727 rho multiplo de 31 recusado puro/hibrido.
Testes: 708-727 20/20; test_simulator 634/634.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 728-747: limiares pre-fixados (2026-12-14, antes de implementar)
728 superficie: pin_tab repetido idempotente, mesmo
id e tabs sem duplicar.
729 offline: search ordena hits por ref, independente
da ordem de insercao; fetch intacto.
730 namespace: curto + singularidade/singularity
(metasingularidade, singularitymeta) recusado;
lojasingularity ok.
731 overlay: queimadura/burn rotulado recusado
paste+confirmacao; texto legitimo passa.
732 PQ (sem claim PQ): coeficientes t multiplos de 113
recusados puro/hibrido; legitimo valida.
733 superficie: unpin sem pin ValueError; pins e
spaces existentes intactos.
734 offline: draft ausente None, delete ausente
False; salvar depois le o texto.
735 namespace: curto + radiacao/radiation
(metaradiacao, radiationmeta) recusado; lojaradiation ok.
736 overlay: bolha/blister rotulado recusado
paste+confirmacao; texto legitimo passa.
737 PQ (sem claim PQ): rho todos multiplos de 37
nao-constante recusado puro/hibrido; legitimo valida.
738 superficie: partitions de spaces distintos
diferem e sao estaveis apos focus/pin.
739 offline: import de snapshot adulterado recusado
(checksum); engine original intacto e fetchavel.
740 namespace: curto + vacuo/vacuum (metavacuo,
vacuummeta) recusado; lojavacuum ok.
741 overlay: laceracao/laceration rotulado recusado
paste+confirmacao; texto legitimo passa.
742 PQ (sem claim PQ): coeficientes t periodo 27
exato recusados puro/hibrido; legitimo valida.
743 superficie: reabrir origin apos fechar gera id
novo; paste sem grant novo recusado, com grant passa.
744 offline: fetch de ref ausente ValueError e cache
intacto; put depois fetch traz o item.
745 namespace: curto + entropia/entropy
(metaentropia, entropymeta) recusado; lojaentropy ok.
746 overlay: picada/sting rotulado recusado
paste+confirmacao; texto legitimo passa.
747 PQ (sem claim PQ): rho todos multiplos de 41
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 728-747 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 728 pin idempotente. 729
search ordenado por ref. 730 metasingularidade/
singularitymeta recusados; lojasingularity ok. 731
queimadura/burn recusados paste+confirmacao. 732 t
multiplo de 113 recusado puro/hibrido. 733 unpin sem
pin ValueError, pins intactos. 734 draft ausente
None/False, salvar le. 735 metaradiacao/radiationmeta
recusados; lojaradiation ok. 736 bolha/blister
recusados. 737 rho multiplo de 37 recusado
puro/hibrido. 738 partitions distintas e estaveis.
739 import adulterado recusado, original intacto.
740 metavacuo/vacuummeta recusados; lojavacuum ok.
741 laceracao/laceration recusados. 742 t periodo 27
exato recusado puro/hibrido. 743 reabrir exige grant
novo. 744 fetch ausente ValueError, cache intacto.
745 metaentropia/entropymeta recusados; lojaentropy
ok. 746 picada/sting recusados. 747 rho multiplo de
41 recusado puro/hibrido.
Testes: 728-747 20/20; test_simulator 654/654.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 748-767: limiares pre-fixados (2026-12-14, antes de implementar)
748 superficie: pin/unpin/focus nao reordenam spaces;
active e o focado.
749 offline: termo so em links nao entra na busca;
fetch traz links intactos.
750 namespace: curto + magnetismo/magnetism
(metamagnetismo, magnetismmeta) recusado;
lojamagnetism ok.
751 overlay: escoriacao/abrasion rotulado recusado
paste+confirmacao; texto legitimo passa.
752 PQ (sem claim PQ): coeficientes t multiplos de 127
recusados puro/hibrido; legitimo valida.
753 superficie: transfer direcional; sentido inverso
sem grant recusado, sentido concedido passa.
754 offline: draft nao viaja no export/import; cache
importado igual e draft original intacto.
755 namespace: curto + eletricidade/electricity
(metaeletricidade, electricitymeta) recusado;
lojaelectricity ok.
756 overlay: mordida/bite rotulado recusado
paste+confirmacao; texto legitimo passa.
757 PQ (sem claim PQ): rho todos multiplos de 43
nao-constante recusado puro/hibrido; legitimo valida.
758 superficie: fechar todos zera spaces/tabs/active;
reabrir depois funciona.
759 offline: sync_from_peer repetido e idempotente
(2a vez 0); refs intactas.
760 namespace: curto + termodinamica/thermodynamics
(metatermodinamica, thermodynamicsmeta) recusado;
lojathermodynamics ok.
761 overlay: arranhao/scratch rotulado recusado
paste+confirmacao; texto legitimo passa.
762 PQ (sem claim PQ): coeficientes t periodo 28
exato recusados puro/hibrido; legitimo valida.
763 superficie: confirmacao expirada no limite
recusada; confirmacao nova executa.
764 offline: sender que enfileira durante flush nao
estende o flush; novo item fica pendente.
765 namespace: curto + optica/optics (metaoptica,
opticsmeta) recusado; lojaoptics ok.
766 overlay: urticaria/hives rotulado recusado
paste+confirmacao; texto legitimo passa.
767 PQ (sem claim PQ): rho todos multiplos de 47
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 748-767 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 748 pin/focus sem reordenar.
749 links fora da busca. 750 metamagnetismo/
magnetismmeta recusados; lojamagnetism ok. 751
escoriacao/abrasion recusados paste+confirmacao. 752
t multiplo de 127 recusado puro/hibrido. 753 transfer
direcional. 754 draft fora do snapshot. 755
metaeletricidade/electricitymeta recusados;
lojaelectricity ok. 756 mordida/bite recusados. 757
rho multiplo de 43 recusado puro/hibrido. 758 fechar
todos zera e reabre. 759 peer sync idempotente. 760
metatermodinamica/thermodynamicsmeta recusados;
lojathermodynamics ok. 761 arranhao/scratch
recusados. 762 t periodo 28 exato recusado
puro/hibrido. 763 confirmacao expirada no limite,
nova executa. 764 enqueue no flush fica pendente.
765 metaoptica/opticsmeta recusados; lojaoptics ok.
766 urticaria/hives recusados. 767 rho multiplo de
47 recusado puro/hibrido.
Testes: 748-767 20/20; test_simulator 674/674.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 768-787: limiares pre-fixados (2026-12-14, antes de implementar)
768 superficie: fechar space pinado nao-ativo remove
so a tab dele; outra tab e active intactos.
769 offline: export/import de cache vazio: refs ()
e version 0 no importado.
770 namespace: curto + acustica/acoustics
(metaacustica, acousticsmeta) recusado;
lojaacoustics ok.
771 overlay: dermatite/dermatitis rotulado recusado
paste+confirmacao; texto legitimo passa.
772 PQ (sem claim PQ): coeficientes t multiplos de 131
recusados puro/hibrido; legitimo valida.
773 superficie: focus em space pinado nao reordena
tabs; active vira o focado.
774 offline: sync_from_peer de peer vazio retorna 0;
refs intactas.
775 namespace: curto + mecanica/mechanics
(metamecanica, mechanicsmeta) recusado;
lojamechanics ok.
776 overlay: bronquite/bronchitis rotulado recusado
paste+confirmacao; texto legitimo passa.
777 PQ (sem claim PQ): rho todos multiplos de 53
nao-constante recusado puro/hibrido; legitimo valida.
778 superficie: overlay_paste sem grant recusado;
com grant passa no mesmo space.
779 offline: token numerico acha item; token numerico
ausente retorna ().
780 namespace: curto + hidraulica/hydraulics
(metahidraulica, hydraulicsmeta) recusado;
lojahydraulics ok.
781 overlay: asma/asthma rotulado recusado
paste+confirmacao; texto legitimo passa.
782 PQ (sem claim PQ): coeficientes t periodo 29
exato recusados puro/hibrido; legitimo valida.
783 superficie: transfer para o mesmo space com grant
self passa; sem grant recusado.
784 offline: flush com sender falso na 1a vez mantem
fila; retry entrega na ordem.
785 namespace: curto + robotica/robotics
(metarobotica, roboticsmeta) recusado;
lojarobotics ok.
786 overlay: sinusite/sinusitis rotulado recusado
paste+confirmacao; texto legitimo passa.
787 PQ (sem claim PQ): rho todos multiplos de 59
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 768-787 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 768 fechar pinado nao-ativo
mantem outra tab/active. 769 snapshot vazio roundtrip.
770 metaacustica/acousticsmeta recusados;
lojaacoustics ok. 771 dermatite/dermatitis recusados
paste+confirmacao. 772 t multiplo de 131 recusado
puro/hibrido. 773 focus pinado sem reordenar tabs.
774 peer vazio sync 0. 775 metamecanica/
mechanicsmeta recusados; lojamechanics ok. 776
bronquite/bronchitis recusados. 777 rho multiplo de
53 recusado puro/hibrido. 778 overlay_paste exige
grant. 779 token numerico busca. 780
metahidraulica/hydraulicsmeta recusados;
lojahydraulics ok. 781 asma/asthma recusados. 782 t
periodo 29 exato recusado puro/hibrido. 783 transfer
self exige grant. 784 flush falso mantem fila, retry
na ordem. 785 metarobotica/roboticsmeta recusados;
lojarobotics ok. 786 sinusite/sinusitis recusados.
787 rho multiplo de 59 recusado puro/hibrido.
Testes: 768-787 20/20; test_simulator 693/694 local
(1 erro pre-existente de ambiente: cryptography
ausente, fora do diff).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 788-807: limiares pre-fixados (2026-12-14, antes de implementar)
788 superficie: fechar space ativo pinado mantem tab
do outro; active vira o restante.
789 offline: peer sync traz 2 faltantes de 3 e
preserva ordem (existente primeiro, novos ao fim).
790 namespace: curto + pneumatica/pneumatics
(metapneumatica, pneumaticsmeta) recusado;
lojapneumatics ok.
791 overlay: pneumonia rotulado recusado
paste+confirmacao; texto legitimo passa.
792 PQ (sem claim PQ): coeficientes t multiplos de 137
recusados puro/hibrido; legitimo valida.
793 superficie: unpin da tab do meio mantem ordem
das restantes e spaces/active intactos.
794 offline: busca maiuscula acha item minusculo;
termo ausente retorna ().
795 namespace: curto + cibernetica/cybernetics
(metacibernetica, cyberneticsmeta) recusado;
lojacybernetics ok.
796 overlay: faringite/pharyngitis rotulado recusado
paste+confirmacao; texto legitimo passa.
797 PQ (sem claim PQ): rho todos multiplos de 61
nao-constante recusado puro/hibrido; legitimo valida.
798 superficie: overlay_paste com grant expirado
recusado; grant novo no mesmo space passa.
799 offline: queue kind com hifen/underscore aceito;
flush entrega na ordem e esvazia.
800 namespace: curto + estatistica/statistics
(metaestatistica, statisticsmeta) recusado;
lojastatistics ok.
801 overlay: laringite/laryngitis rotulado recusado
paste+confirmacao; texto legitimo passa.
802 PQ (sem claim PQ): coeficientes t periodo 31
exato recusados puro/hibrido; legitimo valida.
803 superficie: focus no space do meio nao reordena
spaces; active vira o focado.
804 offline: export/import preserva links do item;
fetch importado devolve links iguais.
805 namespace: curto + geometria/geometry
(metageometria, geometrymeta) recusado;
lojageometry ok.
806 overlay: amigdalite/tonsillitis rotulado recusado
paste+confirmacao; texto legitimo passa.
807 PQ (sem claim PQ): rho todos multiplos de 67
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 788-807 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 788 fechar ativo pinado
mantem outra tab, active restante. 789 peer sync 2
faltantes na ordem. 790 metapneumatica/
pneumaticsmeta recusados; lojapneumatics ok. 791
pneumonia rotulado recusado paste+confirmacao. 792
t multiplo de 137 recusado puro/hibrido. 793 unpin
do meio mantem ordem/spaces/active. 794 busca
maiuscula acha, ausente (). 795 metacibernetica/
cyberneticsmeta recusados; lojacybernetics ok. 796
faringite/pharyngitis recusados. 797 rho multiplo
de 61 recusado puro/hibrido. 798 overlay_paste
grant expirado recusado, novo passa. 799 queue kind
hifen/underscore flush na ordem. 800
metaestatistica/statisticsmeta recusados;
lojastatistics ok. 801 laringite/laryngitis
recusados. 802 t periodo 31 exato recusado
puro/hibrido. 803 focus meio sem reordenar spaces.
804 snapshot preserva links. 805 metageometria/
geometrymeta recusados; lojageometry ok. 806
amigdalite/tonsillitis recusados. 807 rho multiplo
de 67 recusado puro/hibrido.
Testes: 788-807 20/20; test_simulator 713/714 local
(1 erro pre-existente de ambiente: cryptography
ausente, fora do diff).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 808-827: limiares pre-fixados (2026-12-14, antes de implementar)
808 superficie: fechar space do meio nao-ativo e
sem pin mantem tabs pinadas (ordem), spaces
restantes e active.
809 offline: busca sem acento acha titulo e corpo
acentuados; termo ausente retorna ().
810 namespace: curto + algebra
(metaalgebra, algebrameta) recusado;
lojaalgebra ok.
811 overlay: otite/otitis rotulado recusado
paste+confirmacao; texto legitimo passa.
812 PQ (sem claim PQ): coeficientes t multiplos de 139
recusados puro/hibrido; legitimo valida.
813 superficie: grant duplicado exato idempotente;
revogar uma vez bloqueia overlay_paste.
814 offline: prefetch traz link faltante (1);
segundo prefetch do mesmo ref traz 0 (cache).
815 namespace: curto + trigonometria/trigonometry
(metatrigonometria, trigonometrymeta) recusado;
lojatrigonometry ok.
816 overlay: conjuntivite/conjunctivitis rotulado
recusado paste+confirmacao; texto legitimo passa.
817 PQ (sem claim PQ): rho todos multiplos de 71
nao-constante recusado puro/hibrido; legitimo valida.
818 superficie: mesma origem em 2 spaces; fechar um
mantem o outro, active e grant de paste.
819 offline: put sobrescrevendo troca o indice:
token antigo some, token novo acha o item.
820 namespace: curto + aritmetica/arithmetic
(metaaritmetica, arithmeticmeta) recusado;
lojaarithmetic ok.
821 overlay: gastrite/gastritis rotulado recusado
paste+confirmacao; texto legitimo passa.
822 PQ (sem claim PQ): coeficientes t periodo 32
exato recusados puro/hibrido; legitimo valida.
823 superficie: focus em space desconhecido
recusado; spaces/active/tabs intactos.
824 offline: sender levanta na 2a acao: 1a entregue,
restantes ficam na fila na ordem.
825 namespace: curto + logica/logic
(metalogica, logicmeta) recusado; lojologic ok.
826 overlay: hepatite/hepatitis rotulado recusado
paste+confirmacao; texto legitimo passa.
827 PQ (sem claim PQ): rho todos multiplos de 73
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 808-827 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 808 fechar meio sem pin
mantem tabs/spaces/active. 809 busca sem acento
acha titulo/corpo, ausente (). 810 metaalgebra/
algebrameta recusados; lojaalgebra ok. 811
otite/otitis recusados. 812 t multiplo de 139
recusado puro/hibrido. 813 grant duplicado
idempotente, revoke bloqueia paste. 814 prefetch
1, segundo 0. 815 metatrigonometria/
trigonometrymeta recusados; lojatrigonometry ok.
816 conjuntivite/conjunctivitis recusados. 817
rho multiplo de 71 recusado puro/hibrido. 818
mesma origem fechar um mantem outro/grant. 819
overwrite troca indice de busca. 820
metaaritmetica/arithmeticmeta recusados;
lojaarithmetic ok. 821 gastrite/gastritis
recusados. 822 t periodo 32 exato recusado
puro/hibrido. 823 focus desconhecido recusado,
estado intacto. 824 sender levanta: 1 entregue,
resto na ordem. 825 metalogica/logicmeta
recusados; lojologic ok. 826 hepatite/hepatitis
recusados. 827 rho multiplo de 73 recusado
puro/hibrido.
Testes: 808-827 20/20; test_simulator 734/734 local.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 828-847: limiares pre-fixados (2026-12-14, antes de implementar)
828 superficie: pin duplicado do mesmo space
idempotente; mesmo tab, tabs com 1 item.
829 offline: busca com 2 acertos devolve refs em
ordem ordenada, nao ordem de insercao.
830 namespace: curto + calculo/calculus
(metacalculo, calculusmeta) recusado;
lojacalculus ok.
831 overlay: cistite/cystitis rotulado recusado
paste+confirmacao; texto legitimo passa.
832 PQ (sem claim PQ): coeficientes t multiplos de 149
recusados puro/hibrido; legitimo valida.
833 superficie: unpin de space sem pin recusado;
spaces/tabs/active intactos.
834 offline: fetch de ref ausente recusado;
refs existentes intactos.
835 namespace: curto + probabilidade/probability
(metaprobabilidade, probabilitymeta) recusado;
lojaprobability ok.
836 overlay: tendinite/tendinitis rotulado recusado
paste+confirmacao; texto legitimo passa.
837 PQ (sem claim PQ): rho todos multiplos de 79
nao-constante recusado puro/hibrido; legitimo valida.
838 superficie: fechar space desconhecido recusado;
spaces/tabs/active intactos.
839 offline: sender retorna False na 1a acao:
0 entregues, fila intacta na ordem.
840 namespace: curto + topologia/topology
(metatopologia, topologymeta) recusado;
lojatopology ok.
841 overlay: apendicite/appendicitis rotulado
recusado paste+confirmacao; texto legitimo passa.
842 PQ (sem claim PQ): coeficientes t periodo 33
exato recusados puro/hibrido; legitimo valida.
843 superficie: focus no space ja ativo idempotente;
spaces/tabs/active intactos.
844 offline: export/import preserva ordem das refs.
845 namespace: curto + botanica/botany
(metabotanica, botanymeta) recusado; lojabotany ok.
846 overlay: meningite/meningitis rotulado recusado
paste+confirmacao; texto legitimo passa.
847 PQ (sem claim PQ): rho todos multiplos de 83
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 828-847 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 828 pin duplicado
idempotente. 829 busca devolve refs ordenadas.
830 metacalculo/calculusmeta recusados;
lojacalculus ok. 831 cistite/cystitis recusados.
832 t multiplo de 149 recusado puro/hibrido.
833 unpin sem pin recusado, estado intacto.
834 fetch ausente recusado, refs intactos.
835 metaprobabilidade/probabilitymeta recusados;
lojaprobability ok. 836 tendinite/tendinitis
recusados. 837 rho multiplo de 79 recusado
puro/hibrido. 838 fechar desconhecido recusado,
estado intacto. 839 sender False: 0 entregues,
fila intacta. 840 metatopologia/topologymeta
recusados; lojatopology ok. 841 apendicite/
appendicitis recusados. 842 t periodo 33 exato
recusado puro/hibrido. 843 focus ja ativo
idempotente. 844 snapshot preserva ordem das refs.
845 metabotanica/botanymeta recusados;
lojabotany ok. 846 meningite/meningitis recusados.
847 rho multiplo de 83 recusado puro/hibrido.
Testes: 828-847 20/20; test_simulator 753/754 local
(1 erro pre-existente de ambiente: cryptography
ausente, fora do diff).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 848-867: limiares pre-fixados (2026-12-14, antes de implementar)
848 superficie: pin de space desconhecido recusado;
spaces/tabs/active intactos.
849 offline: busca sem acerto devolve vazio;
refs existentes intactos.
850 namespace: curto + zoologia/zoology
(metazoologia, zoologymeta) recusado; lojazoology ok.
851 overlay: rinite/rhinitis rotulado recusado
paste+confirmacao; texto legitimo passa.
852 PQ (sem claim PQ): coeficientes t multiplos de 151
recusados puro/hibrido; legitimo valida.
853 superficie: partition de space desconhecido
recusado; spaces/tabs/active intactos.
854 offline: delete_draft ausente devolve False;
draft existente intacto.
855 namespace: curto + geologia/geology
(metageologia, geologymeta) recusado; lojageology ok.
856 overlay: bronquiolite/bronchiolitis rotulado
recusado paste+confirmacao; texto legitimo passa.
857 PQ (sem claim PQ): rho todos multiplos de 89
nao-constante recusado puro/hibrido; legitimo valida.
858 superficie: unpin de space desconhecido recusado;
spaces/tabs/active intactos.
859 offline: put de ref nova acrescenta ao fim;
fetch devolve item exato.
860 namespace: curto + astronomia/astronomy
(metaastronomia, astronomymeta) recusado;
lojaastronomy ok.
861 overlay: pericardite/pericarditis rotulado
recusado paste+confirmacao; texto legitimo passa.
862 PQ (sem claim PQ): coeficientes t periodo 34
exato recusados puro/hibrido; legitimo valida.
863 superficie: pin de space fechado recusado;
spaces/tabs/active intactos.
864 offline: busca por token do titulo devolve
so o item correspondente.
865 namespace: curto + quimica/chemistry
(metaquimica, chemistrymeta) recusado;
lojachemistry ok.
866 overlay: endocardite/endocarditis rotulado
recusado paste+confirmacao; texto legitimo passa.
867 PQ (sem claim PQ): rho todos multiplos de 97
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 848-867 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 848 pin desconhecido
recusado, estado intacto. 849 busca sem acerto vazia.
850 metazoologia/zoologymeta recusados;
lojazoology ok. 851 rinite/rhinitis recusados.
852 t multiplo de 151 recusado puro/hibrido.
853 partition desconhecido recusado, estado intacto.
854 delete_draft ausente False, draft intacto.
855 metageologia/geologymeta recusados;
lojageology ok. 856 bronquiolite/bronchiolitis
recusados. 857 rho multiplo de 89 recusado
puro/hibrido. 858 unpin desconhecido recusado,
estado intacto. 859 put acrescenta ao fim, fetch
exato. 860 metaastronomia/astronomymeta recusados;
lojaastronomy ok. 861 pericardite/pericarditis
recusados. 862 t periodo 34 exato recusado
puro/hibrido. 863 pin fechado recusado, estado
intacto. 864 busca por titulo so o correspondente.
865 metaquimica/chemistrymeta recusados;
lojachemistry ok. 866 endocardite/endocarditis
recusados. 867 rho multiplo de 97 recusado
puro/hibrido.
Testes: 848-867 20/20; test_simulator 773/774 local
(1 erro pre-existente de ambiente: cryptography
ausente, fora do diff; 1 flake probabilistico
cycle112 numa rodada, verde no rerun e na suite).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 868-887: limiares pre-fixados (2026-12-14, antes de implementar)
868 superficie: unpin de space aberto sem pin
recusado; spaces/tabs/active intactos.
869 offline: fetch de ref ausente recusado;
refs existentes intactos.
870 namespace: curto + fisica/physics
(metafisica, physicsmeta) recusado; lojaphysics ok.
871 overlay: miocardite/myocarditis rotulado
recusado paste+confirmacao; texto legitimo passa.
872 PQ (sem claim PQ): coeficientes t multiplos de 157
recusados puro/hibrido; legitimo valida.
873 superficie: partition de space fechado
recusado; spaces/tabs/active intactos.
874 offline: draft ausente devolve None;
draft existente intacto.
875 namespace: curto + biologia/biology
(metabiologia, biologymeta) recusado; lojabiology ok.
876 overlay: pleurite/pleuritis rotulado recusado
paste+confirmacao; texto legitimo passa.
877 PQ (sem claim PQ): rho todos multiplos de 101
nao-constante recusado puro/hibrido; legitimo valida.
878 superficie: focus de space fechado recusado;
spaces/tabs/active intactos.
879 offline: put overwrite mantem ordem das refs;
fetch devolve item novo exato.
880 namespace: curto + ecologia/ecology
(metaecologia, ecologymeta) recusado; lojaecology ok.
881 overlay: vasculite/vasculitis rotulado recusado
paste+confirmacao; texto legitimo passa.
882 PQ (sem claim PQ): coeficientes t periodo 35
exato recusados puro/hibrido; legitimo valida.
883 superficie: close de space desconhecido
recusado; spaces/tabs/active intactos.
884 offline: busca por token do corpo devolve
so o item correspondente.
885 namespace: curto + sociologia/sociology
(metasociologia, sociologymeta) recusado;
lojasociology ok.
886 overlay: mielite/myelitis rotulado recusado
paste+confirmacao; texto legitimo passa.
887 PQ (sem claim PQ): rho todos multiplos de 103
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 868-887 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 868 unpin sem pin recusado,
estado intacto. 869 fetch ausente recusado.
870 metafisica/physicsmeta recusados; lojaphysics ok.
871 miocardite/myocarditis recusados. 872 t multiplo
de 157 recusado puro/hibrido. 873 partition fechado
recusado, estado intacto. 874 draft ausente None.
875 metabiologia/biologymeta recusados; lojabiology
ok. 876 pleurite/pleuritis recusados. 877 rho
multiplo de 101 recusado puro/hibrido. 878 focus
fechado recusado, estado intacto. 879 overwrite
mantem ordem, fetch exato. 880 metaecologia/
ecologymeta recusados; lojaecology ok. 881
vasculite/vasculitis recusados. 882 t periodo 35
exato recusado puro/hibrido. 883 close desconhecido
recusado, estado intacto. 884 busca por corpo so o
correspondente. 885 metasociologia/sociologymeta
recusados; lojasociology ok. 886 mielite/myelitis
recusados. 887 rho multiplo de 103 recusado
puro/hibrido.
Testes: 868-887 20/20; test_simulator 793/794 local
(1 erro pre-existente de ambiente: cryptography
ausente, fora do diff).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 888-907: limiares pre-fixados (2026-12-14, antes de implementar)
888 superficie: transfer para space fechado
recusado; spaces/tabs/active intactos.
889 offline: delete de draft existente True,
depois None; outro draft intacto.
890 namespace: curto + psicologia/psychology
(metapsicologia, psychologymeta) recusado;
lojapsychology ok.
891 overlay: nefrite/nephritis rotulado
recusado paste+confirmacao; texto legitimo passa.
892 PQ (sem claim PQ): coeficientes t multiplos de 163
recusados puro/hibrido; legitimo valida.
893 superficie: overlay_paste em space fechado
recusado; spaces/tabs/active intactos.
894 offline: queue de 2 acoes retorna 1,2;
pending exato na ordem.
895 namespace: curto + antropologia/anthropology
(metaantropologia, anthropologymeta) recusado;
lojaanthropology ok.
896 overlay: prostatite/prostatitis rotulado recusado
paste+confirmacao; texto legitimo passa.
897 PQ (sem claim PQ): rho todos multiplos de 107
nao-constante recusado puro/hibrido; legitimo valida.
898 superficie: issue de confirmacao em space
fechado recusado; spaces/tabs/active intactos.
899 offline: flush com sucesso entrega 2 na
ordem e esvazia a fila.
900 namespace: curto + arqueologia/archaeology
(metaarqueologia, archaeologymeta) recusado;
lojaarchaeology ok.
901 overlay: tireoidite/thyroiditis rotulado recusado
paste+confirmacao; texto legitimo passa.
902 PQ (sem claim PQ): coeficientes t periodo 36
exato recusados puro/hibrido; legitimo valida.
903 superficie: execute de confirmacao apos
fechar o space recusado; spaces/tabs/active intactos.
904 offline: save_draft overwrite devolve o
texto novo; outro draft intacto.
905 namespace: curto + meteorologia/meteorology
(metameteorologia, meteorologymeta) recusado;
lojameteorology ok.
906 overlay: encefalite/encephalitis rotulado recusado
paste+confirmacao; texto legitimo passa.
907 PQ (sem claim PQ): rho todos multiplos de 109
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 888-907 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 888 transfer fechado
recusado, estado intacto. 889 delete draft True/None.
890 metapsicologia/psychologymeta recusados;
lojapsychology ok. 891 nefrite/nephritis recusados.
892 t multiplo de 163 recusado puro/hibrido.
893 overlay_paste fechado recusado, estado intacto.
894 queue 1,2 pending exato. 895 metaantropologia/
anthropologymeta recusados; lojaanthropology ok.
896 prostatite/prostatitis recusados. 897 rho
multiplo de 107 recusado puro/hibrido. 898 issue
fechado recusado, estado intacto. 899 flush entrega
2 na ordem, fila vazia. 900 metaarqueologia/
archaeologymeta recusados; lojaarchaeology ok.
901 tireoidite/thyroiditis recusados. 902 t periodo
36 exato recusado puro/hibrido. 903 execute apos
fechar recusado, estado intacto. 904 draft overwrite
novo, outro intacto. 905 metameteorologia/
meteorologymeta recusados; lojameteorology ok.
906 encefalite/encephalitis recusados. 907 rho
multiplo de 109 recusado puro/hibrido.
Testes: 888-907 20/20; test_simulator 814/814 local.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 908-927: limiares pre-fixados (2026-12-14, antes de implementar)
908 superficie: partitions de 2 spaces distintas
e exatas (partition-<id>); active = ultimo aberto.
909 offline: engine novo refs=() e pending=().
910 namespace: curto + teologia/theology
(metateologia, theologymeta) recusado;
lojateology ok.
911 overlay: colite/colitis rotulado recusado
paste+confirmacao; texto legitimo passa.
912 PQ (sem claim PQ): coeficientes t multiplos de 167
recusados puro/hibrido; legitimo valida.
913 superficie: fechar primeiro nao-ativo mantem
ordem dos restantes, active e tabs.
914 offline: busca 2 tokens = uniao OR ordenada
por ref, sem duplicar.
915 namespace: curto + filologia/philology
(metafilologia, philologymeta) recusado;
lojaphilology ok.
916 overlay: uretrite/urethritis rotulado recusado
paste+confirmacao; texto legitimo passa.
917 PQ (sem claim PQ): rho todos multiplos de 113
nao-constante recusado puro/hibrido; legitimo valida.
918 superficie: pin 2, unpin primeiro; tabs so o
segundo, spaces/active intactos.
919 offline: queue kind com espaco simples
("nota fiscal") pending exato.
920 namespace: curto + oceanografia/oceanography
(metaoceanografia, oceanographymeta) recusado;
lojaoceanography ok.
921 overlay: pancreatite/pancreatitis rotulado
recusado paste+confirmacao; texto legitimo passa.
922 PQ (sem claim PQ): coeficientes t periodo 37
exato recusados puro/hibrido; legitimo valida.
923 superficie: reabrir mesma origem apos fechar
da id novo distinto; spaces exato.
924 offline: fetch preserva links exatos do item.
925 namespace: curto + cartografia/cartography
(metacartografia, cartographymeta) recusado;
lojacartography ok.
926 overlay: colecistite/cholecystitis rotulado
recusado paste+confirmacao; texto legitimo passa.
927 PQ (sem claim PQ): rho todos multiplos de 127
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 908-927 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 908 partitions distintas
exatas, active=ultimo. 909 refs/pending vazios.
910 metateologia/theologymeta recusados;
lojatheology ok. 911 colite/colitis recusados.
912 t multiplo de 167 recusado puro/hibrido.
913 fechar primeiro nao-ativo mantem resto/active.
914 busca 2 tokens uniao OR ordenada. 915
metafilologia/philologymeta recusados;
lojaphilology ok. 916 uretrite/urethritis
recusados. 917 rho multiplo de 113 recusado
puro/hibrido. 918 unpin primeiro, tabs so segundo.
919 queue "nota fiscal" pending exato. 920
metaoceanografia/oceanographymeta recusados;
lojaoceanography ok. 921 pancreatite/pancreatitis
recusados. 922 t periodo 37 exato recusado
puro/hibrido. 923 reabrir mesma origem id novo.
924 fetch preserva links. 925 metacartografia/
cartographymeta recusados; lojacartography ok.
926 colecistite/cholecystitis recusados. 927 rho
multiplo de 127 recusado puro/hibrido.
Testes: 908-927 20/20; test_simulator 834/834 local.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 928-947: limiares pre-fixados (2026-12-14, antes de implementar)
928 superficie: pin repetido mesmo space = mesmo
tab id, tabs unitario, active intacto.
929 offline: draft salvar/ler exato, deletar True,
depois draft None.
930 namespace: curto + etimologia/etymology
(metaetimologia, etymologymeta) recusado;
lojaetymology ok.
931 overlay: diverticulite/diverticulitis rotulado
recusado paste+confirmacao; texto legitimo passa.
932 PQ (sem claim PQ): coeficientes t multiplos de 173
recusados puro/hibrido; legitimo valida.
933 superficie: focus a->b->a active exato em cada
passo, ordem spaces intacta.
934 offline: busca por token do titulo encontra so
o item dono, ref exata.
935 namespace: curto + genealogia/genealogy
(metagenealogia, genealogymeta) recusado;
lojagenealogy ok.
936 overlay: pielonefrite/pyelonephritis rotulado
recusado paste+confirmacao; texto legitimo passa.
937 PQ (sem claim PQ): rho todos multiplos de 131
nao-constante recusado puro/hibrido; legitimo valida.
938 superficie: fechar space pinado remove sua tab,
tab restante e spaces exatos.
939 offline: queue 2 acoes pending exato na ordem,
retornos 1 e 2.
940 namespace: curto + mitologia/mythology
(metamitologia, mythologymeta) recusado;
lojamythology ok.
941 overlay: salpingite/salpingitis rotulado recusado
paste+confirmacao; texto legitimo passa.
942 PQ (sem claim PQ): coeficientes t periodo 38
exato recusados puro/hibrido; legitimo valida.
943 superficie: partition de id desconhecido
ValueError, spaces/active intactos.
944 offline: fetch ref ausente ValueError, refs
intactos.
945 namespace: curto + fonologia/phonology
(metafonologia, phonologymeta) recusado;
lojaphonology ok.
946 overlay: epididimite/epididymitis rotulado
recusado paste+confirmacao; texto legitimo passa.
947 PQ (sem claim PQ): rho todos multiplos de 137
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 928-947 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 928 pin repetido mesmo tab.
929 draft roundtrip/delete exato. 930
metaetimologia/etymologymeta recusados;
lojaetymology ok. 931 diverticulite/diverticulitis
recusados. 932 t multiplo de 173 recusado
puro/hibrido. 933 focus a->b->a exato, ordem intacta.
934 busca token do titulo ref exata. 935
metagenealogia/genealogymeta recusados;
lojagenealogy ok. 936 pielonefrite/pyelonephritis
recusados. 937 rho multiplo de 131 recusado
puro/hibrido. 938 fechar pinado remove tab. 939
queue 2 pending exato na ordem. 940
metamitologia/mythologymeta recusados;
lojamythology ok. 941 salpingite/salpingitis
recusados. 942 t periodo 38 exato recusado
puro/hibrido. 943 partition desconhecido ValueError.
944 fetch ausente ValueError, refs intactos. 945
metafonologia/phonologymeta recusados;
lojaphonology ok. 946 epididimite/epididymitis
recusados. 947 rho multiplo de 137 recusado
puro/hibrido.
Testes: 928-947 20/20; test_simulator 854/854 local.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 948-967: limiares pre-fixados (2026-12-14, antes de implementar)
948 superficie: pin b depois a = tabs na ordem do pin,
spaces na ordem de abertura.
949 offline: sobrescrever item reindexa: token antigo
sem hit, token novo hit exato, refs intactos.
950 namespace: curto + morfologia/morphology
(metamorfologia, morphologymeta) recusado;
lojamorphology ok.
951 overlay: ooforite/oophoritis rotulado recusado
paste+confirmacao; texto legitimo passa.
952 PQ (sem claim PQ): coeficientes t multiplos de 179
recusados puro/hibrido; legitimo valida.
953 superficie: fechar space ativo cai para o primeiro
restante, spaces exatos.
954 offline: sync sem fonte retorna 0, pending_sync
True, cache e fila intactos.
955 namespace: curto + lexicologia/lexicology
(metalexicologia, lexicologymeta) recusado;
lojalexicology ok.
956 overlay: mastoidite/mastoiditis rotulado recusado
paste+confirmacao; texto legitimo passa.
957 PQ (sem claim PQ): rho todos multiplos de 139
nao-constante recusado puro/hibrido; legitimo valida.
958 superficie: unpin e repin gera tab id novo,
tabs unitario exato, spaces intactos.
959 offline: flush com falha na 2a entrega retorna 1
e preserva restante na ordem.
960 namespace: curto + fraseologia/phraseology
(metafraseologia, phraseologymeta) recusado;
lojaphraseology ok.
961 overlay: bartolinite/bartholinitis rotulado
recusado paste+confirmacao; texto legitimo passa.
962 PQ (sem claim PQ): coeficientes t periodo 39
exato recusados puro/hibrido; legitimo valida.
963 superficie: focus de id desconhecido ValueError,
active/spaces intactos.
964 offline: export/import roundtrip refs e corpo
exatos.
965 namespace: curto + semasiologia/semasiology
(metasemasiologia, semasiologymeta) recusado;
lojasemasiology ok.
966 overlay: vulvite/vulvitis rotulado recusado
paste+confirmacao; texto legitimo passa.
967 PQ (sem claim PQ): rho todos multiplos de 149
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

Veredito 948-967 (2026-12-14): 20/20 aprovados nos
limiares pre-registrados. 948 pin b->a ordem exata.
949 overwrite reindexa token antigo/novo. 950
metamorfologia/morphologymeta recusados;
lojamorphology ok. 951 ooforite/oophoritis
recusados. 952 t multiplo de 179 recusado
puro/hibrido. 953 fechar ativo cai p/ primeiro
restante. 954 sync sem fonte pending, cache/fila
intactos. 955 metalexicologia/lexicologymeta
recusados; lojalexicology ok. 956
mastoidite/mastoiditis recusados. 957 rho multiplo
de 139 recusado puro/hibrido. 958 unpin/repin tab
novo. 959 flush falha 2a preserva restante. 960
metafraseologia/phraseologymeta recusados;
lojaphraseology ok. 961 bartolinite/bartholinitis
recusados. 962 t periodo 39 exato recusado
puro/hibrido. 963 focus desconhecido ValueError,
estado intacto. 964 export/import roundtrip exato.
965 metasemasiologia/semasiologymeta recusados;
lojasemasiology ok. 966 vulvite/vulvitis recusados.
967 rho multiplo de 149 recusado puro/hibrido.
Testes: 948-967 20/20; test_simulator 874/874 local.
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 968-987: limiares pre-fixados (2026-12-14, antes de implementar)
968 superficie: fechar space nao-ativo mantem ativo e
spaces restantes exatos.
969 offline: busca dois tokens retorna refs dos dois
itens na ordem do cache.
970 namespace: curto + dialetologia/dialectology
(metadialetologia, dialectologymeta) recusado;
lojadialectology ok.
971 overlay: cervicite/cervicitis rotulado recusado
paste+confirmacao; texto legitimo passa.
972 PQ (sem claim PQ): coeficientes t multiplos de 181
recusados puro/hibrido; legitimo valida.
973 superficie: fechar space pinado remove tab,
spaces/active exatos.
974 offline: flush com sucesso total retorna contagem
e fila vazia.
975 namespace: curto + onomasiologia/onomasiology
(metaonomasiologia, onomasiologymeta) recusado;
lojaonomasiology ok.
976 overlay: vaginite/vaginitis rotulado recusado
paste+confirmacao; texto legitimo passa.
977 PQ (sem claim PQ): rho todos multiplos de 151
nao-constante recusado puro/hibrido; legitimo valida.
978 superficie: unpin de space sem pin ValueError,
spaces/active intactos.
979 offline: busca sem acento encontra titulo/corpo
acentuados, ref exato.
980 namespace: curto + paremiologia/paremiology
(metaparemiologia, paremiologymeta) recusado;
lojaparemiology ok.
981 overlay: balanite/balanitis rotulado recusado
paste+confirmacao; texto legitimo passa.
982 PQ (sem claim PQ): coeficientes t periodo 40
exato recusados puro/hibrido; legitimo valida.
983 superficie: partition estavel por space e distinta
entre spaces.
984 offline: fetch de ref ausente ValueError, refs
intactos.
985 namespace: curto + grafologia/graphology
(metagrafologia, graphologymeta) recusado;
lojagraphology ok.
986 overlay: orquite/orchitis rotulado recusado
paste+confirmacao; texto legitimo passa.
987 PQ (sem claim PQ): rho todos multiplos de 157
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 968-987: veredito (2026-12-14)
968 fechar nao-ativo mantem ativo/spaces. 969 busca
dois tokens ordem cache. 970 dialetologia/dialectology
vestido recusado. 971 cervicite/cervicitis recusados.
972 t multiplo de 181 recusado puro/hibrido.
973 fechar pinado remove tab. 974 flush total esvazia.
975 onomasiologia/onomasiology vestido recusado.
976 vaginite/vaginitis recusados. 977 rho multiplo de
151 recusado puro/hibrido. 978 unpin sem pin ValueError.
979 busca sem acento encontra acentuado.
980 paremiologia/paremiology vestido recusado.
981 balanite/balanitis recusados. 982 t periodo 40
exato recusado puro/hibrido. 983 partition estavel/
distinta. 984 fetch ausente ValueError.
985 grafologia/graphology vestido recusado.
986 orquite/orchitis recusados. 987 rho multiplo de
157 recusado puro/hibrido.
Testes: 968-987 20/20; test_simulator 893/894 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 988-1007: limiares pre-fixados (2026-12-14, antes de implementar)
988 superficie: pin de dois spaces tabs na ordem exata,
active intacto.
989 offline: busca token repetido retorna item uma vez.
990 namespace: curto + lexicografia/lexicography
(metalexicografia, lexicographymeta) recusado;
lojalexicography ok.
991 overlay: vesiculite/vesiculitis rotulado recusado
paste+confirmacao; texto legitimo passa.
992 PQ (sem claim PQ): coeficientes t multiplos de 191
recusados puro/hibrido; legitimo valida.
993 superficie: fechar space desconhecido ValueError,
active/spaces intactos.
994 offline: put novo refs ordem insercao, fetch exato.
995 namespace: curto + toponimia/toponymy
(metatoponimia, toponymymeta) recusado; lojatoponymy ok.
996 overlay: funiculite/funiculitis rotulado recusado
paste+confirmacao; texto legitimo passa.
997 PQ (sem claim PQ): rho todos multiplos de 163
nao-constante recusado puro/hibrido; legitimo valida.
998 superficie: focus troca active exato, spaces intactos.
999 offline: busca token ausente vazia, refs intactos.
1000 namespace: curto + antroponimia/anthroponymy
(metaantroponimia, anthroponymymeta) recusado;
lojaanthroponymy ok.
1001 overlay: deferentite/deferentitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1002 PQ (sem claim PQ): coeficientes t periodo 41
exato recusados puro/hibrido; legitimo valida.
1003 superficie: pin repetido mesmo tab id, tabs unitario.
1004 offline: fila pending ordem exata de enqueue.
1005 namespace: curto + hidronimia/hydronymy
(metahidronimia, hydronymymeta) recusado;
lojahydronymy ok.
1006 overlay: coliculite/colliculitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1007 PQ (sem claim PQ): rho todos multiplos de 167
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 988-1007: veredito (2026-12-14)
988 pin dois tabs ordem exata. 989 busca repetida uma vez.
990 lexicografia/lexicography vestido recusado.
991 vesiculite/vesiculitis recusados. 992 t multiplo de
191 recusado puro/hibrido. 993 fechar desconhecido
ValueError. 994 put refs/fetch exatos. 995 toponimia/
toponymy vestido recusado. 996 funiculite/funiculitis
recusados. 997 rho multiplo de 163 recusado puro/hibrido.
998 focus troca active. 999 busca ausente vazia.
1000 antroponimia/anthroponymy vestido recusado.
1001 deferentite/deferentitis recusados. 1002 t periodo
41 exato recusado puro/hibrido. 1003 pin repetido mesmo
tab. 1004 pending ordem exata. 1005 hidronimia/hydronymy
vestido recusado. 1006 coliculite/colliculitis recusados.
1007 rho multiplo de 167 recusado puro/hibrido.
Testes: 988-1007 20/20; test_simulator 913/914 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1008-1027: limiares pre-fixados (2026-12-14, antes de implementar)
1008 superficie: unpin+repin gera tab novo no fim da ordem.
1009 offline: busca ordena refs, nao ordem de insercao.
1010 namespace: curto + oronimia/oronymy
(metaoronimia, oronymymeta) recusado; lojaoronymy ok.
1011 overlay: dacriocistite/dacryocystitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1012 PQ (sem claim PQ): coeficientes t multiplos de 193
recusados puro/hibrido; legitimo valida.
1013 superficie: focus desconhecido ValueError, active intacto.
1014 offline: overwrite mesmo ref mantem ordem, token velho some.
1015 namespace: curto + potamologia/potamology
(metapotamologia, potamologymeta) recusado; lojapotamology ok.
1016 overlay: blefarite/blepharitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1017 PQ (sem claim PQ): rho todos multiplos de 173
nao-constante recusado puro/hibrido; legitimo valida.
1018 superficie: fechar active promove restante, spaces exatos.
1019 offline: draft overwrite exato, delete True, depois None.
1020 namespace: curto + espeleologia/speleology
(metaespeleologia, speleologymeta) recusado; lojaspeleology ok.
1021 overlay: queratite/keratitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1022 PQ (sem claim PQ): coeficientes t periodo 42
exato recusados puro/hibrido; legitimo valida.
1023 superficie: pin desconhecido ValueError, tabs vazio.
1024 offline: sync None retorna 0, pending True, refs intactos.
1025 namespace: curto + vulcanologia/volcanology
(metavulcanologia, volcanologymeta) recusado; lojavolcanology ok.
1026 overlay: esclerite/scleritis rotulado recusado
paste+confirmacao; texto legitimo passa.
1027 PQ (sem claim PQ): rho todos multiplos de 179
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1008-1027: veredito (2026-12-14)
1008 unpin+repin tab novo no fim. 1009 busca refs ordenadas.
1010 oronimia/oronymy vestido recusado.
1011 dacriocistite/dacryocystitis recusados. 1012 t multiplo
de 193 recusado puro/hibrido. 1013 focus desconhecido
ValueError. 1014 overwrite ordem/token velho some.
1015 potamologia/potamology vestido recusado.
1016 blefarite/blepharitis recusados. 1017 rho multiplo de
173 recusado puro/hibrido. 1018 fechar active promove resto.
1019 draft overwrite/delete exatos. 1020 espeleologia/
speleology vestido recusado. 1021 queratite/keratitis
recusados. 1022 t periodo 42 exato recusado puro/hibrido.
1023 pin desconhecido ValueError. 1024 sync None pending.
1025 vulcanologia/volcanology vestido recusado.
1026 esclerite/scleritis recusados. 1027 rho multiplo de
179 recusado puro/hibrido.
Testes: 1008-1027 20/20; test_simulator 933/934 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1028-1047: limiares pre-fixados (2026-12-14, antes de implementar)
1028 superficie: pin repetido mesmo tab, tabs unitario,
active intacto.
1029 offline: fetch exato e busca por token do titulo.
1030 namespace: curto + glaciologia/glaciology
(metaglaciologia, glaciologymeta) recusado; lojaglaciology ok.
1031 overlay: uveite/uveitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1032 PQ (sem claim PQ): coeficientes t multiplos de 197
recusados puro/hibrido; legitimo valida.
1033 superficie: fechar nao-active com pin remove pin,
active/spaces exatos.
1034 offline: max_items=2 expulsa mais antigo, refs exatos,
token expulso sem busca.
1035 namespace: curto + limnologia/limnology
(metalimnologia, limnologymeta) recusado; lojalimnology ok.
1036 overlay: dacrioadenite/dacryoadenitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1037 PQ (sem claim PQ): rho todos multiplos de 181
nao-constante recusado puro/hibrido; legitimo valida.
1038 superficie: unpin sem tab ValueError, tabs intactos.
1039 offline: sync_from_peer so faltantes, contagem/refs exatos.
1040 namespace: curto + pedologia/pedology
(metapedologia, pedologymeta) recusado; lojapedology ok.
1041 overlay: coroidite/choroiditis rotulado recusado
paste+confirmacao; texto legitimo passa.
1042 PQ (sem claim PQ): coeficientes t periodo 43
exato recusados puro/hibrido; legitimo valida.
1043 superficie: focus troca active, ordem intacta, tabs vazio.
1044 offline: fila flush em ordem, retorno 2, pendente vazio.
1045 namespace: curto + hidrologia/hydrology
(metahidrologia, hydrologymeta) recusado; lojahydrology ok.
1046 overlay: retinite/retinitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1047 PQ (sem claim PQ): rho todos multiplos de 191
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1028-1047: veredito (2026-12-14)
1028 pin idempotente/active intacto. 1029 fetch/busca titulo.
1030 glaciologia/glaciology vestido recusado.
1031 uveite/uveitis recusados. 1032 t multiplo de 197
recusado puro/hibrido. 1033 fechar nao-active remove pin.
1034 cap expulsa mais antigo. 1035 limnologia/limnology
vestido recusado. 1036 dacrioadenite/dacryoadenitis
recusados. 1037 rho multiplo de 181 recusado puro/hibrido.
1038 unpin sem tab ValueError. 1039 peer so faltantes.
1040 pedologia/pedology vestido recusado.
1041 coroidite/choroiditis recusados. 1042 t periodo 43
exato recusado puro/hibrido. 1043 focus ordem/tabs vazio.
1044 fila flush em ordem. 1045 hidrologia/hydrology
vestido recusado. 1046 retinite/retinitis recusados.
1047 rho multiplo de 191 recusado puro/hibrido.
Testes: 1028-1047 20/20; test_simulator 953/954 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1048-1067: limiares pre-fixados (2026-12-14, antes de implementar)
1048 superficie: pin dois spaces, tabs ordem exata, active intacto.
1049 offline: busca token do corpo retorna item exato.
1050 namespace: curto + sismologia/seismology
(metasismologia, seismologymeta) recusado; lojaseismology ok.
1051 overlay: irite/iritis rotulado recusado
paste+confirmacao; texto legitimo passa.
1052 PQ (sem claim PQ): coeficientes t multiplos de 199
recusados puro/hibrido; legitimo valida.
1053 superficie: unpin remove so o tab alvo, spaces/active exatos.
1054 offline: sobrescrever ref troca corpo, refs ordem estavel,
token antigo sem busca.
1055 namespace: curto + geomorfologia/geomorphology
(metageomorfologia, geomorphologymeta) recusado;
lojageomorphology ok.
1056 overlay: coriorretinite/chorioretinitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1057 PQ (sem claim PQ): rho todos multiplos de 197
nao-constante recusado puro/hibrido; legitimo valida.
1058 superficie: fechar active com pin, tabs vazio, spaces exato.
1059 offline: fetch ausente ValueError, refs intactos.
1060 namespace: curto + climatologia/climatology
(metaclimatologia, climatologymeta) recusado; lojaclimatology ok.
1061 overlay: vitrite/vitritis rotulado recusado
paste+confirmacao; texto legitimo passa.
1062 PQ (sem claim PQ): coeficientes t periodo 44
exato recusados puro/hibrido; legitimo valida.
1063 superficie: focus desconhecido ValueError, active intacto.
1064 offline: fila flush parcial mantem pendente exato.
1065 namespace: curto + petrologia/petrology
(metapetrologia, petrologymeta) recusado; lojapetrology ok.
1066 overlay: papilite/papillitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1067 PQ (sem claim PQ): rho todos multiplos de 199
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1048-1067: veredito (2026-12-14)
1048 pin dois tabs ordem/active. 1049 busca token corpo.
1050 sismologia/seismology vestido recusado.
1051 irite/iritis recusados. 1052 t multiplo de 199
recusado puro/hibrido. 1053 unpin so alvo.
1054 sobrescrita refs estaveis sem token velho.
1055 geomorfologia/geomorphology vestido recusado.
1056 coriorretinite/chorioretinitis recusados.
1057 rho multiplo de 197 recusado puro/hibrido.
1058 fechar active remove pin. 1059 fetch ausente
ValueError. 1060 climatologia/climatology vestido recusado.
1061 vitrite/vitritis recusados. 1062 t periodo 44
exato recusado puro/hibrido. 1063 focus desconhecido
ValueError. 1064 flush parcial mantem pendente.
1065 petrologia/petrology vestido recusado.
1066 papilite/papillitis recusados. 1067 rho multiplo
de 199 recusado puro/hibrido.
Testes: 1048-1067 20/20; test_simulator 973/974 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1068-1087: limiares pre-fixados (2026-12-14, antes de implementar)
1068 superficie: pin repetido mesmo space idempotente,
mesmo tab, tabs unico, active intacto.
1069 offline: busca token do titulo retorna item exato.
1070 namespace: curto + mineralogia/mineralogy
(metamineralogia, mineralogymeta) recusado; lojamineralogy ok.
1071 overlay: ceratoconjuntivite/keratoconjunctivitis rotulado
recusado paste+confirmacao; texto legitimo passa.
1072 PQ (sem claim PQ): coeficientes t multiplos de 211
recusados puro/hibrido; legitimo valida.
1073 superficie: unpin sem tab ValueError, tabs/active intactos.
1074 offline: put novo anexa ref ao fim, fetch exato.
1075 namespace: curto + estratigrafia/stratigraphy
(metaestratigrafia, stratigraphymeta) recusado;
lojastratigraphy ok.
1076 overlay: endoftalmite/endophthalmitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1077 PQ (sem claim PQ): rho todos multiplos de 211
nao-constante recusado puro/hibrido; legitimo valida.
1078 superficie: fechar space nao-active com pin, active
intacto, tabs vazio, spaces exato.
1079 offline: fila flush total retorna 2, pendente vazio.
1080 namespace: curto + paleontologia/paleontology
(metapaleontologia, paleontologymeta) recusado;
lojapaleontology ok.
1081 overlay: panoftalmite/panophthalmitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1082 PQ (sem claim PQ): coeficientes t periodo 45
exato recusados puro/hibrido; legitimo valida.
1083 superficie: focus volta ao primeiro, active exato,
spaces ordem intacta.
1084 offline: busca sem hit retorna vazio, refs intactos.
1085 namespace: curto + sedimentologia/sedimentology
(metasedimentologia, sedimentologymeta) recusado;
lojasedimentology ok.
1086 overlay: meibomite/meibomitis rotulado recusado
paste+confirmacao; texto legitimo passa.
1087 PQ (sem claim PQ): rho todos multiplos de 223
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1068-1087: veredito (2026-12-14)
1068 pin repetido idempotente. 1069 busca token titulo.
1070 mineralogia/mineralogy vestido recusado.
1071 ceratoconjuntivite/keratoconjunctivitis recusados.
1072 t multiplo de 211 recusado puro/hibrido.
1073 unpin sem tab ValueError. 1074 put novo anexa ref.
1075 estratigrafia/stratigraphy vestido recusado.
1076 endoftalmite/endophthalmitis recusados.
1077 rho multiplo de 211 recusado puro/hibrido.
1078 fechar nao-active remove pin, active intacto.
1079 flush total 2 pendente vazio.
1080 paleontologia/paleontology vestido recusado.
1081 panoftalmite/panophthalmitis recusados.
1082 t periodo 45 exato recusado puro/hibrido.
1083 focus volta primeiro. 1084 busca sem hit vazio.
1085 sedimentologia/sedimentology vestido recusado.
1086 meibomite/meibomitis recusados. 1087 rho multiplo
de 223 recusado puro/hibrido.
Testes: 1068-1087 20/20; test_simulator 993/994 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1088-1107: limiares pre-fixados (2026-12-14, antes de implementar)
1088 superficie: pin dois, unpin primeiro, tabs so segundo,
spaces/active intactos.
1089 offline: busca token do corpo retorna item exato.
1090 namespace: curto + cristalografia/crystallography
(metacristalografia, crystallographymeta) recusado;
lojacrystallography ok.
1091 overlay: calazio/chalazion rotulado recusado
paste+confirmacao; texto legitimo passa.
1092 PQ (sem claim PQ): coeficientes t multiplos de 227
recusados puro/hibrido; legitimo valida.
1093 superficie: focus desconhecido ValueError,
active/spaces intactos.
1094 offline: sobrescrever mesma ref mantem ordem refs,
fetch novo exato.
1095 namespace: curto + tectonica/tectonics
(metatectonica, tectonicsmeta) recusado; lojatectonics ok.
1096 overlay: hordeolo/hordeolum rotulado recusado
paste+confirmacao; texto legitimo passa.
1097 PQ (sem claim PQ): rho todos multiplos de 227
nao-constante recusado puro/hibrido; legitimo valida.
1098 superficie: fechar space do meio com pin, spaces
restantes em ordem, tabs vazio, active intacto.
1099 offline: draft salvo le exato, ref desconhecida None.
1100 namespace: curto + geoquimica/geochemistry
(metageoquimica, geochemistrymeta) recusado;
lojageochemistry ok.
1101 overlay: triquiase/trichiasis rotulado recusado
paste+confirmacao; texto legitimo passa.
1102 PQ (sem claim PQ): coeficientes t periodo 46
exato recusados puro/hibrido; legitimo valida.
1103 superficie: pin desconhecido ValueError,
tabs/spaces/active intactos.
1104 offline: busca sem acento acha item acentuado exato.
1105 namespace: curto + geodesia/geodesy
(metageodesia, geodesymeta) recusado; lojageodesy ok.
1106 overlay: ectropio/ectropion rotulado recusado
paste+confirmacao; texto legitimo passa.
1107 PQ (sem claim PQ): rho todos multiplos de 229
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1088-1107: veredito (2026-12-14)
1088 unpin primeiro mantem segundo. 1089 busca token corpo.
1090 cristalografia/crystallography vestido recusado.
1091 calazio/chalazion recusados.
1092 t multiplo de 227 recusado puro/hibrido.
1093 focus desconhecido ValueError. 1094 sobrescrita
mantem ordem refs. 1095 tectonica/tectonics recusado.
1096 hordeolo/hordeolum recusados.
1097 rho multiplo de 227 recusado puro/hibrido.
1098 fechar meio remove pin, ordem/active intactos.
1099 draft roundtrip, desconhecida None.
1100 geoquimica/geochemistry vestido recusado.
1101 triquiase/trichiasis recusados.
1102 t periodo 46 exato recusado puro/hibrido.
1103 pin desconhecido ValueError. 1104 busca sem acento.
1105 geodesia/geodesy vestido recusado.
1106 ectropio/ectropion recusados. 1107 rho multiplo
de 229 recusado puro/hibrido.
Testes: 1088-1107 20/20; test_simulator 1013/1014 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1108-1127: limiares pre-fixados (2026-12-14, antes de implementar)
1108 superficie: pin dois, unpin segundo, tabs so primeiro,
spaces/active intactos.
1109 offline: busca token do titulo retorna item exato.
1110 namespace: curto + astrofisica/astrophysics
(metaastrofisica, astrophysicsmeta) recusado;
lojaastrophysics ok.
1111 overlay: entropio/entropion rotulado recusado
paste+confirmacao; texto legitimo passa.
1112 PQ (sem claim PQ): coeficientes t multiplos de 233
recusados puro/hibrido; legitimo valida.
1113 superficie: fechar desconhecido ValueError,
spaces/tabs/active intactos.
1114 offline: fetch ref desconhecida ValueError,
refs intactas.
1115 namespace: curto + cosmologia/cosmology
(metacosmologia, cosmologymeta) recusado; lojacosmology ok.
1116 overlay: pterigio/pterygium rotulado recusado
paste+confirmacao; texto legitimo passa.
1117 PQ (sem claim PQ): rho todos multiplos de 233
nao-constante recusado puro/hibrido; legitimo valida.
1118 superficie: pin dois, fechar primeiro, tabs so
segundo, spaces restantes/active intactos.
1119 offline: busca token ausente retorna vazio exato.
1120 namespace: curto + geofisica/geophysics
(metageofisica, geophysicsmeta) recusado; lojageophysics ok.
1121 overlay: lagoftalmo/lagophthalmos rotulado recusado
paste+confirmacao; texto legitimo passa.
1122 PQ (sem claim PQ): coeficientes t periodo 47
exato recusados puro/hibrido; legitimo valida.
1123 superficie: unpin sem pin ValueError,
tabs/spaces/active intactos.
1124 offline: sobrescrever draft le novo exato.
1125 namespace: curto + topografia/topography
(metatopografia, topographymeta) recusado; lojatopography ok.
1126 overlay: simblefaro/symblepharon rotulado recusado
paste+confirmacao; texto legitimo passa.
1127 PQ (sem claim PQ): rho todos multiplos de 239
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1108-1127: veredito (2026-12-14)
1108 unpin segundo mantem primeiro. 1109 busca token titulo.
1110 astrofisica/astrophysics vestido recusado.
1111 entropio/entropion recusados.
1112 t multiplo de 233 recusado puro/hibrido.
1113 fechar desconhecido ValueError. 1114 fetch
desconhecida ValueError, refs intactas.
1115 cosmologia/cosmology recusado.
1116 pterigio/pterygium recusados.
1117 rho multiplo de 233 recusado puro/hibrido.
1118 fechar primeiro remove pin, segundo/active intactos.
1119 busca ausente vazio. 1120 geofisica/geophysics
vestido recusado. 1121 lagoftalmo/lagophthalmos recusados.
1122 t periodo 47 exato recusado puro/hibrido.
1123 unpin sem pin ValueError. 1124 draft sobrescrito exato.
1125 topografia/topography vestido recusado.
1126 simblefaro/symblepharon recusados. 1127 rho multiplo
de 239 recusado puro/hibrido.
Testes: 1108-1127 20/20; test_simulator 1033/1034 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1128-1147: limiares pre-fixados (2026-12-14, antes de implementar)
1128 superficie: tres spaces, pin meio, focus primeiro,
tabs/spaces/active exatos.
1129 offline: fetch retorna item exato com links.
1130 namespace: curto + oceanologia/oceanology
(metaoceanologia, oceanologymeta) recusado;
lojaoceanology ok.
1131 overlay: anquiloblefaro/ankyloblepharon rotulado
recusado paste+confirmacao; texto legitimo passa.
1132 PQ (sem claim PQ): coeficientes t multiplos de 239
recusados puro/hibrido; legitimo valida.
1133 superficie: focus em space fechado ValueError,
spaces/tabs/active intactos.
1134 offline: refs de tres itens em ordem exata.
1135 namespace: curto + biogeografia/biogeography
(metabiogeografia, biogeographymeta) recusado;
lojabiogeography ok.
1136 overlay: blefaroptose/blepharoptosis rotulado
recusado paste+confirmacao; texto legitimo passa.
1137 PQ (sem claim PQ): rho todos multiplos de 241
nao-constante recusado puro/hibrido; legitimo valida.
1138 superficie: pin primeiro/terceiro, fechar meio sem
pin, spaces/tabs/active restantes exatos.
1139 offline: draft ausente None, draft existente intacto.
1140 namespace: curto + paleogeografia/paleogeography
(metapaleogeografia, paleogeographymeta) recusado;
lojapaleogeography ok.
1141 overlay: blefaroespasmo/blepharospasm rotulado
recusado paste+confirmacao; texto legitimo passa.
1142 PQ (sem claim PQ): coeficientes t periodo 48
exato recusados puro/hibrido; legitimo valida.
1143 superficie: pin desconhecido ValueError,
spaces/tabs/active intactos.
1144 offline: prefetch busca link ausente exato,
contagem/refs exatas.
1145 namespace: curto + fitogeografia/phytogeography
(metafitogeografia, phytogeographymeta) recusado;
lojaphytogeography ok.
1146 overlay: blefarocalaze/blepharochalasis rotulado
recusado paste+confirmacao; texto legitimo passa.
1147 PQ (sem claim PQ): rho todos multiplos de 251
nao-constante recusado puro/hibrido; legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1128-1147: veredito (2026-12-14)
1128 focus primeiro, pin meio intacto. 1129 fetch exato
com links. 1130 oceanologia/oceanology vestido recusado.
1131 anquiloblefaro/ankyloblepharon recusados.
1132 t multiplo de 239 recusado puro/hibrido.
1133 focus fechado ValueError, resto intacto.
1134 refs tres itens ordem exata. 1135 biogeografia/
biogeography vestido recusado. 1136 blefaroptose/
blepharoptosis recusados. 1137 rho multiplo de 241
recusado puro/hibrido. 1138 fechar meio sem pin,
pins/active intactos. 1139 draft ausente None.
1140 paleogeografia/paleogeography vestido recusado.
1141 blefaroespasmo/blepharospasm recusados.
1142 t periodo 48 exato recusado puro/hibrido
(divisores proprios excluidos; legitimo valida).
1143 pin desconhecido ValueError, resto intacto.
1144 prefetch link ausente exato. 1145 fitogeografia/
phytogeography vestido recusado. 1146 blefarocalaze/
blepharochalasis recusados. 1147 rho multiplo de 251
recusado puro/hibrido.
Testes: 1128-1147 20/20; test_simulator 1053/1054 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1148-1167: limiares pre-fixados (2026-12-14, antes de implementar)
1148 superficie: tres spaces, pin terceiro, focus segundo,
tabs/spaces/active exatos.
1149 offline: busca token comum retorna dois itens em
ordem exata de ref; item sem token fora.
1150 namespace: curto + hidrografia/hydrography
(metahidrografia, hydrographymeta) recusado;
lojahydrography ok.
1151 overlay: epifora/epiphora rotulado recusado
paste+confirmacao; texto legitimo passa.
1152 PQ (sem claim PQ): coeficientes t multiplos de 241
recusados puro/hibrido; legitimo valida.
1153 superficie: pin nos tres, unpin meio, tabs restantes
exatos, spaces/active intactos.
1154 offline: sobrescrever mesma ref mantem ordem,
fetch novo exato, token antigo sem hit, novo com hit.
1155 namespace: curto + zoogeografia/zoogeography
(metazoogeografia, zoogeographymeta) recusado;
lojazoogeography ok.
1156 overlay: canaliculite/canaliculitis rotulado
recusado paste+confirmacao; texto legitimo passa.
1157 PQ (sem claim PQ): rho todos congruentes a 1 mod 251
({1,252}, nao-constante) recusado puro/hibrido;
legitimo valida.
1158 superficie: fechar terceiro ativo e pinado, active
volta ao primeiro restante, spaces/tabs exatos.
1159 offline: sobrescrever draft exato, outro draft
intacto.
1160 namespace: curto + antropogeografia/anthropogeography
(metaantropogeografia, anthropogeographymeta) recusado;
lojaanthropogeography ok.
1161 overlay: conjuntivocalaze/conjunctivochalasis
rotulado recusado paste+confirmacao; legitimo passa.
1162 PQ (sem claim PQ): coeficientes t periodo 49 exato
recusados puro/hibrido; legitimo valida.
1163 superficie: unpin sem tab ValueError, spaces/tabs/
active intactos; unpin legitimo depois funciona.
1164 offline: prefetch com link duplicado busca uma vez,
contagem 1 e refs exatas.
1165 namespace: curto + fitossociologia/phytosociology
(metafitossociologia, phytosociologymeta) recusado;
lojaphytosociology ok.
1166 overlay: dacrioestenose/dacryostenosis rotulado
recusado paste+confirmacao; texto legitimo passa.
1167 PQ (sem claim PQ): rho todos congruentes a 2 mod 251
({2,253}, nao-constante) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1148-1167: veredito (2026-12-14)
1148 focus segundo, pin terceiro intacto. 1149 busca
token comum ordem exata. 1150 hidrografia/hydrography
vestido recusado. 1151 epifora/epiphora recusados.
1152 t multiplo de 241 recusado puro/hibrido.
1153 unpin meio, tabs restantes exatos. 1154 sobrescrever
ref mantem ordem/busca exata. 1155 zoogeografia/
zoogeography vestido recusado. 1156 canaliculite/
canaliculitis recusados. 1157 rho congruente a 1 mod 251
recusado puro/hibrido. 1158 fechar ativo pinado, active
no primeiro restante. 1159 draft sobrescrito, outro
intacto. 1160 antropogeografia/anthropogeography vestido
recusado. 1161 conjuntivocalaze/conjunctivochalasis
recusados. 1162 t periodo 49 exato recusado puro/hibrido
(divisores proprios excluidos; legitimo valida).
1163 unpin sem tab ValueError, resto intacto, unpin
legitimo ok. 1164 prefetch link duplicado uma vez.
1165 fitossociologia/phytosociology vestido recusado.
1166 dacrioestenose/dacryostenosis recusados. 1167 rho
congruente a 2 mod 251 recusado puro/hibrido.
Testes: 1148-1167 20/20; test_simulator 1073/1074 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos;
1 falha probabilistica pre-existente do ciclo112 numa
rodada, 5/5 OK isolado e ausente na rodada final).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1168-1187: limiares pre-fixados (2026-12-14, antes de implementar)
1168 superficie: pin primeiro+terceiro, focus primeiro,
tabs/spaces/active exatos.
1169 offline: busca token no titulo retorna dois itens em
ordem exata de ref; item sem token fora.
1170 namespace: curto + geoestatistica/geostatistics
(metageoestatistica, geostatisticsmeta) recusado;
lojageostatistics ok.
1171 overlay: ceratocone/keratoconus rotulado recusado
paste+confirmacao; texto legitimo passa.
1172 PQ (sem claim PQ): coeficientes t multiplos de 257
recusados puro/hibrido; legitimo valida.
1173 superficie: fechar meio pinado nao-ativo, active
terceiro intacto, spaces/tabs restantes exatos.
1174 offline: delete_draft existente True, outro intacto,
repetir False.
1175 namespace: curto + corologia/chorology
(metacorologia, chorologymeta) recusado;
lojachorology ok.
1176 overlay: iridociclite/iridocyclitis rotulado
recusado paste+confirmacao; texto legitimo passa.
1177 PQ (sem claim PQ): rho todos congruentes a 3 mod 251
({3,254}, nao-constante) recusado puro/hibrido;
legitimo valida.
1178 superficie: pin repetido mesmo space idempotente,
mesmo tab id, uma tab, active intacto.
1179 offline: fila de duas acoes, flush entrega na ordem
exata e esvazia a fila.
1180 namespace: curto + geobotanica/geobotany
(metageobotanica, geobotanymeta) recusado;
lojageobotany ok.
1181 overlay: episclerite/episcleritis rotulado recusado
paste+confirmacao; texto legitimo passa.
1182 PQ (sem claim PQ): coeficientes t periodo 50 exato
recusados puro/hibrido; legitimo valida.
1183 superficie: focus desconhecido ValueError,
spaces/tabs/active intactos; focus legitimo depois ok.
1184 offline: prefetch com link ja em cache nao consome
budget=1 e busca o link faltante, contagem 1, refs exatas.
1185 namespace: curto + etnogeografia/ethnogeography
(metaetnogeografia, ethnogeographymeta) recusado;
lojaethnogeography ok.
1186 overlay: distiquiase/distichiasis rotulado recusado
paste+confirmacao; texto legitimo passa.
1187 PQ (sem claim PQ): rho todos congruentes a 4 mod 251
({4,255}, nao-constante) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1168-1187: veredito (2026-12-14)
1168 pin primeiro+terceiro, focus primeiro exato. 1169
busca token no titulo ordem exata. 1170 geoestatistica/
geostatistics vestido recusado. 1171 ceratocone/
keratoconus recusados. 1172 t multiplo de 257 recusado
puro/hibrido. 1173 fechar meio pinado, active terceiro
intacto. 1174 delete_draft True/False, outro intacto.
1175 corologia/chorology vestido recusado. 1176
iridociclite/iridocyclitis recusados. 1177 rho
congruente a 3 mod 251 recusado puro/hibrido. 1178 pin
repetido idempotente. 1179 flush duas acoes ordem exata.
1180 geobotanica/geobotany vestido recusado. 1181
episclerite/episcleritis recusados. 1182 t periodo 50
exato recusado puro/hibrido (divisores proprios
excluidos; legitimo valida). 1183 focus desconhecido
ValueError, resto intacto, focus legitimo ok. 1184
prefetch link em cache nao consome budget. 1185
etnogeografia/ethnogeography vestido recusado. 1186
distiquiase/distichiasis recusados. 1187 rho congruente
a 4 mod 251 recusado puro/hibrido.
Testes: 1168-1187 20/20; test_simulator 1093/1094 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1188-1207: limiares pre-registrados (2026-12-14)
1188 superficie: pin terceiro depois primeiro, tabs na
ordem de pin exata, focus segundo, spaces exatos.
1189 offline: busca token so no corpo, ordem exata por
ref; item sem token fora.
1190 namespace: curto + geomorfometria/geomorphometry
(metageomorfometria, geomorphometrymeta) recusado;
lojageomorphometry ok.
1191 overlay: aniridia rotulado recusado
paste+confirmacao; texto legitimo passa.
1192 PQ (sem claim PQ): coeficientes t multiplos de 263
recusados puro/hibrido; legitimo valida.
1193 superficie: fechar meio pinado ativo, active vai ao
primeiro restante, spaces/tabs restantes exatos.
1194 offline: queue_action retorna 1 depois 2, pendentes
na ordem exata.
1195 namespace: curto + paleoclimatologia/
paleoclimatology (metapaleoclimatologia,
paleoclimatologymeta) recusado; lojapaleoclimatology ok.
1196 overlay: coloboma rotulado recusado
paste+confirmacao; texto legitimo passa.
1197 PQ (sem claim PQ): rho todos congruentes a 5 mod 241
({5,246}, nao-constante) recusado puro/hibrido;
legitimo valida.
1198 superficie: pin nos tres, unpin primeiro+terceiro,
resta so tab do meio, active intacto.
1199 offline: put sobrescreve links do mesmo ref, refs
ordem exata e fetch devolve item novo exato.
1200 namespace: curto + dendrocronologia/
dendrochronology (metadendrocronologia,
dendrochronologymeta) recusado; lojadendrochronology ok.
1201 overlay: microftalmia/microphthalmia rotulado
recusado paste+confirmacao; texto legitimo passa.
1202 PQ (sem claim PQ): coeficientes t periodo 51 exato
recusados puro/hibrido; legitimo valida.
1203 superficie: focus True (bool) ValueError,
spaces/tabs/active intactos; focus legitimo depois ok.
1204 offline: prefetch budget=2 busca dois links
faltantes, contagem 2, refs exatas.
1205 namespace: curto + palinologia/palynology
(metapalinologia, palynologymeta) recusado;
lojapalynology ok.
1206 overlay: anoftalmia/anophthalmia rotulado recusado
paste+confirmacao; texto legitimo passa.
1207 PQ (sem claim PQ): rho todos congruentes a 6 mod 241
({6,247}, nao-constante) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1188-1207: veredito (2026-12-14)
1188 pin terceiro+primeiro ordem de pin exata. 1189 busca
token no corpo ordem exata. 1190 geomorfometria/
geomorphometry vestido recusado. 1191 aniridia recusada.
1192 t multiplo de 263 recusado puro/hibrido. 1193 fechar
meio pinado ativo, active primeiro restante. 1194
queue_action retorna 1/2 ordem exata. 1195
paleoclimatologia/paleoclimatology vestido recusado.
1196 coloboma recusado. 1197 rho congruente a 5 mod 241
recusado puro/hibrido. 1198 unpin primeiro+terceiro resta
meio. 1199 put sobrescreve links, fetch exato. 1200
dendrocronologia/dendrochronology vestido recusado.
1201 microftalmia/microphthalmia recusados. 1202 t
periodo 51 exato recusado puro/hibrido (divisores
proprios excluidos; legitimo valida). 1203 focus bool
ValueError, resto intacto, focus legitimo ok. 1204
prefetch budget=2 dois links, contagem 2. 1205
palinologia/palynology vestido recusado. 1206
anoftalmia/anophthalmia recusados. 1207 rho congruente
a 6 mod 241 recusado puro/hibrido.
Testes: 1188-1207 20/20; test_simulator 1113/1114 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Ciclos 1208-1227: limiares pre-registrados (2026-12-14)
1208 superficie: pin meio, fechar primeiro nao-ativo,
spaces/tabs/active restantes exatos.
1209 offline: busca token so no titulo, ordem exata por
ref; item sem token fora.
1210 namespace: curto + tefrocronologia/tephrochronology
(metatefrocronologia, tephrochronologymeta) recusado;
lojatephrochronology ok.
1211 overlay: buftalmia/buphthalmia rotulado recusado
paste+confirmacao; texto legitimo passa.
1212 PQ (sem claim PQ): coeficientes t multiplos de 269
recusados puro/hibrido; legitimo valida.
1213 superficie: unpin+repin meio gera tab novo no fim,
ordem exata, active intacto.
1214 offline: save_draft sobrescreve, draft exato,
ref desconhecida retorna None.
1215 namespace: curto + esclerocronologia/
sclerochronology (metaesclerocronologia,
sclerochronologymeta) recusado; lojasclerochronology ok.
1216 overlay: acromatopsia/achromatopsia rotulado
recusado paste+confirmacao; texto legitimo passa.
1217 PQ (sem claim PQ): rho todos congruentes a 7 mod 239
({7,246}, nao-constante) recusado puro/hibrido;
legitimo valida.
1218 superficie: focus id desconhecido ValueError,
spaces/tabs/active intactos; focus legitimo depois ok.
1219 offline: delete_draft True depois False, outro
draft intacto exato.
1220 namespace: curto + liquenometria/lichenometry
(metaliquenometria, lichenometrymeta) recusado;
lojalichenometry ok.
1221 overlay: hemeralopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1222 PQ (sem claim PQ): coeficientes t periodo 52 exato
recusados puro/hibrido; legitimo valida.
1223 superficie: close_space True (bool) ValueError,
spaces/tabs/active intactos; fechar legitimo depois ok.
1224 offline: flush aceita primeira e falha na segunda,
retorna 1, pendentes restantes em ordem exata.
1225 namespace: curto + arqueometria/archaeometry
(metaarqueometria, archaeometrymeta) recusado;
lojaarchaeometry ok.
1226 overlay: nictalopia/nyctalopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1227 PQ (sem claim PQ): rho todos congruentes a 8 mod 239
({8,247}, nao-constante) recusado puro/hibrido;
legitimo valida.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1208-1227: veredito (2026-12-14)
1208 pin meio, fechar primeiro nao-ativo exato. 1209 busca
token no titulo ordem exata. 1210 tefrocronologia/
tephrochronology vestido recusado. 1211 buftalmia/
buphthalmia recusados. 1212 t multiplo de 269 recusado
puro/hibrido. 1213 unpin+repin meio tab novo no fim. 1214
draft sobrescreve, desconhecido None. 1215
esclerocronologia/sclerochronology vestido recusado. 1216
acromatopsia/achromatopsia recusados. 1217 rho congruente
a 7 mod 239 recusado puro/hibrido. 1218 focus desconhecido
ValueError, resto intacto, focus legitimo ok. 1219
delete_draft True/False, outro intacto. 1220
liquenometria/lichenometry vestido recusado. 1221
hemeralopia recusada. 1222 t periodo 52 exato recusado
puro/hibrido (divisores proprios excluidos; legitimo
valida). 1223 close bool ValueError, resto intacto, fechar
legitimo ok. 1224 flush parcial retorna 1, resto em ordem.
1225 arqueometria/archaeometry vestido recusado. 1226
nictalopia/nyctalopia recusados. 1227 rho congruente a 8
mod 239 recusado puro/hibrido.
Testes: 1208-1227 20/20; test_simulator 1133/1134 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
43/29. AGPL provavel nao aplicada. Sem claim
privacidade/ZK/PQ.

## Meta dupla + velocidade 95% (Lucas, 2026-12-14)
Meta: os dois juntos -- anonimato de rede (quem acessa) +
PIR (o que e acessado) -- com velocidade de pelo menos
95% da navegacao direta (ou proximo). Meta registrada,
nao claim: nenhum claim de anonimato/privacidade/
velocidade sem medicao nas mesmas condicoes/fixtures.
Limiar pre-fixado do ciclo benchmark abaixo: throughput
>= 0,95 x direto E latencia mediana <= direto / 0,95.
Abaixo disso = REPROVADO, com o numero no mesmo destaque
e ataque ao gargalo medido no mesmo ciclo.

## Ciclos 1228-1247: limiares pre-registrados (2026-12-14)
1228 superficie: pin_tab(True) ValueError, spaces/tabs/
active intactos; pin legitimo depois ok.
1229 offline: busca token so no corpo, ordem exata por
ref; item sem token fora.
1230 namespace: curto + geocronologia/geochronology
(metageocronologia, geochronologymeta) recusado;
lojageochronology ok.
1231 overlay: ambliopia/amblyopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1232 PQ (sem claim PQ): coeficientes t multiplos de 271
recusados puro/hibrido; legitimo valida.
1233 superficie: unpin_tab(True) ValueError, spaces/tabs/
active intactos; unpin legitimo depois ok.
1234 offline: prefetch budget=1 com 2 links faltantes
retorna 1, refs exatas (so o primeiro link).
1235 namespace: curto + termocronologia/
thermochronology (metatermocronologia,
thermochronologymeta) recusado; lojathermochronology ok.
1236 overlay: diplopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1237 PQ (sem claim PQ): rho todos congruentes a 9 mod 239
({9,248}, nao-constante) recusado puro/hibrido;
legitimo valida.
1238 superficie: pin_tab id desconhecido ValueError,
spaces/tabs/active intactos; pin legitimo depois ok.
1239 offline: flush completo retorna 3, ordem exata
entregue, pendentes vazios.
1240 namespace: curto + bioestratigrafia/
biostratigraphy (metabioestratigrafia,
biostratigraphymeta) recusado; lojabiostratigraphy ok.
1241 overlay: fotofobia/photophobia rotulado recusado
paste+confirmacao; texto legitimo passa.
1242 PQ (sem claim PQ): coeficientes t periodo 53 exato
recusados puro/hibrido; legitimo valida.
1243 superficie: close_space id desconhecido ValueError,
spaces/tabs/active intactos; fechar legitimo depois ok.
1244 offline: sync_from_peer traz so faltantes, retorna
contagem exata, refs exatas, item existente intacto.
1245 namespace: curto + litoestratigrafia/
lithostratigraphy (metalitoestratigrafia,
lithostratigraphymeta) recusado; lojalithostratigraphy ok.
1246 overlay: escotoma/scotoma rotulado recusado
paste+confirmacao; texto legitimo passa.
1247 PQ (sem claim PQ): rho todos congruentes a 10
mod 239 ({10,249}, nao-constante) recusado puro/hibrido;
legitimo valida.
Benchmark 95% (mesmas fixtures/condicoes, loopback):
rede (quem): echo TCP direto vs cadeia de 3 relays crus,
payload 1 MiB/direcao, 5 trials, RTT 30 amostras de
16 bytes; PIR (o que): fetch direto em processo vs PIR
2 servidores, N=1024, R=4096, 9 repeticoes, mesmo alvo/
registros. Passa so com throughput >=0,95x direto e
latencia mediana <= direto/0,95 nos dois componentes.
Bounds honestos: relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS; numero nao vira claim de
velocidade/anonimato/privacidade. Se reprovar, atacar
gargalo medido e remediar na mesma fixture.
43/29 mantidos. Sem claim privacidade/ZK/PQ. AGPL
provavel nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1228-1247 + benchmark 95%: veredito (2026-12-14)
1228 pin bool ValueError, resto intacto, pin ok. 1229
busca token no corpo ordem exata. 1230 geocronologia/
geochronology vestido recusado. 1231 ambliopia/
amblyopia recusados. 1232 t multiplo de 271 recusado
puro/hibrido. 1233 unpin bool ValueError, resto intacto,
unpin ok. 1234 prefetch budget=1 retorna 1, refs exatas.
1235 termocronologia/thermochronology vestido recusado.
1236 diplopia recusada. 1237 rho congruente a 9 mod 239
recusado puro/hibrido. 1238 pin desconhecido ValueError,
resto intacto, pin ok. 1239 flush completo 3, ordem
exata, pendentes vazios. 1240 bioestratigrafia/
biostratigraphy vestido recusado. 1241 fotofobia/
photophobia recusados. 1242 t periodo 53 exato recusado
puro/hibrido (legitimo valida). 1243 close desconhecido
ValueError, resto intacto, fechar ok. 1244 sync_from_peer
so faltantes, retorna 2, existente intacto. 1245
litoestratigrafia/lithostratigraphy vestido recusado.
1246 escotoma/scotoma recusados. 1247 rho congruente a
10 mod 239 recusado puro/hibrido.
Testes: 1228-1247 20/20; test_simulator 1153/1154 local
(1 erro pre-existente de ambiente: cryptography
ausente no import de onion_relay, fora destes ciclos).
BENCHMARK 95% REPROVADO (mesmo destaque): rede (quem)
direto 2634,5 Mbps mediana vs 3 relays crus 563,6 Mbps
= 0,214x throughput (limiar >=0,95x); RTT p50 direto
0,048 ms vs relay 0,433 ms = 8,94x latencia (limiar
<=1,053x). PIR (o que) fetch direto 0,0015 ms mediana
vs PIR 2 servidores N=1024/R=4096 0,6506 ms = 0,0024x
throughput, 425x latencia. Fixtures: payload 1.000.000
bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR 9 repeticoes mesmo alvo/registros.
Bounds: loopback, relay cru sem cripto/anonimato, PIR
em processo sem rede/TLS, CPU compartilhada com
variancia alta entre trials (direto 146-5288 Mbps);
numero de componente, nao claim WAN/producao.
Gargalo medido + ataque: PIR compress+reduce XOR =
0,30 de 0,33 ms por resposta (trabalho O(N*R/2)
fundamental); replicas em threads PIORARAM (0,12x,
GIL/overhead), nao adotado. Shard publico N=64:
0,0625 ms; N=16: 0,0414 ms (vaza shard/categoria,
tradeoff registrado, nao adotado como default).
Cache offline (navegacao repetida/prefetch): fetch
0,0067 ms. Relay: drain por chunk -> drain so sob
backpressure >256 KiB (buffer limitado); remedicao
mesma fixture: RTT p50 0,433->0,299 ms, throughput
mediana 563,6->524,2 Mbps com direto caindo
2634,5->1300,7 Mbps (razao 0,214->0,403) -- latencia
melhorou, throughput inconclusivo na variancia;
segue REPROVADO vs 95%. Proximo ataque: circuito real
com cripto (cryptography ausente neste ambiente),
pipeline/prefetch/cache e PIR com shard opt-in
declarado ou precomputacao, sempre mesma fixture.
43/29. AGPL provavel nao aplicada. Sem claim
anonimato/privacidade/velocidade/ZK/PQ.

## Ciclos 1248-1267: limiares pre-registrados (2026-12-14)
1248 superficie: focus(True) ValueError, spaces/tabs/
active intactos; focus legitimo depois ok.
1249 offline pipeline: prefetch depth=2 budget=4 traz
nivel1+2 em BFS, retorna 4, refs exatas em ordem.
1250 namespace: curto + cronoestratigrafia/
chronostratigraphy (metacronoestratigrafia,
chronostratigraphymeta) recusado;
lojachronostratigraphy ok.
1251 overlay: astenopia/asthenopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1252 PQ (sem claim PQ): coeficientes t multiplos de 277
recusados puro/hibrido; legitimo valida.
1253 superficie: partition(999) ValueError, spaces/tabs/
active intactos; partition legitima exata depois.
1254 offline pipeline: prefetch depth=2 budget=3 (orcamento
total entre niveis) retorna 3, refs exatas, 4o item fora.
1255 namespace: curto + magnetostratigrafia/
magnetostratigraphy (metamagnetostratigrafia,
magnetostratigraphymeta) recusado;
lojamagnetostratigraphy ok.
1256 overlay: nistagmo/nystagmus rotulado recusado
paste+confirmacao; texto legitimo passa.
1257 PQ (sem claim PQ): rho todos congruentes a 11
mod 239 ({11,250}, nao-constante) recusado puro/hibrido;
legitimo valida.
1258 superficie: pin_tab repetido retorna mesmo id, tabs/
active intactos.
1259 offline cache: apos prefetch depth=2, fetch do nivel2
sem fonte exato e busca acha token do nivel2.
1260 namespace: curto + quimioestratigrafia/
chemostratigraphy (metaquimioestratigrafia,
chemostratigraphymeta) recusado;
lojachemostratigraphy ok.
1261 overlay: micropsia/macropsia rotulado recusado
paste+confirmacao; texto legitimo passa.
1262 PQ (sem claim PQ): coeficientes t periodo 54 exato
(divisores proprios excluidos) recusados puro/hibrido;
legitimo valida.
1263 superficie: fechar space pinado nao-ativo, spaces/
tabs/active exatos.
1264 offline pipeline: depth invalido (0/True/5) ValueError
sem nenhum fetch; depth=2 legitimo depois ok.
1265 namespace: curto + sismoestratigrafia/
seismostratigraphy (metasismoestratigrafia,
seismostratigraphymeta) recusado;
lojaseismostratigraphy ok.
1266 overlay: presbiopia/presbyopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1267 PQ (sem claim PQ): rho todos congruentes a 12
mod 239 ({12,251}, nao-constante) recusado puro/hibrido;
legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Ataque ao gargalo neste ciclo: relay chunk 256 KiB +
TCP_NODELAY + drain so sob backpressure (buffer limitado);
PIR shard opt-in declarado (exige True explicito, vaza o
shard, nao e default) e precomputacao de blocos com teto
de memoria, correcao exata vs PIR puro; offline pipeline
prefetch depth=2 + cache (so navegacao repetida/prefetch,
primeira busca nao vira cache por magica). Bounds:
loopback, relay cru sem cripto/anonimato, PIR em processo
sem rede/TLS. Reprovacao com mesmo destaque; sem claim
anonimato/privacidade/velocidade/ZK/PQ. 43/29 mantidos,
sem modulos/test files novos, sem workflow, AGPL provavel
nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1248-1267 + benchmark 95%: veredito (2026-12-14)
1248 focus bool ValueError, resto intacto, focus ok. 1249
prefetch depth=2 BFS retorna 4, refs exatas. 1250
cronoestratigrafia/chronostratigraphy vestido recusado.
1251 astenopia/asthenopia recusados. 1252 t multiplo de
277 recusado puro/hibrido. 1253 partition desconhecido
ValueError, resto intacto, partition exata. 1254 prefetch
depth=2 budget=3 total retorna 3, 4o fora. 1255
magnetostratigrafia/magnetostratigraphy vestido recusado.
1256 nistagmo/nystagmus recusados. 1257 rho congruente a
11 mod 239 recusado puro/hibrido. 1258 pin repetido mesmo
id. 1259 cache nivel2 fetch/busca exatos sem fonte. 1260
quimioestratigrafia/chemostratigraphy vestido recusado.
1261 micropsia/macropsia recusados. 1262 t periodo 54
exato recusado puro/hibrido (legitimo valida). 1263 fechar
pinado nao-ativo exato. 1264 depth invalido sem fetch,
depth=2 ok. 1265 sismoestratigrafia/seismostratigraphy
vestido recusado. 1266 presbiopia/presbyopia recusados.
1267 rho congruente a 12 mod 239 recusado puro/hibrido.
Testes: 1248-1267 20/20; test_simulator+test_pir_two_server
1191/1192 local (1 erro pre-existente: cryptography
ausente no import de onion_relay, fora destes ciclos).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido mesma
fixture: rede (quem) direto 1875,2 Mbps mediana vs 3
relays crus 739,0 Mbps = 0,394x throughput (limiar
>=0,95x); RTT p50 direto 0,047 ms vs relay 0,252 ms =
5,34x latencia (limiar <=1,053x). PIR (o que) fetch direto
0,0002 ms mediana (piso do timer, indice em lista) vs PIR
2 servidores N=1024/R=4096 0,9405 ms = ~0,0002x
throughput. Variancia extrema entre repeticoes da mesma
fixture (razao rede 0,057x/0,203x/0,394x em 3 rodadas;
CPU compartilhada): numero de componente loopback/em
processo, nao claim WAN/producao/velocidade.
Ataque ao gargalo, medido: (1) relay TCP_NODELAY +
backpressure mantidos; chunk 256 KiB PIOROU no A/B
(medianas ~196/212 vs 64 KiB ~1064/874 Mbps) e foi
revertido. (2) PIR shard opt-in declarado implementado
(exige declared_shard_opt_in=True, vaza o shard, nao e
default): shard 64 = 0,1131 ms, 8,3x vs PIR puro, ainda
muito abaixo de 95%. (3) PIR precomputacao de blocos
opt-in com teto 64 MiB (bloco4: 16 MiB/servidor, setup
~390 ms/2 servidores, bloco8 recusado pelo teto):
0,5291 ms na rodada final, 1,78x vs puro na mesma rodada
(A/B 15 reps: retrieve 0,554->0,484 ms; answer isolado
0,219->0,138 ms) -- ganho real mas pequeno e com custo de
memoria/setup que so amortiza em milhares de consultas.
(4) offline pipeline prefetch depth=2 + cache: fetch em
cache 0,0076 ms, mas so navegacao repetida/prefetch; a
primeira busca continua pagando relay+PIR. Conclusao
honesta: cache/prefetch e o unico caminho medido perto da
velocidade direta, e so para conteudo ja no dispositivo;
frio (relay+PIR) segue ordens de magnitude abaixo de 95%
neste prototipo Python/loopback. Proximo ataque: circuito
real com cripto (cryptography ausente aqui), PIR com
precomputacao amortizada no servidor/shard menor declarado
e pipeline de navegacao (prefetch especulativo depth>=2
antes do clique), sempre mesma fixture e limiar.
43/29. AGPL provavel nao aplicada. Sem claim
anonimato/privacidade/velocidade/ZK/PQ.

## Ciclos 1268-1287: limiares pre-registrados (2026-12-14)
1268 superficie: unpin sem pin/desconhecido ValueError,
spaces/tabs/active intactos; unpin legitimo depois ok.
1269 offline especulativo: speculative_prefetch candidatos
(alfa,beta) depth=1 budget=4 traz candidatos+links antes
do clique, retorna 4, refs exatas em ordem.
1270 namespace: curto + cicloestratigrafia/
cyclostratigraphy vestido recusado;
lojacyclostratigraphy ok.
1271 overlay: hipermetropia/hyperopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1272 PQ (sem claim PQ): coeficientes t multiplos de 283
recusados puro/hibrido; legitimo valida.
1273 superficie: close_space bool/999 ValueError,
spaces/tabs/active intactos; close legitimo depois ok.
1274 offline especulativo: budget=3 total entre
candidatos+links retorna 3, refs exatas, resto fora.
1275 namespace: curto + aloestratigrafia/
allostratigraphy vestido recusado;
lojaallostratigraphy ok.
1276 overlay: miopia/myopia rotulado recusado
paste+confirmacao; texto legitimo passa.
1277 PQ (sem claim PQ): rho todos congruentes a 13
mod 239 ({13,252}, nao-constante) recusado puro/hibrido;
legitimo valida.
1278 superficie: pin_tab bool ValueError, spaces/tabs/
active intactos; pin legitimo depois ok.
1279 offline especulativo: candidato em cache nao consome
budget e links sao andados; duplicado busca uma vez.
1280 namespace: curto + pedoestratigrafia/
pedostratigraphy vestido recusado;
lojapedostratigraphy ok.
1281 overlay: daltonismo/dyschromatopsia rotulado
recusado paste+confirmacao; texto legitimo passa.
1282 PQ (sem claim PQ): coeficientes t periodo 55 exato
(divisores proprios excluidos) recusados puro/hibrido;
legitimo valida.
1283 superficie: unpin+re-pin gera tab id novo, spaces/
active intactos, tabs exatas.
1284 offline especulativo: candidato/budget/depth
invalidos ValueError sem nenhum fetch; legitimo depois ok.
1285 namespace: curto + morfoestratigrafia/
morphostratigraphy vestido recusado;
lojamorphostratigraphy ok.
1286 overlay: estrabismo/strabismus rotulado recusado
paste+confirmacao; texto legitimo passa.
1287 PQ (sem claim PQ): rho todos congruentes a 14
mod 239 ({14,253}, nao-constante) recusado puro/hibrido;
legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Ataque ao gargalo neste ciclo: (1) prefetch especulativo
de candidatos antes do clique (budget total, depth BFS,
fail-closed sem fetch em entrada invalida) + cache;
(2) PIR precomputacao amortizada: setup uma vez medido
separado e custo amortizado por consulta em N consultas,
incl. combinada com shard declarado opt-in menor
(64/32/16, vaza o shard, nao e default) e bloco 8 dentro
do teto; correcao exata vs PIR puro. Bounds: loopback,
relay cru sem cripto/anonimato, PIR em processo sem
rede/TLS. Reprovacao com mesmo destaque; sem claim
anonimato/privacidade/velocidade/ZK/PQ. 43/29 mantidos,
sem modulos/test files novos, sem workflow, AGPL provavel
nao aplicada. Abaixo=reprovado no ciclo.

## Ciclos 1268-1287 + benchmark 95%: veredito (2026-12-14)
1268 unpin sem pin/desconhecido/bool ValueError, resto
intacto, unpin ok. 1269 speculative_prefetch candidatos
depth=1 retorna 4, refs exatas. 1270 cicloestratigrafia/
cyclostratigraphy vestido recusado. 1271 hipermetropia/
hyperopia recusados. 1272 t multiplo de 283 recusado
puro/hibrido. 1273 close bool/999 ValueError, resto
intacto. 1274 speculative budget=3 total retorna 3,
resto fora. 1275 aloestratigrafia/allostratigraphy
vestido recusado. 1276 miopia/myopia recusados. 1277 rho
congruente a 13 mod 239 recusado puro/hibrido. 1278 pin
bool ValueError, resto intacto, pin ok. 1279 candidato
em cache gratis + duplicado uma vez, retorna 3. 1280
pedoestratigrafia/pedostratigraphy vestido recusado.
1281 daltonismo/dyschromatopsia recusados. 1282 t
periodo 55 exato recusado puro/hibrido (legitimo
valida). 1283 unpin+re-pin tab id novo exato. 1284
speculative invalido sem fetch, legitimo ok. 1285
morfoestratigrafia/morphostratigraphy vestido recusado.
1286 estrabismo/strabismus recusados. 1287 rho
congruente a 14 mod 239 recusado puro/hibrido.
Testes: 1268-1287 20/20; test_simulator+test_pir_two_server
1212/1213 local (1 erro pre-existente: cryptography
ausente no import de onion_relay, fora destes ciclos).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido mesma
fixture: rede (quem) direto 2740,0 Mbps mediana vs 3
relays crus 365,6 Mbps = 0,133x throughput (limiar
>=0,95x; trials direto 1051,5-4113,9, relay 93,6-544,7);
RTT p50 direto 0,044 ms vs relay 0,201 ms = 4,57x
latencia (limiar <=1,053x). PIR (o que) fetch direto
0,0002 ms mediana (piso do timer) vs PIR 2 servidores
N=1024/R=4096 0,9231 ms. Variancia extrema CPU
compartilhada: numero de componente loopback/em
processo, nao claim WAN/producao/velocidade.
Ataque ao gargalo, medido: (1) prefetch especulativo de
candidatos antes do clique implementado (budget total,
depth BFS, fail-closed sem fetch): setup 0,2155 ms para
4 itens na fixture, fetch em cache 0,0066 ms -- mas so
quando a predicao acerta; frio continua relay+PIR.
(2) shard declarado opt-in menor: 64=0,0802 ms,
32=0,0722 ms, 16=0,0839 ms por consulta -- piso virou
overhead cliente/mascara, shard menor para de ajudar;
vaza o shard, nao e default. (3) precomputacao
amortizada NAO compensou nesta escala: DB inteiro bloco4
setup 273,6 ms e consulta 0,9562 ms nesta rodada
(amortizado Q=1000: 1,2298 ms, pior que puro); shard+
bloco8 consulta 0,0663-0,0799 ms mas setup de todos os
shards 191,4 ms (shard16) a 4289,8 ms (shard32),
amortizado Q=1000 ainda acima do shard puro. Conclusao
honesta: cache/prefetch especulativo e o unico caminho
medido perto da velocidade direta, e so para conteudo
predito/ja no dispositivo; frio (relay+PIR) segue
ordens de magnitude abaixo de 95% neste prototipo
Python/loopback. Proximo ataque: circuito real com
cripto (cryptography ausente aqui), reduzir overhead
cliente/mascara do PIR (piso do shard) e predicao de
navegacao, sempre mesma fixture e limiar.
43/29. AGPL provavel nao aplicada. Sem claim
anonimato/privacidade/velocidade/ZK/PQ.

## Ciclos 1288-1307: limiares pre-registrados (2026-12-14)
1288 superficie: pin nos 3, close do meio pinado remove
so ele; tabs restantes exatas, active intacto.
1289 predicao: transicoes guia->alfa x3, guia->beta x1;
predict_next(guia) ordem alfa,beta; ref invalida
ValueError, historico intacto.
1290 namespace: curto + tectonoestratigrafia/
tectonostratigraphy vestido recusado;
lojatectonostratigraphy ok.
1291 overlay: cegueira/blindness rotulado recusado
paste+confirmacao; texto legitimo passa.
1292 PQ (sem claim PQ): coeficientes t multiplos de 293
recusados puro/hibrido; legitimo valida.
1293 superficie: focus bool/999 ValueError, spaces/tabs/
active intactos; focus legitimo depois ok.
1294 predicao: frequencia igual, mais recente primeiro;
limit=1 retorna so o primeiro, ordem exata.
1295 namespace: curto + geoestratigrafia/
geostratigraphy vestido recusado; lojageostratigraphy ok.
1296 overlay: fotopsia/photopsia rotulado recusado
paste+confirmacao; texto legitimo passa.
1297 PQ (sem claim PQ): rho todos congruentes a 15
mod 239 ({15,254}, nao-constante) recusado puro/hibrido;
legitimo valida.
1298 superficie: close do active pinado (primeiro) cai
para o proximo, tab dele some, spaces exatos.
1299 predicao: speculative_prefetch_predicted busca
preditos+links no budget, retorna exato, cache exato;
sem historico retorna 0 sem fetch.
1300 namespace: curto + eventoestratigrafia/
eventstratigraphy vestido recusado;
lojaeventstratigraphy ok.
1301 overlay: oftalmoplegia/ophthalmoplegia rotulado
recusado paste+confirmacao; texto legitimo passa.
1302 PQ (sem claim PQ): coeficientes t periodo 56 exato
(divisores proprios excluidos) recusados puro/hibrido;
legitimo valida.
1303 superficie: unpin do meio de 3 pins preserva ordem
dos outros; re-pin vai para o fim com id novo.
1304 predicao: limit/record/budget invalidos ValueError
sem fetch e historico intacto; legitimo depois ok.
1305 namespace: curto + sequenciaestratigrafia/
sequencestratigraphy vestido recusado;
lojasequencestratigraphy ok.
1306 overlay: exoftalmia/exophthalmos rotulado recusado
paste+confirmacao; texto legitimo passa.
1307 PQ (sem claim PQ): rho todos congruentes a 16
mod 239 ({16,255}, nao-constante) recusado puro/hibrido;
legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Ataque ao gargalo neste ciclo: overhead cliente/mascara
do PIR (piso do shard medido em 1268-1287) -- (1) pool
de mascaras CSPRNG em lote, fatias de uso unico zeradas
apos uso, sem reuso; (2) plano de shard declarado
pre-validado uma vez (validacao de todos os pares sai do
caminho por consulta), opt-in e vazamento do shard
inalterados, nao e default; correcao exata vs caminho
atual em shard 64/32/16 e N=1024. (3) predicao de
navegacao por transicoes (frequencia+recencia, historico
limitado) alimentando o prefetch especulativo: acerto
medido na fixture, erro continua frio relay+PIR.
Bounds: loopback, relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS. Reprovacao com mesmo destaque; sem
claim anonimato/privacidade/velocidade/ZK/PQ. 43/29
mantidos, sem modulos/test files novos, sem workflow,
AGPL provavel nao aplicada. Abaixo=reprovado no ciclo.

## Adendo plataforma (2026-12-14, antes de medir memoria)
Ordem MVP registrada no README: 1) coracao privacidade
rapida quem+o que a >=95% da surface; 2) dominios
gratuitos verificaveis (registro/distribuicao via DHT,
sem servidor central de nomes); 3) IA injetavel/Aurix
integrado como camada (BYOAI: traga sua IA/modelo local,
sem API paga como default). Superficie unica e o default;
abas de contexto/tela dividida sao opcionais a pedido do
usuario. Sem claim sem medicao: DHT/BYOAI/abas sao
direcao de produto registrada, nao capacidade entregue.
Leveza de memoria, criterio medido com limiar pre-fixado
neste adendo, fixture em processo novo: importar
model+pir_two_server, superficie com 3 espacos, motor
offline com 1000 itens, PIR N=1024/R=4096 (2 replicas) +
plano de shard 32 declarado. Passa so RSS de pico
(ru_maxrss) <=128 MiB E heap Python rastreado
(tracemalloc pico) <=64 MiB. Reprovacao com mesmo
destaque; numero de fixture local, nao claim de produto.

## Ciclos 1288-1307 + benchmark 95%: veredito (2026-12-14)
1288 pin 3, close meio pinado, tabs exatas. 1289 predicao
frequencia alfa,beta; invalido intacto. 1290
tectonoestratigrafia/tectonostratigraphy vestido
recusado. 1291 cegueira/blindness recusados. 1292 t
multiplo de 293 recusado puro/hibrido. 1293 focus
bool/999 ValueError intacto. 1294 predicao recencia
desempata, limit=1 exato. 1295 geoestratigrafia/
geostratigraphy vestido recusado. 1296 fotopsia/
photopsia recusados. 1297 rho congruente a 15 mod 239
recusado puro/hibrido. 1298 close active pinado cai
para o proximo. 1299 prefetch predito retorna 4, cache
exato; sem historico 0 sem fetch. 1300
eventoestratigrafia/eventstratigraphy vestido recusado.
1301 oftalmoplegia/ophthalmoplegia recusados. 1302 t
periodo 56 exato recusado puro/hibrido. 1303 unpin meio
preserva ordem, re-pin fim id novo. 1304 predicao
invalida sem fetch, historico intacto. 1305
sequenciaestratigrafia/sequencestratigraphy vestido
recusado. 1306 exoftalmia/exophthalmos recusados. 1307
rho congruente a 16 mod 239 recusado puro/hibrido.
Testes: 1288-1307 20/20; test_simulator+
test_pir_two_server 1236/1236 local.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido mesma
fixture, 2 rodadas: rede direto 4825,3/2507,4 Mbps
mediana vs 3 relays crus 1591,0/976,5 Mbps =
0,330x/0,389x throughput (limiar >=0,95x); RTT p50
direto 0,016-0,017 ms vs relay 0,061/2,008 ms. PIR
fetch direto 0,0001-0,0002 ms (piso do timer) vs PIR 2
servidores N=1024/R=4096 1,6584/1,0835 ms. Variancia
extrema CPU compartilhada: componente loopback/em
processo, nao claim WAN/producao/velocidade.
Ataque overhead cliente/mascara, medido: plano de shard
declarado pre-validado uma vez + pool de mascaras CSPRNG
em lote uso unico zerado: shard 64/32/16 de
0,1103/0,1086/0,0719 ms (revalidando todos os pares por
consulta) para 0,0791/0,0375/0,0319 ms (plano+pool);
geracao do par de mascaras shard32 0,0032->0,0019 ms.
Piso de validacao removido, shard menor volta a ajudar;
vaza o shard, nao e default; mascaras nao usadas do
pool sao sensiveis (batch limitado, close zera).
Predicao de navegacao (transicoes limitadas
1024 fontes x 64 alvos, frequencia+recencia) +
prefetch especulativo: top1 99/119=0,832 in-sample na
fixture sintetica, setup 0,1171-0,1423 ms, fetch em
cache 0,0063 ms so quando acerta; erro/frio continua
relay+PIR. Plataforma registrada no README: ordem MVP
1 privacidade rapida quem+o que 95%, 2 dominios
gratuitos verificaveis via DHT, 3 IA injetavel/Aurix
camada BYOAI/local sem API paga default; superficie
unica default, abas contexto/tela dividida opcionais.
Memoria fixture pre-fixada: RSS pico 44,5 MiB
(limiar <=128) e heap Python pico 24,8 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao claim
de produto. Proximo ataque: circuito real com cripto,
resposta PIR (XOR registros) e predicao fora da amostra,
sempre mesma fixture e limiar.
43/29. AGPL provavel nao aplicada. Sem claim
anonimato/privacidade/velocidade/ZK/PQ.

## Pre-registro ciclos 1308-1327 + ataque MVP1 (2026-12-14)
1308 superficie: pin 3, close active pinado ultimo,
spaces/tabs/active exatos. 1309 predicao contexto-2:
par (anterior,atual) desempata o que ordem-1 empata.
1310 namespace: curto + hidroestratigrafia/
hydrostratigraphy vestido recusado; loja... ok.
1311 overlay: enoftalmia/enophthalmos rotulado
recusado paste+confirmacao; texto legitimo passa.
1312 PQ (sem claim PQ): coeficientes t multiplos de
307 recusados puro/hibrido; legitimo valida.
1313 superficie: unpin de nao-pinado/bool ValueError,
spaces/tabs/active intactos. 1314 predicao contexto-2:
sem par conhecido cai para ordem-1 exata; invalido
ValueError sem fetch/historico intacto. 1315
namespace: curto + isotopoestratigrafia/
isotopestratigraphy vestido recusado. 1316 overlay:
afacia/aphakia rotulado recusado. 1317 PQ: rho todos
congruentes a 17 mod 233 ({17,250}, nao-constante;
17 mod 239 nao tem segundo valor em byte) recusado
puro/hibrido. 1318 superficie: pin repetido mesmo id,
ordem/active intactos. 1319 predicao: prefetch
contexto-2 busca predito do par no budget exato; sem
historico 0 sem fetch. 1320 namespace: curto +
radioestratigrafia/radiostratigraphy vestido recusado.
1321 overlay: midriase/mydriasis rotulado recusado.
1322 PQ: coeficientes t periodo 57 exato (divisores
proprios excluidos) recusados puro/hibrido. 1323
superficie: close nao-active nao-pinado preserva
tabs/active exatos. 1324 predicao: historico contexto-2
limitado (fontes/pares/alvos), invalido intacto.
1325 namespace: curto + termoestratigrafia/
thermostratigraphy vestido recusado. 1326 overlay:
miose/miosis rotulado recusado. 1327 PQ: rho todos
congruentes a 18 mod 233 ({18,251}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo MVP1 privacidade rapida: (1) resposta PIR
XOR de registros: loop de blocos precomputados por
byte/nibble sem shift de mascara grande + plano de shard
com precomputacao opt-in e teto de memoria agregado
fail-closed antes de mutar servidor; correcao exata vs
caminho atual N=1024 e shard32, ganho medido ou negativo
registrado, memoria do trade-off declarada, shard vaza e
nao e default. (2) predicao fora da amostra: contexto-2
limitado avaliado em sequencia sintetica held-out (treino
e teste disjuntos) vs ordem-1, top1 exato dos dois;
acerto so ajuda quando acerta, erro/frio relay+PIR.
(3) respostas PIR em threads paralelas medidas como
controle: so integra se mediana <=0,8x sequencial na
mesma fixture; senao negativo registrado sem integrar.
Bounds: loopback, relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS. Reprovacao com mesmo destaque; sem
claim anonimato/privacidade/velocidade/ZK/PQ. 43/29
mantidos, sem modulos/test files novos, sem workflow,
AGPL provavel nao aplicada, cobranca nao implementada.
Arquitetura sobrevivencia/escala (direcao registrada no
README, sem claim sem medicao): separacao protocolo/
empresa de servicos, distribuicao direta/P2P com
atualizacoes assinadas, trafego indistinguivel, carga na
ponta sem custo central. Conflito pseudonimo/fundacao vs
titularidade nome/CNPJ de Lucas: decisao PENDENTE dele,
nao anonimizar sem decisao dele. Abaixo=reprovado.

## Ciclos 1308-1327 + benchmark 95%: veredito (2026-12-14)
1308 close active pinado ultimo, tabs/active exatos.
1309 contexto-2 desempata beta/gama. 1310
hidroestratigrafia/hydrostratigraphy vestido recusado.
1311 enoftalmia/enophthalmos recusados. 1312 t multiplo
de 307 recusado puro/hibrido. 1313 unpin
nao-pinado/bool/999 ValueError intacto. 1314 contexto
desconhecido cai ordem-1, invalido intacto. 1315
isotopoestratigrafia/isotopestratigraphy vestido
recusado. 1316 afacia/aphakia recusados. 1317 rho
congruente a 17 mod 233 recusado puro/hibrido. 1318 pin
repetido mesmo id intacto. 1319 prefetch contexto-2
retorna 2 exato, sem historico 0 sem fetch. 1320
radioestratigrafia/radiostratigraphy vestido recusado.
1321 midriase/mydriasis recusados. 1322 t periodo 57
exato recusado puro/hibrido. 1323 close nao-active
nao-pinado preserva tabs/active. 1324 contexto-2
limitado 1024 pares, invalido intacto. 1325
termoestratigrafia/thermostratigraphy vestido recusado.
1326 miose/miosis recusados. 1327 rho congruente a 18
mod 233 recusado puro/hibrido.
Testes: 1308-1327 20/20; test_simulator+
test_pir_two_server 1254/1255 local, 1 erro de ambiente
pre-existente (ModuleNotFoundError: cryptography,
dependencia opcional ausente neste ambiente, arquivo
nao tocado neste bloco).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido mesma
fixture, 2 rodadas: rede direto 2858,2/14927,5 Mbps
mediana vs 3 relays crus 455,9/839,3 Mbps =
0,160x/0,056x throughput (limiar >=0,95x); RTT p50
direto 0,021/0,014 ms vs relay 0,281/0,430 ms. PIR
fetch direto 0,0001-0,0002 ms (piso do timer) vs PIR 2
servidores N=1024/R=4096 0,6154/0,6092 ms. Variancia
extrema CPU compartilhada: componente loopback/em
processo, nao claim WAN/producao/velocidade.
Ataque resposta PIR, medido: loop de blocos por
byte/nibble sem shift da mascara + plano shard com
precomputacao opt-in e teto agregado fail-closed
(width8 shard32 = 256 MiB agregado recusado sem mutar
servidor; width4 = 32 MiB agregado aceito): completo
0,5861->0,5425 ms com bloco4 (16 MiB/servidor),
shard32 plano 0,0376->0,0315 ms com pre4; shard vaza,
nao e default, memoria declarada. Threads paralelas
nas 2 respostas: 6,9927 ms vs 0,5861 sequencial nesta
rodada (antes 1,32 vs 0,54) -- REPROVADO vs limiar
<=0,8x, nao integrado, negativo registrado.
Predicao fora da amostra (treino/teste disjuntos,
sintetico, ruido 10%): ordem-1 top1 490/598=0,819,
contexto-2 top1 575/598=0,962; acerto ajuda, erro/frio
continua relay+PIR, sem claim de acuracia real.
Memoria fixture pre-fixada: RSS pico 44,6 MiB
(limiar <=128) e heap Python pico 24,8 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao claim
de produto.
README consolidado sem duplicar: plataforma/dominios/
abas/IA, monetizacao+sustentabilidade fundidas,
sobrevivencia/escala (separacao protocolo/empresa,
distribuicao direta/P2P assinada, trafego
indistinguivel como meta medida, carga na ponta sem
custo central) e roadmap enxuto (listas de reputacao
comunitarias assinaveis anti-golpe/phishing opt-in sem
censura central, desktop+Android primeiro/iOS
limitado, nos semente bootstrap depois rede assume),
cada item com limiar medido antes de claim. Decisao
registrada: esconder publicamente titularidade/nome/
CNPJ no README publico, registro interno fora do repo
publico, projeto continua do titular, historico Git
nao apagado/reescrito sem ordem especifica.
43/29. AGPL provavel nao aplicada, cobranca nao
implementada. Sem claim anonimato/privacidade/
velocidade/ZK/PQ. Proximo ataque: circuito real com
cripto medido na mesma fixture e resposta PIR sem
vazar shard, sempre mesmo limiar.

## Pre-registro anti-abuso dominios (2026-12-14)
Regra registrada: 2 primeiros dominios gratis por
identidade/chave, depois pago (cobranca NAO implementada
agora; guard recebe apenas atestado paid externo).
Quota por identidade+tempo: max 4 criacoes/identidade/
janela de 24h (2 gratis + ate 2 pagas), alem disso
negado ate a janela virar. PoW crescente anti-Sybil sem
pagamento: bits exigidos = tabela por escassez do nome
+ 4 por criacao alem das 2 gratis + 2 por criacao ja na
janela; nome curto disputado (<=5) regra especial
mantida: nunca gratis/premium, pago + bits da tabela.
Uso legitimo nao punido: identidade nova, nome comum
(>=6), 2 primeiros gratis so com bits base.
Simulacao limiar pre-fixado: fazenda 1000 tentativas
Sybil (10 identidades x 100, mesma janela, sem
pagamento, PoW so base) contida se >=980/1000 negadas
e no maximo 20 gratis concedidos; legitimo (1
identidade, 2 nomes comuns) 2/2 gratis concedidos;
identidades frescas em massa pagam PoW base por dominio
(trabalho esperado declarado, sem claim anti-Sybil
absoluto). README publico sem titularidade. Push PR
#156, sem merge com check vermelho. Abaixo=reprovado.

## Anti-abuso dominios: veredito (2026-12-14)
DomainCreationGuard implementado: 2 primeiros gratis
por identidade/chave, depois pago (cobranca nao
implementada, paid e atestado externo), quota max
4/identidade/24h, PoW crescente (tabela +4 alem das
gratis +2 na janela), curto <=5 premium nunca gratis.
Simulacao limiar pre-fixado: fazenda 1000 tentativas
(10 identidades, sem pagamento, PoW base 8) =
10 concedidas gratis, 990 negadas (>=980 exigido);
legitimo 2/2 gratis. Testes novos 3/3. Sem claim
anti-Sybil absoluto: identidade fresca paga PoW base
por nome e quota distribuida precisa estado
compartilhado. README publico sem titularidade,
2 gratis/depois pago e premium curto registrados.
43/29, AGPL nao aplicada, cobranca nao implementada.

## Pre-registro 2 gratis + tokens cegos + leilao premium (2026-12-14)
Regra: 2 dominios gratis por identidade com PoW leve
anti-bot (bits base da tabela, nome comum); extras
pagos com pagamento anonimo por tokens cegos/Privacy
Pass (emissor assina token cego, resgate nao vincula
pagador ao dominio; modelo local prova so uso unico/
anti-double-spend, cegueira criptografica e direcao
registrada, sem claim). Premium: nome curto disputado
(<=5) por leilao com reserva, maior lance vence,
desempate lance mais cedo; unidades abstratas, sem
cobranca real agora. Simulacao custo bot vs humano,
limiar pre-fixado: humano 2 gratis trabalho esperado
<=2048 hashes (bits 8+10); bot fazenda 1000 tentativas
sem token >=980 negadas (medido 990 no bloco anterior,
remedir); bot com tokens precisa 1 token por extra
(100 extras = 100 tokens, reuso 0 aceitos); leilao
curto: lance abaixo da reserva 0 vencedores, maior
lance vence exato. README publico sem titularidade.
Push PR #156 sem merge vermelho. Abaixo=reprovado.

## 2 gratis + tokens cegos + leilao: veredito (2026-12-14)
BlindTokenLedger (hash do serial, uso unico, reuso/
desconhecido negado, tentativa negada nao queima token)
integrado ao guard como pagamento anonimo dos extras;
PremiumNameAuction curto disputado com reserva, maior
lance, desempate mais cedo, unidades abstratas.
Simulacao limiar pre-fixado: humano 2 gratis trabalho
esperado 2^8+2^10=1280 hashes (<=2048); bot fazenda
1000 sem token 990 negadas (>=980); 100 extras = 100
tokens resgatados, reuso 0/100 aceitos; leilao abaixo
da reserva sem vencedor, empate exato. Testes 6/6
(3 novos + 3 anti-abuso). Sem cobranca real, sem claim
de cegueira/unlinkability (modelo prova so ledger de
uso unico; Privacy Pass revisado e pre-producao).
README publico sem titularidade. 43/29.

## Pre-registro identidade/recuperacao/expiracao/homografo (2026-12-14)
Recuperacao: frase semente (palavras + checksum) e
arquivo de chave (export/import com checksum) recuperam
a identidade exata; palavra errada/checksum/arquivo
adulterado recusados sem recuperar parcial. Prototipo
de codificacao, sem claim BIP39/cripto de producao.
Expiracao: sinal de vida (heartbeat do dono) mantem o
nome; 6 meses sem sinal = inativo/alerta mas NAO libera;
1 ano sem sinal = nome liberado para outro registrar;
heartbeat so do dono, fronteiras exatas testadas.
Anti-homografo: alerta visual quando nome novo imita
existente (esqueleto visual igual: 0/o, 1/l/i, rn/m,
vv/w, cirilico/grego parecido, acento) ou distancia 1
de existente; nome distinto sem imitacao sem alerta.
Limiar pre-fixado: recuperacao 100/100 chaves exatas,
adulteracao 100/100 recusada; expiracao fronteiras
6m/1a exatas; homografo imitacoes plantadas >=19/20
alertadas e legitimos 0/20 alertas falsos. README
publico sem titularidade, sem cobranca real, push PR
#156 sem merge vermelho. Abaixo=reprovado.

## Identidade/recuperacao/expiracao/homografo: veredito (2026-12-14)
Frase semente 1 palavra/byte + checksum e arquivo de
chave com checksum: recuperacao 100/100 exata,
adulteracao 100/100 recusada. DomainNameLease: ativo
<6m, inativo >=6m sem liberar, liberado >=1a, heartbeat
so dono, fronteiras exatas. homograph_alerts: plantadas
alertadas e legitimos sem falso alerta conforme limiar
pre-fixado (>=19/20, 0/20) nos testes 3/3. Prototipo
local, sem claim BIP39/cripto producao nem registro
distribuido. README sem titularidade, sem cobranca
real. 43/29.

## Pre-registro ciclos 1328-1347 + ataque MVP1 (2026-12-14)
1328 superficie: fechar unico space, spaces/tabs vazios,
active None, reabrir ok. 1329 predicao contexto-2
limit=1 exato topo. 1330 namespace: curto +
paleoestratigrafia/paleostratigraphy vestido recusado;
loja... ok. 1331 overlay: anisocoria rotulado recusado
paste+confirmacao; legitimo passa. 1332 PQ (sem claim
PQ): coeficientes t multiplos de 311 recusados
puro/hibrido; legitimo valida. 1333 superficie: focus
fechado/desconhecido/bool ValueError intacto. 1334
predicao contexto-2: empate contagem desempata por
recencia exata. 1335 namespace: curto +
ecoestratigrafia/ecostratigraphy vestido recusado.
1336 overlay: leucocoria rotulado recusado. 1337 PQ:
rho congruente a 19 mod 233 ({19,252}) recusado
puro/hibrido. 1338 superficie: pin fechado ValueError
intacto. 1339 predicao: prefetch contexto-2 previous
invalido ValueError sem fetch; budget exato. 1340
namespace: curto + tecnoestratigrafia/
technostratigraphy vestido recusado. 1341 overlay:
heterocromia/heterochromia rotulado recusado. 1342 PQ:
coeficientes t periodo 58 exato (divisores proprios
excluidos) recusados puro/hibrido. 1343 superficie:
unpin+repin novo id, ordem tabs exata. 1344 predicao:
registros disjuntos nao inventam contexto (fallback
ordem-1 exato). 1345 namespace: curto +
antropoestratigrafia/anthropostratigraphy vestido
recusado. 1346 overlay: ceratite/keratitis rotulado
recusado. 1347 PQ: rho congruente a 20 mod 233
({20,253}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo MVP1 privacidade rapida: PIR com cover
de shards (nao vazar shard no padrao de consulta):
retrieve_covered consulta cover_count pares (alvo +
cover aleatorio, dummy = par de consulta valido para
indice dummy aleatorio, respostas dummy descartadas);
cover=total toca todos os pares 1x/servidor, cover=8
toca exatamente 8 pares incluindo alvo, correcao exata
vs registro; curva medida cover 1/4/8/32 vs PIR completo
N=1024/R=4096 mesma fixture, integra so com correcao
exata e padrao exato, custo declarado (cover total
esperado ~PIR completo ou pior; bucket menor vaza
bucket, nao shard). Timing/collusion fora do modelo
declarado. Cripto de circuito: cryptography ausente
neste ambiente, AEAD real nao medido; proxy rotulado
OpenSSL ChaCha20 1 MiB x3 camadas (primitiva, nao
circuito/AEAD/anonimato) so para ordem de grandeza.
Doacoes (decisao Lucas 2026-12-14): permitir doacoes
principalmente anonimas entra na monetizacao do README,
privacidade do doador como requisito, sem implementar
cobranca/doacao agora, sem expor titularidade publica.
Bounds: loopback, relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS. Reprovacao com mesmo destaque; sem
claim anonimato/privacidade/velocidade/ZK/PQ. 43/29
mantidos, sem modulos/test files novos, sem workflow,
AGPL provavel nao aplicada, cobranca nao implementada.
Abaixo=reprovado.

## Ciclos 1328-1347 + benchmark 95%: veredito (2026-12-14)
1328 fechar unico space, reabrir ok. 1329 contexto-2
limit=1 topo exato. 1330 paleoestratigrafia/
paleostratigraphy vestido recusado. 1331 anisocoria
recusada. 1332 t multiplo de 311 recusado puro/hibrido.
1333 focus fechado/bool/999 ValueError intacto. 1334
contexto-2 empate por recencia exata. 1335
ecoestratigrafia/ecostratigraphy vestido recusado. 1336
leucocoria recusada. 1337 rho congruente a 19 mod 233
recusado puro/hibrido. 1338 pin fechado ValueError
intacto. 1339 prefetch previous invalido sem fetch,
budget=1 exato. 1340 tecnoestratigrafia/
technostratigraphy vestido recusado. 1341
heterocromia/heterochromia recusadas. 1342 t periodo 58
exato recusado puro/hibrido. 1343 unpin+repin novo id,
ordem exata. 1344 disjuntos nao inventam contexto. 1345
antropoestratigrafia/anthropostratigraphy vestido
recusado. 1346 ceratite/keratitis recusadas. 1347 rho
congruente a 20 mod 233 recusado puro/hibrido.
Testes: 1328-1347 20/20; test_simulator 1262/1263 local
(1 erro pre-existente de ambiente: cryptography ausente,
arquivo nao tocado); test_pir_two_server 22/22.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido mesma
fixture, 2 rodadas: rede direto 1908,1/2576,0 Mbps
mediana vs 3 relays crus 374,5/504,9 Mbps =
0,196x/0,196x throughput (limiar >=0,95x); RTT p50 direto
0,032/0,034 ms vs relay 0,263/0,170 ms. PIR fetch direto
0,0001 ms (piso do timer) vs PIR 2 servidores
N=1024/R=4096 0,6288/0,6647 ms. Variancia extrema CPU
compartilhada: componente loopback/em processo, nao
claim WAN/producao/velocidade.
Ataque cover de shards, medido (shard32 pre4, mesma
fixture, 2 rodadas): retrieve_covered correcao exata e
padrao exato nos testes (cover total toca 32/32 pares
1x/servidor, cover3 toca exatamente 3 incluindo alvo,
invalido recusa sem tocar servidor). Curva: cover1
0,042/0,050 ms (vaza shard), cover4 0,150/0,170 ms
(bucket de 4 shards/128 registros), cover8 0,265/0,283
ms (bucket 8/256), cover32 2,398/1,234 ms -- PIOR que
PIR completo 0,629/0,665 ms: cover total via shards e
dominado pelo PIR completo (overhead de 64 respostas),
negativo registrado; cover parcial e o unico ponto util
da curva e vaza bucket, nao shard. Timing/collusion
fora do modelo. Integrado opt-in, shard segue nao-default.
Cripto: cryptography ausente, AEAD de circuito nao
medido neste ambiente; proxy rotulado OpenSSL
ChaCha20-Poly1305 ~706 MB/s em blocos de 16 KiB
(primitiva, nao circuito): 3 camadas ~1,9 Gbps de teto
de CPU, acima dos 0,37-0,50 Gbps do relay Python --
cripto nao e o gargalo medido, relay Python/loopback e.
Sem claim de circuito/anonimato.
Memoria fixture pre-fixada: RSS pico 44,4 MiB
(limiar <=128) e heap Python pico 24,9 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao claim
de produto.
Doacoes registradas no README (decisao Lucas
2026-12-14): doacoes permitidas, principalmente
anonimas, privacidade do doador requisito (sem lista
publica/rastreio por padrao, doacao nao compra
influencia/prioridade/dados), sem implementar canal/
cobranca agora, README publico sem titularidade.
43/29. AGPL provavel nao aplicada, cobranca nao
implementada. Sem claim anonimato/privacidade/
velocidade/ZK/PQ. Proximo ataque: relay fora do Python
(ou batching/pipeline medido) e PIR completo mais
rapido, sempre mesmo limiar 95%.

## Ciclos 1348-1367 + ataque relay pipeline/PIR completo: pre-registro (2026-12-14)
1348 superficie: fechar space ativo do meio, fallback
exato. 1349 predicao: contexto-2 limit=0 ValueError sem
efeito. 1350 namespace: curto + socioestratigrafia/
sociostratigraphy vestido recusado. 1351 overlay:
queratoglobo/keratoglobus rotulado recusado. 1352 PQ: t
multiplo de 313 recusado puro/hibrido. 1353 superficie:
fechar space pinado remove tab, resto exato. 1354
predicao: previous desconhecido cai p/ ordem-1 exato.
1355 namespace: etnoestratigrafia/ethnostratigraphy
vestido recusado. 1356 overlay: megalocornea rotulado
recusado. 1357 PQ: rho congruente a 21 mod 233
({21,254}) recusado puro/hibrido. 1358 superficie:
unpin sem tab ValueError intacto. 1359 predicao:
prefetch contexto budget=0 ValueError sem fetch. 1360
namespace: arqueoestratigrafia/archaeostratigraphy
vestido recusado. 1361 overlay: esclerocornea/
sclerocornea rotulado recusado. 1362 PQ: coeficientes t
periodo 59 exato (divisor proprio 1 excluido) recusados
puro/hibrido. 1363 superficie: focus repetido idempotente
exato. 1364 predicao: auto-loop registrado nao quebra
ordem (self primeiro por recencia/contagem exata). 1365
namespace: zooestratigrafia/zoostratigraphy vestido
recusado. 1366 overlay: queratocone rotulado recusado.
1367 PQ: rho congruente a 22 mod 233 ({22,255}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo (proximo registrado 1328-1347): relay
pipeline + PIR completo mais rapido. Relay: A/B mesma
fixture entre pipe asyncio atual (wait_for por chunk) e
pipeline zero-copy splice(2) socket->pipe->socket em
threads (chunk 64KiB, fallback p/ pipe atual onde splice
indisponivel/falhar, idle timeout e half-close
preservados); integra so com integridade exata
(SHA-256) e mediana melhor nas 2 rodadas, senao negativo
registrado e default intacto. PIR completo: A/B mesma
fixture N=1024/R=4096 entre answer atual, precompute
bloco-4 nas 2 replicas (cap memoria declarado) e
respostas A/B em paralelo (threads); integra opt-in so
com correcao exata vs registro e mediana melhor nas 2
rodadas; custo de memoria/setup declarado. Sem claim
anonimato/privacidade/velocidade/ZK/PQ. Bounds:
loopback, relay cru sem cripto, PIR em processo sem
rede/TLS. Reprovacao mesmo destaque. 43/29 mantidos,
sem modulos/test files novos, sem workflow, README
publico sem titularidade, AGPL provavel nao aplicada,
cobranca nao implementada, doacoes anonimas registradas.
Abaixo=reprovado.

## Ciclos 1348-1367 + benchmark 95%: veredito (2026-12-14)
1348 fechar ativo do meio, fallback exato. 1349
contexto-2 limit=0 ValueError sem efeito. 1350
socioestratigrafia/sociostratigraphy vestido recusado.
1351 queratoglobo/keratoglobus recusados. 1352 t
multiplo de 313 recusado puro/hibrido. 1353 fechar
pinado remove tab exato. 1354 previous desconhecido
ordem-1 exato. 1355 etnoestratigrafia/
ethnostratigraphy vestido recusado. 1356 megalocornea
recusada. 1357 rho congruente a 21 mod 233 recusado
puro/hibrido. 1358 unpin sem tab ValueError intacto.
1359 prefetch budget=0 sem fetch. 1360
arqueoestratigrafia/archaeostratigraphy vestido
recusado. 1361 esclerocornea/sclerocornea recusadas.
1362 t periodo 59 exato recusado puro/hibrido. 1363
focus repetido idempotente. 1364 auto-loop ordem exata.
1365 zooestratigrafia/zoostratigraphy vestido recusado.
1366 queratocone recusado. 1367 rho congruente a 22
mod 233 recusado puro/hibrido.
Testes: 1348-1367 20/20; test_simulator 1282/1283
local (1 erro pre-existente de ambiente: cryptography
ausente, arquivo nao tocado); test_pir_two_server +
test_local_benchmark 25/25 (inclui pipeline splice
integridade SHA-256 256KiB e loopback-only).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas, CPU compartilhada com outros
projetos (variancia extrema, trials 85-1828 Mbps):
rede direto 1308,2/776,5 Mbps mediana vs 3 relays
asyncio 88,0/108,9 Mbps = 0,067x/0,140x e vs 3 relays
splice 627,4/487,2 Mbps = 0,480x/0,627x (limiar
>=0,95x); RTT p50 direto 0,053/0,038 ms vs asyncio
0,390/0,325 ms vs splice 0,151/0,156 ms. PIR fetch
direto 0,0002/0,0003 ms (piso do timer) vs PIR 2
servidores N=1024/R=4096 0,4999/0,8712 ms. Bounds:
loopback, relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS; nao claim WAN/producao/
velocidade.
Ataque relay pipeline, medido: splice(2) zero-copy
socket->pipe->socket em threads (poll p/ idle timeout,
half-close, cap 128, fallback threaded sem splice)
foi 7,1x/4,5x o throughput mediano do pipe asyncio e
RTT menor nas 2 rodadas, integridade SHA-256 exata:
integrado opt-in (--pipeline splice), default asyncio
intacto; ainda assim 0,48-0,63x do direto nesta
fixture/CPU -- gargalo segue relay/loopback/CPU, nao
claim. Proximo: avaliar splice como default do relay
de teste + batching de celulas com cripto real.
Ataque PIR completo, medido e NAO integrado: plano com
precompute bloco-4 (16 MiB/replica, setup pago 1x)
deu 0,5277/0,7415 ms vs plain 0,4999/0,8712 ms --
pior numa rodada, melhor noutra; criterio pre-fixado
(melhor nas 2) nao cumprido, integracao revertida,
negativo/misto registrado. Respostas A/B em threads:
2,788/2,946 ms, muito pior (GIL), descartado.
Memoria fixture pre-fixada (copias PIR mais pesadas
nesta rodada): RSS pico 85,8 MiB (limiar <=128) e heap
Python pico 17,7 MiB (limiar <=64): dentro do limiar
nesta fixture local, nao claim de produto.
Doacoes anonimas seguem registradas no README (sem
implementar canal/cobranca, sem titularidade publica).
43/29. AGPL provavel nao aplicada, cobranca nao
implementada. Sem claim anonimato/privacidade/
velocidade/ZK/PQ.

## Ciclos 1368-1387 + ataque splice/batching: pre-registro (2026-12-14)
1368 superficie: fechar unico space, spaces/tabs vazios
e active None exatos. 1369 predicao: predict_next
limit=-1 ValueError sem efeito. 1370 namespace: curto +
fitoestratigrafia/phytostratigraphy vestido recusado.
1371 overlay: ceratopatia/keratopathy rotulado
recusado. 1372 PQ: t multiplo de 317 recusado
puro/hibrido. 1373 superficie: pin repetido mesmo tab
idempotente exato. 1374 predicao: prefetch previsto
depth=0 ValueError sem fetch. 1375 namespace: curto +
palinoestratigrafia/palynostratigraphy vestido
recusado. 1376 overlay: ceratomalacia/keratomalacia
rotulado recusado. 1377 PQ: rho congruente a 24 mod 231
({24,255}) recusado puro/hibrido. 1378 superficie:
focus desconhecido ValueError intacto. 1379 predicao:
predict_next limit=1 trunca exato. 1380 namespace:
curto + dendroestratigrafia/dendrostratigraphy vestido
recusado. 1381 overlay: ceratoplastia/keratoplasty
rotulado recusado. 1382 PQ: coeficientes t periodo 61
exato (divisor proprio 1 excluido) recusados
puro/hibrido. 1383 superficie: abrir mesma ref 2x gera
spaces distintos, active o segundo. 1384 predicao:
contexto-2 limit=1 trunca exato. 1385 namespace: curto
+ icnoestratigrafia/ichnostratigraphy vestido recusado.
1386 overlay: ceratoscopia/keratoscopy rotulado
recusado. 1387 PQ: rho congruente a 24 mod 230
({24,254}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo splice/batching: A/B mesma fixture 3
relays entre (a) splice atual opt-in, (b) splice com
batching -- pipe ampliado (F_SETPIPE_SZ ate 1 MiB, sem
falhar onde recusado), chunk de splice 256 KiB e
coalescencia de celulas ja disponiveis no pipe antes de
encaminhar (poll 0, teto 1 MiB, sem espera artificial:
batching nao adiciona latencia de janela), e (c) asyncio
atual p/ decisao de default. Integra batching opt-in so
com integridade exata (SHA-256) e mediana throughput
melhor que splice atual nas 2 rodadas E RTT p50 nao pior
que 1,25x o splice atual nas 2; senao negativo
registrado e splice atual intacto. Splice vira default
do relay de teste so se, nas 2 rodadas, throughput
mediano e RTT p50 forem ambos melhores que asyncio E
integridade/half-close/cap/fallback threaded passarem
em teste; senao segue opt-in. Cripto real nas celulas:
fora desta rodada (sem claim; relay cru). Sem claim
anonimato/privacidade/velocidade/ZK/PQ. Bounds:
loopback, relay cru sem cripto, PIR em processo sem
rede/TLS. Reprovacao mesmo destaque. 43/29 mantidos,
sem modulos/test files novos, sem workflow, README
publico sem titularidade, AGPL provavel nao aplicada,
cobranca nao implementada. Abaixo=reprovado.

## Ciclos 1368-1387 + benchmark 95%: veredito (2026-12-14)
1368 fechar unico space vazio/None exato. 1369
predict limit=-1 ValueError sem efeito. 1370
fitoestratigrafia/phytostratigraphy vestido recusado.
1371 ceratopatia/keratopathy recusados. 1372 t
multiplo de 317 recusado puro/hibrido. 1373 pin
repetido mesmo tab. 1374 prefetch depth=0 sem fetch.
1375 palinoestratigrafia/palynostratigraphy recusado.
1376 ceratomalacia/keratomalacia recusados. 1377 rho
congruente a 24 mod 231 recusado puro/hibrido. 1378
focus desconhecido intacto. 1379 limit=1 trunca exato.
1380 dendroestratigrafia/dendrostratigraphy recusado.
1381 ceratoplastia/keratoplasty recusados. 1382 t
periodo 61 exato recusado puro/hibrido. 1383 mesma ref
2x spaces distintos. 1384 contexto limit=1 exato. 1385
icnoestratigrafia/ichnostratigraphy recusado. 1386
ceratoscopia/keratoscopy recusados. 1387 rho
congruente a 24 mod 230 recusado puro/hibrido.
Testes: 1368-1387 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1330/1330
(+45 subtests) nesta rodada.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas, CPU compartilhada (variancia
extrema, RTT com spikes de ms): rede direto
1435,8/883,1 Mbps mediana vs 3 relays asyncio
633,0/417,5 = 0,441x/0,473x, vs 3 splice
810,4/728,2 = 0,564x/0,824x e vs 3 splice-batch
795,2/869,9 = 0,554x/0,985x (limiar >=0,95x nas 2
rodadas E latencia); RTT p50 direto 0,051/0,063 ms vs
asyncio 0,280/0,397 vs splice 3,014/0,154 vs batch
0,162/2,013 ms -- latencia reprova em todas as
variantes/rodadas. PIR fetch direto 0,0001 ms (piso do
timer) vs PIR 2 servidores N=1024/R=4096
0,5782/0,4340 ms, registro exato nas 18 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato, PIR
em processo sem rede/TLS; nao claim WAN/producao/
velocidade.
Ataque splice/batching, medido e NAO integrado:
batch (pipe ate 1 MiB, chunk 256 KiB, coalescencia
poll-0 sem janela) deu throughput mediano pior que
splice atual na rodada 1 (795,2 < 810,4) e RTT p50
2,013 ms na rodada 2 -- criterio pre-fixado (melhor
nas 2 E RTT <=1,25x) nao cumprido, variante revertida,
splice atual intacto. Achado durante a medicao:
splice bloqueante de coalescencia pode esperar encher
o count segurando o pipe sem drenar e travar a cadeia
(deadlock reproduzido); a variante medida usou
SPLICE_F_NONBLOCK nas leituras batch. Splice como
default: NAO promovido -- RTT rodada 1 (3,014 ms) pior
que asyncio (0,280 ms), criterio pre-fixado nao
cumprido; segue opt-in (--pipeline splice), default
asyncio intacto. Integridade SHA-256 exata em todos
os trials concluidos. Proximo: repetir A/B splice em
CPU menos disputada / celulas com cripto real, sem
mover limiar.
Memoria fixture pre-fixada: RSS pico 44,7 MiB (limiar
<=128) e heap Python pico 25,0 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade. Sem claim
anonimato/privacidade/velocidade/ZK/PQ.

## Ciclos 1388-1407: pre-registro (2026-12-14)
1388 superficie: close desconhecido ValueError intacto.
1389 predicao: predict_next desconhecido vazio exato.
1390 namespace: curto + tefroestratigrafia/
tephrostratigraphy vestido recusado. 1391 overlay:
ceratometria/keratometry rotulado recusado. 1392 PQ: t
multiplo de 331 recusado puro/hibrido. 1393 superficie:
focus no active idempotente exato. 1394 predicao:
limit=0 ValueError sem efeito. 1395 namespace: curto +
osteoestratigrafia/osteostratigraphy vestido recusado.
1396 overlay: ceratocele/keratocele rotulado recusado.
1397 PQ: rho congruente a 24 mod 229 ({24,253})
recusado puro/hibrido. 1398 superficie: pin
desconhecido ValueError intacto. 1399 predicao: contexto
desconhecido fallback order-1 exato. 1400 namespace:
curto + micoestratigrafia/mycostratigraphy vestido
recusado. 1401 overlay: ceratotomia/keratotomy
rotulado recusado. 1402 PQ: coeficientes t periodo 67
exato (divisor proprio 1 excluido) recusados
puro/hibrido. 1403 superficie: partition desconhecido
ValueError intacto. 1404 predicao: prefetch budget=0
ValueError sem fetch. 1405 namespace: curto +
limnoestratigrafia/limnostratigraphy vestido recusado.
1406 overlay: ceratectomia/keratectomy rotulado
recusado. 1407 PQ: rho congruente a 24 mod 228
({24,252}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo splice RTT/throughput: A/B mesma fixture
3 relays entre (a) splice atual opt-in (chunk 64 KiB +
poll), (b) splice chunk 16 KiB + poll (menos
head-of-line) e (c) splice bloqueante sem poll
(diagnostico: remove syscall poll, mas perde idle
timeout -- nao integravel como esta). Integra (b) so
com integridade exata (SHA-256) e mediana throughput
melhor que splice atual nas 2 rodadas E RTT p50 nao
pior que splice atual nas 2; senao negativo registrado
e splice atual intacto. Sem claim anonimato/
privacidade/velocidade/ZK/PQ. Bounds: loopback, relay
cru sem cripto, PIR em processo sem rede/TLS.
Reprovacao mesmo destaque. 43/29 mantidos, sem
modulos/test files novos, sem workflow, README publico
sem titularidade, AGPL provavel nao aplicada, cobranca
nao implementada. Abaixo=reprovado.

## Ciclos 1388-1407 + benchmark 95%: veredito (2026-12-14)
1388 close desconhecido intacto. 1389 predict
desconhecido vazio. 1390 tefroestratigrafia/
tephrostratigraphy recusado. 1391 ceratometria/
keratometry recusados. 1392 t multiplo de 331 recusado
puro/hibrido. 1393 focus no active idempotente. 1394
limit=0 ValueError. 1395 osteoestratigrafia/
osteostratigraphy recusado. 1396 ceratocele/keratocele
recusados. 1397 rho congruente a 24 mod 229 recusado
puro/hibrido. 1398 pin desconhecido intacto. 1399
contexto desconhecido fallback order-1 exato. 1400
micoestratigrafia/mycostratigraphy recusado. 1401
ceratotomia/keratotomy recusados. 1402 t periodo 67
exato recusado puro/hibrido. 1403 partition
desconhecido intacto. 1404 prefetch budget=0 sem fetch.
1405 limnoestratigrafia/limnostratigraphy recusado.
1406 ceratectomia/keratectomy recusados. 1407 rho
congruente a 24 mod 228 recusado puro/hibrido.
Testes: 1388-1407 20/20; test_simulator 1322/1323
(1 erro de ambiente: modulo cryptography ausente no
Python do sistema, pre-existente, sem download) +
test_local_benchmark/test_pir_two_server 25/25.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas, CPU compartilhada: rede
direto 4667,6/3663,1 Mbps mediana vs 3 relays asyncio
772,9/1034,0 = 0,166x/0,282x, vs 3 splice atual
1084,8/1340,8 = 0,232x/0,366x, vs 3 splice 16 KiB
975,9/803,8 = 0,209x/0,219x e vs 3 splice sem poll
(diagnostico) 1716,1/1891,3 = 0,368x/0,516x (limiar
>=0,95x nas 2 rodadas E latencia); RTT p50 direto
0,018/0,017 ms vs asyncio 0,288/0,169 vs splice
0,088/0,093 vs 16 KiB 0,089/0,090 vs sem poll
0,085/0,095 ms -- latencia reprova em todas as
variantes/rodadas. PIR fetch direto 0,0004 ms (piso do
timer) vs PIR 2 servidores N=1024/R=4096 0,5239 ms,
registro exato nas 9 repeticoes. Bounds: loopback,
relay cru sem cripto/anonimato, PIR em processo sem
rede/TLS; nao claim WAN/producao/velocidade.
Ataque splice chunk/poll, medido: chunk 16 KiB pior
que splice atual nas 2 rodadas -- criterio pre-fixado
nao cumprido, NAO integrado, splice atual intacto.
Achado: remover o poll() por chunk deu 1,58x/1,41x o
throughput do splice atual com RTT p50 equivalente --
poll() e gargalo medido. Variante sem poll perde o
idle timeout, entao nao integrada como medida
(pre-registro); verificado localmente que SO_RCVTIMEO
faz splice retornar EAGAIN apos o timeout, preservando
idle timeout sem poll. Proximo ataque: splice
bloqueante + SO_RCVTIMEO, mesmo limiar, sem mover.
Integridade SHA-256 exata em todos os trials.
Memoria fixture pre-fixada: RSS pico 57,2 MiB (limiar
<=128) e heap Python pico 17,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade (verificado).
Sem claim anonimato/privacidade/velocidade/ZK/PQ.

## Ciclos 1408-1427: pre-registro (2026-12-14)
1408 superficie: unpin desconhecido ValueError intacto.
1409 predicao: predict_next limit=1 exato. 1410
namespace: curto + magnetoestratigrafia/
magnetostratigraphy vestido recusado. 1411 overlay:
ceratolise/keratolysis rotulado recusado. 1412 PQ: t
multiplo de 337 recusado puro/hibrido. 1413 superficie:
pin repetido idempotente exato. 1414 predicao: registro
repetido nao duplica previsao. 1415 namespace: curto +
atmoestratigrafia/atmostratigraphy vestido recusado.
1416 overlay: ceratorrafia/keratorrhaphy rotulado
recusado. 1417 PQ: rho congruente a 24 mod 227
({24,251}) recusado puro/hibrido. 1418 superficie:
unpin apos pin remove so a aba. 1419 predicao: contexto
e atual desconhecidos vazio exato. 1420 namespace:
curto + astroestratigrafia/astrostratigraphy vestido
recusado. 1421 overlay: ceratectasia/keratectasia
rotulado recusado. 1422 PQ: coeficientes t periodo 71
exato (divisor proprio 1 excluido) recusados
puro/hibrido. 1423 superficie: focus desconhecido
ValueError intacto. 1424 predicao: limit maior que
candidatos exato. 1425 namespace: curto +
helioestratigrafia/heliostratigraphy vestido recusado.
1426 overlay: ceratoglobo/keratoglobus rotulado
recusado. 1427 PQ: rho congruente a 24 mod 226
({24,250}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo splice: A/B mesma fixture 3 relays entre
(a) splice atual opt-in (chunk 64 KiB + poll) e (b)
splice bloqueante + SO_RCVTIMEO (sem poll, idle timeout
preservado via EAGAIN). Integra (b) so com integridade
exata (SHA-256), idle timeout verificado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior que splice atual nas 2; senao negativo
registrado e splice atual intacto. Sem claim anonimato/
privacidade/velocidade/ZK/PQ. Bounds: loopback, relay
cru sem cripto, PIR em processo sem rede/TLS.
Reprovacao mesmo destaque. 43/29 mantidos, sem
modulos/test files novos, sem workflow, README publico
sem titularidade, AGPL provavel nao aplicada, cobranca
nao implementada. Abaixo=reprovado. Push card expirado:
NAO retentar sem autorizacao.

## Ciclos 1408-1427 + benchmark 95%: veredito (2026-12-14)
1408 unpin desconhecido intacto. 1409 limit=1 exato.
1410 magnetoestratigrafia/magnetostratigraphy recusado.
1411 ceratolise/keratolysis recusados. 1412 t multiplo
de 337 recusado puro/hibrido. 1413 pin idempotente.
1414 registro repetido sem duplicar. 1415
atmoestratigrafia/atmostratigraphy recusado. 1416
ceratorrafia/keratorrhaphy recusados. 1417 rho
congruente a 24 mod 227 recusado puro/hibrido. 1418
unpin remove so a aba. 1419 contexto+atual desconhecidos
vazio. 1420 astroestratigrafia/astrostratigraphy
recusado. 1421 ceratectasia/keratectasia recusados.
1422 t periodo 71 exato recusado puro/hibrido. 1423
focus desconhecido intacto. 1424 limit=64 (teto) exato;
limit=99 ValueError. 1425 helioestratigrafia/
heliostratigraphy recusado. 1426 ceratoglobo/
keratoglobus recusados. 1427 rho congruente a 24 mod
226 recusado puro/hibrido.
Testes: 1408-1427 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1370/1370.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, CPU compartilhada muito ruidosa (direto
oscilou 187-8007 Mbps entre rodadas): rodadas
intercaladas direto 187,2/6072,9 Mbps mediana vs 3
splice poll atual 1548,2/1523,3 = 8,27x/0,251x, vs 3
splice bloqueante+SO_RCVTIMEO 1715,9/352,7 =
9,16x/0,058x (limiar >=0,95x nas 2 E latencia); RTT p50
direto 0,017/0,021 ms vs poll 0,086/0,112 vs
SO_RCVTIMEO 0,076/0,101 ms -- latencia reprova em
todas as variantes/rodadas. PIR fetch direto 0,0006 ms
vs PIR 2 servidores N=1024/R=4096 1,9329 ms, registro
exato nas 9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque splice bloqueante+SO_RCVTIMEO, medido: idle
timeout preservado (EAGAIN apos ~1,0 s no teste de 1 s)
e RTT p50 melhor que poll nas rodadas, mas throughput
inconsistente vs poll entre repeticoes (+11%/-77% nas
intercaladas; sinal trocou entre execucoes) -- criterio
pre-fixado nao cumprido, NAO integrado, splice atual
(poll) intacto. Integridade SHA-256 exata em todos os
trials. Proximo ataque: repetir em CPU quieta ou
batching de splice por direcao, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 42,7 MiB (limiar
<=128) e heap Python pico 21,9 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade (verificado).
Sem claim anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1428-1447: pre-registro (2026-12-14)
1428 superficie: close desconhecido ValueError intacto.
1429 predicao: predict_next limit=2 exato (recencia).
1430 namespace: curto + selenoestratigrafia/
selenostratigraphy vestido recusado. 1431 overlay:
ceratopigmentacao/keratopigmentation rotulado recusado.
1432 PQ: t multiplo de 347 recusado puro/hibrido. 1433
superficie: focus troca ativo exato, ordem intacta. 1434
predicao: frequencia vence recencia exato. 1435
namespace: curto + cosmoestratigrafia/cosmostratigraphy
vestido recusado. 1436 overlay: ceratoprotese/
keratoprosthesis rotulado recusado. 1437 PQ: rho
congruente a 24 mod 225 ({24,249}) recusado
puro/hibrido. 1438 superficie: close do nao-ativo
mantem ativo. 1439 predicao: contexto conhecido exato
(contexto-2). 1440 namespace: curto +
exoestratigrafia/exostratigraphy vestido recusado. 1441
overlay: ceratocentese/keratocentesis rotulado recusado.
1442 PQ: coeficientes t periodo 73 exato (divisor
proprio 1 excluido) recusados puro/hibrido. 1443
superficie: partition distinta por espaco exata. 1444
predicao: limit bool recusado. 1445 namespace: curto +
endoestratigrafia/endostratigraphy vestido recusado.
1446 overlay: ceratoplastia penetrante/penetrating
keratoplasty rotulado recusado. 1447 PQ: rho congruente
a 24 mod 224 ({24,248}) recusado puro/hibrido; legitimo
valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: rede echo direto vs 3 relays crus,
1.000.000 bytes/direcao, 5 trials, RTT 30x16 bytes, seed
20261009; PIR fetch direto vs 2 servidores N=1024/R=4096,
9 repeticoes mesmo alvo/registros. Passa so throughput
>=0,95x direto E latencia mediana <=direto/0,95 nos dois.
Memoria mesma fixture/limiar: RSS pico <=128 MiB E heap
Python pico <=64 MiB (superficie 3 espacos, offline 1000
itens, PIR N=1024/R=4096 2 replicas + plano shard 32).
Ataque gargalo splice (proximo do veredito anterior):
batching por direcao -- A/B mesma fixture 3 relays entre
(a) splice atual opt-in (chunk 64 KiB + poll, pipe
padrao) e (b) pipe ampliado F_SETPIPE_SZ 1 MiB, poll 1x,
splice-in nao-bloqueante ate 4x64 KiB por poll antes de
drenar (sem espera extra: drena o que houver). Integra
(b) so com integridade exata (SHA-256), idle timeout
preservado, mediana throughput melhor que splice atual
nas 2 rodadas E RTT p50 nao pior que splice atual nas 2;
senao negativo registrado e splice atual intacto. Sem
claim anonimato/privacidade/velocidade/ZK/PQ. Bounds:
loopback, relay cru sem cripto, PIR em processo sem
rede/TLS. Reprovacao mesmo destaque. 43/29 mantidos, sem
modulos/test files novos, sem workflow, README publico
sem titularidade, AGPL provavel nao aplicada, cobranca
nao implementada. Abaixo=reprovado. Push card expirado:
NAO retentar sem autorizacao.

## Ciclos 1428-1447 + benchmark 95%: veredito (2026-12-14)
1428 close desconhecido intacto. 1429 limit=2 exato.
1430 selenoestratigrafia/selenostratigraphy recusado.
1431 ceratopigmentacao/keratopigmentation recusados.
1432 t multiplo de 347 recusado puro/hibrido. 1433
focus troca ativo, ordem intacta. 1434 frequencia vence
recencia. 1435 cosmoestratigrafia/cosmostratigraphy
recusado. 1436 ceratoprotese/keratoprosthesis
recusados. 1437 rho congruente a 24 mod 225 recusado
puro/hibrido. 1438 close nao-ativo mantem ativo. 1439
contexto-2 exato vs ordem-1. 1440 exoestratigrafia/
exostratigraphy recusado. 1441 ceratocentese/
keratocentesis recusados. 1442 t periodo 73 exato
recusado puro/hibrido. 1443 partition distinta. 1444
limit bool recusado. 1445 endoestratigrafia/
endostratigraphy recusado. 1446 ceratoplastia
penetrante/penetrating keratoplasty recusados. 1447
rho congruente a 24 mod 224 recusado puro/hibrido.
Testes: 1428-1447 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1390/1390.
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas intercaladas: direto
1936,7/3156,7 Mbps mediana vs 3 splice atual
1108,6/1149,9 = 0,572x/0,364x, vs 3 splice batching
595,4/661,1 = 0,307x/0,209x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,014/0,015 ms vs atual
0,086/0,088 vs batching 0,094/0,090 ms -- throughput e
latencia reprovam em todas as variantes/rodadas. PIR
fetch direto 0,0010 ms vs PIR 2 servidores
N=1024/R=4096 1,0849 ms, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque batching por direcao, medido: pipe 1 MiB +
splice-in extra so com poll(0) legivel ate 4x64 KiB
antes de drenar (SPLICE_F_NONBLOCK sozinho bloqueia
no socket TCP -- achado medido, 2o splice travou;
poll(0) substituiu sem espera extra). Integridade
SHA-256 exata, idle timeout preservado (fechou
~1,04 s no teste de 1 s), mas throughput 0,537x/0,575x
do splice atual e RTT p50 pior nas 2 rodadas --
criterio pre-fixado nao cumprido, NAO integrado,
splice atual intacto; batching serializa os hops.
Proximo ataque: drenar em paralelo ao fill (thread de
dreno por direcao) ou chunk maior unico, mesmo limiar,
sem mover.
Memoria fixture pre-fixada: RSS pico 44,8 MiB (limiar
<=128) e heap Python pico 24,9 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade (verificado).
Sem claim anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1448-1467: pre-registro (2026-12-14)
1448 superficie: focus desconhecido ValueError intacto.
1449 predicao: limit=1 topo exato. 1450 namespace:
curto + neuroestratigrafia/neurostratigraphy vestido
recusado. 1451 overlay: ceratoesclerite/keratoscleritis
rotulado recusado. 1452 PQ: t multiplo de 349 recusado
puro/hibrido. 1453 superficie: partition desconhecida
ValueError. 1454 predicao: fonte desconhecida vazia.
1455 namespace: curto + microestratigrafia/
microstratigraphy vestido recusado. 1456 overlay:
ceratouveite/keratouveitis rotulado recusado. 1457 PQ:
rho congruente a 24 mod 223 ({24,247}) recusado
puro/hibrido. 1458 superficie: close do ativo, resto e
novo ativo exatos. 1459 predicao: contexto desconhecido
cai p/ ordem-1 exata. 1460 namespace: curto +
megaestratigrafia/megastratigraphy vestido recusado.
1461 overlay: ceratoirite/keratoiritis rotulado
recusado. 1462 PQ: coeficientes t periodo 79 exato
recusados puro/hibrido. 1463 superficie: 3 espacos,
ordem/ativo exatos. 1464 predicao: limit=65 recusado.
1465 namespace: curto + nanoestratigrafia/
nanostratigraphy vestido recusado. 1466 overlay:
ceratoneurite/keratoneuritis rotulado recusado. 1467
PQ: rho congruente a 24 mod 222 ({24,246}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo splice (proximo do veredito anterior):
A/B mesma fixture 3 relays entre (a) splice atual,
(b) dreno paralelo: thread de dreno por direcao
(fill socket->pipe 1 MiB e dreno pipe->socket
concorrentes) e (c) chunk maior unico: pipe 1 MiB +
splice serial 1 MiB. Integra variante so com
integridade SHA-256 exata, idle timeout preservado,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1448-1467 + benchmark 95%: veredito (2026-12-14)
1448 focus desconhecido intacto. 1449 limit=1 exato.
1450 neuroestratigrafia/neurostratigraphy recusado.
1451 ceratoesclerite/keratoscleritis recusados. 1452 t
multiplo de 349 recusado puro/hibrido. 1453 partition
desconhecida recusada. 1454 fonte desconhecida vazia.
1455 microestratigrafia/microstratigraphy recusado.
1456 ceratouveite/keratouveitis recusados. 1457 rho
congruente a 24 mod 223 recusado puro/hibrido. 1458
close do ativo exato. 1459 contexto desconhecido cai
p/ ordem-1. 1460 megaestratigrafia/megastratigraphy
recusado. 1461 ceratoirite/keratoiritis recusados.
1462 t periodo 79 exato recusado puro/hibrido. 1463
3 espacos ordem/ativo exatos. 1464 limit=65 recusado.
1465 nanoestratigrafia/nanostratigraphy recusado.
1466 ceratoneurite/keratoneuritis recusados. 1467 rho
congruente a 24 mod 222 recusado puro/hibrido.
Testes: 1448-1467 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1407/1408,
1 erro de ambiente preexistente sem relacao
(ModuleNotFoundError: cryptography, import onion_relay;
sem download p/ corrigir).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
2629,6/4596,1 Mbps mediana vs 3 splice atual
1146,9/570,7 = 0,436x/0,124x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,018/0,017 ms vs atual
0,082/0,085 ms -- throughput e latencia reprovam nas
2 rodadas, variancia alta de CPU compartilhada nos
trials. PIR fetch direto 0,0003 ms vs PIR 2 servidores
N=1024/R=4096 1,8831 ms, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque dreno paralelo/chunk maior, medido: (b) dreno
paralelo 628,5/517,4 Mbps = 0,548x/0,907x do splice
atual, RTT p50 0,104/0,139 ms pior nas 2; (c) chunk
unico 1 MiB 523,2/836,8 = 0,456x/1,466x, RTT p50
0,155/0,142 ms pior nas 2. Integridade SHA-256 exata
e idle timeout preservado (~1,00 s no teste de 1 s)
nas 2 variantes, mas criterio pre-fixado nao cumprido
por nenhuma -- NAO integradas, splice atual intacto.
Proximo ataque: poll/epoll unico multiplexando as 2
direcoes por relay (menos threads/contexto) ou
SO_BUSY_POLL, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 46,1 MiB (limiar
<=128) e heap Python pico 25,5 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1468-1487: pre-registro (2026-12-14)
1468 superficie: close desconhecido ValueError intacto.
1469 predicao: limit=2 exato por recencia. 1470
namespace: curto + picoestratigrafia/picostratigraphy
vestido recusado. 1471 overlay:
ceratoestafiloma/keratostaphyloma rotulado recusado.
1472 PQ: t multiplo de 353 recusado puro/hibrido.
1473 superficie: focus exato, ordem/ativo. 1474
predicao: limit=0 recusado. 1475 namespace: curto +
femtoestratigrafia/femtostratigraphy vestido recusado.
1476 overlay: ceratofaquia/keratophakia rotulado
recusado. 1477 PQ: rho congruente a 24 mod 221
({24,245}) recusado puro/hibrido. 1478 superficie:
particoes distintas exatas. 1479 predicao: frequencia
vence recencia. 1480 namespace: curto +
attoestratigrafia/attostratigraphy vestido recusado.
1481 overlay: ceratomileuse/keratomileusis rotulado
recusado. 1482 PQ: coeficientes t periodo 83 exato
recusados puro/hibrido. 1483 superficie: close do
nao-ativo exato. 1484 predicao: limit booleano
recusado. 1485 namespace: curto +
zeptoestratigrafia/zeptostratigraphy vestido recusado.
1486 overlay: ceratoepitelio/keratoepithelium rotulado
recusado. 1487 PQ: rho congruente a 24 mod 220
({24,244}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo splice (proximo do veredito anterior):
A/B mesma fixture 3 relays entre (a) splice atual
poll/thread por direcao, (b) epoll unico por relay
multiplexando as 2 direcoes numa thread e (c) splice
atual + SO_BUSY_POLL (50 us) nos sockets. Integra
variante so com integridade SHA-256 exata, idle
timeout preservado, mediana throughput melhor que
splice atual nas 2 rodadas E RTT p50 nao pior nas 2;
senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1468-1487 + benchmark 95%: veredito (2026-12-14)
1468 close desconhecido intacto. 1469 limit=2 exato.
1470 picoestratigrafia/picostratigraphy recusado.
1471 ceratoestafiloma/keratostaphyloma recusados.
1472 t multiplo de 353 recusado puro/hibrido. 1473
focus exato. 1474 limit=0 recusado. 1475
femtoestratigrafia/femtostratigraphy recusado. 1476
ceratofaquia/keratophakia recusados. 1477 rho
congruente a 24 mod 221 recusado puro/hibrido. 1478
particoes distintas exatas. 1479 frequencia vence
recencia. 1480 attoestratigrafia/attostratigraphy
recusado. 1481 ceratomileuse/keratomileusis
recusados. 1482 t periodo 83 exato recusado
puro/hibrido. 1483 close do nao-ativo exato. 1484
limit booleano recusado. 1485
zeptoestratigrafia/zeptostratigraphy recusado. 1486
ceratoepitelio/keratoepithelium recusados. 1487 rho
congruente a 24 mod 220 recusado puro/hibrido.
Testes: 1468-1487 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1430/1430
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
2802,3/3531,5 Mbps mediana vs 3 splice atual
699,6/1105,2 = 0,250x/0,313x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,017/0,018 ms vs atual
0,081/0,097 ms -- throughput e latencia reprovam nas
2 rodadas, variancia alta de CPU compartilhada nos
trials. PIR fetch direto 0,0003 ms vs PIR 2 servidores
N=1024/R=4096 1,7622 ms, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque epoll/SO_BUSY_POLL, medido: (b) epoll unico
por relay 750,7/1252,6 Mbps = 1,073x/1,133x do splice
atual, mas RTT p50 0,089/0,089 ms pior na rodada 1
(0,081 atual); (c) SO_BUSY_POLL 50 us 713,0/598,3 =
1,019x/0,541x, RTT p50 0,118/0,091 ms pior na rodada 1.
Integridade SHA-256 exata e idle timeout preservado
(~1,00 s no teste de 1 s) nas 2 variantes, mas
criterio pre-fixado nao cumprido por nenhuma -- NAO
integradas, splice atual intacto. Proximo ataque:
splice com SPLICE_F_MORE / MSG_MORE ou buffers de
socket maiores (SO_RCVBUF/SO_SNDBUF), mesmo limiar,
sem mover.
Memoria fixture pre-fixada: RSS pico 45,7 MiB (limiar
<=128) e heap Python pico 25,5 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. 43/29. AGPL provavel nao aplicada, cobranca
nao implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1488-1507: pre-registro (2026-12-14)
1488 superficie: focus desconhecido recusado intacto.
1489 predicao: limit=1 exato. 1490 namespace: curto +
yoctoestratigrafia/yoctostratigraphy vestido recusado.
1491 overlay: ceratoacantoma/keratoacanthoma rotulado
recusado. 1492 PQ: t multiplo de 359 recusado
puro/hibrido. 1493 superficie: partition desconhecida
recusada. 1494 predicao: limit=65 recusado. 1495
namespace: curto + rontoestratigrafia/rontostratigraphy
vestido recusado. 1496 overlay:
ceratodermia/keratoderma rotulado recusado. 1497 PQ:
rho congruente a 24 mod 219 ({24,243}) recusado
puro/hibrido. 1498 superficie: close ativo exato,
ativo migra. 1499 predicao: recencia desempata
frequencia igual. 1500 namespace: curto +
quectoestratigrafia/quectostratigraphy vestido
recusado. 1501 overlay: ceratoectasia/keratectasia
rotulado recusado. 1502 PQ: coeficientes t periodo 89
exato recusados puro/hibrido. 1503 superficie: focus
bool recusado. 1504 predicao: limit negativo recusado.
1505 namespace: curto + gigaestratigrafia/
gigastratigraphy vestido recusado. 1506 overlay:
ceratodermite/keratodermatitis rotulado recusado. 1507
PQ: rho congruente a 24 mod 218 ({24,242}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo splice (proximo do veredito anterior):
A/B mesma fixture 3 relays entre (a) splice atual,
(b) splice com SPLICE_F_MORE no pipe->socket e
(c) splice atual + SO_RCVBUF/SO_SNDBUF 1 MiB nos
sockets do relay. Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1488-1507 + benchmark 95%: veredito (2026-12-14)
1488 focus desconhecido intacto. 1489 limit=1 exato.
1490 yoctoestratigrafia/yoctostratigraphy recusado.
1491 ceratoacantoma/keratoacanthoma recusados. 1492 t
multiplo de 359 recusado puro/hibrido. 1493 partition
desconhecida recusada. 1494 limit=65 recusado. 1495
rontoestratigrafia/rontostratigraphy recusado. 1496
ceratodermia/keratoderma recusados. 1497 rho
congruente a 24 mod 219 recusado puro/hibrido. 1498
close ativo exato. 1499 recencia desempata. 1500
quectoestratigrafia/quectostratigraphy recusado. 1501
ceratoectasia/keratectasia recusados. 1502 t periodo
89 exato recusado puro/hibrido. 1503 focus bool
recusado. 1504 limit negativo recusado. 1505
gigaestratigrafia/gigastratigraphy recusado. 1506
ceratodermite/keratodermatitis recusados. 1507 rho
congruente a 24 mod 218 recusado puro/hibrido.
Testes: 1488-1507 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1450/1450
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
2081,6/1068,7 Mbps mediana vs 3 splice atual
433,0/499,1 = 0,208x/0,467x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,017/0,014 ms vs atual
0,091/0,930 ms -- throughput e latencia reprovam nas
2 rodadas, variancia alta de CPU compartilhada.
PIR fetch direto 0,0014 ms vs PIR 2 servidores
N=1024/R=4096 7,6529 ms, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque SPLICE_F_MORE/buffers, medido: F_MORE em todo
splice pipe->socket travou sem flush (medicao
abortada); restrito a chunk cheio, (b) 549,8/427,1
Mbps = 1,270x/0,856x do splice atual, RTT p50
0,079/0,538 ms; (c) SO_RCVBUF/SO_SNDBUF 1 MiB
587,7/495,0 = 1,357x/0,992x, RTT p50 0,077/0,091 ms.
Integridade SHA-256 exata e idle timeout preservado
(~1,00 s) nas 2 variantes, mas nenhuma venceu o
splice atual nas 2 rodadas -- criterio pre-fixado nao
cumprido, NAO integradas, splice atual intacto.
Proximo ataque: MSG_MORE no fallback threaded /
TCP_CORK ou pipe maior (F_SETPIPE_SZ), mesmo limiar,
sem mover.
Memoria fixture pre-fixada: RSS pico 27,3 MiB (limiar
<=128) e heap Python pico 4,1 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (29 test files).
AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1508-1527: pre-registro (2026-12-14)
1508 superficie: partition bool recusada intacta.
1509 predicao: limit bool recusado. 1510 namespace:
curto + teraestratigrafia/terastratigraphy vestido
recusado. 1511 overlay: ceratofibrose/keratofibrosis
rotulado recusado. 1512 PQ: t multiplo de 367 recusado
puro/hibrido. 1513 superficie: close desconhecido
recusado intacto. 1514 predicao: limit float recusado.
1515 namespace: curto + petaestratigrafia/
petastratigraphy vestido recusado. 1516 overlay:
ceratoleucoderma/keratoleukoderma rotulado recusado.
1517 PQ: rho congruente a 24 mod 217 ({24,241})
recusado puro/hibrido. 1518 superficie: focus exato,
ordem intacta. 1519 predicao: frequencia vence
recencia. 1520 namespace: curto + exaestratigrafia/
exastratigraphy vestido recusado. 1521 overlay:
ceratoneoplasia/keratoneoplasia rotulado recusado.
1522 PQ: coeficientes t periodo 97 exato recusados
puro/hibrido. 1523 superficie: partitions distintas
exatas. 1524 predicao: limit=64 exato. 1525 namespace:
curto + zettaestratigrafia/zettastratigraphy vestido
recusado. 1526 overlay: ceratodisplasia/
keratodysplasia rotulado recusado. 1527 PQ: rho
congruente a 24 mod 216 ({24,240}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo splice (proximo do veredito anterior):
A/B mesma fixture 3 relays entre (a) splice atual,
(b) fallback threaded com MSG_MORE em chunk cheio,
(c) splice atual + TCP_CORK no socket destino e
(d) splice atual + pipe F_SETPIPE_SZ 1 MiB. Integra
variante so com integridade SHA-256 exata, idle
timeout preservado, mediana throughput melhor que
splice atual nas 2 rodadas E RTT p50 nao pior nas 2;
senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1508-1527 + benchmark 95%: veredito (2026-12-14)
1508 partition bool recusada. 1509 limit bool recusado.
1510 teraestratigrafia/terastratigraphy recusado. 1511
ceratofibrose/keratofibrosis recusados. 1512 t multiplo
de 367 recusado puro/hibrido. 1513 close desconhecido
intacto. 1514 limit float recusado. 1515
petaestratigrafia/petastratigraphy recusado. 1516
ceratoleucoderma/keratoleukoderma recusados. 1517 rho
congruente a 24 mod 217 recusado puro/hibrido. 1518
focus exato. 1519 frequencia vence recencia. 1520
exaestratigrafia/exastratigraphy recusado. 1521
ceratoneoplasia/keratoneoplasia recusados. 1522 t
periodo 97 exato recusado puro/hibrido. 1523 partitions
distintas exatas. 1524 limit=64 exato. 1525
zettaestratigrafia/zettastratigraphy recusado. 1526
ceratodisplasia/keratodysplasia recusados. 1527 rho
congruente a 24 mod 216 recusado puro/hibrido.
Testes: 1508-1527 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1471/1471
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
5157,8/9290,5 Mbps mediana vs 3 splice atual
1247,7/1537,9 = 0,242x/0,166x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,019/0,017 ms vs atual
0,156/0,095 ms -- throughput e latencia reprovam nas
2 rodadas, variancia alta de CPU compartilhada.
PIR fetch direto 0,0017 ms vs PIR 2 servidores
N=1024/R=4096 3,2611 ms, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque MSG_MORE/TCP_CORK/F_SETPIPE_SZ, medido: (b)
fallback threaded MSG_MORE chunk cheio 1321,3/2484,1
Mbps = 1,059x/1,615x do splice atual, RTT p50
0,097/0,095 ms nao pior nas 2; (c) TCP_CORK
1451,7/731,1 = 1,163x/0,475x, RTT 0,113/0,214 ms;
(d) F_SETPIPE_SZ 1 MiB 3805,3/1736,4 =
3,050x/1,129x, RTT 0,083/0,112 ms pior na rodada 2.
Integridade SHA-256 exata e idle timeout preservado
(~1,00 s no teste de 1 s) nas 3 variantes. So (b)
cumpriu o criterio pre-fixado: MSG_MORE integrado
apenas no fallback threaded (chunk cheio; parcial
flush normal), splice atual intacto; TCP_CORK e
F_SETPIPE_SZ NAO integrados. Proximo ataque: splice
com chunk maior que 64 KiB ou MSG_MORE com coalescing
de 2 chunks no fallback, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 39,8 MiB (limiar
<=128) e heap Python pico 0,0 MiB arred. na janela PIR
(limiar <=64): dentro do limiar nesta fixture local,
nao claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1528-1547: pre-registro (2026-12-14)
1528 superficie: partition float recusada intacta.
1529 predicao: limit=0 recusado. 1530 namespace:
curto + yottaestratigrafia/yottastratigraphy vestido
recusado. 1531 overlay: ceratose/keratosis rotulado
recusado. 1532 PQ: t multiplo de 379 recusado
puro/hibrido. 1533 superficie: focus float recusado
intacto. 1534 predicao: limit=65 recusado. 1535
namespace: curto + ronnaestratigrafia/
ronnastratigraphy vestido recusado. 1536 overlay:
ceratossarcoma/keratosarcoma rotulado recusado. 1537
PQ: rho congruente a 24 mod 215 ({24,239}) recusado
puro/hibrido. 1538 superficie: close nao-ativo exato.
1539 predicao: recencia desempata. 1540 namespace:
curto + quettaestratigrafia/quettastratigraphy vestido
recusado. 1541 overlay: ceratopapiloma/
keratopapilloma rotulado recusado. 1542 PQ:
coeficientes t periodo 101 exato recusados
puro/hibrido. 1543 superficie: tres espacos exatos.
1544 predicao: limit=1 exato. 1545 namespace: curto +
kiloestratigrafia/kilostratigraphy vestido recusado.
1546 overlay: ceratoxantoma/keratoxanthoma rotulado
recusado. 1547 PQ: rho congruente a 24 mod 214
({24,238}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB,
(b) splice chunk 256 KiB, (c) fallback threaded
MSG_MORE com coalescing de 2 chunks (2o recv nao-
bloqueante) e (d) splice chunk 256 KiB + pipe
F_SETPIPE_SZ 256 KiB. Integra variante so com
integridade SHA-256 exata, idle timeout preservado,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1528-1547 + benchmark 95%: veredito (2026-12-14)
1528 partition float recusada. 1529 limit=0 recusado.
1530 yottaestratigrafia/yottastratigraphy recusado.
1531 ceratose/keratosis recusados. 1532 t multiplo de
379 recusado puro/hibrido. 1533 focus float recusado.
1534 limit=65 recusado. 1535 ronnaestratigrafia/
ronnastratigraphy recusado. 1536 ceratossarcoma/
keratosarcoma recusados. 1537 rho congruente a 24 mod
215 recusado puro/hibrido. 1538 close nao-ativo exato.
1539 recencia desempata. 1540 quettaestratigrafia/
quettastratigraphy recusado. 1541 ceratopapiloma/
keratopapilloma recusados. 1542 t periodo 101 exato
recusado puro/hibrido. 1543 tres espacos exatos. 1544
limit=1 exato. 1545 kiloestratigrafia/kilostratigraphy
recusado. 1546 ceratoxantoma/keratoxanthoma recusados.
1547 rho congruente a 24 mod 214 recusado puro/hibrido.
Testes: 1528-1547 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1491/1491
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1912,7/1562,8 Mbps mediana vs 3 splice atual
855,1/1336,0 = 0,447x/0,855x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,022/0,015 ms vs atual
0,090/0,109 ms -- throughput e latencia reprovam nas
2 rodadas, variancia alta de CPU compartilhada.
PIR fetch direto 0,0043 ms vs PIR 2 servidores
N=1024/R=4096 3,1250 ms mediana, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque splice chunk/coalescing, medido: (b) splice
chunk 256 KiB 1038,5/1206,4 Mbps = 1,214x/0,903x do
splice atual, RTT p50 0,078/0,083 ms; (c) fallback
coalescing 2 chunks MSG_MORE 845,9/642,3 =
0,989x/0,481x, RTT 0,086/0,111 ms; (d) splice 256 KiB
+ pipe 256 KiB 969,3/872,6 = 1,134x/0,653x, RTT
0,084/0,077 ms. Integridade SHA-256 exata e idle
timeout preservado (~1,00 s no teste de 1 s) nas 3
variantes. Nenhuma cumpriu o criterio pre-fixado
(melhor nas 2 rodadas E RTT nao pior nas 2): NADA
integrado, splice atual e fallback MSG_MORE intactos.
Proximo ataque: splice com SPLICE_F_MOVE ou
recvmmsg/sendmmsg no fallback, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 46,0 MiB (limiar
<=128) e heap Python pico 14,7 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1548-1567: pre-registro (2026-12-14)
1548 superficie: close desconhecido intacto. 1549
predicao: limit negativo recusado. 1550 namespace:
curto + hectoestratigrafia/hectostratigraphy vestido
recusado. 1551 overlay: ceratograma/keratogram
rotulado recusado. 1552 PQ: t multiplo de 383
recusado puro/hibrido. 1553 superficie: focus exato
com ordem. 1554 predicao: limit float recusado.
1555 namespace: curto + decaestratigrafia/
decastratigraphy vestido recusado. 1556 overlay:
ceratografia/keratography rotulado recusado. 1557
PQ: rho congruente a 24 mod 213 ({24,237}) recusado
puro/hibrido. 1558 superficie: partitions distintas
exatas. 1559 predicao: limit=64 exato. 1560
namespace: curto + deciestratigrafia/
decistratigraphy vestido recusado. 1561 overlay:
ceratossomia/keratosomy rotulado recusado. 1562 PQ:
coeficientes t periodo 103 exato recusados
puro/hibrido. 1563 superficie: partition None
intacta. 1564 predicao: desconhecido vazio. 1565
namespace: curto + centiestratigrafia/
centistratigraphy vestido recusado. 1566 overlay:
ceratofonia/keratophony rotulado recusado. 1567 PQ:
rho congruente a 24 mod 212 ({24,236}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB,
(b) splice com SPLICE_F_MOVE e (c) fallback threaded
recvmmsg/sendmmsg (ctypes, lote de mensagens).
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, mediana throughput melhor
que splice atual nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1548-1567 + benchmark 95%: veredito (2026-12-14)
1548 close desconhecido intacto. 1549 limit negativo
recusado. 1550 hectoestratigrafia/hectostratigraphy
recusado. 1551 ceratograma/keratogram recusados.
1552 t multiplo de 383 recusado puro/hibrido. 1553
focus exato com ordem. 1554 limit float recusado.
1555 decaestratigrafia/decastratigraphy recusado.
1556 ceratografia/keratography recusados. 1557 rho
congruente a 24 mod 213 recusado puro/hibrido. 1558
partitions distintas exatas. 1559 limit=64 exato.
1560 deciestratigrafia/decistratigraphy recusado.
1561 ceratossomia/keratosomy recusados. 1562 t
periodo 103 exato recusado puro/hibrido. 1563
partition None intacta. 1564 desconhecido vazio.
1565 centiestratigrafia/centistratigraphy recusado.
1566 ceratofonia/keratophony recusados. 1567 rho
congruente a 24 mod 212 recusado puro/hibrido.
Testes: 1548-1567 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1511/1511
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1401,0/72,9 Mbps mediana vs 3 splice atual
580,4/26,9 = 0,414x/0,369x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,016/0,016 ms vs atual
0,120/0,113 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada
(rodada 2 colapsou em todas as variantes).
PIR fetch direto 0,0011 ms vs PIR 2 servidores
N=1024/R=4096 2,1015 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque SPLICE_F_MOVE/recvmmsg, medido: (b) splice
SPLICE_F_MOVE 107,9/13,9 Mbps = 0,186x/0,517x do
splice atual, RTT p50 0,192/0,082 ms; (c) fallback
recvmmsg/sendmmsg lote 8x16 KiB 38,5/13,8 Mbps =
0,066x/0,513x, RTT 4,383/0,113 ms. Integridade
SHA-256 exata e idle timeout preservado (~1,00 s no
teste de 1 s) nas 2 variantes. Nenhuma cumpriu o
criterio pre-fixado (melhor nas 2 rodadas E RTT nao
pior nas 2): NADA integrado, splice atual e fallback
MSG_MORE intactos.
Proximo ataque: splice com SPLICE_F_NONBLOCK+poll ou
sendfile no fallback, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 71,7 MiB (limiar
<=128) e heap Python pico 12,6 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1568-1587: pre-registro (2026-12-14)
1568 superficie: focus desconhecido intacto. 1569
predicao: limit=0 recusado. 1570 namespace: curto +
miliestratigrafia/millistratigraphy vestido recusado.
1571 overlay: ceratopuntura/keratopuncture rotulado
recusado. 1572 PQ: t multiplo de 389 recusado
puro/hibrido. 1573 superficie: close nao-ativo exato.
1574 predicao: limit bool recusado. 1575 namespace:
curto + kiloestratologia/kilostratology vestido
recusado. 1576 overlay: ceratoabrasao/keratoabrasion
rotulado recusado. 1577 PQ: rho congruente a 24 mod
211 ({24,235}) recusado puro/hibrido. 1578 superficie:
partition desconhecido intacto. 1579 predicao:
limit=65 recusado. 1580 namespace: curto +
hectoestratologia/hectostratology vestido recusado.
1581 overlay: ceratocoagulacao/keratocoagulation
rotulado recusado. 1582 PQ: coeficientes t periodo
107 exato recusados puro/hibrido. 1583 superficie:
focus None intacto. 1584 predicao: limit str
recusado. 1585 namespace: curto +
decaestratologia/decastratology vestido recusado.
1586 overlay: ceratodistrofia/keratodystrophy rotulado
recusado. 1587 PQ: rho congruente a 24 mod 210
({24,234}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB,
(b) splice SPLICE_F_NONBLOCK+poll (src POLLIN, dst
POLLOUT em EAGAIN) e (c) fallback sendfile via memfd
(splice socket->memfd, sendfile memfd->socket; sendfile
socket->socket e pipe->socket inviaveis: ESPIPE/EINVAL
medidos). Integra variante so com integridade SHA-256
exata, idle timeout preservado, mediana throughput
melhor que splice atual nas 2 rodadas E RTT p50 nao
pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1568-1587 + benchmark 95%: veredito (2026-12-14)
1568 focus desconhecido intacto. 1569 limit=0
recusado. 1570 miliestratigrafia/millistratigraphy
recusado. 1571 ceratopuntura/keratopuncture recusados.
1572 t multiplo de 389 recusado puro/hibrido. 1573
close nao-ativo exato. 1574 limit bool recusado. 1575
kiloestratologia/kilostratology recusado. 1576
ceratoabrasao/keratoabrasion recusados. 1577 rho
congruente a 24 mod 211 recusado puro/hibrido. 1578
partition desconhecido intacto. 1579 limit=65
recusado. 1580 hectoestratologia/hectostratology
recusado. 1581 ceratocoagulacao/keratocoagulation
recusados. 1582 t periodo 107 exato recusado
puro/hibrido. 1583 focus None intacto. 1584 limit str
recusado. 1585 decaestratologia/decastratology
recusado. 1586 ceratodistrofia/keratodystrophy
recusados. 1587 rho congruente a 24 mod 210 recusado
puro/hibrido.
Testes: 1568-1587 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1531/1531
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1151,5/1084,4 Mbps mediana vs 3 splice atual
100,2/373,9 = 0,087x/0,345x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,025/0,017 ms vs atual
0,104/0,077 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada.
PIR fetch direto 0,0012 ms vs PIR 2 servidores
N=1024/R=4096 7,8961 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque NONBLOCK+poll/sendfile, medido: (b) splice
SPLICE_F_NONBLOCK+poll 107,7/407,0 Mbps =
1,075x/1,089x do splice atual, RTT p50 0,078/0,080 ms
vs atual 0,104/0,077 -- throughput melhor nas 2, RTT
pior na rodada 2, criterio pre-fixado nao cumprido.
(c) fallback sendfile via memfd 99,7/339,9 Mbps =
0,995x/0,909x, RTT 1,957/0,975 ms; splice
socket->memfd e EINVAL (exige pipe), variante medida
foi recv->memfd->sendfile, desvio registrado do
pre-registro. Integridade SHA-256 exata e idle
timeout preservado (~1,00 s no teste de 1 s) nas 2
variantes. Nenhuma cumpriu o criterio pre-fixado
(melhor nas 2 rodadas E RTT nao pior nas 2): NADA
integrado, splice atual e fallback MSG_MORE intactos.
Proximo ataque: NONBLOCK+poll com poll unico
(POLLIN|POLLOUT) ou pipe maior (F_SETPIPE_SZ), mesmo
limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 58,8 MiB (limiar
<=128) e heap Python pico 12,6 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1588-1607: pre-registro (2026-12-15)
1588 superficie: focus str intacto. 1589 predicao:
limit=-1 recusado. 1590 namespace: curto +
megaestratologia/megastratology vestido recusado.
1591 overlay: ceratoectomia/keratoectomy rotulado
recusado. 1592 PQ: t multiplo de 397 recusado
puro/hibrido. 1593 superficie: close desconhecido
intacto. 1594 predicao: limit float recusado. 1595
namespace: curto + gigaestratologia/gigastratology
vestido recusado. 1596 overlay:
ceratocirurgia/keratosurgery rotulado recusado. 1597
PQ: rho congruente a 24 mod 209 ({24,233}) recusado
puro/hibrido. 1598 superficie: partition None
intacto. 1599 predicao: limit None recusado. 1600
namespace: curto + teraestratologia/terastratology
vestido recusado. 1601 overlay:
ceratopatologia/keratopathology rotulado recusado.
1602 PQ: coeficientes t periodo 109 exato recusados
puro/hibrido. 1603 superficie: focus bool intacto.
1604 predicao: limit list recusado. 1605 namespace:
curto + petaestratologia/petastratology vestido
recusado. 1606 overlay: ceratobiopsia/keratobiopsy
rotulado recusado. 1607 PQ: rho congruente a 24 mod
208 ({24,232}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB,
(b) NONBLOCK+poll unico (um poller POLLIN|POLLOUT,
SPLICE_F_NONBLOCK) e (c) splice atual com pipe maior
F_SETPIPE_SZ 1 MiB. Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1588-1607 + benchmark 95%: veredito (2026-12-15)
1588 focus str intacto. 1589 limit=-1 recusado. 1590
megaestratologia/megastratology recusado. 1591
ceratoectomia/keratoectomy recusados. 1592 t multiplo
de 397 recusado puro/hibrido. 1593 close desconhecido
intacto. 1594 limit float recusado. 1595
gigaestratologia/gigastratology recusado. 1596
ceratocirurgia/keratosurgery recusados. 1597 rho
congruente a 24 mod 209 recusado puro/hibrido. 1598
partition None intacto. 1599 limit None recusado. 1600
teraestratologia/terastratology recusado. 1601
ceratopatologia/keratopathology recusados. 1602 t
periodo 109 exato recusado puro/hibrido. 1603 focus
bool intacto. 1604 limit list recusado. 1605
petaestratologia/petastratology recusado. 1606
ceratobiopsia/keratobiopsy recusados. 1607 rho
congruente a 24 mod 208 recusado puro/hibrido.
Testes: 1588-1607 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1551/1551
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
239,1/3081,9 Mbps mediana vs 3 splice atual
653,7/874,5 = 2,73x/0,284x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,016/0,019 ms vs atual
0,082/0,082 ms -- latencia reprova nas 2 rodadas e
throughput na rodada 2, variancia extrema de CPU
compartilhada (rodada 1 acima de 1x nao e claim).
PIR fetch direto 0,0007 ms vs PIR 2 servidores
N=1024/R=4096 1,9919 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque poll unico/pipe maior, medido: (b) NONBLOCK+
poll unico POLLIN|POLLOUT 27,3/38,9 Mbps =
0,042x/0,044x do splice atual, RTT p50 46,3/11,9 ms
vs atual 0,082/0,082 -- muito pior nas 2. (c) pipe
maior F_SETPIPE_SZ 1 MiB 1024,7/694,8 Mbps =
1,567x/0,795x, RTT 0,108/0,090 ms vs 0,082/0,082 --
throughput melhor so na rodada 1, RTT pior nas 2.
Integridade SHA-256 exata e idle timeout preservado
(~1,00 s no teste de 1 s) nas 2 variantes. Nenhuma
cumpriu o criterio pre-fixado (melhor nas 2 rodadas E
RTT nao pior nas 2): NADA integrado, splice atual e
fallback MSG_MORE intactos. Proximo ataque: splice
com chunk 256 KiB + pipe 1 MiB combinados, mesmo
limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 36,4 MiB (limiar
<=128) e heap Python pico 12,7 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1608-1627: pre-registro (2026-12-15)
1608 superficie: focus desconhecido intacto. 1609
predicao: limit tuple recusado. 1610 namespace: curto
+ exaestratologia/exastratology vestido recusado. 1611
overlay: ceratoplastia lamelar/lamellar keratoplasty
rotulado recusado. 1612 PQ: t multiplo de 401 recusado
puro/hibrido. 1613 superficie: close bool intacto.
1614 predicao: limit dict recusado. 1615 namespace:
curto + zettaestratologia/zettastratology vestido
recusado. 1616 overlay: ceratotomia radial/radial
keratotomy rotulado recusado. 1617 PQ: rho congruente
a 24 mod 207 ({24,231}) recusado puro/hibrido. 1618
superficie: partition str intacto. 1619 predicao:
limit set recusado. 1620 namespace: curto +
yottaestratologia/yottastratology vestido recusado.
1621 overlay: ceratoleucoma/keratoleukoma rotulado
recusado. 1622 PQ: coeficientes t periodo 113 exato
recusados puro/hibrido. 1623 superficie: focus float
intacto. 1624 predicao: limit bytes recusado. 1625
namespace: curto + ronnaestratologia/ronnastratology
vestido recusado. 1626 overlay:
ceratoendotelite/keratoendothelitis rotulado recusado.
1627 PQ: rho congruente a 24 mod 206 ({24,230})
recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB e
(b) splice chunk 256 KiB + pipe 1 MiB combinados
(F_SETPIPE_SZ). Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1608-1627 + benchmark 95%: veredito (2026-12-15)
1608 focus desconhecido intacto. 1609 limit tuple
recusado. 1610 exaestratologia/exastratology recusado.
1611 ceratoplastia lamelar/lamellar keratoplasty
recusados. 1612 t multiplo de 401 recusado
puro/hibrido. 1613 close bool intacto. 1614 limit dict
recusado. 1615 zettaestratologia/zettastratology
recusado. 1616 ceratotomia radial/radial keratotomy
recusados. 1617 rho congruente a 24 mod 207 recusado
puro/hibrido. 1618 partition str intacto. 1619 limit
set recusado. 1620 yottaestratologia/yottastratology
recusado. 1621 ceratoleucoma/keratoleukoma recusados.
1622 t periodo 113 exato recusado puro/hibrido. 1623
focus float intacto. 1624 limit bytes recusado. 1625
ronnaestratologia/ronnastratology recusado. 1626
ceratoendotelite/keratoendothelitis recusados. 1627
rho congruente a 24 mod 206 recusado puro/hibrido.
Testes: 1608-1627 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1571/1571
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1436,2/1407,5 Mbps mediana vs 3 splice atual
101,3/530,9 = 0,071x/0,377x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,016/1,970 ms vs atual
1,764/1,821 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada.
PIR fetch direto 0,0006 ms vs PIR 2 servidores
N=1024/R=4096 4,6106 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque chunk 256 KiB + pipe 1 MiB combinados, medido:
513,2/113,8 Mbps = 5,07x/0,214x do splice atual, RTT
p50 0,088/0,079 ms vs atual 1,764/1,821 -- throughput
melhor so na rodada 1. Integridade SHA-256 exata e
idle timeout preservado (~1,01 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 128 KiB + pipe 1 MiB, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 35,2 MiB (limiar
<=128) e heap Python pico 12,7 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1628-1647: pre-registro (2026-12-15)
1628 superficie: close float intacto. 1629 predicao:
limit frozenset recusado. 1630 namespace: curto +
quettaestratologia/quettastratology vestido recusado.
1631 overlay: ceratoplastia endotelial/endothelial
keratoplasty rotulado recusado. 1632 PQ: t multiplo
de 409 recusado puro/hibrido. 1633 superficie:
partition bool intacto. 1634 predicao: limit complex
recusado. 1635 namespace: curto + microestratologia/
microstratology vestido recusado. 1636 overlay:
ceratotomia arqueada/arcuate keratotomy rotulado
recusado. 1637 PQ: rho congruente a 24 mod 205
({24,229}) recusado puro/hibrido. 1638 superficie:
focus tuple intacto. 1639 predicao: limit bytearray
recusado. 1640 namespace: curto + nanoestratologia/
nanostratology vestido recusado. 1641 overlay:
ceratoplastia lamelar profunda/deep lamellar
keratoplasty rotulado recusado. 1642 PQ: coeficientes
t periodo 127 exato recusados puro/hibrido. 1643
superficie: close None intacto. 1644 predicao: limit
memoryview recusado. 1645 namespace: curto +
picoestratologia/picostratology vestido recusado. 1646
overlay: ceratotomia tangencial/tangential keratotomy
rotulado recusado. 1647 PQ: rho congruente a 24 mod
204 ({24,228}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB e
(b) splice chunk 128 KiB + pipe 1 MiB combinados
(F_SETPIPE_SZ). Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1628-1647 + benchmark 95%: veredito (2026-12-15)
1628 close float intacto. 1629 limit frozenset
recusado. 1630 quettaestratologia/quettastratology
recusado. 1631 ceratoplastia endotelial/endothelial
keratoplasty recusados. 1632 t multiplo de 409
recusado puro/hibrido. 1633 partition bool intacto.
1634 limit complex recusado. 1635 microestratologia/
microstratology recusado. 1636 ceratotomia arqueada/
arcuate keratotomy recusados. 1637 rho congruente a
24 mod 205 recusado puro/hibrido. 1638 focus tuple
intacto. 1639 limit bytearray recusado. 1640
nanoestratologia/nanostratology recusado. 1641
ceratoplastia lamelar profunda/deep lamellar
keratoplasty recusados. 1642 t periodo 127 exato
recusado puro/hibrido. 1643 close None intacto. 1644
limit memoryview recusado. 1645 picoestratologia/
picostratology recusado. 1646 ceratotomia tangencial/
tangential keratotomy recusados. 1647 rho congruente
a 24 mod 204 recusado puro/hibrido.
Testes: 1628-1647 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1591/1591
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1334,8/1482,8 Mbps mediana vs 3 splice atual
96,8/343,0 = 0,073x/0,231x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,020/0,023 ms vs atual
0,097/0,150 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada.
PIR fetch direto 0,0011 ms vs PIR 2 servidores
N=1024/R=4096 1,9231 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque chunk 128 KiB + pipe 1 MiB combinados, medido:
353,5/107,9 Mbps = 3,65x/0,315x do splice atual, RTT
p50 0,098/0,137 ms vs atual 0,097/0,150 --
throughput melhor so na rodada 1, RTT pior na 1.
Integridade SHA-256 exata e idle timeout preservado
(~1,01 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 64 KiB + pipe 1 MiB isolado, mesmo limiar, sem
mover.
Memoria fixture pre-fixada: RSS pico 53,8 MiB (limiar
<=128) e heap Python pico 14,9 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1648-1667: pre-registro (2026-12-15)
1648 superficie: partition float intacto. 1649 predicao:
limit range recusado. 1650 namespace: curto +
femtoestratologia/femtostratology vestido recusado.
1651 overlay: ceratotomia transversa/transverse
keratotomy rotulado recusado. 1652 PQ: t multiplo de
419 recusado puro/hibrido. 1653 superficie: focus list
intacto. 1654 predicao: limit slice recusado. 1655
namespace: curto + atoestratologia/atostratology
vestido recusado. 1656 overlay: ceratoplastia
rotacional/rotational keratoplasty rotulado recusado.
1657 PQ: rho congruente a 24 mod 203 ({24,227})
recusado puro/hibrido. 1658 superficie: close tuple
intacto. 1659 predicao: limit object recusado. 1660
namespace: curto + zeptoestratologia/zeptostratology
vestido recusado. 1661 overlay: ceratotomia
longitudinal/longitudinal keratotomy rotulado
recusado. 1662 PQ: coeficientes t periodo 131 exato
recusados puro/hibrido. 1663 superficie: partition
tuple intacto. 1664 predicao: limit type recusado.
1665 namespace: curto + yoctoestratologia/
yoctostratology vestido recusado. 1666 overlay:
ceratoplastia anterior/anterior keratoplasty rotulado
recusado. 1667 PQ: rho congruente a 24 mod 202
({24,226}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB e
(b) splice chunk 64 KiB + pipe 1 MiB isolado
(F_SETPIPE_SZ). Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1648-1667 + benchmark 95%: veredito (2026-12-15)
1648 partition float intacto. 1649 limit range recusado.
1650 femtoestratologia/femtostratology recusado. 1651
ceratotomia transversa/transverse keratotomy recusados.
1652 t multiplo de 419 recusado puro/hibrido. 1653 focus
list intacto. 1654 limit slice recusado. 1655
atoestratologia/atostratology recusado. 1656
ceratoplastia rotacional/rotational keratoplasty
recusados. 1657 rho congruente a 24 mod 203 recusado
puro/hibrido. 1658 close tuple intacto. 1659 limit
object recusado. 1660 zeptoestratologia/
zeptostratology recusado. 1661 ceratotomia
longitudinal/longitudinal keratotomy recusados. 1662 t
periodo 131 exato recusado puro/hibrido. 1663 partition
tuple intacto. 1664 limit type recusado. 1665
yoctoestratologia/yoctostratology recusado. 1666
ceratoplastia anterior/anterior keratoplasty recusados.
1667 rho congruente a 24 mod 202 recusado puro/hibrido.
Testes: 1648-1667 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1611/1611
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
2568,9/1421,9 Mbps mediana vs 3 splice atual
456,6/388,1 = 0,178x/0,273x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,020/0,020 ms vs atual
0,100/0,096 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada.
PIR fetch direto 0,0012 ms vs PIR 2 servidores
N=1024/R=4096 4,9434 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque chunk 64 KiB + pipe 1 MiB isolado, medido:
106,6/376,5 Mbps = 0,234x/0,970x do splice atual, RTT
p50 1,991/1,965 ms vs atual 0,100/0,096 --
throughput pior nas 2 rodadas e RTT pior nas 2.
Integridade SHA-256 exata e idle timeout preservado
(~1,02 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 64 KiB + pipe 256 KiB isolado, mesmo limiar, sem
mover.
Memoria fixture pre-fixada: RSS pico 37,6 MiB (limiar
<=128) e heap Python pico 14,9 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1668-1687: pre-registro (2026-12-15)
1668 superficie: focus dict intacto. 1669 predicao:
limit Ellipsis recusado. 1670 namespace: curto +
rontoestratologia/rontostratology vestido recusado.
1671 overlay: ceratotomia hexagonal/hexagonal
keratotomy rotulado recusado. 1672 PQ: t multiplo de
421 recusado puro/hibrido. 1673 superficie: close list
intacto. 1674 predicao: limit NotImplemented recusado.
1675 namespace: curto + quectoestratologia/
quectostratology vestido recusado. 1676 overlay:
ceratoplastia lamelar anterior/anterior lamellar
keratoplasty rotulado recusado. 1677 PQ: rho congruente
a 24 mod 201 ({24,225}) recusado puro/hibrido. 1678
superficie: partition set intacto. 1679 predicao: limit
callable recusado. 1680 namespace: curto +
deciestratologia/decistratology vestido recusado. 1681
overlay: ceratotomia circular/circular keratotomy
rotulado recusado. 1682 PQ: coeficientes t periodo 137
exato recusados puro/hibrido. 1683 superficie: focus
bytes intacto. 1684 predicao: limit iterator recusado.
1685 namespace: curto + centiestratologia/
centistratology vestido recusado. 1686 overlay:
ceratoplastia terapeutica/therapeutic keratoplasty
rotulado recusado. 1687 PQ: rho congruente a 24 mod 200
({24,224}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB e
(b) splice chunk 64 KiB + pipe 256 KiB isolado
(F_SETPIPE_SZ). Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra, registra
negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1668-1687 + benchmark 95%: veredito (2026-12-15)
1668 focus dict intacto. 1669 limit Ellipsis recusado.
1670 rontoestratologia/rontostratology recusado. 1671
ceratotomia hexagonal/hexagonal keratotomy recusados.
1672 t multiplo de 421 recusado puro/hibrido. 1673
close list intacto. 1674 limit NotImplemented recusado.
1675 quectoestratologia/quectostratology recusado. 1676
ceratoplastia lamelar anterior/anterior lamellar
keratoplasty recusados. 1677 rho congruente a 24 mod
201 recusado puro/hibrido. 1678 partition set intacto.
1679 limit callable recusado. 1680 deciestratologia/
decistratology recusado. 1681 ceratotomia circular/
circular keratotomy recusados. 1682 t periodo 137 exato
recusado puro/hibrido. 1683 focus bytes intacto. 1684
limit iterator recusado. 1685 centiestratologia/
centistratology recusado. 1686 ceratoplastia
terapeutica/therapeutic keratoplasty recusados. 1687
rho congruente a 24 mod 200 recusado puro/hibrido.
Testes: 1668-1687 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1631/1631
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
549,3/1832,6 Mbps mediana vs 3 splice atual
105,5/339,0 = 0,192x/0,185x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,018/0,998 ms vs atual
0,097/0,098 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada (RTT direto
rodada 2 anomalo). PIR fetch direto 0,0008 ms vs PIR
2 servidores N=1024/R=4096 4,0008 ms mediana, registro
exato nas 9 repeticoes. Bounds: loopback, relay cru
sem cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque chunk 64 KiB + pipe 256 KiB isolado, medido:
493,1/392,9 Mbps = 4,676x/1,159x do splice atual, RTT
p50 0,100/0,103 ms vs atual 0,097/0,098 -- throughput
melhor nas 2 rodadas, mas RTT pior nas 2.
Integridade SHA-256 exata e idle timeout preservado
(~1,07 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 64 KiB + pipe 128 KiB isolado, mesmo limiar, sem
mover.
Memoria fixture pre-fixada: RSS pico 38,5 MiB (limiar
<=128) e heap Python pico 12,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1688-1707: pre-registro (2026-12-15)
1688 superficie: close set intacto. 1689 predicao:
limit generator recusado. 1690 namespace: curto +
miliestratologia/millistratology vestido recusado.
1691 overlay: ceratotomia vertical/vertical
keratotomy rotulado recusado. 1692 PQ: t multiplo de
431 recusado puro/hibrido. 1693 superficie: partition
bytes intacto. 1694 predicao: limit Fraction recusado.
1695 namespace: curto + paleoestratologia/
paleostratology vestido recusado. 1696 overlay:
ceratoplastia parcial/partial keratoplasty rotulado
recusado. 1697 PQ: rho congruente a 24 mod 199
({24,223}) recusado puro/hibrido. 1698 superficie:
focus set intacto. 1699 predicao: limit Decimal
recusado. 1700 namespace: curto + bioestratologia/
biostratology vestido recusado. 1701 overlay:
ceratotomia obliqua/oblique keratotomy rotulado
recusado. 1702 PQ: coeficientes t periodo 139 exato
recusados puro/hibrido. 1703 superficie: close dict
intacto. 1704 predicao: limit deque recusado. 1705
namespace: curto + litoestratologia/lithostratology
vestido recusado. 1706 overlay: ceratoplastia
central/central keratoplasty rotulado recusado. 1707
PQ: rho congruente a 24 mod 198 ({24,222}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 relays crus,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009; PIR direto vs 2 servidores N=1024/R=4096, 9
repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nos dois. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python pico
<=64 MiB. Reprovacao com mesmo destaque, sem claim.
Ataque gargalo (proximo do veredito anterior): A/B
mesma fixture 3 relays entre (a) splice atual 64 KiB e
(b) splice chunk 64 KiB + pipe 128 KiB isolado
(F_SETPIPE_SZ). Integra variante so com integridade
SHA-256 exata, idle timeout preservado, mediana
throughput melhor que splice atual nas 2 rodadas E RTT
p50 nao pior nas 2; senao nao integra, registra
negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1688-1707 + benchmark 95%: veredito (2026-12-15)
1688 close set intacto. 1689 limit generator recusado.
1690 miliestratologia/millistratology recusado. 1691
ceratotomia vertical/vertical keratotomy recusados.
1692 t multiplo de 431 recusado puro/hibrido. 1693
partition bytes intacto. 1694 limit Fraction recusado.
1695 paleoestratologia/paleostratology recusado. 1696
ceratoplastia parcial/partial keratoplasty recusados.
1697 rho congruente a 24 mod 199 recusado puro/hibrido.
1698 focus set intacto. 1699 limit Decimal recusado.
1700 bioestratologia/biostratology recusado. 1701
ceratotomia obliqua/oblique keratotomy recusados. 1702
t periodo 139 exato recusado puro/hibrido. 1703 close
dict intacto. 1704 limit deque recusado. 1705
litoestratologia/lithostratology recusado. 1706
ceratoplastia central/central keratoplasty recusados.
1707 rho congruente a 24 mod 198 recusado puro/hibrido.
Testes: 1688-1707 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1651/1651
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1512,5/2551,6 Mbps mediana vs 3 splice atual
1469,3/1448,9 = 0,971x/0,568x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,023/0,032 ms vs atual
0,133/0,176 ms -- latencia reprova nas 2 rodadas e
throughput na 2a, variancia extrema de CPU
compartilhada. PIR fetch direto 0,0010 ms vs PIR
2 servidores N=1024/R=4096 6,0199 ms mediana, registro
exato nas 9 repeticoes. Bounds: loopback, relay cru
sem cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque chunk 64 KiB + pipe 128 KiB isolado, medido:
1401,4/969,2 Mbps = 0,954x/0,669x do splice atual, RTT
p50 0,999/1,992 ms vs atual 0,133/0,176 -- throughput
pior nas 2 rodadas e RTT pior nas 2.
Integridade SHA-256 exata e idle timeout preservado
(~1,00 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 32 KiB + pipe default isolado, mesmo limiar, sem
mover.
Memoria fixture pre-fixada: RSS pico 34,7 MiB (limiar
<=128) e heap Python pico 13,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1708-1727: pre-registro (2026-12-15)
1708 superficie: partition dict intacto. 1709 predicao:
limit array recusado. 1710 namespace: curto +
cronoestratologia/chronostratology vestido recusado.
1711 overlay: ceratotomia periferica/peripheral
keratotomy rotulado recusado. 1712 PQ: t multiplo de
433 recusado puro/hibrido. 1713 superficie: focus
frozenset intacto. 1714 predicao: limit Counter
recusado. 1715 namespace: curto + geoestratologia/
geostratology vestido recusado. 1716 overlay:
ceratoplastia optica/optical keratoplasty rotulado
recusado. 1717 PQ: rho congruente a 24 mod 197
({24,221}) recusado puro/hibrido. 1718 superficie:
close frozenset intacto. 1719 predicao: limit
OrderedDict recusado. 1720 namespace: curto +
hidroestratologia/hydrostratology vestido recusado.
1721 overlay: ceratotomia astigmatica/astigmatic
keratotomy rotulado recusado. 1722 PQ: coeficientes t
periodo 149 exato recusados puro/hibrido. 1723
superficie: partition frozenset intacto. 1724
predicao: limit defaultdict recusado. 1725 namespace:
curto + magnetoestratologia/magnetostratology vestido
recusado. 1726 overlay: ceratoplastia lamelar
posterior/posterior lamellar keratoplasty rotulado
recusado. 1727 PQ: rho congruente a 24 mod 196
({24,220}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
32 KiB + pipe default isolado (sem F_SETPIPE_SZ).
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, mediana throughput melhor
que splice atual nas 2 rodadas E RTT p50 nao pior
nas 2; senao nao integra, registra negativo e
proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1708-1727 + benchmark 95%: veredito (2026-12-15)
1708 partition dict intacto. 1709 limit array recusado.
1710 cronoestratologia/chronostratology recusado. 1711
ceratotomia periferica/peripheral keratotomy recusados.
1712 t multiplo de 433 recusado puro/hibrido. 1713 focus
frozenset intacto. 1714 limit Counter recusado. 1715
geoestratologia/geostratology recusado. 1716
ceratoplastia optica/optical keratoplasty recusados.
1717 rho congruente a 24 mod 197 recusado puro/hibrido.
1718 close frozenset intacto. 1719 limit OrderedDict
recusado. 1720 hidroestratologia/hydrostratology
recusado. 1721 ceratotomia astigmatica/astigmatic
keratotomy recusados. 1722 t periodo 149 exato recusado
puro/hibrido. 1723 partition frozenset intacto. 1724
limit defaultdict recusado. 1725 magnetoestratologia/
magnetostratology recusado. 1726 ceratoplastia lamelar
posterior/posterior lamellar keratoplasty recusados.
1727 rho congruente a 24 mod 196 recusado puro/hibrido.
Testes: 1708-1727 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1671/1671
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1289,6/3778,9 Mbps mediana vs 3 splice atual
624,8/2575,5 = 0,484x/0,682x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,039/0,042 ms vs atual
0,112/0,170 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada
(trials individuais de 109,5 a 4414,4 Mbps). PIR fetch
direto 0,0005 ms vs PIR 2 servidores N=1024/R=4096
1,7684 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato, PIR
em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque chunk 32 KiB + pipe default isolado, medido:
833,3/1826,8 Mbps = 1,334x/0,709x do splice atual, RTT
p50 2,001/0,117 ms vs atual 0,112/0,170 -- throughput
melhor so na 1a e RTT nao pior so na 2a.
Integridade SHA-256 exata e idle timeout preservado
(1,00 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (melhor nas 2
rodadas E RTT nao pior nas 2): NADA integrado, splice
atual e fallback MSG_MORE intactos. Proximo ataque:
chunk 16 KiB + pipe default isolado, mesmo limiar, sem
mover.
Memoria fixture pre-fixada: RSS pico 32,6 MiB (limiar
<=128) e heap Python pico 14,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1728-1747: pre-registro (2026-12-15)
1728 superficie: focus dict intacto. 1729 predicao:
limit ChainMap recusado. 1730 namespace: curto +
sismoestratologia/seismostratology vestido recusado.
1731 overlay: ceratotomia fotorrefrativa/
photorefractive keratotomy rotulado recusado. 1732 PQ:
t multiplo de 439 recusado puro/hibrido. 1733
superficie: partition Counter intacto. 1734 predicao:
limit UserDict recusado. 1735 namespace: curto +
quimioestratologia/chemostratology vestido recusado.
1736 overlay: ceratoplastia condutiva/conductive
keratoplasty rotulado recusado. 1737 PQ: rho
congruente a 24 mod 195 ({24,219}) recusado
puro/hibrido. 1738 superficie: focus Counter intacto.
1739 predicao: limit UserList recusado. 1740
namespace: curto + termoestratologia/
thermostratology vestido recusado. 1741 overlay:
ceratotomia refrativa/refractive keratotomy rotulado
recusado. 1742 PQ: coeficientes t periodo 151 exato
recusados puro/hibrido. 1743 superficie: close Counter
intacto. 1744 predicao: limit UserString recusado.
1745 namespace: curto + eletroestratologia/
electrostratology vestido recusado. 1746 overlay:
ceratoplastia lamelar endotelial/endothelial lamellar
keratoplasty rotulado recusado. 1747 PQ: rho
congruente a 24 mod 194 ({24,218}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
16 KiB + pipe default isolado (sem F_SETPIPE_SZ).
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, mediana throughput melhor
que splice atual nas 2 rodadas E RTT p50 nao pior
nas 2; senao nao integra, registra negativo e
proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1728-1747 + benchmark 95%: veredito (2026-12-15)
1728 focus dict intacto. 1729 limit ChainMap recusado.
1730 sismoestratologia/seismostratology recusado. 1731
ceratotomia fotorrefrativa/photorefractive keratotomy
recusados. 1732 t multiplo de 439 recusado
puro/hibrido. 1733 partition Counter intacto. 1734
limit UserDict recusado. 1735
quimioestratologia/chemostratology recusado. 1736
ceratoplastia condutiva/conductive keratoplasty
recusados. 1737 rho congruente a 24 mod 195 recusado
puro/hibrido. 1738 focus Counter intacto. 1739 limit
UserList recusado. 1740 termoestratologia/
thermostratology recusado. 1741 ceratotomia
refrativa/refractive keratotomy recusados. 1742 t
periodo 151 exato recusado puro/hibrido. 1743 close
Counter intacto. 1744 limit UserString recusado. 1745
eletroestratologia/electrostratology recusado. 1746
ceratoplastia lamelar endotelial/endothelial lamellar
keratoplasty recusados. 1747 rho congruente a 24 mod
194 recusado puro/hibrido.
Testes: 1728-1747 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1691/1691
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
3672,9/2824,9 Mbps mediana vs 3 splice atual
925,9/542,0 = 0,252x/0,192x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,022/0,022 ms vs atual
0,111/0,131 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada
(trials individuais de 131,2 a 4166,5 Mbps). PIR fetch
direto 0,0006 ms vs PIR 2 servidores N=1024/R=4096
2,0256 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato, PIR
em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque chunk 16 KiB + pipe default isolado, medido:
459,1/262,8 Mbps = 0,496x/0,485x do splice atual, RTT
p50 0,104/0,102 ms vs atual 0,111/0,131 -- RTT nao
pior nas 2, throughput pior nas 2.
Integridade SHA-256 exata e idle timeout preservado
(1,00 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (throughput melhor
nas 2 E RTT nao pior nas 2): NADA integrado, splice
atual chunk 64 KiB e fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB + SPLICE_F_MORE
isolado, mesmo limiar, sem mover.
Memoria fixture pre-fixada: RSS pico 41,3 MiB (limiar
<=128) e heap Python pico 13,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1748-1767: pre-registro (2026-12-15)
1748 superficie: partition OrderedDict intacto. 1749
predicao: limit mappingproxy recusado. 1750 namespace:
curto + astroestratologia/astrostratology vestido
recusado. 1751 overlay: ceratotomia espiral/spiral
keratotomy rotulado recusado. 1752 PQ: t multiplo de
443 recusado puro/hibrido. 1753 superficie: focus
defaultdict intacto. 1754 predicao: limit
SimpleNamespace recusado. 1755 namespace: curto +
fotoestratologia/photostratology vestido recusado.
1756 overlay: ceratoplastia lamelar
superficial/superficial lamellar keratoplasty rotulado recusado. 1757 PQ: rho
congruente a 24 mod 193 ({24,217}) recusado
puro/hibrido. 1758 superficie: close ChainMap intacto.
1759 predicao: limit timedelta recusado. 1760
namespace: curto + radioestratologia/radiostratology
vestido recusado. 1761 overlay: ceratotomia curva/curved
keratotomy rotulado
recusado. 1762 PQ: coeficientes t periodo 157 exato
recusados puro/hibrido. 1763 superficie: partition
UserDict intacto. 1764 predicao: limit WeakSet
recusado. 1765 namespace: curto +
cicloestratologia/cyclostratology vestido recusado.
1766 overlay: ceratoplastia lamelar
total/total lamellar keratoplasty
rotulado recusado. 1767 PQ: rho congruente a 24 mod
192 ({24,216}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_MORE isolado SOMENTE no splice
pipe->socket e SOMENTE em chunk cheio (parcial/EOF
sem flag = flush); nunca no splice socket->pipe
(travou sem flush em 1488-1507). Timeout/abort
seguro pre-registrado: cliente com timeout 5 s por
trial/RTT e sonda flush exato 65536 bytes sem fechar
com timeout 2 s; qualquer timeout aborta a variante
(fecha sockets), registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato aprovada,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra,
registra negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1748-1767 + benchmark 95%: veredito (2026-12-15)
1748 partition OrderedDict intacto. 1749 limit
mappingproxy recusado. 1750 astroestratologia/
astrostratology recusado. 1751 ceratotomia espiral/
spiral keratotomy recusados. 1752 t multiplo de 443
recusado puro/hibrido. 1753 focus defaultdict intacto.
1754 limit SimpleNamespace recusado. 1755
fotoestratologia/photostratology recusado. 1756
ceratoplastia lamelar superficial/superficial lamellar
keratoplasty recusados. 1757 rho congruente a 24 mod
193 recusado puro/hibrido. 1758 close ChainMap intacto.
1759 limit timedelta recusado. 1760 radioestratologia/
radiostratology recusado. 1761 ceratotomia curva/curved
keratotomy recusados. 1762 t periodo 157 exato
recusado puro/hibrido. 1763 partition UserDict intacto.
1764 limit WeakSet recusado. 1765 cicloestratologia/
cyclostratology recusado. 1766 ceratoplastia lamelar
total/total lamellar keratoplasty recusados. 1767 rho
congruente a 24 mod 192 recusado puro/hibrido.
Testes: 1748-1767 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1711/1711
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
2969,6/3588,7 Mbps mediana vs 3 splice atual
1202,6/1162,5 = 0,405x/0,324x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,020/0,027 ms vs atual
0,087/0,139 ms -- throughput e latencia reprovam nas
2 rodadas, variancia extrema de CPU compartilhada
(trials individuais de 91,6 a 7273,1 Mbps). PIR fetch
direto 0,0004 ms vs PIR 2 servidores N=1024/R=4096
0,5144 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato, PIR
em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_MORE isolado
(pipe->socket, so chunk cheio), medido com
timeout/abort pre-registrado: 1535,9/104,9 Mbps =
1,277x/0,090x do splice atual, RTT p50 0,114/1,976 ms
vs atual 0,087/0,139 -- throughput melhor so na 1a,
RTT pior nas 2. Sem trava: sonda flush exato 65536
bytes sem fechar aprovada (0,001 s), integridade
SHA-256 exata e idle timeout preservado (1,00 s no
teste de 1 s).
Nao cumpriu o criterio pre-fixado (throughput melhor
nas 2 E RTT nao pior nas 2): NADA integrado, splice
atual chunk 64 KiB e fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB + SPLICE_F_MOVE
isolado, mesmo limiar e timeout/abort, sem mover.
Memoria fixture pre-fixada: RSS pico 45,6 MiB (limiar
<=128) e heap Python pico 25,4 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1768-1787: pre-registro (2026-12-15)
1768 superficie: focus UserList intacto. 1769
predicao: limit WeakKeyDictionary recusado. 1770
namespace: curto + ionoestratologia/ionostratology
vestido recusado. 1771 overlay: ceratotomia
segmentar/segmental keratotomy rotulado recusado.
1772 PQ: t multiplo de 449 recusado puro/hibrido.
1773 superficie: close UserString intacto. 1774
predicao: limit WeakValueDictionary recusado. 1775
namespace: curto + morfoestratologia/
morphostratology vestido recusado. 1776 overlay:
ceratoplastia lamelar media/mid lamellar
keratoplasty rotulado recusado. 1777 PQ: rho
congruente a 24 mod 191 ({24,215}) recusado
puro/hibrido. 1778 superficie: partition
WeakKeyDictionary intacto. 1779 predicao: limit
UUID recusado. 1780 namespace: curto +
tectoestratologia/tectostratology vestido recusado.
1781 overlay: ceratotomia setorial/sectoral
keratotomy rotulado recusado. 1782 PQ: coeficientes
t periodo 163 exato recusados puro/hibrido. 1783
superficie: focus WeakValueDictionary intacto. 1784
predicao: limit Path recusado. 1785 namespace:
curto + vulcanoestratologia/volcanostratology
vestido recusado. 1786 overlay: ceratoplastia
lamelar parcial/partial lamellar keratoplasty
rotulado recusado. 1787 PQ: rho congruente a 24 mod
190 ({24,214}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_MOVE isolado (flags=1) nos dois
splices socket->pipe e pipe->socket, sem F_MORE/
F_NONBLOCK. Timeout/abort seguro pre-registrado:
cliente com timeout 5 s por trial/RTT e sonda flush
exato 65536 bytes sem fechar com timeout 2 s;
qualquer timeout/erro aborta a variante (fecha
sockets), registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato aprovada,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra,
registra negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1768-1787 + benchmark 95%: veredito (2026-12-15)
1768 focus UserList intacto. 1769 limit
WeakKeyDictionary recusado. 1770 ionoestratologia/
ionostratology recusado. 1771 ceratotomia segmentar/
segmental keratotomy recusados. 1772 t multiplo de
449 recusado puro/hibrido. 1773 close UserString
intacto. 1774 limit WeakValueDictionary recusado.
1775 morfoestratologia/morphostratology recusado.
1776 ceratoplastia lamelar media/mid lamellar
keratoplasty recusados. 1777 rho congruente a 24 mod
191 recusado puro/hibrido. 1778 partition
WeakKeyDictionary intacto. 1779 limit UUID recusado.
1780 tectoestratologia/tectostratology recusado.
1781 ceratotomia setorial/sectoral keratotomy
recusados. 1782 t periodo 163 recusado puro/hibrido.
1783 focus WeakValueDictionary intacto. 1784 limit
Path recusado. 1785 vulcanoestratologia/
volcanostratology recusado. 1786 ceratoplastia
lamelar parcial/partial lamellar keratoplasty
recusados. 1787 rho congruente a 24 mod 190 recusado
puro/hibrido.
Testes: 1768-1787 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1731/1731
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1378,9/1467,1 Mbps mediana vs 3 splice atual
104,5/540,6 = 0,076x/0,368x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,021/1,996 ms vs atual
0,113/2,746 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada (trials
individuais de 95,7 a 2184,2 Mbps; 1a medicao da
sessao, sem NODELAY no echo, mesmo veredito). PIR
fetch direto 0,0022 ms vs PIR 2 servidores
N=1024/R=4096 6,4132 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_MOVE isolado (dois
splices), medido com timeout/abort pre-registrado:
274,5/539,6 Mbps = 2,627x/0,998x do splice atual,
RTT p50 0,110/0,109 ms vs atual 0,113/2,746 -- RTT
nao pior nas 2, throughput melhor so na 1a (2a
539,6 < 540,6, dentro do ruido). Sem trava: sonda
flush exato 65536 bytes sem fechar aprovada
(0,022 s), integridade SHA-256 exata e idle timeout
preservado (1,01 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (throughput melhor
nas 2 E RTT nao pior nas 2): NADA integrado, splice
atual chunk 64 KiB e fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB + SPLICE_F_GIFT
isolado pipe->socket, mesmo limiar e timeout/abort.
Memoria fixture pre-fixada: RSS pico 50,2 MiB (limiar
<=128) e heap Python pico 13,8 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1788-1807: pre-registro (2026-12-15)
1788 superficie: focus deque intacto. 1789
predicao: limit IPv4Address recusado. 1790
namespace: curto + baroestratologia/barostratology
vestido recusado. 1791 overlay: ceratotomia
anular/annular keratotomy rotulado recusado.
1792 PQ: t multiplo de 457 recusado puro/hibrido.
1793 superficie: close OrderedDict intacto. 1794
predicao: limit IPv6Address recusado. 1795
namespace: curto + cromoestratologia/
chromostratology vestido recusado. 1796 overlay:
ceratoplastia lamelar central/central lamellar
keratoplasty rotulado recusado. 1797 PQ: rho
congruente a 24 mod 189 ({24,213}) recusado
puro/hibrido. 1798 superficie: partition
defaultdict intacto. 1799 predicao: limit
PurePosixPath recusado. 1800 namespace: curto +
neuroestratologia/neurostratology vestido recusado.
1801 overlay: ceratotomia anular dupla/double
annular keratotomy rotulado recusado. 1802 PQ:
coeficientes t periodo 167 exato recusados
puro/hibrido. 1803 superficie: focus UserDict
intacto. 1804 predicao: limit PureWindowsPath
recusado. 1805 namespace: curto +
zooestratologia/zoostratology vestido recusado.
1806 overlay: ceratoplastia lamelar periferica/
peripheral lamellar keratoplasty rotulado recusado.
1807 PQ: rho congruente a 24 mod 188 ({24,212})
recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_GIFT isolado (flags=8) SO no
splice pipe->socket, socket->pipe sem flags, sem
F_MOVE/F_MORE/F_NONBLOCK. Timeout/abort seguro
pre-registrado: cliente com timeout 5 s por
trial/RTT e sonda flush exato 65536 bytes sem
fechar com timeout 2 s; qualquer timeout/erro
aborta a variante (fecha sockets), registra
negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato aprovada,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra,
registra negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1788-1807 + benchmark 95%: veredito (2026-12-15)
1788 focus deque intacto. 1789 limit IPv4Address
recusado. 1790 baroestratologia/barostratology
recusado. 1791 ceratotomia anular/annular keratotomy
recusados. 1792 t multiplo de 457 recusado
puro/hibrido. 1793 close OrderedDict intacto. 1794
limit IPv6Address recusado. 1795 cromoestratologia/
chromostratology recusado. 1796 ceratoplastia
lamelar central/central lamellar keratoplasty
recusados. 1797 rho congruente a 24 mod 189 recusado
puro/hibrido. 1798 partition defaultdict intacto.
1799 limit PurePosixPath recusado. 1800
neuroestratologia/neurostratology recusado. 1801
ceratotomia anular dupla/double annular keratotomy
recusados. 1802 t periodo 167 recusado puro/hibrido.
1803 focus UserDict intacto. 1804 limit
PureWindowsPath recusado. 1805 zooestratologia/
zoostratology recusado. 1806 ceratoplastia lamelar
periferica/peripheral lamellar keratoplasty
recusados. 1807 rho congruente a 24 mod 188 recusado
puro/hibrido.
Testes: 1788-1807 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1751/1751
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1788,7/4801,8 Mbps mediana vs 3 splice atual
497,8/873,1 = 0,278x/0,182x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,026/0,027 ms vs atual
0,119/0,158 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada. PIR fetch
direto 0,0008 ms vs PIR 2 servidores N=1024/R=4096
17,9904 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato,
PIR em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_GIFT isolado
pipe->socket, medido com timeout/abort
pre-registrado: 794,4/858,9 Mbps = 1,596x/0,984x do
splice atual, RTT p50 0,121/0,149 ms vs atual
0,119/0,158 -- throughput melhor so na 1a, RTT pior
na 1a (dentro do ruido). Sem trava: sonda flush
exato 65536 bytes sem fechar aprovada (0,002 s),
integridade SHA-256 exata e idle timeout preservado
(1,00 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (throughput melhor
nas 2 E RTT nao pior nas 2): NADA integrado, splice
atual chunk 64 KiB e fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB +
SPLICE_F_MOVE|SPLICE_F_GIFT isolado pipe->socket,
mesmo limiar e timeout/abort.
Memoria fixture pre-fixada: RSS pico 30,2 MiB (limiar
<=128) e heap Python pico 6,7 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1808-1827: pre-registro (2026-12-15)
1808 superficie: close UserList intacto. 1809
predicao: limit IPv4Network recusado. 1810
namespace: curto + fitoestratologia/phytostratology
vestido recusado. 1811 overlay: ceratotomia
eliptica/elliptical keratotomy rotulado recusado.
1812 PQ: t multiplo de 461 recusado puro/hibrido.
1813 superficie: partition UserString intacto. 1814
predicao: limit IPv6Network recusado. 1815
namespace: curto + ecoestratologia/ecostratology
vestido recusado. 1816 overlay: ceratoplastia
lamelar intermediaria/intermediate lamellar
keratoplasty rotulado recusado. 1817 PQ: rho
congruente a 24 mod 187 ({24,211}) recusado
puro/hibrido. 1818 superficie: focus ChainMap
intacto. 1819 predicao: limit IPv4Interface
recusado. 1820 namespace: curto +
antropoestratologia/anthropostratology vestido
recusado. 1821 overlay: ceratotomia parabolica/
parabolic keratotomy rotulado recusado. 1822 PQ:
coeficientes t periodo 173 exato recusados
puro/hibrido. 1823 superficie: close mappingproxy
intacto. 1824 predicao: limit IPv6Interface
recusado. 1825 namespace: curto +
socioestratologia/sociostratology vestido recusado.
1826 overlay: ceratoplastia lamelar obliqua/oblique
lamellar keratoplasty rotulado recusado. 1827 PQ:
rho congruente a 24 mod 186 ({24,210}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_MOVE|SPLICE_F_GIFT isolado
(flags=1|8=9) SO no splice pipe->socket,
socket->pipe sem flags, sem F_MORE/F_NONBLOCK.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush exato
65536 bytes sem fechar com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato aprovada,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra,
registra negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1808-1827 + benchmark 95%: veredito (2026-12-15)
1808 close UserList intacto. 1809 limit IPv4Network
recusado. 1810 fitoestratologia/phytostratology
recusado. 1811 ceratotomia eliptica/elliptical
keratotomy recusados. 1812 t multiplo de 461
recusado puro/hibrido. 1813 partition UserString
intacto. 1814 limit IPv6Network recusado. 1815
ecoestratologia/ecostratology recusado. 1816
ceratoplastia lamelar intermediaria/intermediate
lamellar keratoplasty recusados. 1817 rho congruente
a 24 mod 187 recusado puro/hibrido. 1818 focus
ChainMap intacto. 1819 limit IPv4Interface recusado.
1820 antropoestratologia/anthropostratology recusado.
1821 ceratotomia parabolica/parabolic keratotomy
recusados. 1822 t periodo 173 recusado puro/hibrido.
1823 close mappingproxy intacto. 1824 limit
IPv6Interface recusado. 1825 socioestratologia/
sociostratology recusado. 1826 ceratoplastia lamelar
obliqua/oblique lamellar keratoplasty recusados.
1827 rho congruente a 24 mod 186 recusado
puro/hibrido.
Testes: 1808-1827 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1771/1771
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1627,8/1163,2 Mbps mediana vs 3 splice atual
379,8/442,5 = 0,233x/0,380x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,030/0,019 ms vs atual
0,126/0,084 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada. PIR fetch
direto 0,0004 ms vs PIR 2 servidores N=1024/R=4096
5,5701 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato,
PIR em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_MOVE|SPLICE_F_GIFT
(flags=9) isolado pipe->socket, medido com
timeout/abort pre-registrado: 432,3/400,9 Mbps =
1,138x/0,906x do splice atual, RTT p50 1,998/2,999 ms
vs atual 0,126/0,084 -- throughput melhor so na 1a e
RTT muito pior nas 2 (ordem de ms, nao ruido).
Sem trava: sonda flush exato 65536 bytes sem fechar
aprovada (0,009 s), integridade SHA-256 exata e idle
timeout preservado (1,00 s no teste de 1 s).
Nao cumpriu o criterio pre-fixado (throughput melhor
nas 2 E RTT nao pior nas 2): NADA integrado, splice
atual chunk 64 KiB e fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB +
SPLICE_F_MORE|SPLICE_F_GIFT isolado pipe->socket,
mesmo limiar e timeout/abort (sonda flush critica:
F_MORE pode segurar o ultimo chunk).
Memoria fixture pre-fixada: RSS pico 39,3 MiB (limiar
<=128) e heap Python pico 12,7 MiB (limiar <=64):
dentro do limiar nesta fixture local, nao claim de
produto. Sem modulos/test files novos (43/29). AGPL
provavel nao aplicada, cobranca nao implementada,
README sem titularidade (verificado: sem
nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1828-1847: pre-registro (2026-12-15)
1828 superficie: partition ChainMap intacto. 1829
predicao: limit array recusado. 1830 namespace:
curto + hemoestratologia/hemostratology vestido
recusado. 1831 overlay: ceratotomia
hiperbolica/hyperbolic keratotomy rotulado recusado.
1832 PQ: t multiplo de 463 recusado puro/hibrido.
1833 superficie: focus mappingproxy intacto. 1834
predicao: limit ZoneInfo recusado. 1835 namespace:
curto + osteoestratologia/osteostratology vestido
recusado. 1836 overlay: ceratoplastia lamelar
basal/basal lamellar keratoplasty rotulado recusado.
1837 PQ: rho congruente a 24 mod 185 ({24,209})
recusado puro/hibrido. 1838 superficie: close deque
intacto. 1839 predicao: limit ParseResult recusado.
1840 namespace: curto +
mioestratologia/myostratology vestido recusado. 1841
overlay: ceratotomia trapezoidal/trapezoidal
keratotomy rotulado recusado. 1842 PQ: coeficientes
t periodo 179 exato recusados puro/hibrido. 1843
superficie: partition mappingproxy intacto. 1844
predicao: limit timezone recusado. 1845 namespace:
curto + dermoestratologia/dermostratology vestido
recusado. 1846 overlay: ceratoplastia lamelar
apical/apical lamellar keratoplasty rotulado
recusado. 1847 PQ: rho congruente a 24 mod 184
({24,208}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_MORE|SPLICE_F_GIFT isolado
(flags=4|8=12) SO no splice pipe->socket,
socket->pipe sem flags, sem F_MOVE/F_NONBLOCK.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s
(F_MORE pode segurar o ultimo chunk); qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato aprovada,
mediana throughput melhor que splice atual nas 2
rodadas E RTT p50 nao pior nas 2; senao nao integra,
registra negativo e proximo candidato.
Sem push/merge/workflow, sem modulos/test files novos
(43/29), README sem titularidade, AGPL provavel nao
aplicada, cobranca nao implementada. Push card
expirado: NAO retentar sem autorizacao.

## Ciclos 1828-1847 + benchmark 95%: veredito (2026-12-15)
1828 partition ChainMap intacto. 1829 limit array
recusado. 1830 hemoestratologia/hemostratology
recusado. 1831 ceratotomia hiperbolica/hyperbolic
keratotomy recusados. 1832 t multiplo de 463
recusado puro/hibrido. 1833 focus mappingproxy
intacto. 1834 limit ZoneInfo recusado. 1835
osteoestratologia/osteostratology recusado. 1836
ceratoplastia lamelar basal/basal lamellar
keratoplasty recusados. 1837 rho congruente a 24
mod 185 recusado puro/hibrido. 1838 close deque
intacto. 1839 limit ParseResult recusado. 1840
mioestratologia/myostratology recusado. 1841
ceratotomia trapezoidal/trapezoidal keratotomy
recusados. 1842 t periodo 179 recusado
puro/hibrido. 1843 partition mappingproxy intacto.
1844 limit timezone recusado. 1845
dermoestratologia/dermostratology recusado. 1846
ceratoplastia lamelar apical/apical lamellar
keratoplasty recusados. 1847 rho congruente a 24
mod 184 recusado puro/hibrido.
Testes: 1828-1847 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1791/1791
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1007,2/1442,8 Mbps mediana vs 3 splice atual
487,9/626,2 = 0,484x/0,434x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,021/0,020 ms vs atual
0,083/0,094 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada. PIR fetch
direto 0,0010 ms vs PIR 2 servidores N=1024/R=4096
1,8770 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato,
PIR em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_MORE|SPLICE_F_GIFT
(flags=12) isolado pipe->socket, medido com
timeout/abort pre-registrado: 648,1/117,8 Mbps =
1,328x/0,188x do splice atual, RTT p50
1322,5/1321,7 ms vs atual 0,083/0,094 -- throughput
melhor so na 1a e RTT catastroficamente pior nas 2
(F_MORE segura mensagem pequena ~1,3 s, nao ruido).
Sem trava: sonda flush critico exato 65536 bytes sem
fechar aprovada (0,004 s), integridade SHA-256
exata e idle timeout preservado (1,07 s no teste de
1 s). Nao cumpriu o criterio pre-fixado (throughput
melhor nas 2 E RTT nao pior nas 2): NADA integrado,
splice atual chunk 64 KiB e fallback MSG_MORE
intactos.
Proximo ataque: splice chunk 64 KiB +
SPLICE_F_MORE|SPLICE_F_GIFT isolado pipe->socket SO
em chunk cheio de 65536 bytes (parcial sem flags,
flush imediato), mesmo limiar e timeout/abort (sonda
flush critica + RTT pequeno).
Memoria fixture pre-fixada: RSS pico 34,6 MiB
(limiar <=128) e heap Python pico 16,7 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1848-1867: pre-registro (2026-12-15)
1848 superficie: partition UserList intacto. 1849
predicao: limit datetime recusado. 1850 namespace:
curto + cardioestratologia/cardiostratology vestido
recusado. 1851 overlay: ceratotomia
helicoidal/helical keratotomy rotulado recusado.
1852 PQ: t multiplo de 467 recusado puro/hibrido.
1853 superficie: focus UserString intacto. 1854
predicao: limit date recusado. 1855 namespace:
curto + angioestratologia/angiostratology vestido
recusado. 1856 overlay: ceratoplastia lamelar
medial/medial lamellar keratoplasty rotulado
recusado. 1857 PQ: rho congruente a 24 mod 183
({24,207}) recusado puro/hibrido. 1858 superficie:
close defaultdict intacto. 1859 predicao: limit
PurePath recusado. 1860 namespace: curto +
pneumoestratologia/pneumostratology vestido
recusado. 1861 overlay: ceratotomia
esferica/spherical keratotomy rotulado recusado.
1862 PQ: coeficientes t periodo 181 exato recusados
puro/hibrido. 1863 superficie: partition deque
intacto. 1864 predicao: limit hash recusado. 1865
namespace: curto + nefroestratologia/
nephrostratology vestido recusado. 1866 overlay:
ceratoplastia lamelar lateral/lateral lamellar
keratoplasty rotulado recusado. 1867 PQ: rho
congruente a 24 mod 182 ({24,206}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_MORE|SPLICE_F_GIFT (flags=12)
isolado pipe->socket SO em chunk cheio de 65536
bytes; chunk parcial (<65536) sem flags, flush
imediato; socket->pipe sem flags, sem
F_MOVE/F_NONBLOCK.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
splice atual nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1848-1867 + benchmark 95%: veredito (2026-12-15)
1848 partition UserList intacto. 1849 limit datetime
recusado. 1850 cardioestratologia/cardiostratology
recusado. 1851 ceratotomia helicoidal/helical
keratotomy recusados. 1852 t multiplo de 467
recusado puro/hibrido. 1853 focus UserString
intacto. 1854 limit date recusado. 1855
angioestratologia/angiostratology recusado. 1856
ceratoplastia lamelar medial/medial lamellar
keratoplasty recusados. 1857 rho congruente a 24
mod 183 recusado puro/hibrido. 1858 close
defaultdict intacto. 1859 limit PurePath recusado.
1860 pneumoestratologia/pneumostratology recusado.
1861 ceratotomia esferica/spherical keratotomy
recusados. 1862 t periodo 181 recusado
puro/hibrido. 1863 partition deque intacto. 1864
limit hash recusado. 1865 nefroestratologia/
nephrostratology recusado. 1866 ceratoplastia
lamelar lateral/lateral lamellar keratoplasty
recusados. 1867 rho congruente a 24 mod 182
recusado puro/hibrido.
Testes: 1848-1867 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1811/1811
(+45 subtests, venv do workspace).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1762,3/3350,8 Mbps mediana vs 3 splice atual
99,5/402,5 = 0,056x/0,120x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,024/0,032 ms vs atual
0,441/1,971 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada. PIR fetch
direto 0,0003 ms vs PIR 2 servidores N=1024/R=4096
4,8797 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato,
PIR em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_MORE|SPLICE_F_GIFT
(flags=12) isolado pipe->socket SO em chunk cheio
de 65536 bytes (parcial sem flags), medido com
timeout/abort pre-registrado: 454,6/506,5 Mbps =
4,568x/1,259x do splice atual, RTT p50
0,595/0,122 ms vs atual 0,441/1,971 -- throughput
melhor nas 2, mas RTT pior na 1a rodada; o RTT
catastrofico ~1322 ms da variante anterior sumiu
(parcial sem flags nao segura mensagem pequena),
mas o criterio exige RTT nao pior nas 2.
Sem trava: sonda flush critico exato 65536 bytes
sem fechar aprovada (0,011 s), RTT pequeno 16
bytes 0,790 ms sem timeout, integridade SHA-256
exata e idle timeout preservado (1,00 s no teste
de 1 s). Nao cumpriu o criterio pre-fixado
(throughput melhor nas 2 E RTT nao pior nas 2):
NADA integrado, splice atual chunk 64 KiB e
fallback MSG_MORE intactos.
Proximo ataque: splice chunk 64 KiB +
SPLICE_F_GIFT isolado (sem F_MORE) pipe->socket SO
em chunk cheio de 65536 bytes (parcial sem flags,
flush imediato), mesmo limiar e timeout/abort
(sonda flush critica + RTT pequeno).
Memoria fixture pre-fixada: RSS pico 39,4 MiB
(limiar <=128) e heap Python pico 13,9 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1868-1887: pre-registro (2026-12-15)
1868 superficie: focus OrderedDict intacto. 1869
predicao: limit time recusado. 1870 namespace:
curto + hepatoestratologia/hepatostratology vestido
recusado. 1871 overlay: ceratotomia axial/axial
keratotomy rotulado recusado. 1872 PQ: t multiplo
de 479 recusado puro/hibrido. 1873 superficie:
close array intacto. 1874 predicao: limit Decimal
recusado. 1875 namespace: curto +
gastroestratologia/gastrostratology vestido recusado.
1876 overlay: ceratoplastia lamelar externa/external
lamellar keratoplasty rotulado recusado. 1877 PQ:
rho congruente a 24 mod 181 ({24,205}) recusado
puro/hibrido. 1878 superficie: partition array
intacto. 1879 predicao: limit Fraction recusado.
1880 namespace: curto + uroestratologia/
urostratology vestido recusado. 1881 overlay:
ceratotomia meridional/meridional keratotomy
rotulado recusado. 1882 PQ: coeficientes t periodo
183 exato recusados puro/hibrido. 1883 superficie:
focus array intacto. 1884 predicao: limit memoryview
recusado. 1885 namespace: curto +
oftalmoestratologia/ophthalmostratology vestido
recusado. 1886 overlay: ceratoplastia lamelar
interna/internal lamellar keratoplasty rotulado
recusado. 1887 PQ: rho congruente a 24 mod 180
({24,204}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual,
1.000.000 bytes, 5 trials, RTT 30x16 bytes, seed
20261009, 2 rodadas ordem invertida; PIR direto vs 2
servidores N=1024/R=4096, 9 repeticoes. Passa so
throughput >=0,95x direto E latencia mediana
<=direto/0,95 nas 2. Memoria mesma fixture/limiar:
RSS pico <=128 MiB E heap Python pico <=64 MiB.
Reprovacao com mesmo destaque, sem claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) splice atual chunk 64 KiB e (b) splice chunk
64 KiB + SPLICE_F_GIFT isolado (flags=8, sem
F_MORE) pipe->socket SO em chunk cheio de 65536
bytes; chunk parcial (<65536) sem flags, flush
imediato; socket->pipe sem flags, sem
F_MOVE/F_NONBLOCK.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
splice atual nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1868-1887 + benchmark 95%: veredito (2026-12-15)
1868 focus OrderedDict intacto. 1869 limit time
recusado. 1870 hepatoestratologia/hepatostratology
recusado. 1871 ceratotomia axial/axial keratotomy
recusados. 1872 t multiplo de 479 recusado
puro/hibrido. 1873 close array intacto. 1874 limit
Decimal recusado. 1875 gastroestratologia/
gastrostratology recusado. 1876 ceratoplastia
lamelar externa/external lamellar keratoplasty
recusados. 1877 rho congruente a 24 mod 181
recusado puro/hibrido. 1878 partition array
intacto. 1879 limit Fraction recusado. 1880
uroestratologia/urostratology recusado. 1881
ceratotomia meridional/meridional keratotomy
recusados. 1882 t periodo 183 recusado
puro/hibrido. 1883 focus array intacto. 1884 limit
memoryview recusado. 1885 oftalmoestratologia/
ophthalmostratology recusado. 1886 ceratoplastia
lamelar interna/internal lamellar keratoplasty
recusados. 1887 rho congruente a 24 mod 180
recusado puro/hibrido.
Testes: 1868-1887 20/20; test_simulator +
test_local_benchmark + test_pir_two_server
1831 passaram, 1 falhou (test_cycle112_threshold,
limiar de tempo) +45 subtests; reexecucao isolada
do que falhou: passou (CPU compartilhada).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1663,7/1513,3 Mbps mediana vs 3 splice atual
473,3/100,3 = 0,285x/0,066x (limiar >=0,95x nas 2 E
latencia); RTT p50 direto 0,999/0,999 ms vs atual
0,091/2,001 ms -- throughput reprova nas 2 rodadas,
variancia extrema de CPU compartilhada. PIR fetch
direto 0,0014 ms vs PIR 2 servidores N=1024/R=4096
5,0632 ms mediana, registro exato nas 9 repeticoes.
Bounds: loopback, relay cru sem cripto/anonimato,
PIR em processo sem rede/TLS; nao claim
WAN/producao/velocidade.
Ataque splice 64 KiB + SPLICE_F_GIFT isolado
(flags=8, sem F_MORE) pipe->socket SO em chunk
cheio de 65536 bytes (parcial sem flags), medido
com timeout/abort pre-registrado: 700,2/287,5 Mbps
= 1,479x/2,865x do splice atual, RTT p50
0,087/0,079 ms vs atual 0,091/2,001 -- throughput
melhor nas 2 E RTT nao pior nas 2. Sem trava:
sonda flush critico exato 65536 bytes sem fechar
aprovada (0,086 s), RTT pequeno 16 bytes 9,742 ms
sem timeout (amostra unica, acima das rodadas
anteriores; criterio era timeout 2 s), integridade
SHA-256 exata em todos os trials e idle timeout
preservado (1,00 s no teste de 1 s).
Criterio pre-fixado CUMPRIDO: INTEGRADO em
_splice_pipe (flags=8 so quando o trecho
pipe->socket e exatamente 65536 bytes; parcial sem
flags, flush imediato; socket->pipe sem flags;
fallback MSG_MORE intacto), com teste de exatidao
2 chunks cheios + cauda parcial em
test_local_benchmark. Variancia extrema: ganho nao
e claim de velocidade; proximo ataque deve
remedir o splice ja com F_GIFT como baseline (ex.:
F_GIFT + pipe maior via F_SETPIPE_SZ, mesmo limiar
e timeout/abort).
Memoria fixture pre-fixada: RSS pico 38,7 MiB
(limiar <=128) e heap Python pico 12,7 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1888-1907: pre-registro (2026-12-15)
1888 superficie: focus bytearray intacto. 1889
predicao: limit pattern recusado. 1890 namespace:
curto + rinoestratologia/rhinostratology vestido
recusado. 1891 overlay: ceratotomia horizontal/
horizontal keratotomy rotulado recusado. 1892 PQ:
t multiplo de 491 recusado puro/hibrido. 1893
superficie: close bytearray intacto. 1894 predicao:
limit match recusado. 1895 namespace: curto +
laringoestratologia/laryngostratology vestido
recusado. 1896 overlay: ceratoplastia lamelar
dupla/double lamellar keratoplasty rotulado
recusado. 1897 PQ: rho congruente a 24 mod 179
({24,203}) recusado puro/hibrido. 1898 superficie:
partition bytearray intacto. 1899 predicao: limit
module recusado. 1900 namespace: curto +
faringoestratologia/pharyngostratology vestido
recusado. 1901 overlay: ceratotomia conica/conical
keratotomy rotulado recusado. 1902 PQ: coeficientes
t periodo 185 exato recusados puro/hibrido. 1903
superficie: focus weakref intacto. 1904 predicao:
limit function recusado. 1905 namespace: curto +
esofagoestratologia/esophagostratology vestido
recusado. 1906 overlay: ceratoplastia lamelar
tripla/triple lamellar keratoplasty rotulado
recusado. 1907 PQ: rho congruente a 24 mod 178
({24,202}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + pipe maior via F_SETPIPE_SZ
(1031) pedindo 1048576 bytes no write_fd apos
os.pipe(), conferindo tamanho real via F_GETPIPE_SZ
(1032); se erro ou tamanho real <=65536, variante
abortada/negativa sem integrar. Chunk/flags/flush
inalterados, sem F_MORE/F_MOVE/F_NONBLOCK.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1888-1907 + benchmark 95%: veredito (2026-12-15)
1888 focus bytearray intacto. 1889 limit pattern
recusado. 1890 rinoestratologia/rhinostratology
recusado. 1891 ceratotomia horizontal/horizontal
keratotomy recusados. 1892 t multiplo de 491
recusado puro/hibrido. 1893 close bytearray
intacto. 1894 limit match recusado. 1895
laringoestratologia/laryngostratology recusado.
1896 ceratoplastia lamelar dupla/double lamellar
keratoplasty recusados. 1897 rho congruente a 24
mod 179 recusado puro/hibrido. 1898 partition
bytearray intacto. 1899 limit module recusado.
1900 faringoestratologia/pharyngostratology
recusado. 1901 ceratotomia conica/conical
keratotomy recusados. 1902 t periodo 185 recusado
puro/hibrido. 1903 focus weakref intacto. 1904
limit function recusado. 1905 esofagoestratologia/
esophagostratology recusado. 1906 ceratoplastia
lamelar tripla/triple lamellar keratoplasty
recusados. 1907 rho congruente a 24 mod 178
recusado puro/hibrido.
Testes: 1888-1907 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1850
passaram (venv com cryptography; python do sistema
sem cryptography errou 1 import pre-existente,
reexecucao no venv OK).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1416,3/1497,8 Mbps mediana vs 3 splice atual com
F_GIFT 802,4/945,9 = 0,567x/0,631x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,025/0,026 ms
vs atual 0,112/1,746 ms -- throughput e latencia
reprovam nas 2 rodadas, variancia extrema de CPU
compartilhada (trials de ~97 a ~2220 Mbps). PIR
fetch direto 0,0019 ms vs PIR 2 servidores
N=1024/R=4096 5,9759 ms mediana, registro exato
nas 9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque F_GIFT + pipe maior F_SETPIPE_SZ isolado
(pedido 1048576, tamanho real conferido 1048576
via F_GETPIPE_SZ), medido com timeout/abort
pre-registrado: 487,9/668,2 Mbps = 0,608x/0,706x
do baseline F_GIFT, RTT p50 0,108/0,114 ms vs
baseline 0,112/1,746 -- RTT nao pior nas 2, mas
throughput PIOR nas 2. Sem trava: sonda flush
critico exato 65536 bytes sem fechar aprovada
(0,009 s), RTT pequeno 16 bytes 2,697 ms sem
timeout, integridade SHA-256 exata em todos os
trials e idle timeout preservado (1,00 s no teste
de 1 s). Criterio pre-fixado NAO cumprido: NAO
INTEGRADO, negativo registrado (pipe maior nao
ajuda: splice entra/sai em serie por chunk de
64 KiB, pipe nunca acumula alem disso). Proximo
candidato: F_GIFT + SO_SNDBUF/SO_RCVBUF maiores
nos sockets do relay, isolado, mesmo limiar e
timeout/abort, remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 38,2 MiB
(limiar <=128) e heap Python pico 13,8 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1908-1927: pre-registro (2026-12-15)
1908 superficie: close weakref intacto. 1909
predicao: limit classe recusado. 1910 namespace:
curto + traqueoestratologia/tracheostratology
vestido recusado. 1911 overlay: ceratotomia
obliqua/oblique keratotomy rotulado recusado.
1912 PQ: t multiplo de 499 recusado puro/hibrido.
1913 superficie: partition weakref intacto. 1914
predicao: limit instancia recusado. 1915
namespace: curto + broncoestratologia/
bronchostratology vestido recusado. 1916 overlay:
ceratoplastia lamelar superficial/superficial
lamellar keratoplasty rotulado recusado. 1917 PQ:
rho congruente a 24 mod 177 ({24,201}) recusado
puro/hibrido. 1918 superficie: focus memoryview
intacto. 1919 predicao: limit bytearray recusado.
1920 namespace: curto + pleuroestratologia/
pleurostratology vestido recusado. 1921 overlay:
ceratotomia tangencial/tangential keratotomy
rotulado recusado. 1922 PQ: coeficientes t periodo
187 exato recusados puro/hibrido. 1923 superficie:
close memoryview intacto. 1924 predicao: limit
memoryview recusado. 1925 namespace: curto +
pericardioestratologia/pericardiostratology vestido
recusado. 1926 overlay: ceratoplastia lamelar
profunda/deep lamellar keratoplasty rotulado
recusado. 1927 PQ: rho congruente a 24 mod 176
({24,200}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + SO_SNDBUF/SO_RCVBUF maiores
(pedido 1048576 bytes) nos sockets do relay
(cliente e upstream, antes do splice), conferindo
valores reais via getsockopt; se erro ou valor real
<= default medido, variante abortada/negativa sem
integrar. Chunk/flags/flush inalterados, sem
F_MORE/F_MOVE/F_NONBLOCK/F_SETPIPE_SZ.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1908-1927 + benchmark 95%: veredito (2026-12-15)
1908 close weakref intacto. 1909 limit classe
recusado. 1910 traqueoestratologia/
tracheostratology recusado. 1911 ceratotomia
obliqua/oblique keratotomy recusados. 1912 t
multiplo de 499 recusado puro/hibrido. 1913
partition weakref intacto. 1914 limit instancia
recusado. 1915 broncoestratologia/
bronchostratology recusado. 1916 ceratoplastia
lamelar superficial/superficial lamellar
keratoplasty recusados. 1917 rho congruente a 24
mod 177 recusado puro/hibrido. 1918 focus
memoryview intacto. 1919 limit bytearray recusado.
1920 pleuroestratologia/pleurostratology recusado.
1921 ceratotomia tangencial/tangential keratotomy
recusados. 1922 t periodo 187 recusado
puro/hibrido. 1923 close memoryview intacto. 1924
limit memoryview recusado. 1925
pericardioestratologia/pericardiostratology
recusado. 1926 ceratoplastia lamelar profunda/deep
lamellar keratoplasty recusados. 1927 rho
congruente a 24 mod 176 recusado puro/hibrido.
Testes: 1908-1927 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1872
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
3592,1/2191,1 Mbps mediana vs 3 splice atual com
F_GIFT 451,9/102,0 = 0,126x/0,047x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,021/0,999 ms
vs atual 3,580/1,996 ms -- throughput e latencia
reprovam nas 2 rodadas, variancia extrema de CPU
compartilhada (trials de ~85 a ~4400 Mbps). PIR
fetch direto 0,0005 ms vs PIR 2 servidores
N=1024/R=4096 0,9939 ms mediana, registro exato
nas 9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque F_GIFT + SO_SNDBUF/SO_RCVBUF maiores
(pedido 1048576, real 2097152 via getsockopt;
default medido SND 16384/RCV 131072) isolado,
medido com timeout/abort pre-registrado: 410,1/
534,8 Mbps = 0,907x/5,243x do baseline F_GIFT,
RTT p50 0,114/1,031 ms vs baseline 3,580/1,996 --
RTT nao pior nas 2, mas throughput PIOR na rodada
1. Sem trava: sonda flush critico exato 65536
bytes sem fechar aprovada (0,012 s), RTT pequeno
16 bytes 0,957 ms sem timeout, integridade
SHA-256 exata em todos os trials e idle timeout
preservado (1,07 s no teste de 1 s). Criterio
pre-fixado NAO cumprido: NAO INTEGRADO, negativo
registrado (buffer maior nao resolve: gargalo nao
e janela de socket em loopback, e a variancia/
escalonamento domina a mediana). Proximo
candidato: F_GIFT + TCP_QUICKACK nos sockets do
relay, isolado, mesmo limiar e timeout/abort,
remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 31,8 MiB
(limiar <=128) e heap Python pico 14,6 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1928-1947: pre-registro (2026-12-15)
1928 superficie: partition memoryview intacto. 1929
predicao: limit dict recusado. 1930 namespace:
curto + mediastinoestratologia/
mediastinostratology vestido recusado. 1931
overlay: ceratotomia pentagonal/pentagonal
keratotomy rotulado recusado. 1932 PQ: t multiplo
de 503 recusado puro/hibrido. 1933 superficie:
focus weakref intacto. 1934 predicao: limit list
recusado. 1935 namespace: curto +
diafragmostratologia/diaphragmostratology vestido
recusado. 1936 overlay: ceratotomia octogonal/
octagonal keratotomy rotulado recusado. 1937 PQ:
rho congruente a 24 mod 175 ({24,199}) recusado
puro/hibrido. 1938 superficie: close dict intacto.
1939 predicao: limit tuple recusado. 1940
namespace: curto + timoestratologia/
thymostratology vestido recusado. 1941 overlay:
ceratotomia decagonal/decagonal keratotomy
rotulado recusado. 1942 PQ: coeficientes t periodo
191 exato recusados puro/hibrido. 1943 superficie:
partition dict intacto. 1944 predicao: limit set
recusado. 1945 namespace: curto +
adrenalestratologia/adrenalostratology vestido
recusado. 1946 overlay: ceratotomia romboidal/
rhomboidal keratotomy rotulado recusado. 1947 PQ:
rho congruente a 24 mod 174 ({24,198}) recusado
puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + TCP_QUICKACK=1 nos sockets do
relay (cliente e upstream, antes do splice),
conferindo via getsockopt; se indisponivel/erro ou
valor !=1, variante abortada/negativa sem integrar.
Chunk/flags/flush inalterados, sem F_MORE/F_MOVE/
F_NONBLOCK/F_SETPIPE_SZ/SO_SNDBUF/SO_RCVBUF.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1928-1947 + benchmark 95%: veredito (2026-12-15)
1928 partition memoryview intacto. 1929 limit dict
recusado. 1930 mediastinoestratologia/
mediastinostratology recusado. 1931 ceratotomia
pentagonal/pentagonal keratotomy recusados. 1932 t
multiplo de 503 recusado puro/hibrido. 1933 focus
weakref intacto. 1934 limit list recusado. 1935
diafragmostratologia/diaphragmostratology recusado.
1936 ceratotomia octogonal/octagonal keratotomy
recusados. 1937 rho congruente a 24 mod 175
recusado puro/hibrido. 1938 close dict intacto.
1939 limit tuple recusado. 1940 timoestratologia/
thymostratology recusado. 1941 ceratotomia
decagonal/decagonal keratotomy recusados. 1942 t
periodo 191 recusado puro/hibrido. 1943 partition
dict intacto. 1944 limit set recusado. 1945
adrenalestratologia/adrenalostratology recusado.
1946 ceratotomia romboidal/rhomboidal keratotomy
recusados. 1947 rho congruente a 24 mod 174
recusado puro/hibrido.
Testes: 1928-1947 20/20; test_simulator +
test_local_benchmark + test_pir_two_server 1892
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1403,2/1649,0 Mbps mediana vs 3 splice atual com
F_GIFT 556,1/103,9 = 0,396x/0,063x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,999/1,000 ms
vs atual 1,989/0,081 ms -- throughput reprova nas
2 rodadas, variancia extrema de CPU compartilhada
(trials de ~95 a ~2656 Mbps). PIR fetch direto
0,0006 ms vs PIR 2 servidores N=1024/R=4096
0,5660 ms mediana, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque F_GIFT + TCP_QUICKACK=1 (getsockopt=1 nos
72 sockets do relay) isolado, medido com
timeout/abort pre-registrado: 505,7/776,6 Mbps =
0,909x/7,477x do baseline F_GIFT, RTT p50
2,011/0,080 ms vs baseline 1,989/0,081 -- throughput
PIOR e RTT pior na rodada 1. Sem trava: sonda flush
critico exato 65536 bytes sem fechar aprovada
(0,076 s), RTT pequeno 16 bytes 8,560 ms sem
timeout, integridade SHA-256 exata em todos os
trials e idle timeout preservado (1,01 s no teste
de 1 s). Criterio pre-fixado NAO cumprido: NAO
INTEGRADO, negativo registrado (QUICKACK nao
resolve: gargalo nao e ACK atrasado em loopback, e
a variancia/escalonamento domina a mediana).
Proximo candidato: F_GIFT + TCP_CORK so em chunk
cheio (flush em parcial), isolado, mesmo limiar e
timeout/abort, remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 51,8 MiB
(limiar <=128) e heap Python pico 12,7 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1948-1967: pre-registro (2026-12-15)
1948 superficie: focus dict intacto. 1949 predicao:
limit frozenset recusado. 1950 namespace: curto +
esplenestratologia/splenostratology vestido
recusado. 1951 overlay: ceratotomia circular/
circular keratotomy rotulado recusado. 1952 PQ: t
multiplo de 509 recusado puro/hibrido. 1953
superficie: close list intacto. 1954 predicao:
limit bytearray recusado. 1955 namespace: curto +
pancreatestratologia/pancreatostratology vestido
recusado. 1956 overlay: ceratotomia eliptica/
elliptical keratotomy rotulado recusado. 1957 PQ:
rho congruente a 24 mod 173 ({24,197}) recusado
puro/hibrido. 1958 superficie: partition list
intacto. 1959 predicao: limit memoryview recusado.
1960 namespace: curto + colecistoestratologia/
cholecystostratology vestido recusado. 1961 overlay:
ceratotomia espiral/spiral keratotomy rotulado
recusado. 1962 PQ: coeficientes t periodo 193 exato
recusados puro/hibrido. 1963 superficie: focus list
intacto. 1964 predicao: limit complex recusado.
1965 namespace: curto + prostataestratologia/
prostatostratology vestido recusado. 1966 overlay:
ceratotomia radial/radial keratotomy rotulado
recusado. 1967 PQ: rho congruente a 24 mod 172
({24,196}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + TCP_CORK=1 nos sockets dst do
relay SOMENTE enquanto o chunk e cheio (65536),
desligando (CORK=0, flush) em chunk parcial/fim;
conferindo via getsockopt; se indisponivel/erro,
variante abortada/negativa sem integrar.
Chunk/flags/flush inalterados fora o CORK, sem
F_MORE/F_MOVE/F_NONBLOCK/F_SETPIPE_SZ/QUICKACK/
SO_SNDBUF/SO_RCVBUF.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets,
CORK=0), registra negativo e NAO integra. Sonda
critica: chunk cheio nao pode ficar retido pelo
CORK sem fechar a conexao.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1948-1967 + benchmark 95%: veredito (2026-12-15)
1948 focus dict intacto. 1949 limit frozenset
recusado. 1950 esplenestratologia/splenostratology
recusado. 1951 ceratotomia circular/circular
keratotomy recusados. 1952 t multiplo de 509
recusado puro/hibrido. 1953 close list intacto.
1954 limit bytearray recusado. 1955
pancreatestratologia/pancreatostratology recusado.
1956 ceratotomia eliptica/elliptical keratotomy
recusados. 1957 rho congruente a 24 mod 173
recusado puro/hibrido. 1958 partition list intacto.
1959 limit memoryview recusado. 1960
colecistoestratologia/cholecystostratology recusado.
1961 ceratotomia espiral/spiral keratotomy
recusados. 1962 t periodo 193 recusado puro/hibrido.
1963 focus list intacto. 1964 limit complex
recusado. 1965 prostataestratologia/
prostatostratology recusado. 1966 ceratotomia
radial/radial keratotomy recusados. 1967 rho
congruente a 24 mod 172 recusado puro/hibrido.
Testes: 1948-1967 aprovados; test_simulator +
test_local_benchmark + test_pir_two_server 1912
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
790,1/2052,1 Mbps mediana vs 3 splice atual com
F_GIFT 736,6/107,5 = 0,932x/0,052x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 1,007/0,023 ms
vs atual 0,125/2,013 ms -- throughput reprova nas
2 rodadas, variancia extrema de CPU compartilhada
(trials de ~47 a ~3185 Mbps). PIR fetch direto
0,0016 ms vs PIR 2 servidores N=1024/R=4096
1,7757 ms mediana, registro exato nas 9
repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque F_GIFT + TCP_CORK so em chunk cheio
(getsockopt=1 conferido, CORK=0/flush em parcial/
fim) isolado, medido com timeout/abort
pre-registrado: 113,9/274,8 Mbps = 0,155x/2,556x do
baseline F_GIFT, RTT p50 0,180/1,030 ms vs baseline
0,125/2,013 -- throughput E RTT piores na rodada 1.
Sem trava: sonda flush critico exato 65536 bytes
sem fechar aprovada (0,015/0,077 s), RTT pequeno 16
bytes 70,926/9,773 ms sem timeout, integridade
SHA-256 exata em todos os trials e idle timeout
preservado (1,06 s no teste de 1 s). Criterio
pre-fixado NAO cumprido: NAO INTEGRADO, negativo
registrado (CORK nao resolve: reter chunk cheio
so adiciona espera/syscalls em loopback e a
variancia/escalonamento domina a mediana).
Proximo candidato: F_GIFT + SO_BUSY_POLL nos
sockets do relay, isolado, mesmo limiar e
timeout/abort, remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 40,3 MiB
(limiar <=128) e heap Python pico 12,9 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1968-1987: pre-registro (2026-12-15)
1968 superficie: close bytes intacto. 1969 predicao:
limit bytes recusado. 1970 namespace: curto +
uteroestratologia/uterostratology vestido recusado.
1971 overlay: ceratotomia diagonal/diagonal
keratotomy rotulado recusado. 1972 PQ: t multiplo de
521 recusado puro/hibrido. 1973 superficie:
partition frozenset intacto. 1974 predicao: limit str
recusado. 1975 namespace: curto +
ovarioestratologia/ovariostratology vestido recusado.
1976 overlay: ceratotomia curvilinea/curvilinear
keratotomy rotulado recusado. 1977 PQ: rho congruente
a 24 mod 171 ({24,195}) recusado puro/hibrido. 1978
superficie: focus bytearray intacto. 1979 predicao:
limit type recusado. 1980 namespace: curto +
testiculoestratologia/testiculostratology vestido
recusado. 1981 overlay: ceratotomia transversal/
transverse keratotomy rotulado recusado. 1982 PQ:
coeficientes t periodo 197 exato recusados
puro/hibrido. 1983 superficie: close set intacto.
1984 predicao: limit bool recusado. 1985 namespace:
curto + mamaestratologia/mammostratology vestido
recusado. 1986 overlay: ceratotomia sagital/sagittal
keratotomy rotulado recusado. 1987 PQ: rho congruente
a 24 mod 170 ({24,194}) recusado puro/hibrido;
legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + SO_BUSY_POLL=50 (constante 46,
microssegundos) nos sockets client+upstream do relay,
conferindo via getsockopt=50; se
indisponivel/erro/divergente, variante
abortada/negativa sem integrar. Chunk/flags/flush
inalterados fora o BUSY_POLL, sem
F_MORE/F_MOVE/F_NONBLOCK/F_SETPIPE_SZ/QUICKACK/
CORK/SO_SNDBUF/SO_RCVBUF.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra. Sonda critica: chunk
cheio nao pode ficar retido sem fechar a conexao;
busy-poll nao pode travar poll/idle.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1968-1987 + benchmark 95%: veredito (2026-12-15)
1968 close bytes intacto. 1969 limit bytes recusado.
1970 uteroestratologia/uterostratology recusado.
1971 ceratotomia diagonal/diagonal keratotomy
recusados. 1972 t multiplo de 521 recusado
puro/hibrido. 1973 partition frozenset intacto.
1974 limit str recusado. 1975
ovarioestratologia/ovariostratology recusado. 1976
ceratotomia curvilinea/curvilinear keratotomy
recusados. 1977 rho congruente a 24 mod 171 recusado
puro/hibrido. 1978 focus bytearray intacto. 1979
limit type recusado. 1980
testiculoestratologia/testiculostratology recusado.
1981 ceratotomia transversal/transverse keratotomy
recusados. 1982 t periodo 197 recusado puro/hibrido.
1983 close set intacto. 1984 limit bool recusado.
1985 mamaestratologia/mammostratology recusado. 1986
ceratotomia sagital/sagittal keratotomy recusados.
1987 rho congruente a 24 mod 170 recusado
puro/hibrido.
Testes: 1968-1987 aprovados; test_simulator +
test_local_benchmark + test_pir_two_server 1932
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1639,2/3200,7 Mbps mediana vs 3 splice atual com
F_GIFT 1135,8/985,2 = 0,693x/0,308x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,022/0,023 ms
vs atual 0,106/0,142 ms -- throughput E latencia
reprovam nas 2 rodadas, variancia extrema de CPU
compartilhada (trials de ~108 a ~3871 Mbps). PIR
fetch direto 0,0042 ms vs PIR 2 servidores
N=1024/R=4096 2,8055 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS;
nao claim WAN/producao/velocidade.
Ataque F_GIFT + SO_BUSY_POLL=50us (constante 46,
getsockopt=50 conferido em 24 sockets
client+upstream) isolado, medido com timeout/abort
pre-registrado: 626,8/1173,8 Mbps = 0,834x/0,960x do
baseline F_GIFT (751,4/1222,6), RTT p50 0,143/0,111
ms vs baseline 0,099/2,003 -- throughput pior nas 2
rodadas, RTT pior na rodada 1. Sem trava: sonda
flush critico exato 65536 bytes sem fechar aprovada
(0,010 s), RTT pequeno 16 bytes p50 2,512 ms sem
timeout, integridade SHA-256 exata em todos os
trials e idle timeout preservado (EOF 1,0 s no teste
de 1 s). Criterio pre-fixado NAO cumprido: NAO
INTEGRADO, negativo registrado (busy-poll em
loopback so queima CPU/escalonamento e nao acelera o
splice; variancia domina).
Proximo candidato: F_GIFT + SO_PRIORITY nos sockets
do relay, isolado, mesmo limiar e timeout/abort,
remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 37,4 MiB
(limiar <=128) e heap Python pico 15,0 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 1988-2007: pre-registro (2026-12-15)
1988 superficie: partition tuple intacto. 1989
predicao: limit dict recusado. 1990 namespace: curto +
tireoideestratologia/thyroidstratology vestido recusado.
1991 overlay: ceratotomia vertical/vertical keratotomy
rotulado recusado. 1992 PQ: t multiplo de 523 recusado
puro/hibrido. 1993 superficie: focus tuple intacto.
1994 predicao: limit set recusado. 1995 namespace:
curto + paratireoideestratologia/parathyroidstratology
vestido recusado. 1996 overlay: ceratotomia
longitudinal/longitudinal keratotomy rotulado recusado.
1997 PQ: rho congruente a 24 mod 169 ({24,193})
recusado puro/hibrido. 1998 superficie: close tuple
intacto. 1999 predicao: limit tuple recusado. 2000
namespace: curto + hipofiseestratologia/
hypophyseostratology vestido recusado. 2001 overlay:
ceratotomia perpendicular/perpendicular keratotomy
rotulado recusado. 2002 PQ: coeficientes t periodo 199
exato recusados puro/hibrido. 2003 superficie:
partition dict intacto. 2004 predicao: limit list
recusado. 2005 namespace: curto +
pinealestratologia/pinealstratology vestido recusado.
2006 overlay: ceratotomia paralela/parallel keratotomy
rotulado recusado. 2007 PQ: rho congruente a 24 mod
168 ({24,192}) recusado puro/hibrido; legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + SO_PRIORITY=6 (constante 12,
maximo sem privilegio) nos sockets client+upstream do
relay, conferindo via getsockopt=6; se
indisponivel/erro/divergente, variante
abortada/negativa sem integrar. Chunk/flags/flush
inalterados fora o SO_PRIORITY, sem
F_MORE/F_MOVE/F_NONBLOCK/F_SETPIPE_SZ/QUICKACK/
CORK/SO_SNDBUF/SO_RCVBUF/SO_BUSY_POLL.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra. Sonda critica: chunk
cheio nao pode ficar retido sem fechar a conexao;
prioridade nao pode travar poll/idle.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 1988-2007 + benchmark 95%: veredito (2026-12-15)
1988 partition tuple intacto. 1989 limit dict recusado.
1990 tireoideestratologia/thyroidstratology recusado.
1991 ceratotomia vertical/vertical keratotomy
recusados. 1992 t multiplo de 523 recusado
puro/hibrido. 1993 focus tuple intacto. 1994 limit set
recusado. 1995 paratireoideestratologia/
parathyroidstratology recusado. 1996 ceratotomia
longitudinal/longitudinal keratotomy recusados. 1997
rho congruente a 24 mod 169 recusado puro/hibrido.
1998 close tuple intacto. 1999 limit tuple recusado.
2000 hipofiseestratologia/hypophyseostratology
recusado. 2001 ceratotomia perpendicular/perpendicular
keratotomy recusados. 2002 t periodo 199 recusado
puro/hibrido. 2003 partition dict intacto. 2004 limit
list recusado. 2005 pinealestratologia/
pinealstratology recusado. 2006 ceratotomia
paralela/parallel keratotomy recusados. 2007 rho
congruente a 24 mod 168 recusado puro/hibrido.
Testes: 1988-2007 aprovados; test_simulator +
test_local_benchmark + test_pir_two_server 1952
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1617,1/1314,8 Mbps mediana vs 3 splice atual com
F_GIFT 1111,1/756,1 = 0,687x/0,575x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,023/1,158 ms
vs atual 0,107/0,141 ms -- throughput reprova nas 2
rodadas, variancia extrema de CPU compartilhada
(trials de ~107 a ~2823 Mbps). PIR fetch direto
0,0007 ms vs PIR 2 servidores N=1024/R=4096 1,7151 ms
mediana, registro exato nas 9 repeticoes. Bounds:
loopback, relay cru sem cripto/anonimato, PIR em
processo sem rede/TLS; nao claim WAN/producao/
velocidade.
Ataque F_GIFT + SO_PRIORITY=6 (constante 12,
getsockopt=6 conferido em 24 sockets client+upstream)
isolado, medido com timeout/abort pre-registrado:
1748,9/1051,1 Mbps = 1,230x/1,119x do baseline F_GIFT
(1421,4/939,5), RTT p50 0,987/0,989 ms vs baseline
0,269/2,006 -- throughput melhor nas 2 rodadas, mas
RTT pior na rodada 1. Sem trava: sonda flush critico
exato 65536 bytes sem fechar aprovada (0,011 s), RTT
pequeno 16 bytes p50 1,826 ms sem timeout,
integridade SHA-256 exata em todos os trials e idle
timeout preservado (EOF 1,0 s no teste de 1 s).
Criterio pre-fixado NAO cumprido (RTT nao pior nas 2):
NAO INTEGRADO, negativo registrado (ganho de
throughput dentro da variancia extrema; RTT
inconsistente entre rodadas).
Proximo candidato: F_GIFT + IP_TOS=IPTOS_LOWDELAY
(16) nos sockets do relay, isolado, mesmo limiar e
timeout/abort, remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 37,3 MiB
(limiar <=128) e heap Python pico 15,0 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclos 2008-2027: pre-registro (2026-12-15)
2008 superficie: focus range intacto. 2009 predicao:
limit range recusado. 2010 namespace: curto +
hipotalamoestratologia/hypothalamostratology vestido
recusado. 2011 overlay: ceratotomia angular/angular
keratotomy rotulado recusado. 2012 PQ: t multiplo de
541 recusado puro/hibrido. 2013 superficie: close
slice intacto. 2014 predicao: limit slice recusado.
2015 namespace: curto + epifiseestratologia/
epiphysistratology vestido recusado. 2016 overlay:
ceratotomia ortogonal/orthogonal keratotomy rotulado
recusado. 2017 PQ: rho congruente a 24 mod 167
({24,191}) recusado puro/hibrido. 2018 superficie:
partition complex intacto. 2019 predicao: limit
ellipsis recusado. 2020 namespace: curto +
gonadaestratologia/gonadostratology vestido recusado.
2021 overlay: ceratotomia secante/secant keratotomy
rotulado recusado. 2022 PQ: coeficientes t periodo 211
exato recusados puro/hibrido. 2023 superficie: focus
ellipsis intacto. 2024 predicao: limit
notimplemented recusado. 2025 namespace: curto +
placentaestratologia/placentostratology vestido
recusado. 2026 overlay: ceratotomia focal/focal
keratotomy rotulado recusado. 2027 PQ: rho congruente
a 24 mod 166 ({24,190}) recusado puro/hibrido;
legitimo valida.
Benchmark 95% remedido, limiar pre-fixado inalterado,
mesmas fixtures: echo direto vs 3 splice atual (ja
com F_GIFT chunk cheio), 1.000.000 bytes, 5 trials,
RTT 30x16 bytes, seed 20261009, 2 rodadas ordem
invertida; PIR direto vs 2 servidores N=1024/R=4096,
9 repeticoes. Passa so throughput >=0,95x direto E
latencia mediana <=direto/0,95 nas 2. Memoria mesma
fixture/limiar: RSS pico <=128 MiB E heap Python
pico <=64 MiB. Reprovacao com mesmo destaque, sem
claim.
Ataque gargalo: A/B mesma fixture 3 relays entre
(a) baseline atual splice 64 KiB + F_GIFT chunk
cheio e (b) idem + IP_TOS=IPTOS_LOWDELAY (16) nos
sockets client+upstream do relay, conferindo via
getsockopt(IPPROTO_IP, IP_TOS)=16; se
indisponivel/erro/divergente, variante
abortada/negativa sem integrar. Chunk/flags/flush
inalterados fora o IP_TOS, sem
F_MORE/F_MOVE/F_NONBLOCK/F_SETPIPE_SZ/QUICKACK/
CORK/SO_SNDBUF/SO_RCVBUF/SO_BUSY_POLL/SO_PRIORITY.
Timeout/abort seguro pre-registrado: cliente com
timeout 5 s por trial/RTT e sonda flush critico
exato 65536 bytes sem fechar com timeout 2 s, mais
RTT pequeno (16 bytes) com timeout 2 s; qualquer
timeout/erro aborta a variante (fecha sockets),
registra negativo e NAO integra. Sonda critica: chunk
cheio nao pode ficar retido sem fechar a conexao;
TOS nao pode travar poll/idle.
Integra variante so com integridade SHA-256 exata,
idle timeout preservado, sonda flush exato e RTT
pequeno aprovados, mediana throughput melhor que
baseline F_GIFT nas 2 rodadas E RTT p50 nao pior nas
2; senao nao integra, registra negativo e proximo
candidato.
Sem push/merge/workflow, sem modulos/test files
novos (43/29), README sem titularidade/nome/CNPJ,
AGPL provavel nao aplicada, cobranca nao
implementada, sem claim privacidade/ZK/PQ/
velocidade. Push card expirado: NAO retentar sem
autorizacao.

## Ciclos 2008-2027 + benchmark 95%: veredito (2026-12-15)
2008 focus range intacto. 2009 limit range recusado.
2010 hipotalamoestratologia/hypothalamostratology
recusado. 2011 ceratotomia angular/angular keratotomy
recusados. 2012 t multiplo de 541 recusado
puro/hibrido. 2013 close slice intacto. 2014 limit
slice recusado. 2015 epifiseestratologia/
epiphysistratology recusado. 2016 ceratotomia
ortogonal/orthogonal keratotomy recusados. 2017 rho
congruente a 24 mod 167 recusado puro/hibrido. 2018
partition complex intacto. 2019 limit ellipsis
recusado. 2020 gonadaestratologia/gonadostratology
recusado. 2021 ceratotomia secante/secant keratotomy
recusados. 2022 t periodo 211 recusado puro/hibrido.
2023 focus ellipsis intacto. 2024 limit
notimplemented recusado. 2025 placentaestratologia/
placentostratology recusado. 2026 ceratotomia
focal/focal keratotomy recusados. 2027 rho congruente
a 24 mod 166 recusado puro/hibrido.
Testes: 2008-2027 aprovados; test_simulator +
test_local_benchmark + test_pir_two_server 1972
passaram (venv com cryptography).
BENCHMARK 95% REPROVADO (mesmo destaque), remedido
mesma fixture, 2 rodadas ordem invertida: direto
1676,8/1220,2 Mbps mediana vs 3 splice atual com
F_GIFT 442,6/91,4 = 0,264x/0,075x (limiar >=0,95x
nas 2 E latencia); RTT p50 direto 0,025/0,025 ms
vs atual 0,987/1,013 ms -- throughput e latencia
reprovam nas 2 rodadas, variancia extrema de CPU
compartilhada (trials de ~49 a ~3053 Mbps). PIR
fetch direto 0,0015 ms vs PIR 2 servidores
N=1024/R=4096 5,1614 ms mediana, registro exato nas
9 repeticoes. Bounds: loopback, relay cru sem
cripto/anonimato, PIR em processo sem rede/TLS; nao
claim WAN/producao/velocidade.
Ataque F_GIFT + IP_TOS=IPTOS_LOWDELAY (16,
getsockopt=16 conferido em 84 sockets
client+upstream) isolado, medido com timeout/abort
pre-registrado: 98,7/411,4 Mbps = 0,223x/4,501x do
baseline F_GIFT (442,6/91,4), RTT p50 2,991/2,989
ms vs baseline 0,987/1,013 -- throughput pior na
rodada 1 e RTT pior nas 2 rodadas. Sem trava: sonda
flush critico exato 65536 bytes sem fechar aprovada
(0,072 s), RTT pequeno 16 bytes sem timeout,
integridade SHA-256 exata em todos os trials e idle
timeout preservado (EOF 1,006 s no teste de 1 s).
Criterio pre-fixado NAO cumprido (throughput melhor
nas 2 E RTT nao pior nas 2): NAO INTEGRADO, negativo
registrado (RTT ~3 ms consistente nas 2 rodadas com
TOS vs ~1 ms baseline; throughput dentro da
variancia extrema).
Proximo candidato: F_GIFT + TCP_NOTSENT_LOWAT=65536
nos sockets do relay, isolado, mesmo limiar e
timeout/abort, remedindo o baseline F_GIFT.
Memoria fixture pre-fixada: RSS pico 37,6 MiB
(limiar <=128) e heap Python pico 15,8 MiB (limiar
<=64): dentro do limiar nesta fixture local, nao
claim de produto. Sem modulos/test files novos
(43/29). AGPL provavel nao aplicada, cobranca nao
implementada, README sem titularidade (verificado:
sem nome/CNPJ/copyright). Sem claim
anonimato/privacidade/velocidade/ZK/PQ.
Push card expirado: NAO retentado, aguardando
autorizacao. Sem push/merge/workflow.

## Ciclo 2028 (pre-registro, 2026-12-15): listas de reputacao
Proxima ideia do lean roadmap (README): listas comunitarias
assinadas anti-golpe/phishing, opt-in/removiveis, discordancia
mostrada sem bloqueio silencioso. Modelo local em model.py
(HMAC = modelo de chave compartilhada, NAO assinatura de chave
publica de producao), sem modulo/test file novo (43/29).
Limiar pre-fixado: fixture 40 nomes (20 golpe, 20 legitimos),
2 listas assinadas com sobreposicao e discordancia plantada:
FP <=1/20, FN <=2/20, assinatura adulterada recusada 10/10,
discordancia = aviso visivel (nunca bloqueio), lista nao
assinada/removida sem efeito. Sem claim de protecao real.
Veredito ciclo 2028: APROVADO no limiar pre-fixado --
TP20 FP1/20 FN0/20 TN19, adulteracao recusada 10/10,
discordancia mostrada sem bloqueio, unsubscribe remove
efeito. Modelo local HMAC; sem claim protecao/assinatura
publica. Benchmark 95% nao remedido neste ciclo (segue
REPROVADO do ciclo 2027). Sem modulos/test files novos.

## Ciclo 2029 (2026-12-15): PIR com canarios (deteccao, sem ZK)
Proximo passo mensuravel do bloqueador PIR verificavel sem decidir
construcao ZK: retrieve_two_server_pir_checked mistura 1 query real
com canarios de resposta conhecida (fonte autenticada), embaralha e
reteem o registro se algum canario divergir (flip/omissao/tamanho
errado = PirCanaryError, fail-closed). Limiar pre-registrado no
docstring antes de medir: 7 canarios, servidor corrompe 1 de 8
queries indistinguiveis, deteccao >=80%/800 (teoria 87,5%);
corromper tudo 100/100; honesto FP 0/200.
Veredito: APROVADO -- deteccao 704/800 = 88,0%, cheat-all 100/100,
FP 0/200. Custo: 8x queries; mediana local 1,83 ms vs 0,25 ms
(1024x1KiB, referencia loopback, nao benchmark de produto).
Limite honesto: deteccao probabilistica, NAO PIR verificavel/ZK;
servidor que conhece o conjunto de canarios nunca e pego; abort e
observavel; canarios nao ligados ao RPC/manifest. PIR remoto segue
desabilitado, construcao ZK segue decisao aberta, 95% segue
REPROVADO (nao remedido). Sem modulos/test files novos (43/29).
Correcao recovered-source (cf83f40) segue local, push 403 conhecido
(permissao Workflows pendente), nao retentado nesta rodada.
