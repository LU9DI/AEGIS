# Handshake reassembly guard (opt-in, experiment)

`experiments/native-dataplane/handshake_reassembly_guard.py` — decisão/contabilidade
clean-room, sem wiring em sender/RACK/TLP/framing/`pir_rpc`/handshake, sem formato
de fio, sem I/O/criptografia. Uma instância por handshake; o caller reporta cada
fragmento recebido como `(offset, length)` e só bufferiza o que o guard aceitar.

## Por quê

Bytes de handshake chegam **antes** da autenticação do peer e, ao contrário de
dados de stream, não são limitados por crédito de flow-control. Um remontador
ingênuo bufferiza fragmentos fora de ordem até o gap fechar, então um peer não
autenticado controla a memória retida com um fragmento em offset enorme (span
esparso que nunca fecha) ou muitos fragmentos minúsculos em stride (explosão de
intervalos/bookkeeping) — multiplicado por handshakes half-open concorrentes, é
exaustão de memória pré-autenticação.

## Regra

- Default `off` = legado exato: aceita tudo, sem estado/contadores/autenticação.
- Ligar exige `authenticated_control=True` na construção (plano de controle do
  operador; os fragmentos em si são entrada não confiável do peer — é o ponto),
  fail-closed, nunca fallback legado silencioso.
- Tetos por handshake (defaults): buffer fora de ordem 64 KiB, gap à frente do
  watermark contíguo 64 KiB, span total 256 KiB, 128 intervalos disjuntos.
- Estourar o span total = latch terminal `exceeded` (offset além de qualquer
  handshake legítimo é violação de protocolo; caller fecha a conexão, em espírito
  CRYPTO_BUFFER_EXCEEDED). Estourar buffer/gap/intervalos = drop só daquele
  fragmento, contado, estado intacto: memória segue limitada sob ataque e um
  voo legítimo grande mal reordenado se recupera via retransmissão após o gap
  fechar.
- Bytes contíguos são assumidos consumidos na hora pelo caller (watermark avança
  e eles param de contar como buffer). Overlap/duplicados são aparados e nunca
  contados em dobro; conflito de conteúdo dentro de overlap não é detectável só
  com offset/length.
- Entrada malformada (bool/não-int/negativo/length 0): `ValueError` contado,
  estado intacto, nada clampado, sem latch. Não thread-safe (caller serializa).

## Evidência

Modelo pareado semeado (seed 20261218, emulação rotulada **não-WAN**, parâmetros
inventados) em `paired_model.py`/`paired-results.json` da fatia local: ataque de
50 fragmentos esparsos × 1.000 conexões retém 60.000 B/conexão no legado
(60 MB no total; span 3,28 MB/conexão) contra pico de 3.600 B/conexão no guard;
voo legítimo de 8 KiB embaralhado com duplicados completa 20.000/20.000 nos dois
braços com 0 rejects; voo de 200 KiB com reordenação limitada (janela 8) ou em
ordem completa sem rejects; o mesmo voo **totalmente** embaralhado só completa
com retransmissão (média de 32 rodadas extras) — custo honesto de tetos pequenos
demais para o voo, ver manifesto da fatia. Sem claim WAN/95%/ZK/anonimato;
hosts/custo/WAN real e backend ZK seguem gates de Lucas. Qualquer wiring
(handshake real, tetos de produção, reação ao latch) exige decisão separada.
