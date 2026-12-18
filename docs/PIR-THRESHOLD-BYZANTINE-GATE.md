# PIR threshold bizantino — cliente k-de-N com correção Reed-Solomon

Base: `87ac3b7` (#225). Experimento local/modelo pareado; **sem claim de
WAN, de 95% ou de ZK**, sem host/custo. Nada ligado ao `pir_rpc`; default
intocado. Arquivos em `experiments/native-dataplane/` (fora de `src/`,
inventário recovered-source 42/26 intacto).

## Gargalo central e dedupe (2026-12-18, leitura ao vivo)

O tradeoff disponibilidade × conluio do PIR seguia aberto nas duas formas
integradas: shared-mask N-de-N tem limiar de conluio N−1 mas **1 réplica
faltosa aborta tudo**; pares redundantes toleram 1 bizantina mas **conluio
intra-par recupera o índice** (vantagem 1,0 no probe #151). O servidor já
respondia shares Shamir (`PirReferenceServer.answer_gf256`/`_2d` em
`pir_two_server.py`), mas **não existia cliente**: sem recuperação, sem
correção de erro, sem wiring. Dedupe: fila local (adaptive reorder guard,
FQ-CoDel, four-server TLS distinct, PIR replica manifest, netem audit,
PIR mTLS, blind quota) não cobre isto; `docs/` (89 arquivos) e
`experiments/native-dataplane/` (63) no main não têm cliente threshold
nem decodificação RS/Berlekamp-Welch.

## Fatia

`pir_threshold_byzantine.py`: shares Shamir k-de-N da one-hot sobre
GF(256) 0x11d (mesmo campo do servidor). ≤k−1 shares uniformes e
independentes do alvo; as N respostas são avaliações de polinômio de
grau <k por byte = codeword Reed-Solomon. Cliente corrige `e` bizantinas
e `s` erasures com `2e+s ≤ N−k` (Berlekamp-Welch, menor `e` primeiro,
re-encode confere distância). Registro carrega tag HMAC da autoridade
(época+índice+registro, chave fora das réplicas, mesmo conceito do
componente experimental RPC): além do raio de correção, miscorreção RS
vira **abort**, nunca registro errado silencioso. Fail-closed: x=0
recusado (share = one-hot), x duplicado, k<2, RNG semeado fora de teste,
chave curta, <k respostas, largura inconsistente, época/chave erradas.

## Medido (modelo pareado, seed 20261218, N=7, k=3, e_max=2, n=64, 32 B)

256 trials (0–3 faltosas × posições × 4 transformações dependentes da
posição: flip, zero, stale-epoch, replay/outro-índice), mesmos
registros/alvo/faltas nos três braços:

| Braço | recuperou | errado | abortou |
|---|---|---|---|
| A shared-mask N-de-N (real) | 4 | 0 | 252 |
| B threshold sem tag | 116 | 0 | 140 |
| C threshold + tag (fatia) | **116** | **0** | 140 |

116 = todos os trials com ≤2 faltosas; 140 = todos com 3 (acima do
orçamento, abort honesto). Testes adversariais (10, verdes): 2 bizantinas
em todos os 21 pares de posições × 5 transformações (incl. erasure);
borda `2e+s=N−k` recupera e `+1` aborta; **miscorreção coordenada**
(5/7 respostas = codeword consistente de outro registro): B devolve o
registro errado, C aborta — é para isso que a tag existe, falha aleatória
quase nunca miscorrige; uniformidade exaustiva de 1 share com k=2
(65536/65536 coeficientes, distribuição idêntica p/ qualquer alvo);
fronteira honesta: k shares em conluio **recuperam** o índice.

## Custos e limites (não escondidos)

- Query = 1 byte/registro/servidor vs 1 bit das máscaras XOR: **8× upload**
  (64 B vs 8 B/servidor neste modelo; resposta 48 B = 32+16 tag nos dois).
  A variante 2D existente corta p/ O(√n) com grau 2t; ligar BW às
  respostas 2D é trabalho futuro, não feito aqui.
- Limiar de privacidade é k−1, não N−1: escolher k troca privacidade por
  orçamento de faltas. Com N=7,k=3: conluio ≤2, faltas ≤2.
- Bizantina além do orçamento ainda força abort; observabilidade do abort
  (privacy-with-abort) **não** resolvida. Sem transporte/TLS/hosts: wiring
  RPC, identidades distintas (#225) e manifesto de réplicas são pré-
  requisitos de qualquer promoção, e hosts/custo/ZK seguem gate do Lucas.

## Reproduzir

```bash
cd experiments/native-dataplane
python3 pir_threshold_byzantine.py          # tabela pareada JSON
python3 -m unittest test_pir_threshold_byzantine -v   # 10 testes
```
