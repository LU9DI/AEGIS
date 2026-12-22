# C4′/C4-I — critério pré-declarado do follow-up (2026-12-22)

Declarado ANTES da rodada que mede bucket por peer e AUC sob
deferimento/rejeição. Sem claim WAN/ZK, custo zero, simulação CPU local,
envelope constante 1024 B / 4,096 ms (2 Mbps, O1), prioridade interativa
com teto de 75% quando há bulk, dummy preenche slot ocioso.

## R1 — reprodução dos números do PR #257 (32 seeds, seeds 10000–10031)
- C4′ burst cap128: p95 interativo médio = 10,63 ms (±0,05), bulk 768/768,
  fila interna máx ≤ 128, diferido máx 640, diferido final 0.
- C4′ sustentado cap128: p95 = 8,48 ms (±0,05), bulk servido = ofertado.
- C4-I flood token agregado 150/s burst16 rejeitando: p95 admitido
  = 25,10 ms (±0,05), admitidos ≈ 38,8% (±0,5 pp), bulk 768/768.
- C4-I normal 66,7/s token150: rejeitados = 0, p95 = 10,63 ms (±0,05).

## R2 — bucket isolado por peer (substitui o agregado na proposta)
Desenho: coorte de P peers registrados; cada peer tem token bucket
próprio de 150/P células/s, burst 8, sem empréstimo de cota ociosa
(custo de utilização declarado). Cenário: P=5, 1 peer flood Poisson
400/s × 3 s + 4 peers vítima Poisson 25/s × 3 s + bulk burst 768.
32 seeds. Passa se TODOS:
1. vítima: fração admitida média ≥ 0,95 (por peer, média das 4);
2. vítima: p95 admitido médio ≤ 150 ms;
3. flood: admitidos médios ≤ 30/s×3 s + burst 8 + 1 = 99 células
   (teto do próprio bucket, não seca cota alheia);
4. bulk completa 768/768; filas internas ≤ caps (bulk 128, interativa 16);
5. controle agregado 150/s no mesmo cenário reportado (esperado: vítima
   admitida bem abaixo de 0,95 — é o defeito que o isolamento corrige).
Limite declarado: identidade Sybil multiplica cota (P é coorte
registrada, custo de identidade fora do modelo); sem empréstimo, cota
de peer ocioso é desperdiçada.

## R3 — AUC do observador de fio sob deferimento/rejeição
Mesmo observador do C6 original: 64 traces/classe, janela 10 s, features
count, bytes/100ms (média/desvio/máx), gap (média/desvio), AUC
Mann-Whitney por feature, jitter N(0; 0,2 ms) independente da classe.
Classe 0: só bulk sustentado 1,5 Mbps (chunks 16), cap128 diferindo.
Classe 1, três variantes:
  a) defer: bulk idem + interativo 25/s (C4′ ativo, sem admissão interativa);
  b) reject-normal: bulk idem + interativo 66,7/s, token 150/s rejeitando;
  c) reject-flood: bulk idem + interativo 400/s nos 3 s iniciais e 25/s
     depois, token 150/s rejeitando (≈61% rejeitado no flood).
Critério (o mesmo do C6): com padding+pacing, max |AUC−0,5| ≤ 0,05 em
cada variante. Ablação sem padding reportada sem critério (esperado
vazar: é o dummy que fecha). Leitura honesta obrigatória: com envelope
constante o fio padded é idêntico por construção — AUC ≈ 0,5 mede a
construção, não prova indistinguibilidade de implementação real
(jitter correlacionado à carga, dummy distinguível e leak de conclusão
na aplicação seguem não testados).

## Falha
Qualquer item fora do critério é reportado como FAIL com o número, sem
reajustar limiar retroativamente.
