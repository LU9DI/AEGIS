# AEGIS — otimização de tempo de testes (protocolo do funil)

Sem claim novo: nada aqui aprova WAN, razão de velocidade, privacidade ou
ZK. Triagem nunca aprova gate; gate futuro segue exigindo múltiplas
sementes independentes (cauda), netem nos perfis e, para qualquer claim
de velocidade em WAN, medição WAN ampla (≥10 ASNs; hoje 2).

Estado da integração: os mecanismos vivem em
`experiments/test-speed/funnel.py`, com testes em
`experiments/test-speed/test_funnel.py` — incluídos no `testpaths` do
`pyproject.toml`, portanto rodam no CI junto da suíte — e o bench
sintético em `experiments/test-speed/bench_synthetic.py`. O funil ainda
**não** está ligado aos runners de gate existentes nem promovido a
`src/anonlab/`; ligar/promover é o passo seguinte (§ Integração), e até
lá nenhum gate existente muda de comportamento. A promoção a `src/`
exige atualizar o inventário de contagem do workflow de CI
(`recovery-validation.yml`), o que hoje está bloqueado por falta de
permissão Workflows da integração do GitHub.

## Regra dura: semente de triagem nunca entra no gate final

Iterar uma configuração contra sementes de triagem e reusar qualquer uma
delas no gate final é viés de seleção (winner's curse): o gate passa a
medir o quanto a configuração foi ajustada àquelas sementes, não o
desempenho dela. Por isso a partição é validada **fail-closed** antes de
rodar qualquer estágio, em `validate_seed_partition` /
`SeedPartition` / `validate_preregistered_manifest`:

- qualquer interseção triagem ∩ gate ⇒ rejeita (`SeedPartitionError`);
- duplicadas dentro de triagem ou dentro de gate ⇒ rejeita;
- conjunto vazio, semente não-inteira, `bool`, negativa ou string ⇒
  rejeita;
- manifesto pré-registrado (`manifest_id`, `triage_seeds`,
  `gate_seeds`): as sementes listadas precisam ser exatamente as
  derivadas de `manifest_id` por `seed_bank` — trocar semente de gate
  depois de ver a triagem exige trocar o `manifest_id`, que faz parte do
  pré-registro;
- validação é `raise` explícito, nunca `assert` (assert some com
  `python -O`);
- partição inválida nunca é "consertada" descartando sementes em
  silêncio: isso esconderia o reuso.

Gate consumido para uma decisão ⇒ rotacionar o manifesto (holdout novo)
para a próxima família de candidatos, em vez de re-espiar o mesmo
holdout. Registrar todos os candidatos que chegaram ao gate, não só o
vencedor; vencedor escolhido entre muitos reconfirma em holdout
rotacionado.

## 1. Funil em estágios (limiares pré-fixados no manifesto, antes de rodar)

| Estágio | O quê | Aprova gate? | Paralelo? |
|---|---|---|---|
| S0 | smoke/unit/static | não | sim |
| S1 triagem | 2 sementes × perfis sensíveis à cauda (incl. 256 KiB, jitter), métrica de cauda (p95/máx) — **nunca só mediana** (jit64 passava na mediana e reprovava 0/8 na cauda) | **não, só rejeita/promove** | sim (sim determinística) |
| S2 gate sim | sementes holdout frescas (ex. 8), disjuntas da triagem, fail-fast de futilidade (§3) | sim (sim) | sim (sementes independentes) |
| S3 netem | 5 perfis, só sobreviventes | sim (netem) | **não** no mesmo host |
| S4 WAN | ≥10 ASNs, só candidato final | sim (WAN) | **não** |

- Limiar de triagem: mesmo bound de cauda do gate (ou margem
  pré-fixada). Triagem estrita demais só custa falso-negativo (perde
  candidato bom); frouxa demais custa tempo de S2 — que o fail-fast
  barateia. Não custa honestidade, porque quem aprova é S2+ em sementes
  frescas.
- Ordem das sementes/perfis pré-registrada, mais discriminativa
  primeiro (maximiza fail-fast). Estatística de run abortado é
  **censurada**: não citar p95 parcial como se fosse completo.

## 2. Cache endereçado por conteúdo (só artefato determinístico)

Chave = SHA-256 de JSON canônico {tipo, config, commit do código, versão
do simulador, hash do manifesto, semente, hash do lock de dependências}
(`cache_key`). Qualquer mudança ⇒ miss (teste cobre cada campo; ordem de
chaves da config não importa). Publicação atômica + verificação de hash
do artefato na leitura; entrada corrompida = miss, nunca evidência. Sem
TTL.

- **Cacheável**: simulação determinística, manifesto, topologia,
  geração de perfis. Hit é replay do mesmo run — **não conta como
  replicação/semente nova**.
- **Nunca cacheável como evidência**: latência, overhead loopback,
  medição netem/WAN (`NOT_CACHEABLE`, teste cobre). Cacheia-se só o
  setup deles.
- Pré-condição: provar determinismo do simulador (double-run idêntico,
  threads fixadas/modo determinístico na chave se houver float
  paralelo) antes de confiar no cache.

## 3. Parada cedo sem inflar falso positivo

- **Futilidade determinística (grátis, recomendado)**: se falhas de
  cauda já excedem o permitido (`max_failures`), o veredito final é
  impossível de mudar ⇒ aborta. `evaluate_fail_fast` provado idêntico à
  avaliação completa em todas as sequências (teste exaustivo n=8/5).
  **Pass só após todas as sementes** — sem parada cedo para sucesso,
  logo sem peeking.
- **Peeking ingênuo é proibido**: olhar p<0,05 a cada semente e parar
  no sucesso infla FP (medido sintético abaixo: 0,091 vs nominal 0,05).
- Se um dia parada cedo para sucesso valer a complexidade: e-value
  sempre-válido (`BernoulliEValue`, pré-registrar p0/p1/α) ou
  alpha-spending com looks pré-fixados — nunca limiar fixo repetido.

## 4. Paralelização segura

- **Sim**: sementes/perfis determinísticos em paralelo (workers ≤
  núcleos−1, pinning), wall-clock cai ~linearmente até saturar
  CPU/memória.
- **Não paralelizar** medição de latência/overhead loopback (≤1,5 ms é
  sensível a contenção), netem e WAN no mesmo host/NIC: contenção infla
  justamente a cauda, que é a métrica do gate. Netem paralelo só com
  netns+cgroup+pinning **e** validação A/B prévia de que p95 ≡ serial.
- Guarda de carga pré-registrada (load/CPU acima do teto ⇒ run
  inválido, regra fixada antes, todos os inválidos logados — nunca
  descartar a posteriori por resultado ruim). Registrar
  governor/frequência, kernel, versão tc no manifesto da medição.

## Economia (rotulada: sintético/modelo, não medição AEGIS)

Rodado local (`experiments/test-speed/bench_synthetic.py`, stdlib, sem
rede/download):

- Fail-fast S2 (n=8, max_fail=0): E[sementes]=1,25/8 se
  p_pass/semente=0,2 (**−84%**), 1,99/8 se 0,5 (−75%), 6,74/8 se 0,95
  (−16%). Regime atual (cauda reprova) é onde mais economiza; candidato
  bom paga quase tudo — correto, é o preço da evidência.
- Peeking: FP 0,091 (ingênuo) vs 0,024 (e-value) a α=0,05, 20 looks, H0.
- Cache: workload sintético miss 12,6 ms vs hit 0,034 ms (366×) — só
  mostra overhead desprezível do mecanismo; ganho real = custo da sim
  evitada.
- Modelo de funil (unidades relativas, calibrar com logs reais):
  pipeline completo/candidato=430; funil fail-heavy=6,9 (−98% **por
  candidato explorado**, dominado por não rodar WAN/netem em
  reprovado); maioria-boa =249 (−42%). Candidato final continua pagando
  o pipeline inteiro.

## Riscos estatísticos / honestidade

1. Reuso de semente triagem→gate ou holdout re-espiado entre
   candidatos ⇒ gate otimista. Mitigação: partição disjunta validada
   fail-closed (regra dura acima) + rotação de manifesto.
2. Parada cedo para sucesso com limiar repetido ⇒ FP inflado.
   Mitigação: só futilidade; sucesso exige gate completo (ou e-value
   pré-registrado).
3. Cache de medição ou hit contado como replicação ⇒ evidência falsa.
   Mitigação: `NOT_CACHEABLE` + hit não incrementa sementes.
4. Paralelizar latência ⇒ cauda inflada (falso negativo) ou, com
   descarte seletivo de runs "ruins", falso positivo. Mitigação:
   serial + regra de invalidez pré-fixada e logada.
5. Triagem só-mediana ⇒ promove exatamente o perfil jit64. Cauda
   obrigatória já em S1.
6. Estatística censurada de run abortado citada como completa.
   Rotular.

## Integração (próximos passos, fora deste PR)

1. Extrair custos/sobrevivência reais dos logs e calibrar
   `default_plan`.
2. Manifesto versionado: config canônica, commit, sementes
   (validadas por `validate_preregistered_manifest`), limiares, ordem.
3. Double-run de determinismo do simulador → ligar cache S1/S2.
4. Fail-fast em S2; funil S1→S3→S4; paralelizar só sim.
5. Log por estágio (tempo, sobrevivência, inválidos) p/ recalibrar
   economia com número medido — até lá, economia acima é estimativa
   rotulada.
