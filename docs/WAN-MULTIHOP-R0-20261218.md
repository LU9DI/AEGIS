# AEGIS WAN multi-hop R$0 sem PC do Lucas (2026-12-18)

## Veredito de viabilidade
- **3 ASNs distintos no caminho: sim, R$0.** Actions (Microsoft/Azure, AS8075
  declarado) -> hub Render Free (ASN do provedor do Render, declarar no run)
  -> middle/exit Actions ou Kaggle (Google, AS15169 declarado).
- **3 operadores independentes entry/middle/exit sustentáveis: não.**
  Actions entry+exit = mesmo operador (correlação entry/exit possível pelo
  provedor). Kaggle como exit dá operador Google distinto, mas sessão é
  manual, efêmera (<=12h), sem inbound, consome quota GPU/CPU semanal e usar
  notebook como nó de rede é uso fora da finalidade declarada da plataforma:
  só experimento pontual com Lucas presente, nunca cron. Sem conta nova/
  cartão, não há terceiro operador always-on gratuito legítimo identificado.
- Veredito máximo: `pass-with-restrictions`. Sem claim anonimato/ZK/95%.

## Arquitetura executável (experiments/wan-r0/)
- `hub.mjs`: mailbox HTTPS no Render Free existente (workspace atual, serviço
  novo `aegis-wan-hub` ou reusar padrão Zion), sem disco, cap duro 400 MB,
  token `AEGIS_WAN_TOKEN` >=32 fora do chat/Git. Só aceita célula exata
  4096 B (padding de tamanho imposto no hub, fail-closed).
- `node.mjs` papéis client/middle/exit, todos discam OUT (Actions/Kaggle sem
  inbound). Payload AEAD AES-256-GCM ponta a ponta client<->exit; middle
  repassa célula opaca. Padding: célula fixa 4096 B com enchimento aleatório
  + ritmo constante `--interval-ms` (padding em tamanho e tempo).
- Baseline surface: echo direto client->hub com mesma célula 4096 B.
  Manifesto JSON: RTT p50/p95 AEGIS vs surface, ratio, erros, operadores,
  ASNs declarados e distintos, custo R$0, non-claims.
- Limitação honesta: mailbox por polling adiciona latência de quantização
  (loopback p50 ~207 ms medido 2026-12-18, 10 probes, erros 0). Isto valida
  caminho/ASN/padding/privacidade de conteúdo, NÃO o perfil Fast nem 95%.
  Fast exige dataplane persistente (WSS/QUIC) já medido em loopback/simulação.

## Privacidade (o que padding faz e não faz)
- Hub/middle veem: IPs de origem, timing, volume, papéis. Não veem conteúdo
  (AEAD) nem tamanho real (célula fixa) nem destino final além do próximo papel.
- Padding não esconde existência da comunicação nem correlação temporal de
  observador global; entry+exit no mesmo provedor (Actions) é restrição
  permanente declarada. Shielded/Streaming seguem os perfis já registrados.

## Ativação (pai/Lucas/GPT)
1. Render: Blueprint `docs/aegis-wan-render.yaml` no workspace existente,
   plano Free, Lucas define `AEGIS_WAN_TOKEN`. Confirmar folga 750h/5GB
   compartilhadas com Filtra/Zion antes; cap 400 MB protege cobrança.
2. GitHub secret `AEGIS_WAN_TOKEN` (mesmo valor) criado por Lucas.
3. GPT copia `docs/aegis-wan-window.yml` -> `.github/workflows/` (Muse sem
   Workflows, 403). Workflow: 3 jobs Actions client/middle/exit, 30 probes,
   artefato manifesto. ASN do Render declarado via input após conferir no run.
4. Kaggle exit (opcional, pontual): rodar `node.mjs --role=exit` em notebook
   com Internet On; registrar sessão manual e ASN Google no manifesto.

## Gates pré-registrados
- Erros <=1%, AEAD verify fail = 0, célula !=4096 rejeitada, custo R$0.
- ASNs declarados distintos >=3 para claim "3 ASN"; operadores entry!=exit
  exigido para qualquer claim acima de pass-with-restrictions (hoje: não).
- Ratio surface/AEGIS reportado sem gate 0,95 neste transporte mailbox.

## Coleta run 50397219833 (2026-12-19, rodada 34)
- Único run do workflow até a coleta: `workflow_dispatch` 2026-12-18T22:00:08Z
  (19:00 BRT), head `4889c03` (pré-PR #251), conclusão `success`, 8m15s,
  3 jobs (client 1m18s; middle/exit ~8min), artefato `aegis-wan-manifest`
  568 B, sha256 `4656e1a71536663b542c23e82bc9b88a843a61ee41f6205b3018c4c9d85885e0`.
- Inferível do código+exit 0 (pipefail): 30/30 probes AEGIS, erros 0, perda 0.
  p50/p95 estavam só dentro do artefato; download de artefato/log exige auth
  (401/403 sem token), então os números não são coletáveis publicamente.
- Manifesto da época não tinha p99/goodput/perdas (entraram no PR #251,
  `6c2b78f`, ainda sem run WAN que os exercite). ASNs/operadores são inputs
  declarados (`8075,<render>,8075` / `actions,render,actions`), não medidos;
  distintos declarados = 2 se Render != 8075. Entry/exit/middle todos Actions.
- Correção: cliente publica o manifesto no `GITHUB_STEP_SUMMARY` (visível na
  página pública do run), manifesto ganha `samples`, método de percentil
  (n=30: p99=máximo), `goodputNote` pacing-limited e non-claim da chave
  compartilhada com o middle. Sem claim anonimato/ZK/95%.

## Rodada 35 (2026-12-19): auditoria do manifesto + controles negativos locais
- Sem artefato local da run 50397219833 no repo; números WAN seguem não coletados
  (não inventar). Auditoria de `b651cdd` + controles negativos pré-correção
  (loopback): `--probes=0` saía 0 com manifesto nulo; 1 célula indecifrável na
  fila do cliente derrubava 3/3 probes (cascata de seq-mismatch); 1 célula
  indecifrável matava o processo exit; p50 loopback 207,9ms (n=5) por
  quantização de polling (poll curto de 25ms clampado a 100ms no hub, 2 saltos).
- Correções: validação de probes/intervalo/timeout (exit 2); cliente descarta
  célula indecifrável (`discardedInvalid`) e resposta atrasada (`discardedStale`)
  e segue esperando até `--probe-timeout-ms` (default 30s, poll limitado ao
  prazo restante); exit descarta célula ruim e continua; middle com loops
  long-poll independentes por direção (5s) e hub com check de 5ms; filas
  escopadas por run (`GITHUB_RUN_ID` ou `--run-id`) contra célula velha de run
  anterior no hub persistente; percentil nearest-rank `ceil(p*n)` (n=30:
  p50=15º, p95=29º, p99=máx); falha ao publicar no `GITHUB_STEP_SUMMARY` agora
  avisa em stderr em vez de silenciar.
- Teste `experiments/wan-r0/test-manifest.mjs` virou 4 fases: feliz (15 probes,
  p50/p95/p99 ordenados, goodput>0, perdas 0, summary publicado), perda total
  sem middle/exit do run-id (exit 1, perdas 2/2=1, percentis/ratio nulos,
  goodput AEGIS 0, surface 2/2), lixo nas filas exit+cliente (descartado,
  3/3 ok, exit vivo) e `--probes=0` rejeitado. Loopback pós-correção (host
  compartilhado, jitter domina a cauda; sem gate absoluto): n=30 p50 19,6ms,
  p95 99,0ms, p99 200,6ms, surface p50 1,9ms, perdas 0, goodput pacing-limited
  0,655 Mbit/s. Não é medida WAN nem claim 95%/anonimato/ZK.
