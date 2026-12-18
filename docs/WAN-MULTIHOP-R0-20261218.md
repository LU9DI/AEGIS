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
