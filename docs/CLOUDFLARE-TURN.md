# AEGIS — Cloudflare TURN: passo mínimo do Lucas (gate dele)

Estado: código pronto e testado offline (mock HTTP, sem rede e sem
key real) em `experiments/pq-wan/cloudflare_turn.py`, ligado ao
harness WAN3 e ao runner de campanha. **Nenhuma conta, key ou host
foi criado por agente. Custo zero absoluto: se qualquer tela pedir
cartão/pagamento, PARAR e reportar** — não cadastrar método de
pagamento "só para ativar". Segue `PASSA_LOCAL_SEM_CLAIM_WAN`:
critério da campanha inalterado (30/30 handshakes/hop, integridade
AEAD 100%, 3 endpoints não-loopback, atestado de redes distintas;
relay TURN não é endpoint independente nem prova ZK).

## Passo exato (Lucas, no dashboard — ~2 minutos)

1. `dash.cloudflare.com` → sua conta → **Realtime → TURN Server** →
   **Create** (nome ex.: `aegis-teste`). Se pedir cartão/pagamento:
   parar aqui e avisar.
2. Copiar **TURN Key ID** e **API Token/secret** direto para o
   gerenciador de senhas/cofre. O secret só aparece na criação.
   **Nunca colar em chat, repo, log ou print.** Se vazar: apagar a
   key no dashboard e criar outra (tratar como exposta).
3. Em cada nó da campanha, na janela do teste (env morre ao fechar),
   carregar do cofre — substituindo localmente, sem colar valores em
   chat:

```powershell
# Windows / PowerShell (valores vêm do cofre, digitados localmente)
$env:AEGIS_CLOUDFLARE_TURN_KEY_ID    = "<do cofre>"
$env:AEGIS_CLOUDFLARE_TURN_API_TOKEN = "<do cofre>"
# opcional: $env:AEGIS_CLOUDFLARE_TURN_TTL = "3600"   # 60..86400 s
```

```sh
# Linux/macOS
export AEGIS_CLOUDFLARE_TURN_KEY_ID='<do cofre>'
export AEGIS_CLOUDFLARE_TURN_API_TOKEN='<do cofre>'
```

4. Conferir sem tocar a rede de medição (`ready: true`, exit 0;
   sem env, exit 2 listando o que falta):

```sh
python3 experiments/pq-wan/wan3_harness.py --check-config \
  --transport turn \
  --endpoint <host1:porta> --endpoint <host2:porta> \
  --endpoint <host3:porta> --distinct-networks-attested
```

5. Rodar a campanha como em `experiments/pq-wan/CRITERIO-CAMPANHA.md`
   (`--transport turn`). As credenciais efêmeras são geradas pelo
   código a partir da key (1 chamada por hop no runner, 1 no
   `--serve`); ninguém precisa gerar username/credential na mão.
6. Terminou e não vai reusar: apagar a key (Realtime → TURN Server →
   key → Delete). Credenciais efêmeras expiram sozinhas no TTL.

## Como o código trata a key (fail-closed)

- Leitura **só de env** (`AEGIS_CLOUDFLARE_TURN_KEY_ID`,
  `AEGIS_CLOUDFLARE_TURN_API_TOKEN`, TTL opcional
  `AEGIS_CLOUDFLARE_TURN_TTL`). Nada em arquivo, repo, chat ou log;
  `repr`/erros/relatórios redigem username e credential.
- Geração: `POST https://rtc.live.cloudflare.com/v1/turn/keys/<id>/credentials/generate-ice-servers`
  com `{"ttl": N}` e Bearer. Host fixo, redirect recusado, resposta
  limitada a 64 KB, erro HTTP reporta só o status (corpo retido:
  pode conter credencial).
- Validação: só aceita URL `turn:*.cloudflare.com` UDP (prefere
  `turn.cloudflare.com:3478`); STUN-only, relay de outro domínio,
  TCP-only, username expirado ou com validade muito além do TTL =
  recusado antes de qualquer pacote TURN.
- Config parcial ou ambígua (key Cloudflare **e** `AEGIS_TURN_*`
  estático ao mesmo tempo) = BLOCKED, sem fallback silencioso.
- Alternativa mantida: credenciais efêmeras pré-geradas via
  `AEGIS_TURN_SERVER`/`AEGIS_TURN_USERNAME`/`AEGIS_TURN_PASSWORD`
  (username expirado também é recusado).
- Testes: `experiments/pq-wan/test_cloudflare_turn.py` (offline,
  opener mock; nenhum teste chama a Cloudflare de verdade).

## O que continua dependendo do Lucas

1. Criar a key gratuita (passo acima) **ou** fornecer 3 endereços
   Tailscale/WireGuard em redes distintas.
2. Ratificar (ou não) relay TURN como 3ª rota do gate — sem isso o
   teto segue `PASSA_SEM_CLAIM_WAN` mesmo com a campanha medida.
3. Os 3 nós reais para a campanha 30/30 por hop.
