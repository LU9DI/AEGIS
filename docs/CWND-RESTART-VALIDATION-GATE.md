# CWND restart validation gate (opt-in, modelo)

Status: fatia local night13, **sem wiring** em sender/`pir_rpc`, default
`off` = legado exato. Emulação/modelo pareado rotulado apenas — sem claim
WAN real, 95%, ZK ou anonimato. Hosts/custo WAN e backend ZK = gates de Lucas.

## Gargalo
Bulk 1 salto cifrado que fica ocioso (pausa app-limited, gap de descoberta
PIR) mantém cwnd ganho no caminho antigo. Se a capacidade caiu durante o gap
(mudança de rota, fluxo concorrente), retomar em cwnd cheio injeta burst
obsoleto num pipe menor: pico de fila + perda. Pacing/cap BDP dimensionados
p/ o caminho antigo não evitam; RACK/TLP/RTO/DSACK (mergeados/fila) tratam
perda depois que ela acontece, não a validação pré-retomada.

## Mecanismo (`experiments/native-dataplane/cwnd_restart.py`)
- `RestartConfig(enabled=False)` default: `restart_cwnd` devolve cwnd intacto
  p/ qualquer idle (legado exato, testado).
- Opt-in: idle ≤ 1 RTO sem decay; acima, metade por RTO extra de idle
  (espírito RFC 5681 §4.1 / restart window), piso = IW (10 pkt), nunca
  aumenta cwnd (cwnd < IW fica como está), ssthresh não tocado pelo modelo.
- Fail-closed: cwnd/idle/RTO não-finitos ou fora de faixa e config inválida
  levantam `ValueError`; `burst_allowance` ≥ 1 sempre.

## Evidência (modelo pareado semeado, `paired-results.json`)
Mesma semente/parâmetros nos dois braços; gargalo por rodadas, fila capada.
- Capacidade caiu no idle: restart corta drops e pico de fila vs legado.
- Capacidade igual (negativo honesto): restart custa rodadas extras p/
  reabrir a janela sem benefício — é o preço do probe; por isso opt-in e
  threshold de idle, não default.
- Idle curto (≤ threshold): braços idênticos (sem custo no caso comum).

## Critérios de promoção (não cumpridos aqui)
1. Wiring opt-in no sender real atrás de flag, default off, com teste de
   legado exato na suíte do repo.
2. Medição netem em Actions (perfis assimétricos já existentes) com pausa
   app-limited + queda de capacidade, comparando drops/p99/completion.
3. Só então discutir default; WAN real/95% seguem sem claim até hosts
   aprovados por Lucas.
