# HyStart++ slow-start exit gate (opt-in, modelo)

Status: fatia local night14, **sem wiring** em sender/`pir_rpc`, default
`off` = legado exato. Emulação/modelo pareado rotulado apenas — sem claim
WAN real, 95%, ZK ou anonimato. Hosts/custo WAN e backend ZK = gates de Lucas.

## Gargalo
Slow start exponencial dobra cwnd/RTT e só aprende que o pipe encheu via
perda: a última dobra overshoota fila rasa em até ~2× BDP e dropa burst.
Pacing/cap BDP (mergeados) limitam taxa, não o ponto de saída do slow
start; RACK/TLP/RTO/DSACK tratam perda depois; cwnd restart (night13)
trata retomada pós-idle, não a rampa inicial. HyStart++ (RFC 9406) sai
do slow start ao detectar delay de fila: RTT > min_rtt + eta, com
eta = clamp(min_rtt/8, 4ms, 16ms), persistindo por 8 amostras.

## Fatia
`experiments/native-dataplane/hystart_exit.py`: detector latched,
fail-closed (config/amostra inválida levanta), spike isolado não dispara
(streak reseta), ssthresh pinado no cwnd da saída, nunca aumenta cwnd.
Default `enabled=False` ignora amostras = legado exato.

## Evidência (modelo pareado, 200 trials, mesma semente nos braços)
- Fila rasa (cap 60/RTT, fila 25): drops 111,0 → 16,0; entregue
  710,5 → 690,5 (**negativo honesto: −2,8%**, preço de sair cedo).
- Fila profunda + jitter 35%: drops 505,5 → 14,35, mas entregue
  1350,0 → 939,4 (**negativo: −30%** — saída prematura quando a fila
  absorveria a rampa; tuning de eta/streak fica p/ medição real).
- Capacidade enorme (sem fila): braços idênticos, exit nunca dispara.

## Non-claims / gates
Modelo fluido de gargalo único, não substitui netem/WAN. Sem claim WAN
real/95%/ZK/anonimato. Ativação/wiring, hosts/custo e ZK = gates de Lucas.
