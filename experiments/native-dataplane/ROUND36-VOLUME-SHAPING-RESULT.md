# Rodada 36 — resultado: constant-rate shaping vs vazamento de volume

Pré-registro: `ROUND36-VOLUME-SHAPING-PREREG.md` (commit `b9b7a69`, antes
da implementação). Código: `volume_shaping.py` (opt-in, default desligado,
não ligado ao dataplane). Raw: `results/round36-volume-shaping-20261219.json`.
Testes: `python3 -m unittest test_volume_shaping test_pir_size_padding`
— 26/26 OK.

| Braço | Totais observados (células) | Acurácia identificação | Overhead agregado |
|---|---|---|---|
| A sem shaping (controle +) | 16/64/128/256 | 1,000 | 1,000× |
| B só tamanho fixo | 16/64/128/256 | 1,000 | 1,000× |
| C constant-rate + quantum 128 | 128/128/128/256 | 0,500 | 1,379× |

Veredito vs limiares pré-fixados: **passa nos três** (controle positivo
válido 1,000; acurácia 0,500 ≤ 0,500; overhead 1,379× ≤ 1,50×), com
células/tick constantes inclusive em gaps idle e controle negativo
(mesma classe ⇒ features idênticas). Adversarial: adulteração/flip de
flag, replay, gap de seq, final prematuro/fora do quantum, cover com
payload, contexto errado e estouro de fila — todos rejeitados.

Ressalvas honestas: acurácia exatamente no limiar, longe do acaso (0,250);
a classe 256 continua identificável sozinha; overhead da classe pequena é
8× (agregado esconde isso); entrega dos dados sem atraso no modelo (real
antes do cover), fechamento atrasa +1 tick nas classes 16/64. Modelo de
relógio virtual + enumeração exata — sem claim WAN/95%/≥Tor/ZK, e volume
acima da granularidade do quantum segue vazando por desenho.
