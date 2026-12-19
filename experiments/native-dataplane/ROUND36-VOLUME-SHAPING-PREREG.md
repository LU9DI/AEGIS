# Rodada 36 — pré-registro: constant-rate shaping contra vazamento de volume

Data: 2026-12-19. Base: `25acd6b`. Escrito e commitado ANTES da implementação/medição.

## Problema medido (contexto herdado)

Wire 1,0102: privacidade de tamanho reprova todos — o volume total vaza.
O padding existente (`pir_size_padding.py`) esconde o tamanho exato por
frame dentro do bucket, mas declara explicitamente não esconder contagem,
timing nem volume total. Um observador passivo que conta células/bytes da
sessão identifica a classe de volume mesmo com frames de tamanho fixo.

## Adversário e propriedade

Observador passivo on-path vê, por sessão: nº de células por tick, total de
células e duração em ticks. Não vê conteúdo, flag real/cover (autenticada
dentro da célula) nem endpoints além da sessão. Propriedade alvo: reduzir a
identificação da classe de volume a partir dessas features, com custo de
banda agregado limitado. Sem claim ≥Tor, 95% surface, WAN ou ZK.

## Mecanismo (opt-in, default desligado, nada muda nos caminhos atuais)

- Célula wire fixa de 1024 B, flag real/cover + seq + flag final dentro de
  HMAC-SHA256 com contexto (padrão do `pir_size_padding`, sem cripto nova).
- Scheduler de taxa constante: exatamente 64 células/tick enquanto a sessão
  vive; fila real primeiro, cover preenche idle e cauda. Excesso de fila
  acima do teto = rejeição fail-closed (nunca burst para escapar do shaping).
- Volume total quantizado: total da sessão = max(128, teto(real/128)*128)
  células. Receptor rejeita fechamento fora do quantum/mínimo, replay de
  seq, flag final prematura e qualquer adulteração.

## Classes, braços e controles (fixados antes)

Classes de volume real (células, prior uniforme): [16, 64, 128, 256]
(~16–256 KiB, topo = tamanho do benchmark de overhead herdado).

- Braço A (controle positivo): sem shaping — total = real. O classificador
  ótimo sobre o total TEM de acertar 1,000; se não, o detector é inválido.
- Braço B: só padding de tamanho fixo (célula fixa, sem cover/quantização)
  — esperado continuar vazando volume (acurácia 1,000).
- Braço C: shaping completo acima.
- Controle negativo: sessões da mesma classe sob C geram features
  idênticas (acurácia = acaso dentro da classe); adulteração/replay/
  fechamento não-canônico rejeitados em 100% dos casos testados.

## Limiares de aprovação (todos, sem ajuste posterior)

1. Acurácia de identificação do braço C ≤ 0,500 (metade do controle
   positivo; acaso = 0,250 — não se promete acaso).
2. Overhead agregado de banda de C ≤ 1,50× (Σwire/Σreal nas 4 classes).
3. Células/tick constantes (variância 0) em todos os ticks da sessão,
   inclusive com gaps de chegada.
4. Latência de entrega dos dados: células reais saem na taxa cheia antes
   do cover de cauda ⇒ atraso adicionado de entrega = 0 ticks no modelo;
   só o fechamento da sessão atrasa (reportar o valor, sem limiar de claim).

Falha em qualquer limiar = veredito negativo registrado, sem redefinir
classes/parâmetros nesta rodada. Modelo determinístico de relógio virtual +
enumeração exata; não é medição WAN nem integração ao dataplane.
