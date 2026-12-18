# WAN/operator readiness checklist — executable gate

Data: 2026-12-17 · Estado: **dry-run local sintético; nenhuma campanha executada**
Sem claim de WAN, de 95%, de ZK ou de anonimato. Nenhum host contratado, nenhum custo.

## O que faltava (dedupe)

Já existiam: o desenho/pré-registro (`docs/WAN-NETEM-PAIRED-EXPERIMENT.md`),
os scripts de operador em dry-run (`wan_two_host_operator.sh`,
`netem-operator-dry-run.sh`) e os gates **pós-coleta**
(`wan_arm_contract.py`, `netem_veth_gate.py`). Não existia um checklist
**pré-voo executável e fail-closed** que bloqueasse o início da campanha
quando uma pré-condição do desenho não estivesse registrada. É só isso que
esta fatia adiciona; nada do existente foi alterado.

## Artefato

`experiments/native-dataplane/wan_operator_checklist.py` valida um JSON de
checklist preenchido pelo operador e emite um manifesto de evidência
(SHA-256 canônico do checklist + veredito por item). Não contata host,
não envia tráfego, não aplica qdisc.

```bash
cd experiments/native-dataplane
python3 wan_operator_checklist.py --example complete > checklist.json  # molde
# preencher com os valores reais da campanha, depois:
python3 wan_operator_checklist.py checklist.json --manifest manifest.json
echo $?   # 0 = READY, 2 = BLOCKED, 1 = ilegível
python3 wan_operator_checklist.py --selftest
python3 test_wan_operator_checklist.py
```

## O que bloqueia (fail-closed)

- Autorização: hosts/custo autorizados por Lucas registrados, teto de custo
  declarado (fase 2 WAN real exige teto > 0), operador nomeado.
- Hosts pareados distintos, mesmo commit pinado (40 hex) e mesmo hash de
  build nos dois, ≥4 vCPU e ≥1 Gbps por host, topologia do relay declarada
  (compartilhado com receiver exige ack da limitação; 1 salto não é
  anonimato contra o relay), RTT base < 2 ms na fase 1.
- Relógio: chrony/NTP nos dois hosts com |offset| < 5 ms.
- Rede: MTU igual nos dois lados (≥576), PMTU sondado e registrado,
  firewall só nas portas do experimento.
- qdisc: baseline registrada nos dois, netem nos dois egress (RTT/2) com
  `sch_netem` disponível e fq/fq_codel desligado na fase 1, comando de
  teardown registrado, sem netem na interface SSH/produção sem console
  alternativo.
- Pré-registro: perfis com hash SHA-256 e repetições do desenho (30
  primário / 15 secundário), seeds publicadas, gates de validade dentro
  dos tetos do desenho (R0 ±10%, relógio ≤5 ms, CPU ≤85%, integridade
  100%, ≤20% blocos inválidos), gate de eficácia congelado antes do dado,
  braços com flag de ablação existente ou explicitamente removidos.
- Destino dos resultados: caminho declarado, formato `wan-v1-jsonl`,
  publicação de dados brutos + hashes, script de análise commitado (hash).
- Critérios de abortar completos: gate de validade, saturação de CPU,
  falha de integridade, risco de lockout SSH.
- `non_claims_ack` obrigatório: prontidão não é evidência de campanha.

## Evidência do dry-run

`experiments/native-dataplane/results/wan-checklist-dry-run-2026-12-17.json`:
exemplo completo sintético → `READY` (exit 0); exemplo incompleto
(sem autorização, offset 42 ms, netem unilateral, sem hash de análise,
abort incompleto) → `BLOCKED` (exit 2) com os 5 itens nomeados.
Bateria de sabotagem de campo único no `--selftest`/teste: cada campo
crítico removido bloqueia sozinho.

## Gates preservados

Hosts, custo, janela e thresholds finais seguem decisões de Lucas
(desenho §9). `READY` significa apenas "pré-condições registradas e
consistentes" — não autoriza `--apply` por si só, não promove emulação
a WAN e não sustenta claim de 95%/ZK/anonimato. Próximo gargalo segue
sendo a decisão de hosts/custo + flags de ablação B/C/D do desenho §4.
