# AEGIS — auditoria da campanha netem arquivada

Data: 2026-12-17 · Emulação netem num runner ≠ WAN; sem claim 95%/ZK;
hosts/custo WAN real e backend ZK seguem gates de Lucas.

A campanha verde de 5 perfis (run 50171190698, PR #219) está arquivada
em `experiments/native-dataplane/results/netem-veth-2026-12-17.json`
com `validity_pass=true` derivado da conclusão `success` dos jobs (o
gate sai não-zero se a validade falhar) e eficácia/ratios/`retx`/
`drops`/sha do artefato em `null`, porque os JSONs de artefato não
foram lidos nesse arquivamento — job verde **não** prova
`efficacy_pass` (eficácia é reportada e não bloqueia). A campanha
inicial preserva `lossy-mobile` inválido (`all_runs_complete=false`),
sem resgate pós-hoc.

`experiments/native-dataplane/netem_campaign_audit.py` audita esse
arquivo de forma fail-closed: 5 perfis pré-registrados na campanha
verde, conclusão/validade consistentes, campos de eficácia da
campanha verde obrigatoriamente `null` até serem lidos dos artefatos
reais, resultado inválido inicial preservado, ratios lidos
consistentes com os limiares pré-registrados (goodput ≥ 0,90 e
p99 ≤ 1,10), nome do artefato casando com o run, sha256 bem-formado,
`job_id`s únicos e non-claims intactos. Regressão sintética de
adulteração em `test_netem_campaign_audit.py` (sem root/netem):

```
cd experiments/native-dataplane
python3 netem_campaign_audit.py results/netem-veth-2026-12-17.json
python3 test_netem_campaign_audit.py
```

Preencher os `null` da campanha verde só a partir dos JSONs de
artefato reais (retenção de 14 dias); depois disso o auditor deve ser
atualizado no mesmo PR que preencher, nunca antes.
