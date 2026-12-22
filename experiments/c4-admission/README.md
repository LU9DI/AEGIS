# C4′/C4-I admission simulation

Research only; nothing here is imported by the package. Proposal and
numbers: `docs/C4-BULK-ADMISSION-GATE.md`. Pre-declared criteria:
`CRITERIO.md` (sha256
`4fd1080ce48613ee12385544977628a9b600e1ab669a02ad19bc093e47acfff5`).

```sh
python3 experiments/c4-admission/sim_c4.py   # stdlib only, writes results.json
python3 -m pytest experiments/c4-admission/test_c4_admission.py -q
```

`sim_c4.py` reproduces the C4′ bulk cap-128 and C4-I token-150 numbers,
measures per-peer isolated token buckets against the aggregate control,
and re-measures wire-observer AUC under bulk deferral and interactive
rejection (padded vs no-padding ablation). No WAN/ZK claim.
