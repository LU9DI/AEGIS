# Arm B pairable interface (wan-v1) + two-host WAN operator

2026-12-16. Follows #193/#194 (merged) and #195 (ablation model, CI
3/3 green at check time, awaiting GPT routine review). Meta unchanged:
>=95% perceived performance on real WAN, PIR/Pirex control/discovery
only, bulk cache RFC9111-style hit/miss separate, direct/1-hop Rust
tunnel, 1 hop mandatory for IP anonymity vs destination (not anonymity
vs the relay). Gates: A throughput >=95% paired direct hit/miss
separate; B p50/p95 <=1.05x; C privacy/integrity 100%. No WAN, 95% or
ZK claim is made here; no host provisioned, no cost, no external
traffic was sent.

## What was blocked

Arm B (Rust) had no pairable interface: TCP loopback table, no
cell/rep/JSON row, no impairment contract, so ablation B was NOT_RUN
and D's Rust delta unmeasurable. The 54-cell grid's identifiable
failure after the interleaved rerun is one cell: 500 Mb/s / 150 ms /
20% loss, B median 93.7% (90.0-103.9, Gate A FAIL), C median 96.4%
(85.2-97.6, PASS, wide spread) -- drain variance at BDP 9.4 MB, needs
longer transfers/more reps on an uncontended host, still not claimed.
(Printed grid alone: 2/54 Gate-A failures, both C; the "3/54" figure
does not follow from the printed table -- see correction in
WAN-NETEM-HARNESS-95.md.)

## This slice

- `wan_arm_contract.py`: wan-v1 row contract for every arm
  (direct/A/B/C/D-miss/D-hit), paired by (cell_id, rep) vs direct;
  Gate A median >=95% with hit SEPARATE (never averaged, never lifts
  miss), Gate B <=1.05 only if lat_measured on all paired rows else
  NOT_RUN, Gate C verify_fail=0 + hit wire_bulk_bytes=0. CLI prints
  the gate table and names failing cells.
- Rust `main.rs`: wan-v1 mode (legacy no-arg table unchanged).
  `--selftest` (AEAD roundtrip + tamper rejected), run mode emitting
  one wan-v1 JSON row (goodput, wire bytes, verify_fail from sink ack
  total, discovery-ms in wall, cache hit = local seal/open with
  wire_bulk_bytes=0), `--role=sink|relay` for split sender/receiver/
  relay hosts. Userspace GE/jitter request exits 3 NOT_RUN: B pairs
  only under external impairment (`--impair=off`: real netem/WAN does
  delay/loss/jitter). TCP stream => lat_measured=false, Gate B stays
  NOT_RUN for B until a datagram mode measures rx latency -- not
  faked. Tampered relay frames are dropped, never forwarded.
- `wan_ablation.py`: probes B via the contract when --rust-binary is
  given and verifies the NOT_RUN refusal; B remains NOT_RUN inside
  userspace GE cells by design.
- `wan_two_host_operator.sh`: paired direct/B/C/D-miss/D-hit campaign,
  interleaved reps, optional per-host tc netem gemodel + asymmetric
  jitter, JSONL + contract gates. Dry-run default (prints commands,
  contacts nothing); --apply refuses without
  AEGIS_WAN_CONFIRM=two-host-authorized + SENDER/RECEIVER hosts --
  i.e. Lucas authorizing hosts/cost. Separate RELAY_HOST is the clean
  1-hop topology; relay-on-receiver is recorded as a limitation.

## Verification (local, this VM)

- `test_wan_arm_contract.py` PASS (6 tests): 500/150/20 B=93.7% FAIL
  identified, C=96.4% PASS; hit never lifts miss; Gate B NOT_RUN when
  latency unmeasured; Gate C/contract violations; unpaired NOT_RUN;
  probe/run/refusal against a fake wan-v1 binary.
- Operator dry-run validated (500/150, 2 reps: 10 arm commands,
  no contact); --apply without confirmation refuses.
- Rust NOT compiled here: no cargo/rustc in this VM (verified), and
  repo CI has no cargo job; adding one needs .github/workflows write,
  which the GitHub App lacks (403, see #194/#195). First operator/CI
  cargo build is the compile gate -- do not claim B numbers before it.

## Next

GPT routine review; merge only CI green. Then, with Lucas authorizing
2 hosts (+relay) and any cost: build, selftest probe, dry-run, apply
500/150/20-equivalent cell first (the failing cell), reps>=5, longer
transfers; Gate B needs the datagram latency mode. Recovery workflow
403 fix remains the patch in #194/#195 for Lucas/GPT web apply or App
workflows permission.
