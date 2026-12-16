# Middlebox / PMTU / asymmetry gate — redesigned path, cell 500/150/20

Date: 2026-12-16. Status: local reproducible **model probe + pre-registered
gates**. NOT WAN, NOT netem, NOT a measurement. No hosts, no cost, no
external traffic. No 95% claim, no ZK claim.

## Dedupe (live, before implementing)

- `main` = `d37d16d` (merge #196 wan-v1 arm-B interface). Open PRs at
  check time included #195 (ablation A–D model, GE/asym-jitter), #176
  (correlation), #175/#174 (Pro docs), #158 (adblock), #156 (PIR batch).
- Searches `middlebox`, `PMTU`, `assimetria`, `cache nativo` in issues:
  0 hits. In-tree grep: asymmetry = jitter only (#194/#195); NAT =
  "Actions runners are NATed" only. No PMTU/blackhole, NAT-timeout, or
  ACK-aggregation model existed. This slice is the new bottleneck idea,
  not a repeat of #191–#196.

## Redesigned path assumed

PIR = control/discovery only. Bulk = 1 hop AEAD (not anonymous vs the
relay). Native cache hit = local serve, `wire_bulk_bytes == 0`, always
reported separate from miss, never averaged into it (wan-v1 contract,
#196). Unresolved cell: 500 Mb/s / 150 ms / 20% loss (B median 93.7%
Gate A FAIL, C 96.4% PASS, wide spread — #193/#196).

## New bottleneck hypotheses (what the harness cannot see)

The userspace harness shapes symmetric rate/loss/jitter with a fixed
frame. A real path adds middleboxes:

### M0 — Overhead vs PMTU can fail Gate A by itself

Payload efficiency = `(PMTU - overhead)/PMTU`. With parameterised wire
overhead AEGIS 108 B/frame (IPv6+UDP 48, AEAD nonce 12 + tag 16, AEGIS
hdr 16, relay hdr 16) vs a PMTU-aware direct denominator at 40 B:

| PMTU | 576 | 1200 | 1280 | 1400 | 1500 | 9000 |
|---|---:|---:|---:|---:|---:|---:|
| efficiency ratio vs direct | 0.873 | 0.941 | 0.945 | 0.950 | 0.953 | 0.992 |

Break-even PMTU for ratio ≥ 0.95 is **1400 B**. Below that, Gate A fails
on overhead alone even with a perfect transport — *if* the shaped wire
counts overhead and the denominator is PMTU-aware (both must be verified
with measured wire bytes in the operator campaign; the harness goodput
definition must be checked against this). Compact overhead 76 B
(implicit nonce from sequence −12, compact headers −20) moves break-even
to 760 B and ratio at 1280 to 0.971. **Gate M0: measured overhead budget
must satisfy break-even ≤ smallest PMTU the campaign claims.**

### M1 — PMTU blackhole (PTB filtered)

Oversized frames vanish silently; per-packet this is indistinguishable
from the cell's 20% loss. Fixed 1500 B frame on a 1280 PMTU path =
0 goodput in the model. DPLPMTUD-style ladder probe
(576…9000, 3 retries/size, 20% random loss, 200 seeded reps/PMTU):
median chosen = PMTU at 576/1280/1400/1500/9000, **accepted oversize
0/1000**, max 9 rounds. Sequential rounds cost up to 9×RTT = 1.35 s at
150 ms, so the probe result must be cached in the native path profile
(per relay/path epoch, with TTL + revalidation), not repaid per
transfer. Off-ladder PMTU (e.g. 1450 → 1400) costs ladder granularity.
**Gate M1: never accept oversize; converge ≤10 rounds; profile cached.**

### M2 — Rate asymmetry / ACK collapse

500 Mb/s at 1280 B wire = 48,828 pps. One 96 B ACK per frame needs
37.5 Mb/s of reverse path — saturating a 20 Mb/s uplink and throttling
forward via ACK queueing. Cumulative SACK aggregation factor k:
rev 50→k=2, 20→k=4, 10→k=8, 5 Mb/s→k=16, all with reverse utilisation
≤0.47 and ACK interval ≤0.33 ms (≪ RTT/10 = 15 ms; window at this BDP
is ~7,300 frames, so k≪window). **Gate M2: choose k for rev util ≤50%
(headroom for PIR control + reverse bulk) and interval ≤ RTT/10.**
Aggregation is cheap at this cell; unaggregated ACKs are the failure.

### M3 — NAT/middlebox idle expiry

UDP binding timeout scenarios 30/60/120/300 s. Jittered keepalive at
timeout/3 costs ≤0.00008 Mb/s (<0.1% gate, trivially) — the real costs
are fingerprinting surface of periodic keepalives (jitter them; pad to
control-frame shape) and recovery: expired mapping drops bulk until an
explicit rebind (1 RTT + PIR control), stale-token frames rejected,
no identifier reuse (model invariant 1000/1000). Cache-hit sessions
avoid the bulk path but PIR control refresh is still subject to M3.
**Gate M3: keepalive overhead <0.1%, max idle gap < timeout by design,
rebind rejects stale tokens 100%.**

## Reproduce

```sh
python3 experiments/native-dataplane/middlebox_pmtu_probe.py --selftest
python3 experiments/native-dataplane/test_middlebox_pmtu_probe.py   # 11 tests
python3 experiments/native-dataplane/middlebox_pmtu_probe.py          # JSON table
```

Deterministic (seed 20261216); same seed+config ⇒ identical output.

## What this does not prove / next gate

Model only. The operator two-host campaign (#196, Lucas decision on
hosts/cost) must: measure real wire overhead per arm (M0 parameters),
run PMTU-constrained cells (1280/1400) paired vs direct, thin-reverse
cells (500/20, 500/5), and an idle-gap/rebind cell — each as wan-v1
rows so Gates A/B/C apply unchanged, hit/miss separate. Until then:
no WAN claim, no 95% claim, 1-hop not anonymous, PIR control-only, no ZK.

Routine decision for GPT review; merge only with CI green.
