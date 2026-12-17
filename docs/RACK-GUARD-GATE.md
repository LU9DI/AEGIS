# RACK guard gate: last-send timestamp + 20 ms reorder window

Gap found composing #208 (joint BDP cap + tail probe): its
SACK sweep marks a hole lost when `t - FIRST_send > SRTT+60ms`,
so a retransmitted frame is re-marked lost on later sweeps
before its ACK can return -- spurious rtx cascade (measured:
sweep 20->5 ms alone, first-send guard kept, rtx 271->1066
mean; ACK-triggered check alone rtx 2460). Rtx already has
priority inside the window and a bounded rtx in-flight credit
was measured no-op (hole reveal frees the slot), so neither
is the gap. Dedupe live 2026-12-17: no adaptive-reorder /
ACK-triggered / rtx-credit code in repo, open PRs are
docs/PIR/deps/ablation only.

## Slice

`experiments/native-dataplane/rack_guard.py`: identical paired
seeded impairments to #208 (burst GE ~1.5% + jitter U(0,12ms)
+ reorder 2% +U(15,45ms), NOT WAN/netem, no hosts/cost).
Primary: hole eligible when `t - LAST_send > SRTT + 20ms`,
sweep 5 ms. Sensitivity guards 40/30/25/15 ms. Baseline
`joint208` reproduces #208 exactly (p99 429.4, rtx 271.2).

## Gate

1. All guards complete all trials.
2. Guard20 recovery p99 <= 0.90 x joint208 p99.
3. Guard20 rtx mean <= 0.60 x joint208 (spurious cut).
4. Drops <= baseline + 1; completion p50 no worse.
5. Tamper: 1000 forged probe ACKs + replay ignored
   (1001/1001), invalid SRTT/guard fail-closed 4/4.

## Measured (paired seeded model, gate PASS)

| guard | compl. p50 | recovery p50/p99 | rtx mean | drops |
|---|---|---|---|---|
| joint208 (first-send,60ms) | 610.0 | 150.5/429.4 | 271.2 | 0 |
| 40ms | 595.6 | 136.2/806.0 | 61.9 | 0 |
| 30ms | 574.5 | 115.1/466.6 | 89.5 | 0 |
| 25ms | 570.5 | 111.0/342.1 | 107.9 | 0 |
| **20ms** | **567.6** | **108.1/350.7** | **125.5** | **0** |
| 15ms | 567.2 | 107.7/503.3 | 360.2 | 5.1 |

Guard20: p99 -18%, rtx -54%, completion p50 -7% vs joint208.
Extra seed sets (offset 1000/2000, 40 each): guard20 p99
350.0/340.1 vs joint208 390.6/432.2, rtx 128.9/130.6 vs
316.6/315.4, drops 0. Honest limits: guard >=30ms starves
tail (p99 worse despite fewer rtx -- spurious rtx was acting
as redundancy); guard 15ms re-enters spurious territory.
Optimal guard is impairment-dependent; 20ms is tuned to this
model's reorder extent, NOT a WAN constant. Adaptive guard
from measured reorder extent is the follow-up, unmeasured.

Reproduce: `python3 rack_guard.py --selftest` and
`python3 -m unittest test_rack_guard` in that directory.

No WAN/95%-of-surface/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Two-host
campaign (Lucas hosts/cost gate) must measure real
queueing/recovery. Jules reading 31/12.
