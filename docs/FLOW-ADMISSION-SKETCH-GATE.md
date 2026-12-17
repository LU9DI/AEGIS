# Flow admission sketch gate: cookie-echoing churn

Follow-up left unmeasured by #212 (docs/FLOW-STATE-CAP-GATE.md):
cookie512 stops one-packet churn, but an adapted attacker echoing
the cookie (2 pkts/flow) re-enters probationary churn -- legit
178/200, 4,142 evictions. Dedupe live 2026-12-17: main 40e37c6
(#214 netem-veth merged, matrix 3/3 green run 50145947348; script
defaults already REPS=5 blocks ABBA, BYTES=4194304, so that run is
the complete 5-block 4 MiB evidence -- artifact JSON not read here,
no numbers claimed from it), no admission/sketch code in repo,
open PRs ablation/correlation/docs. This slice is the flow-state
memory/CPU follow-up. NOT WAN/netem, no hosts/cost.

## Slice

`experiments/native-dataplane/flow_admission_sketch.py`: cookie
first (unchanged from #212), then TinyLFU-style admission to the
probationary segment (128) gated by a fixed count-min sketch
(8192 counters x 4 bit = 4 KiB regardless of flow count, 2 hashes,
saturating at 15, halving aging every 8192 increments). When
probationary is full, a candidate is admitted only if its sketch
frequency estimate beats the LRU victim's; a dropped candidate
allocates nothing but its packet still counted in the sketch, so
a returning legit flow retries with a higher estimate. Promotion
to established (384) at >=4 probationary packets. Paired seeded
model, identical arrivals to #212 (200 legit x 50 pkts + 20,000
attacker flows over 10 s; attacker sends k pkts/flow, +50 ms
spacing). Entry 512 B and ops are model estimates, not RSS/CPU.

## Gate

1. Baseline gap reproduces: cookie512 adapted (k=2) legit <= 185.
2. Sketch k=2 and k=3: legit >= 198/200, peak entries <= 512,
   attacker established == 0, legit evictions < baseline/10.
3. Plain churn k=1: attacker retained == 0 (cookie still works).
4. Sketch memory fixed 4,096 B in every arm.
5. Determinism; seeds 1/42/777 at k=3 legit >= 198; invalid
   attack_pkts fail-closed; no-attack legit 200/200.

## Measured (paired seeded model, gate PASS)

| arm | peak entries | peak bytes | legit done | legit evicted | attacker retained/est. | ops/event |
|---|---|---|---|---|---|---|
| cookie512 adapted k=2 (#212) | 303 | 155,136 | 178/200 | 4,142 | 115 / - | 1.48 |
| sketch k=1 | 200 | 106,496 | 200/200 | 0 | 0 / 0 | 3.01 |
| **sketch k=2** | **328** | **172,032** | **200/200** | **8** | 128 / 0 | 3.02 |
| **sketch k=3** | **328** | **172,032** | **200/200** | **34** | 128 / 0 | 3.02 |
| sketch k=5 (sensitivity) | 512 | 266,240 | 198/200 | 79 | 314 / 186 | 3.03 |
| sketch k=10 (sensitivity) | 512 | 266,240 | 9/200 | 350 | 494 / 375 | 3.06 |

Sketch admission restores legit 178 -> 200/200 against the
cookie-echoing attacker at 2-3 pkts/flow, evictions 4,142 -> 8/34,
peak bounded 328 entries + fixed 4 KiB sketch. Cost is honest:
~2x model ops/event (2 sketch hash/increments per packet) and
slightly higher peak bytes than the failing baseline; attacker
still occupies all 128 probationary slots (retained, but never
established and never evicting legit completion).

Honest sensitivity: at k=5 attacker flows start promoting
(186 established) yet legit holds 198/200; at k=10 it collapses
(9/200) -- an attacker paying 10 pkts/flow at 2,000 flows/s is
frequency-indistinguishable from legit in this model. Sketch
raises attacker cost from 2 to ~10 pkts/flow; it does not solve
Sybil churn. Next unmeasured: per-source-prefix admission bucket
or identity/cost gate (Lucas decision), and real RSS/CPU on the
two-host campaign (Lucas hosts/cost gate). Hash collisions are
modelled (2-hash count-min); a keyed hash is required in a real
dataplane so flow ids cannot be crafted against the sketch.

Reproduce: `python3 flow_admission_sketch.py --selftest` and
`python3 -m unittest test_flow_admission_sketch` in that directory
(imports flow_state_cap from #212, same directory).

No WAN/95%-of-surface/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Jules 31/12.
