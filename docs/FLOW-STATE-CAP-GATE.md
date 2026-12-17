# Per-flow state cap gate: stateless cookie + segmented LRU 512

Gap: dataplane models keep per-flow dicts (outstanding/acked/send_t)
unbounded; churn minting flow ids grows relay state without limit
(memory DoS). Dedupe live 2026-12-17: no kill-switch/per-flow-cap
code in repo (search 0), open PRs ablation/correlation/docs.

## Slice

`experiments/native-dataplane/flow_state_cap.py`: paired seeded
model, identical arrivals all arms (200 legit flows x 50 pkts +
20,000 one-packet churn flows over 10 s; entry = 512 B model
estimate). NOT WAN/netem, no hosts/cost. Arms: unbounded;
cap512 segmented (probationary 128 / established 384, promote
>=3 pkts, LRU per segment); cookie512 = stateless cookie first
(no state until peer echoes cookie on pkt 2, SYN-cookie style)
+ same segmented cap. Invalid mode fail-closed.

## Gate

1. cookie512 peak entries <= 512.
2. cookie512 legit_done >= 99% of unbounded.
3. cookie512 attacker_retained == 0 (one-pkt churn allocates nothing).
4. Unbounded peak > 10x cap (threat is real in-model).
5. Cap alone measurably worse: legit_done < cookie512 and
   legit evictions > 1000 (cookie is load-bearing, not decoration).

## Measured (paired seeded model, gate PASS)

| arm | peak entries | peak bytes | legit done | legit evicted | attacker retained | ops |
|---|---|---|---|---|---|---|
| unbounded | 20,200 | 10,342,400 | 200/200 | 0 | 20,000 | 30,000 |
| cap512 only | 309 | 158,208 | 182/200 | 4,261 | 118 | 54,325 |
| **cookie512** | **200** | **102,400** | **200/200** | **0** | **0** | 30,200 |

Cap alone bounds memory but churn (2,000 flows/s vs probationary
128 slots = 64 ms residence, legit 3rd packet ~320 ms) evicts
legit repeatedly: 18 flows never establish, ops +81% (restart
churn = CPU). Cookie removes one-packet state entirely: peak
101x below unbounded, zero legit loss, ops +0.7%.

Honest sensitivity: adapted attacker echoing cookies (2 pkts/flow)
re-enters probationary churn -- peak still bounded (303) but
legit 178/200, 4,142 evictions. Cookie raises attacker cost
(RTT + 2x packets) and protects established flows; it does not
solve adapted churn. Follow-up unmeasured: admission token
bucket / frequency-sketch promotion. Cookie must be HMAC over
flow id + epoch with rotation; replay across epochs fail-closed
(not modelled). Entry size 512 B is a model estimate, not RSS.

Reproduce: `python3 flow_state_cap.py --selftest` and
`python3 -m unittest test_flow_state_cap` in that directory.

No WAN/95%-of-surface/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Two-host campaign
(Lucas hosts/cost gate) must measure real RSS/CPU. Jules 31/12.
