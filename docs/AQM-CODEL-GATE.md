# AQM CoDel gate: relay egress bufferbloat

Gap left by #206/#208/#215: the BDP in-flight cap bounds queue
delay only for a cooperating sender that knows mu. Aggregate/cross
traffic filling the egress queue still makes an interactive packet
wait behind a full tail-drop buffer. Dedupe live 2026-12-17: main
95394fc (#215 sketch merged, #214 netem-veth 3 profiles green in
runner emulation, #212 cookie cap), no AQM/CoDel/ECN experiment in
`experiments/native-dataplane/`, open PRs ablation/correlation/docs.
NOT WAN/netem, no hosts/cost.

## Slice

`experiments/native-dataplane/aqm_codel.py`: paired seeded model,
100 Mb/s, 1280 B frames (0.1024 ms/frame), buffer 1024 frames
(~105 ms), base RTT 80 ms, 8 AIMD bulk flows (paced, warm start
aggregate cwnd 1120 > BDP 781), interactive packet every ~20 ms,
20 s simulated, first 2 s excluded (steady state). Arms:
tail-drop; CoDel-style AQM (target sojourn 5 ms, interval 100 ms,
head drop on interval/sqrt(count) schedule); same schedule with
ECN marking instead of dropping + DCTCP-style alpha sender
response (cut cwnd by alpha/2 per RTT window).

## Gate

1. Gap reproduces: tail-drop interactive p99 >= 90 ms.
2. CoDel: interactive p99 <= 20 ms, p50 <= 2 ms, bulk >= 93% of
   tail-drop (paired model ratio, not a WAN claim).
3. ECN arm: drops == 0, bulk >= 97% of tail-drop, p99 < tail-drop.
4. Determinism; seeds 1/42/777; invalid mode/buf fail-closed.

## Measured (paired seeded model, worst of seeds 1/42/777, gate PASS)

| arm | int p50 ms | int p99 ms | bulk done (min) | drops (max) | marks | max queue |
|---|---|---|---|---|---|---|
| tail-drop 1024 | 94.22 | 104.46 | 174,880 | 19 | 0 | 1024 |
| **CoDel drop** | **0.33** | **11.85** | 166,770 (-4.6%) | 47 | 0 | 712 |
| CoDel-schedule ECN | 51.16 | 82.66 | 173,263 (-0.9%) | 0 | 3,740 | 815 |

CoDel cuts interactive p99 104.5 -> 11.9 ms (-89%) and p50
94.2 -> 0.33 ms at a real cost: -4.6% bulk completions and
47 vs 19 drops (early drops halve one flow's cwnd; AIMD regrowth
is 1 pkt/RTT/flow). ECN marking on the same sparse CoDel schedule
avoids all loss and keeps bulk (-0.9%) but barely controls the
queue (p50 51 ms): marks are too sparse for the alpha response --
threshold marking or a faster alpha would be a separate slice,
not claimed here.

Sensitivity (seed 1, buffer 256): tail-drop p99 26.13 ms but bulk
144,163 with 387 drops (small buffer trades delay for loss);
CoDel p99 12.09 ms, bulk 166,564, 220 drops. AQM wins on both
axes at small buffer; at large buffer it trades bulk for delay.

Limits: model only -- AIMD/pacing/ACK jitter are stylized, no
retransmission cost charged for CoDel drops beyond cwnd halving,
interactive class is unresponsive and tiny, no per-flow queueing
(FQ-CoDel unmeasured), no claim about real relay CPU. Next
measurable slice: FQ-CoDel flow isolation vs single-queue CoDel
under one unresponsive bulk flow, or threshold-ECN alpha tuning.
No WAN/95%/ZK claim; 1-hop not anonymous vs relay; PIR control-only.
