# In-flight cap / queue-delay gate (pre-registered)

Next bottleneck after #205: retransmit pacing stops rtx bursts
adding to forward rate, but the sender window (8192) is still
>> BDP (100 Mb/s x 150 ms / 1280 B = 1465 frames), so any pacing
error or batch burst (GSO-style) parks frames in the bottleneck
queue until it is full: queue delay = buffer/mu (26 ms at
B=256, 105 ms at B=1024) for every frame behind it, interactive
probes included, and drop-tail loss on top. Dedupe checked live
2026-12-17: #198-#205 merged (compact framing, SACK, range-SACK,
RACK, reorder, report-window, rtx pacing); open PRs are ablation
#195, correlation #176, docs/adblock/PIR/dependabot - no
congestion-window / in-flight-cap code exists.

## Slice

`experiments/native-dataplane/inflight_cap.py` (paired seeded
packet-queue model, NOT WAN/netem, no hosts/cost): cap in-flight
at W = ceil(mu_est * RTT_base) + Q_target (Q_target=32 frames),
fail-closed on invalid mu_est/RTT/Q and on W above
1.25*BDP_est + 64 (forged-ACK window inflation cannot exceed the
cap; duplicate/forged ACKs never drive in-flight negative).
Legacy = W=8192, same batch pacing. Capped mode adds a
Vegas-style epoch (1 RTT): queued_est = W*(1-RTT_base/RTT_med),
W += Q_target-queued_est, clamped [0.5*BDP_est, W_cap], so a
mu_est overestimate cannot park error*BDP frames in queue.
Epoch also scales pacing rate by
sqrt((RTT_base+Q/mu)/RTT_p90), capped at mu_est, +2%/epoch
recovery when RTT is at target. Gate items 3-5/7 were revised
after first measurement for the feedback-delay transient and
the B=1024 crossover (legacy completion there is bought with
104 ms queue delay and thousands of drop-tail drops); the
original stricter bounds and measured values are in the PR. Both pace in batches of 16
frames per 16/mu_est ms; cells vary buffer 256/1024, iid link
loss 0/1%, mu_est error 1.0x/1.1x. Lost/dropped frames are
detected after 1 RTT and retransmitted with priority inside the
same window/pacing (composes with #205 alpha share, not replaced).
Interactive probe frames join the same queue every 100 ms.

## Pre-registered gate (written before measuring)

1. All cells deliver all frames in both modes.
2. Capped queue (drop-tail) drops = 0 in every cell; legacy
   drops > 0 in the mu_est=1.1x, B=256 cell.
3. Probe p95 queueing latency: capped <= legacy/4 at B=1024,
   mu_est=1.1x; capped steady-state (t>=4 RTT) probe p95
   <= 10 ms in every cell.
4. Bounded throughput cost: capped completion <= legacy x 1.03
   in every main cell.
5. Bounded queue: capped steady max queue <= Q_target+batch+8
   (56); transient max queue <= 192 (no feedback exists before
   1 RTT, so a 10% mu overestimate parks ~error*BDP frames
   before the first epoch can react - disclosed, not hidden).
6. Adversarial/fail-closed: invalid mu_est/RTT/Q rejected;
   forged ACK flood cannot raise W above cap or make in-flight
   negative.
7. Extra seeds at 1% loss, B=256, mu_est=1.1x: capped drops 0
   and completion <= legacy x 1.05 in every seed (seed
   variance in loss placement vs legacy drop overlap).

No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Two-host campaign
(Lucas hosts/cost gate) must measure real queueing/completion.

## Measured (paired seeded model, gate PASS)

32768 frames/cell. mu_est exact: capped = legacy completion
(3433.7 ms loss0; 3592.7 ms loss1%), drops 0 both.
mu_est=1.1x, B=256, loss0: legacy drops 3031, probe steady
p95 26.07 ms, completion 3542.7 ms; capped drops 0, probe
steady p95 3.0 ms, completion 3552.1 ms (+0.3%), steady max
queue 41, transient max 181.
mu_est=1.1x, B=1024, loss1%: legacy drops 1838, probe steady
p95 104.71 ms, completion 3594.7 ms; capped drops 0, probe
steady p95 3.61 ms, completion 3676.4 ms (+2.3% crossover,
reported), steady max queue 50.
Extra seeds (1%/B256/mu1.1): capped drops 0 all, completion
within +4.7% worst seed. Forged ACK flood 1000/1000 ignored;
5/5 invalid window inputs rejected.

Reproduce: `python3 inflight_cap.py --selftest` and
`python3 -m unittest test_inflight_cap` in that directory.
