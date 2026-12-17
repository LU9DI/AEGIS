# Retransmit pacing / congestion gate (pre-registered)

Next bottleneck named by #204: rotating report-window SACK
unserializes hole discovery, so at 1% loss ~82 retransmits become
eligible in one RTT and are injected as a burst on top of forward
bulk that already keeps the bottleneck queue near full
(window 8192 >> BDP). Dedupe checked live 2026-12-17: compact
framing (#198), aggregate SACK (#199), range-SACK (#200), RACK
(#201), reorder crossover, report-window (#204) and the Gemini
workflow (#203) are merged; no pacing/congestion code exists in
the repo (code search: 0 hits).

## Slice

`experiments/native-dataplane/retransmit_pacing.py`: a pacing
budget for the 1-hop bulk data plane (model only, NOT WAN/netem,
no hosts/cost). Aggregate sender pacing at the estimated
bottleneck rate; while retransmits are pending, a bounded share
alpha (default 0.2, fail-closed 0 < alpha <= 0.25) of the pacing
rate is reserved for retransmits and forward pacing drops to
1-alpha, so retransmits never add on top of forward rate.
Paired seeded packet-queue model: 100 Mb/s bottleneck, 1280 B
frames, RTT 150 ms, drop-tail buffer, queue 7/8 full at recovery
start (window-limited bulk), forward bulk continues throughout.
Burst mode = #204 behaviour (forward at full rate + all eligible
retransmits instant); paced mode = budget above. Dropped
retransmits retry after one RTT in the same mode.

## Pre-registered gate (written before measuring)

Cells: loss 0.1%/1% of 8192 (K holes), buffer 256 frames (main)
and 1024 frames (large-buffer crossover), paired seeds.

1. Both modes eventually deliver all K retransmits.
2. Main cell (1%, B=256): paced queue drops (rtx + collateral
   forward) = 0; burst drops > 0; paced recovery completion
   <= burst completion.
3. No-harm at 0.1% (B=256): paced completion <= burst + 15 ms,
   paced drops = 0.
4. Large buffer (1%, B=1024): paced completion <= burst +
   K/(alpha*mu) + RTT/10 (bounded cost when burst would fit);
   paced drops = 0. Crossover reported, not hidden.
5. Forward cost bounded: forward frames deferred by pacing
   <= K (the retransmit volume itself), forward share >= 1-alpha
   at all times (no starvation).
6. Wire bytes: paced total retransmit frames <= burst total
   (burst retry rounds counted).
7. Adversarial: forged hole flood at the #204 cap (409/RTT)
   paced at alpha injects <= ceil(alpha*mu*10ms)+1 frames in any
   10 ms window; alpha outside (0, 0.25] rejected fail-closed.
8. Extra seeds at 1%/B=256: paced drops 0 and completion
   <= burst in every seed.

No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs
relay; PIR control-only; cache hit separate. Two-host campaign
(Lucas hosts/cost gate) must measure real queueing/completion.

## Measured (paired seeded model, gate PASS)

- 1% loss (K=85), B=256: burst completion 529.9 ms, 151 queue
  drops (147 rtx + 4 forward), 232 rtx frames over 4 rounds;
  paced 140.7 ms (0.27x), 0 drops, 85 rtx frames, forward
  deferred 84 frames (<= K). Extra seeds 1/42/777/99: paced
  136-142 ms, 0 drops; burst ~529 ms every seed.
- 0.1% loss (K=7), B=256: burst 98.3 ms -> paced 100.8 ms
  (+2.5 ms, inside +15 ms no-harm), 0 drops both.
- Large buffer crossover, 1%, B=1024: burst 175.1 ms (fits, 0
  drops) -> paced 209.6 ms (+34.5 ms, bounded by K/(alpha*mu)
  = 43.5 ms + RTT/10). Pacing costs when the buffer absorbs the
  burst; it pays when it does not. Queue delay itself (7/8-full
  buffer) is not fixed by pacing: max queue delay ~23 ms (B=256)
  / ~92 ms (B=1024) in both modes -- draining that needs an
  aggregate rate below mu_hat or AQM, next slice candidate.
- Adversarial: forged 409-hole flood paced at alpha injects at
  most 20 frames in any 10 ms (bound 21); alpha outside
  (0, 0.25] rejected 4/4. Forward share floor 80% of mu.

Reproduce: `python3 retransmit_pacing.py --selftest` and
`python3 -m unittest test_retransmit_pacing` in that directory.
