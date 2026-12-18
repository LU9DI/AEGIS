# Weighted deficit-round-robin stream scheduler (opt-in, default off)

Status: experiment, standalone. Not wired into sender/framing/`pir_rpc`.
No WAN/95%/ZK/anonymity claim. Hosts/cost/ZK remain Lucas's gates.

## Gap

Streams are multiplexed round-robin: one frame per stream per round.
That is frame-count fairness, not byte fairness — a stream sending
16 KiB frames takes ~32× the bytes of one sending 512 B frames at the
same turn rate — and it offers no middle ground between "equal turns"
and strict priority (which starves bulk) for interactive/control
traffic sharing a link with bulk.

## Slice

`experiments/native-dataplane/weighted_deficit_scheduler.py`:
clean-room deficit round robin (Shreedhar & Varghese, 1995).

- Default `off` = legacy exact (labelled): plain RR, one frame per
  non-empty stream per round, weights/sizes ignored.
- Enabled: each visit adds `weight × quantum_bytes` (default quantum
  8 KiB, weights 1–16) to the stream's deficit; it sends while its
  head frame fits; leftover deficit carries across rounds (variable
  frame sizes average out); an idle stream's deficit resets to 0
  (no credit hoarding — a returning burst cannot monopolise the link
  with saved credit); deficit capped at `max_deficit_bytes`
  (256 KiB default).
- Fail-closed: enabling requires `authenticated_ack=True` — stream
  weights/priorities can be peer-influenced, and unauthenticated
  priority claims must not reweight the link (scheduler analogue of
  ACK cheating). Frames larger than the deficit cap are refused at
  enqueue (they could never fit; caller must fragment) instead of
  deadlocking silently. Invalid config/inputs raise `ValueError`.

## Evidence (seeded single-link emulation, not WAN/netem)

Seed 20261218, 400 paired trials/arm, same draws; 4 backlogged bulk
streams + 1 interactive burst (8–24 small frames) on a 20–100 Mbit/s
serial link; interactive-burst completion:

| Arm | p50 ms | p95 ms | visits |
|---|---|---|---|
| legacy RR | 14.58 | 49.37 | 81.0 |
| DRR inter w4, q8k | 4.98 | 12.33 | 5.0 |
| DRR equal weights, q8k | 7.70 | 23.73 | 8.2 |
| DRR weight abuse (bulk w16, inter w1) | 111.01 | 343.40 | 8.2 |
| DRR inter w4, q64k | 36.10 | 88.59 | 5.0 |
| DRR inter w4, q512 | 1.98 | 8.56 | 25.3 |

Byte fairness, 4 equal-weight backlogged streams with frame sizes
512 B–16 KiB: Jain index over byte shares 0.488 → ~1.000,
max/min share ratio 31.25 → ~1.0.

## Honest negatives

1. **Weight abuse is worse than legacy** (p50 111 ms vs 14.6 ms):
   authentication proves who claimed a weight, not that it is honest.
   Per-peer weight caps / total-weight budgets are caller policy and
   are the actual security boundary; DRR alone does not provide it.
2. **Quantum is a latency knob, not a detail**: q64k makes bulk turns
   long and interactive completion worse than legacy at p50 despite
   favourable weights; q512 is fastest here but costs ~5× the
   scheduler visits of q8k (CPU/wakeup not modelled in ms). The
   right quantum depends on real frame-size distribution and loop
   cost, neither measured here.
3. Equal-weight DRR helps the burst only via byte accounting; the
   weights are the real lever, so benefit depends on a defensible
   priority policy existing at all.
4. Idle deficit reset trades burst catch-up latency for
   anti-hoarding; a legitimately bursty stream gets no credit for
   time away.
5. No preemption: one oversize head frame still blocks the link for
   its full serialisation (head-of-line inside DRR); interaction
   with TSQ (night33), FQ-CoDel and pacing not modelled — if FQ
   already isolates streams downstream, benefit shrinks.

## Promotion criteria

Real per-stream frame-size/weight distribution from the sender,
measured scheduler-visit cost in the send loop, a per-peer weight
policy, and a decision on quantum vs MSS/fragmentation. Default
stays off; wiring is a separate, approved change.
