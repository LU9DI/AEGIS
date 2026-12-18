# Priority urgency scheduler gate (opt-in, default off)

Status: experiment decision model only. No wiring in sender/RACK/TLP/
framing/`pir_rpc`; default `off` is the exact legacy (round-robin, one
frame per stream per round, urgency claims validated then ignored).
Seeded emulation evidence only — not WAN, no speed-vs-surface claim.

## Gap

The main scheduler is RR per frame; the queued DRR slice (night34) adds
byte fairness by weight. Neither is a priority policy — main's fair
scheduler security review says priority policy is not implemented.
Fairness is the wrong answer for mixed traffic: a small interactive
response queued behind several bulk streams gets a fair share and
completes late, while bulk barely notices being delayed. This gate is
the dispatch decision only: per-stream urgency 0 (highest) .. 7 and an
incremental flag (share within the level vs. deliver sequentially so
one object completes sooner), clean-room in the spirit of extensible
HTTP priorities, not a wire format.

## Mechanism (`experiments/native-dataplane/priority_urgency_scheduler.py`)

- Strict priority across urgency levels, frame-nonpreemptive. Within a
  level: non-incremental streams first, oldest pending first, sticking
  until the queue drains; incremental streams share by byte quantum
  (default 8 KiB) round-robin when no non-incremental stream pends.
- Anti-starvation floor: bytes dispatched while some pending stream
  was deprioritised are counted; at `floor_bytes` (default 64 KiB) the
  longest-waiting deprioritised stream is served next (rotating among
  deprioritised streams) and the counter resets.
- Enabling requires `authenticated_control=True`, and every urgency
  claim/reprioritisation must be authenticated: priority is exactly
  what a peer inflates to steal the link, and demoting a victim is the
  same attack in the other direction. Unauthenticated claims are
  refused and counted, never honoured or silently downgraded.
- Caps (streams, queued bytes, frame size) fail closed: raise + count,
  never a silent drop, never dispatch out of policy to relieve pressure.

## What the seeded model actually shows (honest summary)

Paired workloads (seed 20261218, 40 trials, one invented 2 MiB/s
bottleneck, 16 KiB frames) replayed identically through every arm.
Medians of per-trial p95 completion latency:

- Mixed (6 bulk 2 MiB urgency 5 incremental + 30 interactive 32 KiB
  urgency 1): interactive p95 113 ms legacy RR -> 31 ms with floor
  (24 ms strict, no floor). Makespan identical in every arm (6,47 s):
  work-conserving scheduling buys completion *order*, zero throughput.
- Saturating interactive load: bulk (512 KiB, urgency 6) completes at
  1,25 s with the floor vs 5,25 s (makespan, i.e. starved to the end)
  without it; the floor costs interactive p95 1,73 -> 1,98 s.
- Priority inflation (everything urgency 0, non-incremental):
  interactive p95 5,62 s — ~50x worse than legacy. Sequential delivery
  of the oldest bulk objects blocks everything behind them. Urgency
  only works if classification is honest and mostly differentiated.
- Misclassified/malicious bulk at urgency 0: interactive p95 166 ms
  vs 35 ms legacy. Authentication proves who claimed, not that the
  claim is true; admission policy for top urgencies is still required.
- Same-urgency head-of-line: a 16 KiB object behind a 1 MiB
  non-incremental object at the same level waits 458 ms vs 12,5 ms
  legacy; marking the large object incremental restores 12,5 ms.
  The incremental flag is load-bearing, not decoration.

## Non-claims / promotion requirements

No WAN/95%/ZK/anonymity claim; 95% remains speed vs surface in paired
real WAN, unproven; hosts/cost and ZK backend remain Lucas's gates;
1 mandatory hop and PIR discovery/metadata-only are unchanged. The
floor bounds starvation in bytes dispatched, not wall time — at low
rates 64 KiB is a long wait, and frame nonpreemption alone adds up to
one frame time to every interactive arrival. Interaction with pacing/
TSQ (night33), DRR (night34 — who owns dispatch if both land?),
partial reliability deadlines (night35) and LEDBAT scavenger class
(night21, a natural urgency-7 tenant) is unmodelled. Promotion would
require: a classification/admission policy for who may claim which
urgency (authenticated is necessary, not sufficient), a decision on
DRR-vs-priority ownership, floor sizing against real link rates, and
two-host measurement (hosts/cost gate) before any default-on talk.
