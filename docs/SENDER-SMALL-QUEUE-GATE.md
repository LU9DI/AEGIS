# Sender small-queue (TSQ-style) gate (opt-in experiment, not WAN)

Status: standalone experiment, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`. Clean-room decision function in
the spirit of Linux TCP Small Queues (TSQ); not TCP, not a wire
format. No WAN/95%/ZK/anonymity claim. Hosts/cost for any WAN
validation and any ZK backend remain Lucas's gates. The 95% goal is
speed vs surface; this gate trades wakeups/CPU for queue delay and
must justify itself on measurement.

## Gap

Pacing (retransmit pacing, FQ-CoDel), the BDP in-flight cap and the
night15-32 ACK/cwnd/controller slices all decide *whether* the
sender may send -- none limits how many bytes are already
**committed to the downstream queue** (qdisc/driver/NIC FIFO) once
cwnd and the app allow a burst. Committed bytes can no longer be
paced, reprioritised, held for retransmit-first or withdrawn when
the path changes; they stand in a FIFO inflating RTT (poisoning
RACK/TLP/RTO timing) and delaying every other flow sharing that
FIFO, control/PIR frames included. TSQ keeps the backlog in the
socket, where the sender still controls it, and commits only about
one horizon's worth of bytes downstream, refilled on the ACK/
write-space clock.

## Semantics

- Default off = legacy exact (labelled hypothesis): enqueue
  unlimited (caller's cwnd/app only), queued bytes and rate ignored.
- Enabled: `limit = clamp(max(2*MSS, pacing_rate * horizon_s),
  floor, cap_bytes)`, defaults horizon 1 ms (Linux TSQ scale), cap
  256 KiB (`tcp_limit_output_bytes` analogue). Caller may commit at
  most `limit - queued_bytes` more. Hysteresis: once throttled,
  resume only when queued drops to `limit * 0.5`. Empty downstream
  queue always commits at least one frame (no deadlock when a frame
  exceeds the limit). Retransmits bypass throttling (caller-local
  flag, counted) so recovery is not queued behind bulk.
- Fail-closed: enabling requires `authenticated_ack=True` -- the
  pacing/delivery rate derives from ACKs (night22 estimator); an
  unauthenticated ACK stream inflating the rate would inflate the
  limit and silently disable the gate. A stale (>1 s) or
  non-positive rate falls back to the 2*MSS floor, never to
  unlimited. Invalid config/inputs raise `ValueError`.

## Paired seeded model (emulation, not WAN/netem)

Seed 20261218, 400 trials/arm, same draws per arm. Burst of ~4 MiB
(lognormal jitter) into a FIFO downstream queue, bottleneck
~50 Mbit/s (lognormal jitter), small control frame arriving
uniformly during the burst; TSQ backlog refills after `wakeup_s`
once queued drops to half the limit.

| Scenario | Completion legacy → TSQ | Control wait legacy → TSQ |
|---|---|---|
| Burst, wakeup 0.2 ms | 0.713 s → 0.713 s (×1.000) | 362.7 ms → 0.66 ms |
| Burst, wakeup 1 ms | 0.713 s → 1.069 s (×1.500) | 362.7 ms → 0.35 ms |
| Burst, wakeup 5 ms | 0.713 s → 3.918 s (×5.497) | 362.7 ms → 0.09 ms |
| Wakeup 5 ms, horizon 10 ms | 0.713 s → 0.713 s (×1.000) | 362.7 ms → 4.93 ms |
| Rate underestimated 10× | 0.713 s → 0.724 s (×1.016) | 362.7 ms → 0.28 ms |
| Rate overestimated 10× | 0.713 s → 0.713 s (×1.000) | 362.7 ms → 7.40 ms |
| Rate inflated 100× (lying receiver) | 0.713 s → 0.713 s (×1.000) | 362.7 ms → 32.64 ms (limit at 256 KiB cap) |
| Small transfer 32 KiB | 0.006 s → 0.006 s (×1.000) | 2.8 ms → 0.62 ms |
| Ideal pacing already | 0.713 s → 0.713 s (×1.000) | 0.24 ms → 0.24 ms (gain zero) |

## Honest negatives

1. **Wakeup-latency cliff (central)**: utilization collapses when
   refill wakeup exceeds `resume_fraction * horizon` (0.5 ms at
   defaults): wakeup 1 ms costs ×1.50 completion, 5 ms costs ×5.50.
   A userspace relay's timer/scheduler latency may well exceed
   0.5 ms, so the Linux 1 ms horizon cannot be copied blindly;
   horizon must be sized from *measured* wakeup latency, and every
   millisecond of horizon is a millisecond of standing queue
   (horizon 10 ms restores utilization but control wait rises to
   4.93 ms). This tradeoff, not the headline 362.7→0.66 ms, is the
   design question.
2. **Zero gain under ideal pacing**: if the sender already paces at
   the bottleneck rate, the downstream queue is ~1 MSS in both arms
   and TSQ reclaims nothing -- it only insures against bursts,
   ACK compression and app writes that outrun pacing. Whether AEGIS
   bursts actually happen is unmeasured.
3. **Rate error directly becomes queue error**: 10× overestimate
   (stale delivery-rate after a path slowdown) gives 7.40 ms control
   wait; a lying authenticated receiver inflating the rate 100×
   mostly defeats the gate (32.64 ms), bounded only by the cap.
   Authentication proves who sent the ACKs, not an honest rate.
4. **FIFO assumption**: with FQ-CoDel actually isolating flows, the
   control frame may not wait behind bulk at all, shrinking the
   benefit to RTT-inflation/timer hygiene only. The model labels
   the shared-FIFO case; it does not prove the deployed qdisc is one.
5. Retransmit bypass is caller-trusted: a buggy local caller
   labelling bulk as retransmit defeats the gate (counted, not
   prevented). Wakeup/CPU cost per refill cycle and interaction
   with ACK decimation (night15), BBR pacing gain (night24) and
   the fair scheduler's 32-command drain batch are not modelled.

## Promotion requirements

Measured wakeup latency of the real sender loop (sizes the
horizon), evidence that bursts/ACK compression actually commit
large downstream queues in the current sender, qdisc topology of
the deployment target (FIFO vs FQ), cap/horizon policy vs the
delivery-rate estimator's error distribution, and only then a
wired A/B in netem -- hosts/cost remain Lucas's gate.
