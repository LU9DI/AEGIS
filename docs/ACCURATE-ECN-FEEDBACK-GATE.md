# Accurate-ECN feedback gate (opt-in experiment, not WAN)

Status: standalone experiment, default **off**, no wiring into
sender/RACK/TLP/`pir_rpc`. Clean-room decision function in the spirit
of RFC 9768 (Accurate ECN) + DCTCP alpha response; not TCP, not a
wire format. No WAN/95%/ZK/anonymity claim. Hosts/cost for any WAN
validation and any ZK backend remain Lucas's gates. The 95% goal is
speed vs surface; this gate adds counter bytes per ACK, so it trades
surface for signal quality and must justify itself on measurement.

## Gap

`aqm_codel.py` already models ECN marking with a DCTCP-style alpha,
and CUBIC/BBR/LEDBAT (night24/26/21) consume congestion signals --
but all of them assume the sender knows the *fraction* of marked
packets. Classic ECN feedback is one ECE bit per ACK: the only safe
classic response is binary (halve once per window if any mark was
seen). At cwnd 100 and a 1% marking rate, P(any mark) ≈ 63%, so the
binary response collapses cwnd far below the BDP; ACK decimation
(night15) / aggregation makes the bit still less informative.
Accurate counters (cumulative ECT and CE packet counts at the
receiver) restore the fraction.

## Semantics

- Default off = legacy exact (labelled hypothesis): counters ignored,
  ECE seen in window ⇒ factor 0.5, else 1.0. AIMD increase remains
  the caller's in both modes.
- Enabled: `F = ce_delta / acked_packets` (serial counter arithmetic
  mod 2^24, wrap-safe), `alpha = (1-g)·alpha + g·F`, g = 1/16,
  factor `1 - alpha/2`. First report only sets the counter baseline
  (classic response that window); windows under 4 acked packets use
  the classic response (fraction too coarse).
- Fail-closed, latching `fallback_classic` (classic halving, never
  less) on: ECE set with `ce_delta == 0`; `ce_delta > acked`;
  counter regression/replay (delta > half modulus); counters moving
  with zero acks; bleaching (`ect+ce` accounted fraction below
  `1 - bleach_tolerance` while sender sent ECT ⇒ `ecn_bleached`,
  ECN credit stops).
- Enabling requires `authenticated_ack=True` (intended source: merged
  ACK-HMAC path). Unauthenticated counters are an oracle both ways:
  inflate CE to throttle, deflate CE to cheat. Authentication proves
  who sent the counters, **not** that the receiver counted honestly.

## Paired seeded model (emulation, not WAN/netem)

Seed 20261218, 40 trials/arm, 400 windows, AIMD +1/window, cap 400.
Queue scenario: BDP 100, marking p = clamp((queue-10)/50, 0, 0.8).

| Scenario | Legacy cwnd/q | Accurate cwnd/q |
|---|---|---|
| AQM queue marking | 85.3 / 1.3 | 110.9 / 10.9 |
| Fixed marking p=0.01 | 13.5 / — | 169.6 / — |
| Fixed marking p=0.10 | 4.8 / — | 20.2 / — |
| Step p 0→0.5 @w200 (tail mean) | 3.9 / 0.3 | 19.3 / 6.7 |
| Cheat counters only, ECE honest | 85.3 / 1.3 | 85.3 / 1.3 (fallback latched) |
| Cheat ECE + counters | 375.3 / 275.3 | 375.3 / 275.3 (undetected) |
| Middlebox bleaching | 375.3 / 275.3 | 375.3 / 275.3 (flagged, no benefit) |
| Small BDP/cwnd 10 | 17.0 / 7.0 | 24.2 / 14.2 |

Fixed-p queue proxy is not causal there (p independent of queue);
only cwnd is reported for those rows.

## Honest negatives

1. **Utilization is bought with standing queue**: AQM scenario queue
   1.3 → 10.9 packets; small-BDP queue doubles (7.0 → 14.2). Alpha
   equilibrium sits above the marking threshold by construction.
2. **Slow step response**: g=1/16 EWMA — first window at 50% marking
   gives factor >0.98 vs legacy 0.5; tail cwnd/queue after the step
   are ~5×/26× legacy. Proportional is not uniformly safer.
3. **Receiver cheating all signals is undetectable** here (cwnd runs
   to cap in both arms). ECE cross-check catches only inconsistent
   cheating. Real defence needs a path nonce / ECN nonce-style
   mechanism -- out of scope, not claimed.
4. **Bleaching detection restores no signal**: flagged correctly,
   but cwnd still runs to cap in the model (no loss response modelled
   in this gate). Promotion needs a defined loss-based fallback
   controller, not just the flag.
5. Counter overhead per ACK and interaction with ACK decimation
   (night15), CUBIC ECN response (night26) and BBR's no-ECN stance
   (night24) are unmeasured; which controller owns the factor is a
   policy decision, not settled here.

## Promotion criteria

Real AQM marking distributions from deployed relays (gate:
hosts/cost), a loss-fallback definition for bleached paths, a
cheating-receiver decision (nonce or accept), counter encoding in
the authenticated ACK format with byte budget, and interaction
review vs night15/24/26 before any wiring. Until then: default off.
