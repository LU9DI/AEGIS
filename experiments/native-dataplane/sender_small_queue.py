#!/usr/bin/env python3
"""Opt-in sender small-queue (TSQ-style) gate (clean-room, not TCP).

Gap: the merged/queued AEGIS slices pace retransmits, run FQ-CoDel,
cap in-flight bytes at the BDP and (nights 15-32) tune ACKs, cwnd,
controllers and feedback -- but nothing limits how many bytes the
sender *commits* to the downstream queue (qdisc/driver/NIC FIFO)
once cwnd and the app allow it.  Bytes already committed downstream
can no longer be paced, reprioritised, retransmitted first or held
back when the path changes; they form a standing queue that inflates
RTT (poisoning RACK/TLP/RTO timing), delays every other flow sharing
that FIFO (control/PIR frames included) and defeats the pacing the
other slices worked to achieve.  Linux solved this with TCP Small
Queues (TSQ): throttle the socket when queued bytes exceed roughly
``max(2*MSS, pacing_rate * ~1 ms)``, capped (``tcp_limit_output_bytes``,
256 KiB by default), keeping the bulk of the backlog in the socket
where the sender still controls it, refilled on write-space/ACK clock.

This module is a standalone decision function in that spirit, not a
wire format and not wired into sender/RACK/TLP/framing/pir_rpc:

* Default ``off`` = legacy exact (labelled hypothesis): enqueue is
  unlimited (bounded only by the caller's cwnd/app), queued bytes and
  pacing rate are ignored, nothing is throttled.
* Enabled: ``limit = clamp(max(floor_segments*MSS,
  pacing_rate * horizon_s), floor, cap_bytes)``; the caller may
  commit at most ``limit - queued_bytes`` more bytes.  Hysteresis:
  once throttled, stay throttled until queued drops to
  ``limit * resume_fraction`` (avoids wakeup per ACK).  A sender with
  an empty downstream queue may always commit one frame (no deadlock
  when a frame exceeds the limit).  Retransmits bypass throttling
  (caller-local flag, never wire-controlled) so loss recovery is not
  queued behind bulk -- and are counted, since the bypass is abusable
  by a buggy/malicious local caller.
* Fail-closed: enabling requires ``authenticated_ack=True`` -- the
  pacing/delivery rate derives from ACKs (night22 estimator), and an
  unauthenticated ACK stream that inflates the rate would inflate the
  queue limit and silently disable the gate.  Even authenticated, a
  lying receiver inflating the rate is bounded by ``cap_bytes``.  A
  stale rate (older than ``max_rate_age_s``) or a non-positive rate
  falls back to the floor only, never to unlimited.  Invalid config
  or inputs raise ``ValueError``.

The paired model below is a seeded burst/queue emulation (FIFO
downstream queue, labelled) -- not WAN, not netem, no hosts.  No
WAN/95%/ZK/anonymity claim; the 95% goal is speed vs surface and
this gate trades wakeups/CPU for queue delay, which must be measured.
"""
import argparse
import json
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class SmallQueueConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    horizon_s: float = 0.001          # ~1 ms of pacing rate (Linux TSQ)
    floor_segments: int = 2           # never below 2*MSS
    cap_bytes: int = 256 * 1024       # tcp_limit_output_bytes analogue
    resume_fraction: float = 0.5      # hysteresis wakeup point
    max_rate_age_s: float = 1.0       # stale rate -> floor only

    def validate(self):
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling small-queue gate requires authenticated_ack=True "
                "(rate from unauthenticated ACKs inflates the queue limit)")
        if not (0.0 < self.horizon_s <= 0.05):
            raise ValueError("horizon_s out of range (0, 0.05]")
        if self.floor_segments < 1:
            raise ValueError("floor_segments must be >= 1")
        if self.cap_bytes < 4096:
            raise ValueError("cap_bytes must be >= 4096")
        if not (0.0 < self.resume_fraction < 1.0):
            raise ValueError("resume_fraction out of range (0, 1)")
        if self.max_rate_age_s <= 0:
            raise ValueError("max_rate_age_s must be > 0")


@dataclass(frozen=True)
class EnqueueRequest:
    queued_bytes: int          # already committed downstream, not departed
    pacing_rate_bps: float     # bytes/s, from delivery-rate estimator
    mss_bytes: int = 1460
    rate_age_s: float = 0.0    # age of the rate estimate
    is_retransmit: bool = False


@dataclass(frozen=True)
class EnqueueVerdict:
    allowed_bytes: int | None  # None = unlimited (legacy off)
    limit_bytes: int | None    # None = no limit (legacy off)
    throttled: bool
    reason: str


class SmallQueueGate:
    def __init__(self, config: SmallQueueConfig | None = None):
        self.config = config or SmallQueueConfig()
        self.config.validate()
        self._throttled = False
        self.decisions = 0
        self.throttled_decisions = 0
        self.retransmit_bypasses = 0
        self.stale_rate_fallbacks = 0

    def limit_for(self, req: EnqueueRequest) -> int:
        cfg = self.config
        floor = cfg.floor_segments * req.mss_bytes
        if req.pacing_rate_bps <= 0 or req.rate_age_s > cfg.max_rate_age_s:
            self.stale_rate_fallbacks += 1
            return floor
        limit = max(floor, int(req.pacing_rate_bps * cfg.horizon_s))
        return min(limit, max(cfg.cap_bytes, floor))

    def decide(self, req: EnqueueRequest) -> EnqueueVerdict:
        if req.queued_bytes < 0:
            raise ValueError("queued_bytes must be >= 0")
        if req.mss_bytes <= 0:
            raise ValueError("mss_bytes must be > 0")
        if req.rate_age_s < 0 or not math.isfinite(req.pacing_rate_bps):
            raise ValueError("invalid rate/age")
        self.decisions += 1
        if not self.config.enabled:
            return EnqueueVerdict(None, None, False, "legacy_off")
        limit = self.limit_for(req)
        if req.is_retransmit:
            self.retransmit_bypasses += 1
            return EnqueueVerdict(None, limit, False, "retransmit_bypass")
        # Hysteresis: once throttled, resume only at resume_fraction.
        if self._throttled and req.queued_bytes > limit * self.config.resume_fraction:
            self.throttled_decisions += 1
            return EnqueueVerdict(0, limit, True, "throttled_hysteresis")
        self._throttled = False
        allowed = limit - req.queued_bytes
        if allowed <= 0:
            if req.queued_bytes == 0:
                # One frame always progresses (frame may exceed limit).
                return EnqueueVerdict(req.mss_bytes, limit, False, "empty_queue_frame")
            self._throttled = True
            self.throttled_decisions += 1
            return EnqueueVerdict(0, limit, True, "throttled_at_limit")
        return EnqueueVerdict(allowed, limit, False, "within_limit")


# ---------------------------------------------------------------- model
def _simulate_tsq(total_bytes, mu_bps, limit_bytes, resume_fraction,
                  wakeup_s, control_at_s):
    """FIFO downstream queue; backlog stays in socket, refilled after
    wakeup_s once queued drops to limit*resume_fraction.  Returns
    (completion_s, control_wait_s, max_queued, idle_s)."""
    queued = min(total_bytes, limit_bytes)
    backlog = total_bytes - queued
    t = 0.0
    max_queued = queued
    idle = 0.0
    control_wait = None
    segments = []  # (t_start, t_end, queued_start) draining; idle: q=0

    def note_segment(t0, t1, q0):
        if t1 > t0:
            segments.append((t0, t1, q0))

    guard = 0
    while queued > 0 or backlog > 0:
        guard += 1
        if guard > 10_000_000:
            raise RuntimeError("simulation did not converge")
        if queued == 0:  # idle waiting for wakeup refill
            note_segment(t, t + wakeup_s, 0)
            idle += wakeup_s
            t += wakeup_s
            refill = min(backlog, limit_bytes)
            queued, backlog = refill, backlog - refill
            max_queued = max(max_queued, queued)
            continue
        if backlog == 0:
            drain = queued / mu_bps
            note_segment(t, t + drain, queued)
            t += drain
            queued = 0
            break
        trigger = limit_bytes * resume_fraction
        if queued > trigger:
            drain = (queued - trigger) / mu_bps
            note_segment(t, t + drain, queued)
            t += drain
            queued = trigger
        # Wakeup scheduled now; queue keeps draining meanwhile.
        drainable = queued / mu_bps
        if wakeup_s >= drainable:
            note_segment(t, t + drainable, queued)
            idle += wakeup_s - drainable
            note_segment(t + drainable, t + wakeup_s, 0)
            t += wakeup_s
            queued = 0
        else:
            note_segment(t, t + wakeup_s, queued)
            queued -= mu_bps * wakeup_s
            t += wakeup_s
        refill = min(backlog, max(0.0, limit_bytes - queued))
        queued += refill
        backlog -= refill
        max_queued = max(max_queued, queued)

    for t0, t1, q0 in segments:
        if t0 <= control_at_s < t1:
            control_wait = max(0.0, q0 - mu_bps * (control_at_s - t0)) / mu_bps
            break
    if control_wait is None:
        control_wait = 0.0
    return t, control_wait, max_queued, idle


def paired_model(seed=20261218, trials=400):
    """Seeded paired burst emulation.  Same draws per arm; labelled
    FIFO downstream queue shared with a small control frame arriving
    uniformly during the burst.  Not WAN/netem."""
    rng = random.Random(seed)
    draws = []
    for _ in range(trials):
        mu = 6.25e6 * math.exp(rng.gauss(0, 0.25))      # ~50 Mbit/s
        total = int(4 * 1024 * 1024 * math.exp(rng.gauss(0, 0.2)))
        frac = rng.random()
        draws.append((mu, total, frac))

    def run(name, total_scale=1.0, wakeup_s=0.0002, rate_factor=1.0,
            ideal_pacing=False, horizon_s=0.001):
        cfg = SmallQueueConfig(enabled=True, authenticated_ack=True,
                               horizon_s=horizon_s)
        agg = {"legacy_completion": [], "tsq_completion": [],
               "legacy_control_wait": [], "tsq_control_wait": [],
               "tsq_idle": [], "tsq_limit": []}
        for mu, total0, frac in draws:
            total = int(total0 * total_scale)
            control_at = frac * total / mu
            gate = SmallQueueGate(cfg)
            limit = gate.limit_for(EnqueueRequest(
                queued_bytes=0, pacing_rate_bps=mu * rate_factor))
            agg["tsq_limit"].append(limit)
            if ideal_pacing:
                # Sender already paces at mu: downstream queue ~1 MSS
                # in both arms; TSQ has nothing to reclaim.
                completion = total / mu
                wait = 1460 / mu
                agg["legacy_completion"].append(completion)
                agg["tsq_completion"].append(completion)
                agg["legacy_control_wait"].append(wait)
                agg["tsq_control_wait"].append(wait)
                agg["tsq_idle"].append(0.0)
                continue
            agg["legacy_completion"].append(total / mu)
            agg["legacy_control_wait"].append(
                max(0.0, total - mu * control_at) / mu)
            completion, wait, _mq, idle = _simulate_tsq(
                total, mu, limit, cfg.resume_fraction, wakeup_s, control_at)
            agg["tsq_completion"].append(completion)
            agg["tsq_control_wait"].append(wait)
            agg["tsq_idle"].append(idle)
        out = {"scenario": name, "trials": trials}
        for k, v in agg.items():
            out[k + "_mean"] = sum(v) / len(v)
        out["completion_ratio"] = (out["tsq_completion_mean"] /
                                   out["legacy_completion_mean"])
        return out

    return [
        run("burst_fifo_wakeup_0.2ms"),
        run("burst_fifo_wakeup_1ms", wakeup_s=0.001),
        run("burst_fifo_wakeup_5ms", wakeup_s=0.005),
        run("burst_fifo_wakeup_5ms_horizon_10ms", wakeup_s=0.005,
            horizon_s=0.010),
        run("rate_underestimated_10x", rate_factor=0.1),
        run("rate_overestimated_10x", rate_factor=10.0),
        run("rate_inflated_100x_lying_receiver", rate_factor=100.0),
        run("small_transfer_32kib", total_scale=32 * 1024 / (4 * 1024 * 1024)),
        run("ideal_pacing_already", ideal_pacing=True),
    ]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=400)
    args = ap.parse_args()
    print(json.dumps(paired_model(args.seed, args.trials), indent=2))
