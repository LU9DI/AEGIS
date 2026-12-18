"""Opt-in HyStart++-style slow-start exit on queueing delay (RFC 9406 spirit).

NOT wired into sender/pir_rpc. Default off = legacy exact (slow start runs
until loss / pre-set ssthresh, RTT samples ignored). Model/emulation only:
no WAN, 95%, ZK or anonymity claim. Hosts/cost/ZK remain Lucas gates.

Problem: exponential slow start doubles cwnd per RTT and only learns the
pipe is full from loss, so the final doubling overshoots a shallow queue
by up to ~2x BDP and drops a burst that pacing sized for the old cwnd
cannot prevent. HyStart++ watches RTT: when samples persistently exceed
the observed minimum by eta = clamp(min_rtt/8, 4ms, 16ms) (RFC 9406),
queueing delay is building and slow start should exit early, pinning
ssthresh at the current cwnd and switching to congestion avoidance.

This slice is the detector only: a latched, fail-closed state machine.
It never raises cwnd, never lowers ssthresh below the cwnd at exit, and
a single noisy sample cannot trigger it (streak requirement).
"""
from __future__ import annotations
import math, random
from dataclasses import dataclass

@dataclass(frozen=True)
class HystartConfig:
    enabled: bool = False            # default off = legacy exact
    eta_min_s: float = 0.004         # RFC 9406 MIN_RTT_THRESH
    eta_max_s: float = 0.016         # RFC 9406 MAX_RTT_THRESH
    samples_required: int = 8        # RFC 9406 N_RTT_SAMPLE
    def __post_init__(self):
        if not (math.isfinite(self.eta_min_s) and self.eta_min_s > 0):
            raise ValueError("eta_min_s must be finite >0")
        if not (math.isfinite(self.eta_max_s) and self.eta_max_s >= self.eta_min_s):
            raise ValueError("eta_max_s must be finite >= eta_min_s")
        if not (isinstance(self.samples_required, int) and self.samples_required >= 1):
            raise ValueError("samples_required must be int >=1")

@dataclass(frozen=True)
class Decision:
    exit_slow_start: bool   # True only on the round the latch fires
    exited: bool            # latched state after this sample
    ssthresh: float | None  # pinned at exit cwnd; None while in slow start
    eta_s: float | None
    delay_streak: int

class HystartExit:
    """Feed one RTT sample at a time (with cwnd at sample time)."""
    def __init__(self, cfg: HystartConfig = HystartConfig()):
        self.cfg = cfg
        self._min_rtt: float | None = None
        self._streak = 0
        self._exited = False
        self._ssthresh: float | None = None

    def eta(self) -> float | None:
        if self._min_rtt is None:
            return None
        return min(self.cfg.eta_max_s, max(self.cfg.eta_min_s, self._min_rtt / 8.0))

    def observe(self, rtt_s: float, cwnd: float) -> Decision:
        for v, n in ((rtt_s, "rtt_s"), (cwnd, "cwnd")):
            if not math.isfinite(v):
                raise ValueError(f"{n} must be finite")  # fail-closed
        if rtt_s <= 0:
            raise ValueError("rtt_s must be >0")
        if cwnd < 1:
            raise ValueError("cwnd must be >=1")
        if not self.cfg.enabled:
            return Decision(False, False, None, None, 0)  # legacy exact
        if self._exited:
            return Decision(False, True, self._ssthresh, self.eta(), self._streak)
        if self._min_rtt is None:
            self._min_rtt = rtt_s
            return Decision(False, False, None, self.eta(), 0)
        eta = self.eta()
        if rtt_s > self._min_rtt + eta:
            self._streak += 1
        else:
            self._streak = 0
            self._min_rtt = min(self._min_rtt, rtt_s)
        if self._streak >= self.cfg.samples_required:
            self._exited = True
            self._ssthresh = float(cwnd)
            return Decision(True, True, self._ssthresh, eta, self._streak)
        return Decision(False, False, None, eta, self._streak)

# ---- paired seeded model (labelled emulation, not WAN evidence) ----
def _run(cfg, *, capacity, queue_cap, base_rtt, rounds, jitter, rng):
    """Fluid bottleneck: cwnd doubles/RTT in slow start, +1/RTT after exit
    or after first loss (ssthresh=cwnd/2). Queue q evolves q+=cwnd-capacity
    clamped to [0,queue_cap]; overflow = drops. Sampled RTT = base_rtt +
    queueing delay q/capacity*base_rtt, 8 samples/round with seeded jitter.
    """
    det = HystartExit(cfg)
    cwnd, q = 10.0, 0.0
    drops = delivered = peak_q = 0.0
    exit_round = None
    in_slow_start = True
    for r in range(rounds):
        q += cwnd
        served = min(capacity, q)
        delivered += served
        q -= served
        peak_q = max(peak_q, min(q, queue_cap))  # post-service backlog
        rtt = base_rtt * (1.0 + min(q, queue_cap) / capacity)
        for _ in range(8):
            sample = rtt * (1.0 + rng.uniform(-jitter, jitter))
            d = det.observe(sample, cwnd)
            if d.exit_slow_start and exit_round is None:
                exit_round = r
                in_slow_start = False
        if q > queue_cap:  # loss response in either phase
            drops += q - queue_cap
            in_slow_start = False
            cwnd = max(10.0, cwnd / 2.0)
            q = 0.0
            continue
        cwnd = cwnd * 2.0 if in_slow_start else cwnd + 1.0
    return {"drops": round(drops, 2), "delivered": round(delivered, 2),
            "peak_queue": round(peak_q, 2), "exit_round": exit_round,
            "final_cwnd": round(cwnd, 2)}

def paired_model(trials: int = 200, seed: int = 20261218) -> dict:
    """Same seed per arm per trial. Scenarios: shallow queue (overshoot
    drops), jittery path (false-positive risk), huge capacity (no queue)."""
    scenarios = {
        "shallow_queue": dict(capacity=60.0, queue_cap=25.0, base_rtt=0.04,
                              rounds=16, jitter=0.02),
        "deep_queue_jitter": dict(capacity=100.0, queue_cap=400.0, base_rtt=0.04,
                                 rounds=16, jitter=0.35),
        "huge_capacity": dict(capacity=100000.0, queue_cap=100000.0,
                              base_rtt=0.04, rounds=8, jitter=0.02),
    }
    out = {"label": "paired seeded emulation, not WAN evidence",
           "trials": trials, "seed": seed, "scenarios": {}}
    for name, kw in scenarios.items():
        arms = {}
        for arm, cfg in (("legacy_off", HystartConfig()),
                         ("hystart_on", HystartConfig(enabled=True))):
            rows = [_run(cfg, rng=random.Random(seed + t), **kw)
                    for t in range(trials)]
            arms[arm] = {k: (round(sum(r[k] for r in rows) / trials, 2)
                             if k != "exit_round" else
                             round(sum(r[k] is not None for r in rows) / trials, 3))
                         for k in rows[0]}
            arms[arm]["exit_fraction"] = arms[arm].pop("exit_round")
        out["scenarios"][name] = arms
    return out

if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
