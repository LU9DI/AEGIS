"""Opt-in cwnd validation / restart window after idle (RFC 5681 s4.1 spirit).

NOT wired into sender/pir_rpc. Default off = legacy exact (cwnd untouched
after any idle gap, full burst allowed). Model/emulation only: no WAN,
95%, ZK or anonymity claim. Hosts/cost/ZK remain Lucas gates.

Problem: a bulk 1-hop flow that goes idle (app-limited pause, PIR discovery
gap) keeps a cwnd earned on the old path. If capacity fell during the gap
(route change, competing flow), resuming at full cwnd injects a stale burst
into a smaller pipe: queue spike + loss that pacing/BDP caps sized for the
old path do not prevent. Restart validation decays the usable window with
idle time (halving per idle RTO beyond the first, floored at IW, never
increasing, ssthresh preserved) so re-entry probes instead of bursts.
"""
from __future__ import annotations
import math, random
from dataclasses import dataclass

@dataclass(frozen=True)
class RestartConfig:
    enabled: bool = False          # default off = legacy exact
    initial_window: float = 10.0   # packets (IW floor)
    idle_threshold_rtts: float = 1.0  # idle <= this: no decay (in RTO units)
    decay_per_rto: float = 0.5     # multiplier per extra idle RTO
    max_decay_rto: float = 16.0    # cap exponent (floor reached anyway)
    def __post_init__(self):
        if not (math.isfinite(self.initial_window) and self.initial_window >= 1):
            raise ValueError("initial_window must be finite >=1")
        if not (math.isfinite(self.idle_threshold_rtts) and self.idle_threshold_rtts >= 0):
            raise ValueError("idle_threshold_rtts must be finite >=0")
        if not (0 < self.decay_per_rto < 1):
            raise ValueError("decay_per_rto must be in (0,1)")
        if not (math.isfinite(self.max_decay_rto) and self.max_decay_rto > 0):
            raise ValueError("max_decay_rto must be finite >0")

def restart_cwnd(cwnd: float, idle_s: float, rto_s: float,
                 cfg: RestartConfig = RestartConfig()) -> float:
    """Usable cwnd on resume. Fail-closed on invalid inputs."""
    for v, n in ((cwnd, "cwnd"), (idle_s, "idle_s"), (rto_s, "rto_s")):
        if not math.isfinite(v):
            raise ValueError(f"{n} must be finite")
    if cwnd < 1: raise ValueError("cwnd must be >=1")
    if idle_s < 0: raise ValueError("idle_s must be >=0")
    if rto_s <= 0: raise ValueError("rto_s must be >0")
    if not cfg.enabled:
        return float(cwnd)  # legacy exact
    idle_rto = idle_s / rto_s
    if idle_rto <= cfg.idle_threshold_rtts:
        return float(cwnd)
    extra = min(idle_rto - cfg.idle_threshold_rtts, cfg.max_decay_rto)
    decayed = cwnd * (cfg.decay_per_rto ** extra)
    return float(min(cwnd, max(cfg.initial_window, decayed)))

def burst_allowance(cwnd: float, idle_s: float, rto_s: float,
                    cfg: RestartConfig = RestartConfig()) -> int:
    """Packets that may be sent in the first RTT after resume (>=1)."""
    return max(1, int(math.floor(restart_cwnd(cwnd, idle_s, rto_s, cfg))))

# ---- paired seeded model (labelled emulation, not WAN evidence) ----
def _resume(cfg, *, cwnd0, idle_rto, capacity, queue_cap, total, jitter):
    """First-burst + slow-start-back model. Round r: window w (doubling to
    cwnd0), delivered=min(capacity*jitter, w, left); first round excess
    over capacity+queue_cap drops and is retransmitted at capacity rate."""
    start = restart_cwnd(cwnd0, idle_rto, 1.0, cfg)
    drops = max(0.0, start - capacity - queue_cap)
    peak_queue = max(0.0, min(start - capacity, queue_cap))
    left, w, rounds = float(total), start, 0
    while left > 0 and rounds < 10000:
        left -= min(capacity * jitter[rounds % len(jitter)], w, left)
        rounds += 1
        w = min(w * 2, cwnd0)
    rounds += drops / capacity  # retransmit time
    return {"rounds": round(rounds, 2), "drops": round(drops, 1),
            "peak_queue": round(peak_queue, 1), "start_cwnd": round(start, 1)}

def paired(seed: int = 42, trials: int = 200) -> dict:
    """Capacity fell during idle (restart should help), capacity unchanged
    (restart costs rounds -- honest negative), short idle (identical)."""
    out = {}
    for name, cap_fn, idle in (
        ("capacity_fell", lambda r: r.uniform(15, 40), 6.0),
        ("capacity_same", lambda r: r.uniform(90, 120), 6.0),
        ("short_idle", lambda r: r.uniform(15, 40), 0.5),
    ):
        agg = {"legacy": [], "restart": []}
        for t in range(trials):
            r = random.Random(seed * 100003 + t)
            cap, cwnd0 = cap_fn(r), r.uniform(80, 140)
            jitter = [random.Random(seed * 7919 + t).uniform(0.9, 1.1)
                      for _ in range(64)]
            for arm, cfg in (("legacy", RestartConfig()),
                             ("restart", RestartConfig(enabled=True))):
                agg[arm].append(_resume(cfg, cwnd0=cwnd0, idle_rto=idle,
                    capacity=cap, queue_cap=40.0, total=600, jitter=jitter))
        out[name] = {arm: {k: round(sum(x[k] for x in v) / len(v), 2)
                           for k in v[0]} for arm, v in agg.items()}
    return out

if __name__ == "__main__":
    import json; print(json.dumps(paired(), indent=1))
