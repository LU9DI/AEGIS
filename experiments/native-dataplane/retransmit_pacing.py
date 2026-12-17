#!/usr/bin/env python3
"""Retransmit pacing budget for the 1-hop bulk data plane.

Gap named by #204: rotating report-window SACK unserializes hole
discovery, so at 1% loss ~82 retransmits become eligible in one
RTT and burst on top of forward bulk that already keeps the
bottleneck queue near full (in-flight window 8192 >> BDP),
tail-dropping retransmits and collateral forward frames and
forcing another discovery RTT.

This slice (paired seeded packet-queue model, NOT WAN/netem, no
hosts/cost): aggregate sender pacing at the estimated bottleneck
rate mu; while retransmits are pending a bounded share alpha
(default 0.2, fail-closed 0<alpha<=0.25) of the pacing rate is
reserved for retransmits and forward pacing drops to 1-alpha, so
retransmits replace forward rate instead of adding to it.
Burst mode = #204 behaviour (forward at mu + all eligible
retransmits instant). 100 Mb/s bottleneck, 1280 B frames,
RTT 150 ms, drop-tail buffer 7/8 full at recovery start, forward
bulk continues throughout; dropped retransmits retry after 1 RTT
in the same mode. Pre-registered gate: docs/RETRANSMIT-PACING-GATE.md
(main cell 1%/B=256 paced drops 0 and completion <= burst;
0.1% no-harm +15 ms; B=1024 bounded cost; forward deferral <= K;
forged-flood injection bounded; extra seeds).
No 95%-of-surface/WAN/ZK claim; 1-hop bulk not anonymous vs relay;
PIR control-only; cache hit separate.
"""
import argparse, json, math, random, sys
from collections import deque

MU = 100e6 / (1280 * 8) / 1000.0   # frames/ms at 100 Mb/s
RTT_MS = 150.0
ALPHA = 0.2
ALPHA_MAX = 0.25
FWD_FRAMES = 4000                  # forward bulk during recovery


def check_alpha(alpha):
    if not (0.0 < alpha <= ALPHA_MAX):
        raise ValueError("alpha outside (0, 0.25]: fail closed")
    return alpha


class Pacer:
    """Token-bucket-free deterministic pacing schedule.

    Retransmit i (0-based) of a pending batch may leave at
    start + i/(alpha*mu); forward rate is (1-alpha)*mu while the
    batch is pending, mu otherwise. Max rtx injected in any
    window w ms is ceil(alpha*mu*w)+1 by construction.
    """
    def __init__(self, alpha=ALPHA, mu=MU):
        self.alpha, self.mu = check_alpha(alpha), mu

    def rtx_times(self, k, start=0.0):
        rate = self.alpha * self.mu
        return [start + i / rate for i in range(k)]

    def forward_rate(self, rtx_pending):
        return (1.0 - self.alpha) * self.mu if rtx_pending else self.mu

    def max_injected(self, window_ms):
        return math.ceil(self.alpha * self.mu * window_ms) + 1


def simulate(mode, k, buffer_frames=256, seed=20261217, alpha=ALPHA):
    """Paired queue trace; mode burst|paced. k holes known at t=0."""
    rng = random.Random(seed)
    q0 = int(buffer_frames * 7 / 8) + rng.randint(-4, 4)
    pacer = Pacer(alpha)
    # arrivals: (t, kind, seq) kind 0=forward 1=rtx; FIFO drop-tail.
    # Forward pacing: paced mode slows to (1-alpha)mu until the rtx
    # batch has left the sender, then back to mu (deferral counted
    # against the burst-mode forward schedule at the same horizon).
    rtx_span = (k - 1) / (alpha * MU) if (mode == "paced" and k) else 0.0
    arrivals = []
    t, sent_fwd = 0.0, 0
    while sent_fwd < FWD_FRAMES:
        arrivals.append((t, 0, sent_fwd)); sent_fwd += 1
        rate = pacer.forward_rate(mode == "paced" and t < rtx_span)
        t += 1.0 / rate
    fwd_horizon = t
    pending = list(range(k))       # rtx seqs not yet delivered
    rtx_frames = drops_rtx = drops_fwd = rounds = 0
    delivered_at = {}
    retry_at = 0.0
    # initial queue: q0 forward frames already queued, departing
    # every 1/mu from t=0; occupancy counts frames not yet departed.
    departures = deque((i + 1) / MU for i in range(q0))
    last_dep = departures[-1] if departures else 0.0
    max_queue = q0
    fwd_idx = 0
    while pending and rounds < 6:
        rounds += 1
        if mode == "paced":
            rtx_arr = [(retry_at + x, 1, s) for x, s in
                       zip(pacer.rtx_times(len(pending)), pending)]
        else:
            rtx_arr = [(retry_at, 1, s) for s in pending]
        rtx_frames += len(pending)
        batch = sorted(rtx_arr + arrivals[fwd_idx:],
                       key=lambda e: (e[0], -e[1]))
        # forward arrivals beyond this round stay for later rounds
        horizon = retry_at + RTT_MS
        still = []
        for at, kind, seq in batch:
            if kind == 0 and at > horizon and pending:
                still.append((at, kind, seq)); continue
            while departures and departures[0] <= at:
                departures.popleft()
            if len(departures) >= buffer_frames:
                if kind == 1:
                    drops_rtx += 1
                else:
                    drops_fwd += 1
                continue
            last_dep = max(at, last_dep) + 1.0 / MU
            departures.append(last_dep)
            max_queue = max(max_queue, len(departures))
            if kind == 1:
                delivered_at[seq] = last_dep + RTT_MS / 2
        arrivals = still
        fwd_idx = 0
        pending = [s for s in pending if s not in delivered_at]
        retry_at += RTT_MS
    completion = max(delivered_at.values()) if delivered_at else None
    # forward deferral: frames burst-mode would have sent by the
    # paced horizon minus FWD_FRAMES, capped reporting at horizon
    deferred = max(0, round(fwd_horizon * MU) - FWD_FRAMES) \
        if mode == "paced" else 0
    return {"mode": mode, "k": k, "buffer": buffer_frames,
            "complete": len(delivered_at) == k,
            "completion_ms": round(completion, 1) if completion else None,
            "rtx_frames": rtx_frames, "rounds": rounds,
            "drops_rtx": drops_rtx, "drops_fwd": drops_fwd,
            "drops_total": drops_rtx + drops_fwd,
            "max_queue": max_queue,
            "max_queue_delay_ms": round(max_queue / MU, 1),
            "forward_deferred": deferred}


def k_for(loss, seed=20261217, n=8192):
    rng = random.Random(seed)
    return sum(1 for _ in range(n) if rng.random() < loss)


def run():
    cells = {}
    for loss in (0.001, 0.01):
        k = k_for(loss)
        for buf in (256, 1024):
            cells[f"loss{loss}_B{buf}"] = {
                m: simulate(m, k, buf) for m in ("burst", "paced")}
    main = cells["loss0.01_B256"]
    low = cells["loss0.001_B256"]
    large = cells["loss0.01_B1024"]
    pacer = Pacer()
    flood = pacer.rtx_times(409)          # #204 forged cap 409/RTT
    worst10 = max(sum(1 for x in flood if t <= x < t + 10.0)
                  for t in flood)
    alpha_rejected = 0
    for bad in (0.0, -0.1, 0.26, 1.0):
        try:
            Pacer(bad)
        except ValueError:
            alpha_rejected += 1
    extra = {}
    for seed in (1, 42, 777, 99):
        k = k_for(0.01, seed)
        b = simulate("burst", k, 256, seed)
        p = simulate("paced", k, 256, seed)
        extra[str(seed)] = {"k": k, "burst_ms": b["completion_ms"],
                            "paced_ms": p["completion_ms"],
                            "burst_drops": b["drops_total"],
                            "paced_drops": p["drops_total"],
                            "complete": b["complete"] and p["complete"]}
    k1 = main["paced"]["k"]
    gate = (
        all(v["complete"] for c in cells.values() for v in c.values())
        and main["paced"]["drops_total"] == 0
        and main["burst"]["drops_total"] > 0
        and main["paced"]["completion_ms"] <= main["burst"]["completion_ms"]
        and low["paced"]["drops_total"] == 0
        and low["paced"]["completion_ms"]
            <= low["burst"]["completion_ms"] + 15.0
        and large["paced"]["drops_total"] == 0
        and large["paced"]["completion_ms"] <= large["burst"]["completion_ms"]
            + k1 / (ALPHA * MU) + RTT_MS / 10
        and main["paced"]["forward_deferred"] <= k1
        and pacer.forward_rate(True) >= (1 - ALPHA) * MU - 1e-9
        and main["paced"]["rtx_frames"] <= main["burst"]["rtx_frames"]
        and worst10 <= pacer.max_injected(10.0)
        and alpha_rejected == 4
        and all(v["complete"] and v["paced_drops"] == 0
                and v["paced_ms"] <= v["burst_ms"]
                for v in extra.values()))
    return {"model": "paired seeded packet-queue, NOT WAN/netem",
            "mu_frames_per_ms": round(MU, 3), "alpha": ALPHA,
            "cells": cells, "extra_seeds_1pct_B256": extra,
            "adversarial": {"flood409_worst_10ms": worst10,
                            "bound_10ms": pacer.max_injected(10.0),
                            "alpha_rejected": alpha_rejected},
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(
        {name: {m: (v["completion_ms"], v["drops_total"],
                    v["rtx_frames"]) for m, v in c.items()}
         for name, c in r["cells"].items()}))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else \
        (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
