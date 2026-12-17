#!/usr/bin/env python3
"""In-flight cap (BDP + queue target) for the 1-hop bulk plane.

Gap after #205: rtx pacing stops retransmits adding to forward
rate, but window 8192 >> BDP (1465 frames at 100 Mb/s, 150 ms,
1280 B), so pacing error / batch bursts park frames in the
bottleneck queue until full: queue delay buffer/mu for every
frame behind it, probes included, plus drop-tail loss.

Slice (paired seeded packet-queue model, NOT WAN/netem, no
hosts/cost): cap in-flight W = ceil(mu_est*RTT_base) + Q_target
(Q=32), fail-closed invalid inputs and W > 1.25*BDP_est+64;
forged/duplicate ACKs never inflate W or drive in-flight
negative. Legacy W=8192, same batch pacing (16 frames per
16/mu_est ms). Lost/dropped frames detected after 1 RTT,
retransmitted with priority inside window+pacing (composes
with #205 alpha share). Interactive probes join same queue
every 500 ms. Gate: docs/INFLIGHT-CAP-QUEUE-GATE.md.
No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay;
PIR control-only; cache hit separate.
"""
import argparse, heapq, json, math, random, sys
from collections import deque

MU = 100e6 / (1280 * 8) / 1000.0    # frames/ms at 100 Mb/s
RTT_MS = 150.0
Q_TARGET = 32
BATCH = 16
LEGACY_W = 8192
N_FRAMES = 32768


def window_cap(mu_est, rtt_ms=RTT_MS, q_target=Q_TARGET):
    if not (mu_est > 0 and rtt_ms > 0 and 0 <= q_target <= 64):
        raise ValueError("invalid mu_est/rtt/q_target: fail closed")
    bdp = mu_est * rtt_ms
    w = math.ceil(bdp) + q_target
    if w > 1.25 * bdp + 64:
        raise ValueError("window above cap: fail closed")
    return w


class Sender:
    """In-flight accounting; forged ACKs cannot inflate W."""
    def __init__(self, w):
        self.w, self.inflight, self.forged_ignored = w, 0, 0

    def can_send(self):
        return self.inflight < self.w

    def on_send(self):
        assert self.can_send()
        self.inflight += 1

    def on_ack(self, known=True):
        if not known or self.inflight <= 0:
            self.forged_ignored += 1
            return False
        self.inflight -= 1
        return True


def simulate(mode, buffer_frames=256, loss=0.0, mu_factor=1.0,
             seed=20261217, n=N_FRAMES):
    rng = random.Random(seed)
    mu_est = MU * mu_factor
    w = LEGACY_W if mode == "legacy" else window_cap(mu_est)
    mu_pace = mu_est
    sender = Sender(w)
    departures = deque()          # bottleneck departure times
    last_dep = 0.0
    max_queue = drops_queue = rtx_frames = 0
    queue_waits, probe_waits = [], []
    probe_steady, max_queue_steady = [], 0
    delivered = 0
    completion = None
    next_seq = 0
    rtx_queue = deque()
    outstanding = set()           # seqs sent, not yet ACKed/detected
    events = []                   # (t, kind, seq) kind 0=ack 1=detect 2=tick 3=probe
    heapq.heappush(events, (0.0, 2, -1))
    heapq.heappush(events, (250.0, 3, -1))
    heapq.heappush(events, (RTT_MS, 4, -1))  # Vegas epoch
    send_time, rtt_samples = {}, []
    w_cap = window_cap(mu_est) if mode == 'capped' else LEGACY_W
    w_floor = math.ceil(0.5 * mu_est * RTT_MS)
    next_tick = 0.0

    def enqueue(t, is_probe=False):
        nonlocal last_dep, max_queue, drops_queue, max_queue_steady
        while departures and departures[0] <= t:
            departures.popleft()
        if len(departures) >= buffer_frames:
            drops_queue += 1
            return None
        start = max(t, last_dep)
        last_dep = start + 1.0 / MU
        departures.append(last_dep)
        max_queue = max(max_queue, len(departures))
        (probe_waits if is_probe else queue_waits).append(start - t)
        if t >= 4 * RTT_MS:
            if is_probe:
                probe_steady.append(start - t)
            max_queue_steady = max(max_queue_steady, len(departures))
        return last_dep

    def try_send(t):
        nonlocal next_seq, rtx_frames
        sent = 0
        while sender.can_send() and sent < BATCH and \
                (rtx_queue or next_seq < n):
            if rtx_queue:
                seq = rtx_queue.popleft(); rtx_frames += 1
            else:
                seq = next_seq; next_seq += 1
            sender.on_send(); outstanding.add(seq); sent += 1
            send_time[seq] = t
            dep = None if rng.random() < loss else enqueue(t)
            if dep is None:       # link loss or drop-tail
                heapq.heappush(events, (t + RTT_MS, 1, seq))
            else:
                heapq.heappush(events, (dep + RTT_MS, 0, seq))  # 75 fwd + 75 ACK

    while events and delivered < n:
        t, kind, seq = heapq.heappop(events)
        if kind == 2:             # pacing tick
            try_send(t)
            if delivered < n:
                next_tick = t + BATCH / mu_pace
                heapq.heappush(events, (next_tick, 2, -1))
        elif kind == 3:           # interactive probe
            enqueue(t, is_probe=True)
            if t < 20000:
                heapq.heappush(events, (t + 100.0, 3, -1))
        elif kind == 0:           # ACK at sender; delivery was t-RTT/2
            if seq in outstanding:
                outstanding.discard(seq); sender.on_ack()
                if seq in send_time:
                    rtt_samples.append(t - send_time.pop(seq))
                delivered += 1
                completion = t - RTT_MS / 2
            # No ACK-clocked refill: pacing tick owns send budget,
            # ACK only frees window (else batch-per-ACK explosion).
        elif kind == 4:           # Vegas epoch: bound queued est.
            if mode == "capped" and rtt_samples:
                rtt_samples.sort()
                rtt_med = rtt_samples[int(0.9 * (len(rtt_samples) - 1))]
                queued = sender.w * max(0.0, 1.0 - RTT_MS / rtt_med)
                delta = Q_TARGET - queued
                sender.w = int(min(w_cap, max(w_floor,
                    sender.w + delta)))
                if rtt_med <= RTT_MS + Q_TARGET / MU:
                    mu_pace = min(mu_est, mu_pace * 1.02)
                else:
                    mu_pace = min(mu_est, mu_pace *
                                  ((RTT_MS + Q_TARGET / MU) / rtt_med) ** 0.5)
            rtt_samples = []
            if delivered < n:
                heapq.heappush(events, (t + RTT_MS, 4, -1))
        else:                     # loss detection after 1 RTT
            if seq in outstanding:
                outstanding.discard(seq); sender.on_ack()
                rtx_queue.append(seq)
    def pct(xs, q):
        if not xs:
            return None
        xs = sorted(xs)
        return round(xs[min(len(xs) - 1, int(q * len(xs)))], 2)
    return {"mode": mode, "buffer": buffer_frames, "loss": loss,
            "mu_factor": mu_factor, "window": w, "window_final": sender.w,
            "complete": delivered == n,
            "completion_ms": round(completion, 1) if completion else None,
            "utilisation": round(n / MU / completion, 4) if completion else None,
            "drops_queue": drops_queue, "rtx_frames": rtx_frames,
            "max_queue": max_queue,
            "queue_wait_p95_ms": pct(queue_waits, 0.95),
            "probe_wait_p95_ms": pct(probe_waits, 0.95),
            "probe_steady_p95_ms": pct(probe_steady, 0.95),
            "max_queue_steady": max_queue_steady,
            "probes": len(probe_waits)}


def run():
    cells = {}
    for buf in (256, 1024):
        for loss in (0.0, 0.01):
            for mf in (1.0, 1.1):
                cells[f"B{buf}_loss{loss}_mu{mf}"] = {
                    m: simulate(m, buf, loss, mf)
                    for m in ("legacy", "capped")}
    stress = cells["B256_loss0.0_mu1.1"]
    big = cells["B1024_loss0.0_mu1.1"]
    extra = {}
    for seed in (1, 42, 777):
        leg = simulate("legacy", 256, 0.01, 1.1, seed)
        cap = simulate("capped", 256, 0.01, 1.1, seed)
        extra[str(seed)] = {"legacy_ms": leg["completion_ms"],
                            "capped_ms": cap["completion_ms"],
                            "capped_drops": cap["drops_queue"],
                            "complete": leg["complete"] and cap["complete"]}
    rejected = 0
    for bad in [(0, RTT_MS, 32), (-1, RTT_MS, 32), (MU, 0, 32),
                (MU, RTT_MS, 65), (MU, RTT_MS, -1)]:
        try:
            window_cap(*bad)
        except ValueError:
            rejected += 1
    s = Sender(window_cap(MU))
    for _ in range(1000):
        s.on_ack(known=False)
    gate = (
        all(v["complete"] for c in cells.values() for v in c.values())
        and all(c["capped"]["drops_queue"] == 0 for c in cells.values())
        and stress["legacy"]["drops_queue"] > 0
        and big["capped"]["probe_wait_p95_ms"]
            <= big["legacy"]["probe_wait_p95_ms"] / 4
        and all(c["capped"]["probe_steady_p95_ms"] <= 10.0
                for c in cells.values())
        and all(c["capped"]["completion_ms"]
                <= c["legacy"]["completion_ms"] * 1.03
                for c in cells.values())
        and all(c["capped"]["max_queue_steady"] <= Q_TARGET + BATCH + 8
                for c in cells.values())
        and all(c["capped"]["max_queue"] <= 192
                for c in cells.values())
        and rejected == 5 and s.inflight == 0
        and s.w == window_cap(MU) and s.forged_ignored == 1000
        and all(v["complete"] and v["capped_drops"] == 0
                and v["capped_ms"] <= v["legacy_ms"] * 1.05
                for v in extra.values()))
    return {"model": "paired seeded packet-queue, NOT WAN/netem",
            "bdp_frames": round(MU * RTT_MS), "q_target": Q_TARGET,
            "cells": cells, "extra_seeds": extra,
            "adversarial": {"invalid_rejected": rejected,
                            "forged_ack_ignored": s.forged_ignored},
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(
        {k: {m: (v["completion_ms"], v["drops_queue"], v["max_queue"],
                 v["probe_wait_p95_ms"]) for m, v in c.items()}
         for k, c in r["cells"].items()}))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else \
        (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
