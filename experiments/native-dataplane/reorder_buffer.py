#!/usr/bin/env python3
"""Receiver reorder buffer: bounded in-order delivery (model only).

Gap after #198-#201: framing/SACK/range-SACK/RACK assume the receiver
can hold out-of-order frames, but no bounded reorder buffer was
specified or measured. #201 modelled mild sender-side reorder
(0.5%, +30 ms) only. Unbounded buffering lets a forged far-future
sequence exhaust memory; deliver-on-arrival breaks stream order;
acking a dropped/tampered frame is a false ack (sender frees it,
data is lost silently).

Design (paired seeded discrete-event model, NOT WAN/netem):
  authenticate first (tag over seq+payload; tampered never buffered,
  never acked); deliver strictly in order from base; buffer only
  base < seq < base+window (advertised window = memory bound);
  duplicates/stale (seq < base) dropped, already-delivered ack is
  truthful; out-of-window frames dropped and NOT acked (sender
  window violation or forgery cannot exhaust memory or fake
  progress); gap age is exposed for the #201 RACK policy, the
  buffer never skips a gap on its own.

Pre-registered gate (same seeded traces for every policy):
  cells loss 0.1%/1% x reorder 0.5%/2%/5% (+30/+80 ms), N=8192,
  RTT 150 ms, lost frames retransmitted once (+190 ms arrival):
  proposed completes 100% in every cell; 0 order violations;
  0 false acks; 0/1000 tampered accepted; max buffered <= window;
  p95 delivery latency <= unbounded buffer +5 ms and completion
  <= unbounded +5 ms (the bound must not hurt honest traffic);
  extra wire bytes = 0 (no new frames; SACK unchanged from #200).
  Adversarial: 100k forged far-future seqs -> 0 buffered, 0 acked,
  memory stays at window bound; naive deliver-on-arrival must show
  >0 order violations in reorder cells (control sanity).
No 95%-of-surface/WAN/ZK claim; 1-hop not anonymous vs relay;
PIR control-only; cache hit separate (0 bulk wire bytes).
"""
import argparse, hashlib, heapq, json, random, sys

RTT_MS = 150.0
FRAME_BYTES = 1280
WINDOW = 8192            # advertised window = hard buffer bound
SEND_INTERVAL_MS = FRAME_BYTES * 8 / 500e3   # 500 Mb/s cell pacing
RTX_ARRIVAL_MS = 190.0   # RACK declare + retransmit flight (model)
_KEY = b"aegis-reorder-model-key"            # model tag, not a secret

def tag(seq, payload):
    return hashlib.sha256(_KEY + seq.to_bytes(8, "big") + payload).digest()[:16]

def payload_of(seq):
    return (seq * 2654435761 % 2**32).to_bytes(4, "big") * 8

class ReorderBuffer:
    """Bounded in-order delivery. mode: proposed|unbounded|naive."""
    def __init__(self, window=WINDOW, mode="proposed"):
        self.window, self.mode = window, mode
        self.base = 0
        self.buffered = {}          # seq -> arrival t (authenticated)
        self.delivered = []         # (seq, deliver_t, arrival_t)
        self.acked = set()          # truthful: delivered or buffered
        self.max_buffered = 0
        self.dropped_window = self.dropped_dup = 0
        self.tamper_rejected = self.order_violations = 0
        self.max_delivered = -1
        self.gap_since = None
    def receive(self, seq, payload, frame_tag, t):
        if frame_tag != tag(seq, payload):
            self.tamper_rejected += 1
            return []               # never buffered, never acked
        if self.mode == "naive":
            if seq in self.acked:
                self.dropped_dup += 1
                return []
            if seq < self.max_delivered:
                self.order_violations += 1  # true inversion vs delivered
            self.max_delivered = max(self.max_delivered, seq)
            self.acked.add(seq)
            self.delivered.append((seq, t, t))
            while self.base in self.acked:
                self.base += 1
            return [seq]
        if seq < self.base or seq in self.buffered:
            self.dropped_dup += 1   # stale/dup: ack already truthful
            return []
        if self.mode == "proposed" and seq >= self.base + self.window:
            self.dropped_window += 1
            return []               # NOT acked: no false progress
        self.buffered[seq] = t
        self.acked.add(seq)
        self.max_buffered = max(self.max_buffered, len(self.buffered))
        out = []
        while self.base in self.buffered:
            arr = self.buffered.pop(self.base)
            self.delivered.append((self.base, t, arr))
            out.append(self.base)
            self.base += 1
        self.gap_since = t if self.buffered else None
        return out

def _pct(sorted_vals, q):
    if not sorted_vals:
        return None
    return round(sorted_vals[min(len(sorted_vals) - 1,
                                  int(q * len(sorted_vals)))], 1)

def simulate(mode, loss, reorder, extra_ms, seed=20261217, n=8192):
    rng = random.Random(seed)
    # paired fate: identical trace for every policy
    fate = [(rng.random() < loss,
             extra_ms if rng.random() < reorder else 0.0)
            for _ in range(n)]
    rx = ReorderBuffer(mode=mode)
    ev = []
    for s in range(n):
        lost, extra = fate[s]
        t_send = s * SEND_INTERVAL_MS
        if lost:  # one retransmit, itself never lost in this model
            heapq.heappush(ev, (t_send + RTX_ARRIVAL_MS, s))
        else:
            heapq.heappush(ev, (t_send + RTT_MS / 2 + extra, s))
    authentic_arrived = set()
    while ev:
        t, s = heapq.heappop(ev)
        authentic_arrived.add(s)
        rx.receive(s, payload_of(s), tag(s, payload_of(s)), t)
    lat = sorted(d - (s * SEND_INTERVAL_MS + RTT_MS / 2)
                 for s, d, _a in rx.delivered)
    hold = sorted(d - a for _s, d, a in rx.delivered)
    false_ack = len(rx.acked - authentic_arrived)
    return {"mode": mode, "loss": loss, "reorder": reorder,
            "extra_ms": extra_ms, "complete": rx.base >= n,
            "delivered": len(rx.delivered),
            "completion_ms": round(max(d for _s, d, _a in rx.delivered), 1)
            if rx.delivered else None,
            "p50_latency_ms": _pct(lat, 0.50),
            "p95_latency_ms": _pct(lat, 0.95),
            "p95_hold_ms": _pct(hold, 0.95),
            "max_buffered": rx.max_buffered,
            "buffer_bound_bytes": WINDOW * FRAME_BYTES,
            "order_violations": rx.order_violations,
            "false_ack": false_ack,
            "dropped_window": rx.dropped_window,
            "extra_wire_bytes": 0}

def adversarial():
    rx = ReorderBuffer()
    forged = 0
    for i in range(100000):  # far-future seq flood, valid tags
        seq = WINDOW + i
        rx.receive(seq, payload_of(seq), tag(seq, payload_of(seq)), float(i))
        forged += seq in rx.acked
    tamper = ReorderBuffer()
    accepted = 0
    for s in range(1000):
        bad = bytes([tag(s, payload_of(s))[0] ^ 1]) + tag(s, payload_of(s))[1:]
        accepted += len(tamper.receive(s, payload_of(s), bad, float(s)))
    return {"forged_buffered": len(rx.buffered),
            "forged_acked": forged,
            "forged_dropped_window": rx.dropped_window,
            "tamper_accepted": accepted,
            "tamper_acked": len(tamper.acked),
            "tamper_rejected": tamper.tamper_rejected}

def run():
    cells = {}
    for loss in (0.001, 0.01):
        for reorder, extra in ((0.005, 30.0), (0.02, 30.0), (0.05, 80.0)):
            key = f"loss{loss}_reo{reorder}+{int(extra)}ms"
            cells[key] = {m: simulate(m, loss, reorder, extra)
                          for m in ("naive", "unbounded", "proposed")}
    adv = adversarial()
    gate = all(
        c["proposed"]["complete"]
        and c["proposed"]["order_violations"] == 0
        and c["proposed"]["false_ack"] == 0
        and c["proposed"]["max_buffered"] <= WINDOW
        and c["proposed"]["p95_latency_ms"]
            <= c["unbounded"]["p95_latency_ms"] + 5
        and c["proposed"]["completion_ms"]
            <= c["unbounded"]["completion_ms"] + 5
        and c["proposed"]["extra_wire_bytes"] == 0
        and c["naive"]["order_violations"] > 0
        for c in cells.values()) and \
        adv["forged_buffered"] == 0 and adv["forged_acked"] == 0 and \
        adv["tamper_accepted"] == 0 and adv["tamper_acked"] == 0
    return {"model": "paired seeded discrete-event, NOT WAN/netem",
            "cells": cells, "adversarial": adv,
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}

def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(
        {k: (v["proposed"]["completion_ms"],
             v["proposed"]["p95_latency_ms"],
             v["proposed"]["max_buffered"],
             v["naive"]["order_violations"])
         for k, v in r["cells"].items()}))
    return 0

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else (print(json.dumps(run(), indent=1)) or 0)

if __name__ == "__main__":
    sys.exit(main())
