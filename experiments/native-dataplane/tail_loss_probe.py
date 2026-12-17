#!/usr/bin/env python3
"""Tail Loss Probe (TLP) for the 1-hop bulk plane.

Gap after #206: SACK/range-SACK (#199/#200/#204) only fires when a
later frame is ACKed. Loss in the final flight (app-limited tail,
end of object) generates no SACK hole, so recovery waits the full
RTO (1 s floor) even at 20 ms RTT -- tail latency, not throughput,
is the cost, and it hits every short object.

Slice (paired seeded event model, NOT WAN/netem, no hosts/cost):
legacy SACK+RTO vs SACK+TLP. PTO = max(10 ms, 2*SRTT) after the
last send with frames outstanding and no new data; probe =
retransmit of the highest outstanding frame, whose ACK reveals
the remaining holes for immediate retransmit. Budget: max 2
probes per flight, min PTO spacing, then RTO fallback -- a peer
cannot induce probe amplification. Probe ACKs must carry the
probe nonce and a cumulative point <= highest sent; forged or
replayed ACKs never cancel recovery or mark frames delivered.
Gate: docs/TAIL-LOSS-PROBE-GATE.md. No 95%-of-surface/WAN/ZK
claim; 1-hop not anonymous vs relay; PIR control-only; cache
hit reported separate, never averaged with miss.
"""
import argparse, heapq, hashlib, json, sys

SEND_MS = 1280 * 8 / 100e6 * 1000.0   # 1280 B at 100 Mb/s
RTO_MS = 1000.0                       # RFC 6298 floor
MAX_PROBES = 2
N = 512


def pto_ms(srtt_ms):
    if not (0 < srtt_ms <= 10000):
        raise ValueError("invalid srtt: fail closed")
    return max(10.0, 2.0 * srtt_ms)


class ProbeGuard:
    """Probe budget + ACK authentication state (tamper surface)."""
    def __init__(self, srtt_ms, secret=b"model-only"):
        self.pto = pto_ms(srtt_ms)
        self.secret, self.probes, self.last_probe = secret, 0, None
        self.nonce, self.delivered_marked, self.forged = None, 0, 0

    def try_probe(self, t, highest_sent):
        if self.probes >= MAX_PROBES:
            return None
        if self.last_probe is not None and t - self.last_probe < self.pto:
            return None
        self.probes += 1
        self.last_probe = t
        self.nonce = hashlib.sha256(
            self.secret + self.probes.to_bytes(4, "big")
            + highest_sent.to_bytes(8, "big")).hexdigest()[:16]
        return self.nonce

    def on_ack(self, nonce, cumulative, highest_sent):
        if nonce != self.nonce or not (0 <= cumulative <= highest_sent):
            self.forged += 1
            return False
        if cumulative > self.delivered_marked:   # replay = idempotent
            self.delivered_marked = cumulative
        return True


def simulate(mode, rtt_ms=80.0, tail_loss=0, probe_lost=0,
             ack_delay_ms=0.0, mid_loss=False, n=N):
    pto = pto_ms(rtt_ms)
    lost = set(range(n - tail_loss, n)) if tail_loss else set()
    if mid_loss:
        lost.add(n - 100)
    outstanding, delivered, rtx_inflight = set(), set(), set()
    probes = rtx = spurious = 0
    completion = None
    last_send = (n - 1) * SEND_MS
    ev = []          # (t, kind, seq, payload) 0 ack 1 deliver 2 pto 3 rto 4 probe-ack
    for seq in range(n):
        outstanding.add(seq)
        if seq not in lost:
            heapq.heappush(ev, (seq * SEND_MS + rtt_ms / 2, 1, seq, None))
            heapq.heappush(ev, (seq * SEND_MS + rtt_ms + ack_delay_ms,
                                0, seq, None))
    heapq.heappush(ev, (last_send + RTO_MS, 3, -1, None))
    if mode == "tlp":
        heapq.heappush(ev, (last_send + pto, 2, 0, None))

    def retransmit(t, seq):
        nonlocal rtx
        if seq in rtx_inflight or seq in delivered:
            return
        rtx_inflight.add(seq); rtx += 1
        heapq.heappush(ev, (t + rtt_ms / 2, 1, seq, None))
        heapq.heappush(ev, (t + rtt_ms, 0, seq, None))

    while ev and completion is None:
        t, kind, seq, payload = heapq.heappop(ev)
        if kind == 1:                       # receiver delivery
            if seq in delivered:
                spurious += 1
            delivered.add(seq)
            if len(delivered) == n:
                completion = t
        elif kind == 0:                     # ACK at sender
            outstanding.discard(seq)
            for hole in sorted(s for s in outstanding if s < seq):
                retransmit(t, hole)         # SACK hole
        elif kind == 2:                     # PTO fires
            if outstanding and probes < MAX_PROBES:
                probes += 1
                probe_seq = max(outstanding)
                if probes <= probe_lost:    # probe itself lost
                    heapq.heappush(ev, (t + pto, 2, probes, None))
                else:
                    rtx += 1
                    heapq.heappush(ev, (t + rtt_ms / 2, 1, probe_seq, None))
                    heapq.heappush(ev, (t + rtt_ms, 4, probe_seq, None))
        elif kind == 4:                     # probe ACK: holes known
            outstanding.discard(seq)
            for hole in sorted(outstanding):
                retransmit(t, hole)
        else:                               # RTO fallback
            for hole in sorted(outstanding):
                retransmit(t, hole)
    return {"mode": mode, "rtt_ms": rtt_ms, "tail_loss": tail_loss,
            "probe_lost": probe_lost, "ack_delay_ms": ack_delay_ms,
            "mid_loss": mid_loss, "complete": completion is not None,
            "completion_ms": round(completion, 1) if completion else None,
            "probes": probes, "rtx_frames": rtx, "spurious": spurious}


def run():
    cells = {}
    for rtt in (20.0, 80.0, 150.0):
        for tail in (1, 4, 16):
            cells[f"rtt{rtt:g}_tail{tail}"] = {
                m: simulate(m, rtt, tail) for m in ("legacy", "tlp")}
    extra = {
        "probe_lost1": {m: simulate(m, 80.0, 4, probe_lost=1)
                        for m in ("legacy", "tlp")},
        "no_loss": {m: simulate(m, 80.0, 0) for m in ("legacy", "tlp")},
        "ack_jitter": {m: simulate(m, 80.0, 0, ack_delay_ms=160.0)
                       for m in ("legacy", "tlp")},
        "mid_loss": {m: simulate(m, 80.0, 0, mid_loss=True)
                     for m in ("legacy", "tlp")},
    }
    g = ProbeGuard(80.0)
    nonce = g.try_probe(1000.0, N - 1)
    forged_ok = all(not g.on_ack("deadbeefdeadbeef", N, N - 1)
                    for _ in range(1000))
    replay_ok = (g.on_ack(nonce, 400, N - 1)
                 and g.on_ack(nonce, 400, N - 1)
                 and g.delivered_marked == 400)
    budget_ok = (g.try_probe(1000.0 + g.pto - 1, N - 1) is None
                 and g.try_probe(1000.0 + g.pto, N - 1) is not None
                 and g.try_probe(1000.0 + 3 * g.pto, N - 1) is None)
    rejected = sum(1 for bad in (0, -1, 10001)
                   if _raises(bad))
    gate = (
        all(v["complete"] for c in cells.values() for v in c.values())
        and all(c["legacy"]["completion_ms"] - c["tlp"]["completion_ms"]
                >= 400 for c in cells.values())
        and all(c["tlp"]["probes"] == 1 for c in cells.values())
        and extra["probe_lost1"]["legacy"]["completion_ms"]
            - extra["probe_lost1"]["tlp"]["completion_ms"] >= 200
        and extra["no_loss"]["tlp"]["probes"] == 0
        and extra["no_loss"]["tlp"]["completion_ms"]
            == extra["no_loss"]["legacy"]["completion_ms"]
        and extra["ack_jitter"]["tlp"]["probes"] <= 1
        and extra["ack_jitter"]["tlp"]["completion_ms"]
            == extra["ack_jitter"]["legacy"]["completion_ms"]
        and extra["mid_loss"]["tlp"]["probes"] == 0
        and abs(extra["mid_loss"]["tlp"]["completion_ms"]
                - extra["mid_loss"]["legacy"]["completion_ms"]) <= 1.0
        and forged_ok and g.forged == 1000 and replay_ok and budget_ok
        and rejected == 3)
    return {"model": "paired seeded event model, NOT WAN/netem",
            "pto_ms": {str(r): pto_ms(r) for r in (20.0, 80.0, 150.0)},
            "rto_ms": RTO_MS, "cells": cells, "extra": extra,
            "adversarial": {"forged_ack_ignored": g.forged,
                            "replay_idempotent": replay_ok,
                            "probe_budget_enforced": budget_ok,
                            "invalid_srtt_rejected": rejected},
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def _raises(srtt):
    try:
        pto_ms(srtt)
        return False
    except ValueError:
        return True


def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(
        {k: (v["legacy"]["completion_ms"], v["tlp"]["completion_ms"])
         for k, v in r["cells"].items()}))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else \
        (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
