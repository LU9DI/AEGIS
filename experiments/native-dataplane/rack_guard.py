#!/usr/bin/env python3
"""RACK guard: last-send timestamp + 20 ms reorder window.

Gap found composing #208: its SACK sweep marks a hole lost when
t - FIRST_send > SRTT + 60 ms, so a retransmitted frame is
re-marked lost on later sweeps before its ACK can return --
spurious rtx cascade (sweep 20->5 ms alone: rtx 271->1066).
RACK (#201) needs the LAST send time. With last-send the guard
can shrink: primary guard=20 ms + 5 ms sweep vs joint #208
(first-send, 60 ms, 20 ms sweep), sensitivity 40/30/25/15 ms.
Guard 15 ms and below re-enters spurious territory (reorder
U(15,45)+jitter U(0,12) in model). Paired seeded model,
identical impairments to #208, NOT WAN/netem, no hosts/cost.
Dedupe 2026-12-17: no adaptive-reorder/ACK-triggered code in
repo; rtx already priority inside window (credit = no-op,
measured, not shipped). Gate: docs/RACK-GUARD-GATE.md.
No WAN/95%/ZK claim; 1-hop not anonymous vs relay; PIR
control-only; cache separate.
"""
import argparse, heapq, json, math, random, sys
from collections import deque
from inflight_cap import MU, Sender, window_cap
from joint_bdp_tlp import (BUFFER, BATCH, MU_FACTOR, N, REORDER_WINDOW,
                           RTT, RTO, ProbeAckGuard, impairments, pct,
                           pto_ms)


def hole_eligible(t, last_send, srtt, guard_ms):
    """Fail-closed RACK eligibility (authenticated SACK only)."""
    if not (srtt > 0) or math.isnan(srtt) or guard_ms is None \
            or not (0 < guard_ms <= 60):
        raise ValueError("invalid srtt/guard: fail closed")
    return t - last_send > srtt + guard_ms


def simulate_guard(guard_ms, seed=20261217, n=N):
    if guard_ms not in (None, 40.0, 30.0, 25.0, 20.0, 15.0):
        raise ValueError("unknown guard: fail closed")
    cap = tlp = True  # joint #208; guard None reproduces it exactly
    lost1, jit, reord = impairments(seed, n)
    rng = random.Random(seed ^ 0x5EED)   # rtx-attempt fate
    mu_est = MU * MU_FACTOR
    w = window_cap(mu_est, RTT) if cap else 8192
    sender = Sender(w)
    guard = ProbeAckGuard()
    departures, last_dep = deque(), 0.0
    events = [(0.0, 2, -1, 0)]           # t,kind,seq,aux
    next_seq = delivered = 0
    outstanding = {}                     # seq -> send t (first/last)
    acked = set()
    rtx_queue, in_rtx = deque(), set()
    send_t = {}
    max_acked = -1
    rtx_frames = probes = drops_queue = 0
    last_progress = 0.0
    probes_this_flight = 0
    completion = None
    srtt = RTT
    timer_gen = 0

    def enqueue(t):
        nonlocal last_dep, drops_queue
        while departures and departures[0] <= t:
            departures.popleft()
        if len(departures) >= BUFFER:
            drops_queue += 1
            return None
        start = max(t, last_dep)
        last_dep = start + 1.0 / MU
        departures.append(last_dep)
        return last_dep

    def arm_timer(t):
        nonlocal timer_gen
        timer_gen += 1
        wait = pto_ms(srtt) if tlp else RTO
        heapq.heappush(events, (t + wait, 5, -1, timer_gen))

    def transmit(t, seq, is_rtx, is_probe=False):
        nonlocal rtx_frames, probes
        sender.on_send()
        outstanding[seq] = t
        send_t.setdefault(seq, t)
        if is_rtx:
            rtx_frames += 1
        if is_probe:
            probes += 1
            guard.arm(seq * 2654435761 % 2**32)
        first = not is_rtx
        lost = lost1[seq] if first else rng.random() < 0.01
        dep = None if lost else enqueue(t)
        if dep is None:
            return  # silent: dupack / probe / RTO must recover
        fwd = dep + RTT / 2 + (jit[seq] + reord[seq] if first
                               else rng.uniform(0, 12.0))
        kind = 6 if is_probe else 0
        heapq.heappush(events, (fwd + RTT / 2, kind, seq, 0))

    def try_send(t):
        nonlocal next_seq
        sent = 0
        while sender.can_send() and sent < BATCH and \
                (rtx_queue or next_seq < n):
            if rtx_queue:
                seq = rtx_queue.popleft(); in_rtx.discard(seq)
                if seq in acked:
                    continue        # spurious rtx: already delivered
                transmit(t, seq, is_rtx=True)
            else:
                transmit(t, next_seq, is_rtx=False); next_seq += 1
            sent += 1

    def mark_lost(seq):
        if seq in acked and seq in outstanding:
            del outstanding[seq]; sender.on_ack(); return
        if seq in outstanding:
            del outstanding[seq]
            sender.on_ack()
            if seq not in in_rtx:
                rtx_queue.append(seq); in_rtx.add(seq)

    def on_ack(t, seq):
        nonlocal delivered, completion, last_progress, srtt, max_acked
        nonlocal probes_this_flight
        if seq in acked:            # duplicate ACK frees spurious rtx
            if seq in outstanding:
                del outstanding[seq]; sender.on_ack()
            return
        acked.add(seq); delivered += 1
        max_acked = max(max_acked, seq)
        if seq in outstanding:
            sample = t - outstanding.pop(seq)
            srtt = 0.875 * srtt + 0.125 * min(sample, 4 * RTT)
            sender.on_ack()
        last_progress = t
        probes_this_flight = 0
        arm_timer(t)
        if delivered == n:
            completion = t - RTT / 2
            return

    arm_timer(0.0)
    heapq.heappush(events, (20.0 if guard_ms is None else 5.0, 7, -1, 0))
    _ev = 0
    while events and delivered < n:
        _ev += 1
        if _ev > 500000:
            raise RuntimeError(f"event cap t={events[0][0]:.0f} delivered={delivered} "
                               f"out={len(outstanding)} rtxq={len(rtx_queue)} "
                               f"events={sorted(events)[:4]} gen={timer_gen}")
        t, kind, seq, aux = heapq.heappop(events)
        if kind == 2:
            try_send(t)
            if delivered < n:
                heapq.heappush(events, (t + BATCH / mu_est, 2, -1, 0))
        elif kind == 0:
            on_ack(t, seq)
        elif kind == 6:      # probe ACK: nonce + SACK hole reveal
            nonce = seq * 2654435761 % 2**32
            if guard.accept(nonce, cumulative=seq + 1, sent=next_seq):
                on_ack(t, seq)
                for hole in sorted(s for s in outstanding if s < seq):
                    mark_lost(hole)
        elif kind == 7:      # range-SACK sweep: all eligible holes
            for hole in [s_ for s_ in outstanding
                         if s_ < max_acked - 2
                         and t - (send_t[s_] if guard_ms is None else outstanding[s_]) > srtt + (REORDER_WINDOW if guard_ms is None else guard_ms)]:
                mark_lost(hole)
            if delivered < n:
                heapq.heappush(events, (t + (20.0 if guard_ms is None else 5.0), 7, -1, 0))
        elif kind == 5:      # PTO / RTO timer
            if aux != timer_gen or delivered >= n:
                continue
            if not outstanding:
                arm_timer(t)   # rtx in flight/queued: keep watchdog
                continue
            if tlp and next_seq >= n and probes_this_flight < 2:
                probes_this_flight += 1
                hi = max(outstanding)
                # probe retransmits highest outstanding; free its
                # slot first so window accounting stays exact
                del outstanding[hi]; sender.on_ack()
                transmit(t, hi, is_rtx=True, is_probe=True)
                arm_timer(t)
            elif t - last_progress >= RTO or not tlp:
                mark_lost(min(outstanding))
                arm_timer(t)
            else:            # PTO spent, wait out the RTO
                heapq.heappush(events,
                               (last_progress + RTO, 5, -1, timer_gen))
    ideal = n / MU + RTT / 2
    return {"guard_ms": guard_ms, "seed": seed, "complete": delivered == n,
            "completion_ms": round(completion, 1) if completion else None,
            "recovery_ms": round(completion - ideal, 1) if completion else None,
            "rtx_frames": rtx_frames, "probes": probes,
            "drops_queue": drops_queue,
            "rtx_ratio": round(rtx_frames / n, 4)}



def run(seeds=range(40)):
    agg = {}
    for guard in (None, 40.0, 30.0, 25.0, 20.0, 15.0):
        rows = [simulate_guard(guard, 20261217 + s) for s in seeds]
        agg["joint208" if guard is None else str(int(guard))] = {
            "complete": all(r["complete"] for r in rows),
            "completion_p50": pct([r["completion_ms"] for r in rows], .5),
            "recovery_p50": pct([r["recovery_ms"] for r in rows], .5),
            "recovery_p99": pct([r["recovery_ms"] for r in rows], .99),
            "rtx_mean": round(sum(r["rtx_frames"] for r in rows)/len(rows), 1),
            "probes_mean": round(sum(r["probes"] for r in rows)/len(rows), 2),
            "drops_mean": round(sum(r["drops_queue"] for r in rows)/len(rows), 1)}
    g = ProbeAckGuard(); g.arm(12345)
    for i in range(1000):
        g.accept(99999 + i, cumulative=10**9, sent=N)
    replay_ok = g.accept(12345, cumulative=10, sent=N)
    replay_ignored = not g.accept(12345, cumulative=10, sent=N)
    rejected = 0
    for bad in ((0, 20.0), (80.0, 0), (80.0, 61.0), (float("nan"), 20.0)):
        try:
            hole_eligible(1000.0, 0.0, bad[0], bad[1])
        except ValueError:
            rejected += 1
    base, g20 = agg["joint208"], agg["20"]
    gate = (all(v["complete"] for v in agg.values())
            and g20["recovery_p99"] <= 0.90 * base["recovery_p99"]
            and g20["rtx_mean"] <= 0.60 * base["rtx_mean"]
            and g20["drops_mean"] <= base["drops_mean"] + 1
            and g20["completion_p50"] <= base["completion_p50"]
            and g.ignored == 1001 and replay_ok and replay_ignored
            and rejected == 4)
    return {"model": "seeded burst+jitter+reorder, NOT WAN/netem",
            "trials_per_guard": len(list(seeds)), "agg": agg,
            "tamper": {"forged_probe_ack_ignored": g.ignored,
                       "invalid_guard_rejected": rejected},
            "gate": "PASS" if gate else "FAIL",
            "non_claims": ["not WAN", "not 95% of surface proven",
                           "no ZK", "1-hop not anonymous vs relay",
                           "PIR control-only"],
            "cache_hit": {"wire_bulk_bytes": 0, "reported": "SEPARATE"}}


def selftest():
    r = run()
    assert r["gate"] == "PASS", json.dumps(r, indent=1)
    print("selftest PASS", json.dumps(r["agg"]))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    return selftest() if a.selftest else (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
