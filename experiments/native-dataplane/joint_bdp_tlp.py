#!/usr/bin/env python3
"""Joint composition: BDP in-flight cap (#206) + tail probe (#207).

Each was measured alone: cap bounds queue delay/drop-tail, TLP
cuts final-flight recovery RTO->PTO. Unmeasured interaction:
under burst loss + jitter + reordering *simultaneously*
(WAN-emulation-style impairments in a seeded model, NOT WAN/
netem, no hosts/cost), does cap+TLP together still cut tail
recovery p99 without inflating retransmissions (probe +
spurious dupack rtx) or breaking throughput (completion)?
Ablations cap-only / tlp-only / legacy paired on same seeds.

Model: 4096 frames, 100 Mb/s, 1280 B, RTT base 80 ms
(BDP 781), buffer 256, batch pacing 16, mu_est 1.1x (the
#206 stress cell). Impairments, all at once, pre-drawn per
seq for pairing: Gilbert-Elliott burst loss (mean burst ~8,
~1.5% mean), forward jitter U(0,12 ms), reordering: 2% of
frames +U(15,45 ms) extra forward delay. Range-SACK sweep every 20 ms (holes below max ACKed,
RACK guard hole older than SRTT+60 ms reorder window). Tail: no ACK progress for PTO=max(10,2*SRTT) and
nothing unsent -> probe = retransmit highest outstanding,
max 2/flight, probe ACK (nonce-checked) reveals holes;
RTO 1000 ms fallback. Legacy: W=8192, no TLP.
Gate: docs/JOINT-BDP-TLP-GATE.md. No WAN/95%/ZK claim;
1-hop not anonymous vs relay; PIR control-only; cache separate.
"""
import argparse, heapq, json, math, random, sys
from collections import deque
from inflight_cap import MU, Sender, window_cap

RTT = 80.0
N = 4096
BUFFER = 256
BATCH = 16
MU_FACTOR = 1.1
RTO = 1000.0
REORDER_WINDOW = 60.0  # RACK guard: max jitter+reorder extra
MODES = ("legacy", "cap_only", "tlp_only", "joint")


def pto_ms(srtt):
    if not (srtt > 0) or math.isnan(srtt):
        raise ValueError("invalid SRTT: fail closed")
    return max(10.0, 2.0 * srtt)


class ProbeAckGuard:
    """#207 tamper rule: probe ACK needs live nonce + cum<=sent."""
    def __init__(self):
        self.nonce = None
        self.ignored = 0

    def arm(self, nonce):
        self.nonce = nonce

    def accept(self, nonce, cumulative, sent):
        if self.nonce is None or nonce != self.nonce \
                or not (0 <= cumulative <= sent):
            self.ignored += 1
            return False
        self.nonce = None  # replay of same ACK is ignored
        return True


def impairments(seed, n=N):
    """Pre-drawn per-seq first-attempt fate, paired across modes."""
    rng = random.Random(seed)
    lost, jit, reord = [], [], []
    bad = False
    for _ in range(n):
        bad = (rng.random() >= 0.125) if bad else (rng.random() < 0.0022)
        lost.append(rng.random() < (0.85 if bad else 0.001))
        jit.append(rng.uniform(0, 12.0))
        reord.append(rng.uniform(15, 45.0) if rng.random() < 0.02 else 0.0)
    return lost, jit, reord


def simulate(mode, seed=20261217, n=N):
    if mode not in MODES:
        raise ValueError("unknown mode: fail closed")
    cap = mode in ("cap_only", "joint")
    tlp = mode in ("tlp_only", "joint")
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
    heapq.heappush(events, (20.0, 7, -1, 0))  # SACK sweep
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
                         and t - send_t[s_] > srtt + REORDER_WINDOW]:
                mark_lost(hole)
            if delivered < n:
                heapq.heappush(events, (t + 20.0, 7, -1, 0))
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
    return {"mode": mode, "seed": seed, "complete": delivered == n,
            "completion_ms": round(completion, 1) if completion else None,
            "recovery_ms": round(completion - ideal, 1) if completion else None,
            "rtx_frames": rtx_frames, "probes": probes,
            "drops_queue": drops_queue,
            "rtx_ratio": round(rtx_frames / n, 4)}


def pct(xs, q):
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * len(xs)))], 1)


def run(seeds=range(40)):
    per = {m: [simulate(m, 20261217 + s) for s in seeds] for m in MODES}
    agg = {}
    for m, rows in per.items():
        agg[m] = {
            "complete": all(r["complete"] for r in rows),
            "completion_p50": pct([r["completion_ms"] for r in rows], .5),
            "recovery_p50": pct([r["recovery_ms"] for r in rows], .5),
            "recovery_p99": pct([r["recovery_ms"] for r in rows], .99),
            "rtx_mean": round(sum(r["rtx_frames"] for r in rows) / len(rows), 1),
            "probes_mean": round(sum(r["probes"] for r in rows) / len(rows), 2),
            "drops_mean": round(sum(r["drops_queue"] for r in rows) / len(rows), 1)}
    # tamper: forged probe ACKs + forged window ACKs + invalid SRTT
    g = ProbeAckGuard(); g.arm(12345)
    for i in range(1000):
        g.accept(99999 + i, cumulative=10**9, sent=N)
    replay_ok = g.accept(12345, cumulative=10, sent=N)
    replay_ignored = not g.accept(12345, cumulative=10, sent=N)
    s = Sender(window_cap(MU * MU_FACTOR, RTT))
    for _ in range(1000):
        s.on_ack(known=False)
    rejected = 0
    for bad in (0, -5, float("nan")):
        try:
            pto_ms(bad)
        except ValueError:
            rejected += 1
    j, leg = agg["joint"], agg["legacy"]
    gate = (
        all(v["complete"] for v in agg.values())
        and j["recovery_p99"] <= 0.70 * leg["recovery_p99"]
        and j["recovery_p99"] <= agg["cap_only"]["recovery_p99"]
        and j["rtx_mean"] <= 1.10 * leg["rtx_mean"] + 4
        and j["completion_p50"] <= 1.03 * leg["completion_p50"]
        and j["drops_mean"] < leg["drops_mean"]
        and g.ignored == 1001 and replay_ok and replay_ignored
        and s.inflight == 0 and s.forged_ignored == 1000
        and rejected == 3)
    return {"model": "seeded burst+jitter+reorder, NOT WAN/netem",
            "trials_per_mode": len(per["joint"]), "agg": agg,
            "tamper": {"forged_probe_ack_ignored": g.ignored,
                       "forged_window_ack_ignored": s.forged_ignored,
                       "invalid_srtt_rejected": rejected},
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
    return selftest() if a.selftest else \
        (print(json.dumps(run(), indent=1)) or 0)


if __name__ == "__main__":
    sys.exit(main())
