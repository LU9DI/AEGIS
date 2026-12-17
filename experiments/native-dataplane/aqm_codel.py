#!/usr/bin/env python3
"""CoDel AQM vs tail-drop at a relay egress queue (bufferbloat).

Unmeasured gap after #206/#208/#215: the BDP in-flight cap bounds
queue delay only for a cooperating sender that knows mu. When the
egress queue is filled by aggregate/cross traffic (8 AIMD bulk flows
here), an interactive packet behind a full 1024-frame tail-drop
buffer waits ~105 ms at 100 Mb/s. This measures a CoDel-style AQM
(target sojourn 5 ms, interval 100 ms, drop from head on the
classic interval/sqrt(count) schedule) and the same schedule with
ECN marking instead of dropping (DCTCP-style alpha response at the
sender), paired seeded model, identical arrivals per seed.
Warm start at aggregate cwnd 1120 (> BDP 781), first 2 s excluded
from stats (steady state). NOT WAN/netem, no hosts/cost.
No WAN/95%/ZK claim; 1-hop not anonymous vs relay; PIR control-only.
Gate: docs/AQM-CODEL-GATE.md.
"""
import argparse, heapq, json, random
from collections import deque

SVC = 0.1024          # ms/frame: 1280 B at 100 Mb/s
BUF = 1024            # frames (~105 ms tail-drop sojourn)
DUR = 20000.0         # ms simulated
WARMUP = 2000.0       # ms excluded from stats
BASE_RTT = 80.0
NF = 8                # aggregate AIMD bulk flows
TARGET = 5.0          # CoDel target sojourn ms
INTERVAL = 100.0      # CoDel interval ms
MODES = ("taildrop", "codel", "ecn")


def simulate(mode, seed=1, buf=BUF, target=TARGET, dur=DUR):
    if mode not in MODES or buf <= 0 or target <= 0:
        raise ValueError("invalid mode/buf/target: fail closed")
    rng = random.Random(seed)
    queue = deque()
    in_service = None
    dep_t = None
    cwnd = [140.0] * NF
    inflight = [0] * NF
    next_send = [i * 0.01 for i in range(NF)]
    last_cut = [-1e18] * NF
    next_int = 10.0
    acks = []           # heap (time, seq, kind, flow)
    ack_seq = 0
    int_delays = []
    bulk_done = drops = marks = maxq = 0
    first_above = None
    dropping = False
    drop_next = None
    drop_count = 0
    alpha = [0.0] * NF
    win_m = [0] * NF
    win_t = [0] * NF
    last_win = 0.0
    t = 0.0

    def notify(now, kind, f):
        nonlocal ack_seq
        ack_seq += 1
        heapq.heappush(acks, (now + BASE_RTT / 2 + rng.uniform(0, 4),
                              ack_seq, kind, f))

    def start_service(now):
        nonlocal in_service, dep_t, first_above, dropping
        nonlocal drop_next, drop_count, drops, marks
        while queue:
            arr, kind, mk, f = queue[0]
            if mode != "taildrop" and kind == "bulk":
                sojourn = now - arr
                if sojourn < target or len(queue) <= 2:
                    first_above = None
                    dropping = False
                elif first_above is None:
                    first_above = now + INTERVAL
                elif now >= first_above:
                    do = False
                    if not dropping:
                        dropping = True
                        drop_count = 1
                        drop_next = now + INTERVAL
                        do = True
                    elif now >= drop_next:
                        drop_count += 1
                        drop_next = now + INTERVAL / drop_count ** 0.5
                        do = True
                    if do:
                        queue.popleft()
                        if mode == "codel":
                            drops += 1
                            notify(now, "drop", f)
                            continue
                        marks += 1
                        queue.appendleft((arr, kind, True, f))
            in_service = queue.popleft()
            dep_t = now + SVC
            return
        in_service = None
        dep_t = None

    while t < dur:
        cand = next_int
        if dep_t is not None and dep_t < cand:
            cand = dep_t
        if acks and acks[0][0] < cand:
            cand = acks[0][0]
        for f in range(NF):
            if inflight[f] < cwnd[f] and next_send[f] < cand:
                cand = next_send[f]
        t = cand
        if t >= dur:
            break
        while acks and acks[0][0] <= t + 1e-9:
            _, _, kind, f = heapq.heappop(acks)
            inflight[f] = max(0, inflight[f] - 1)
            if kind == "drop":
                if t - last_cut[f] >= BASE_RTT:
                    cwnd[f] = max(8.0, cwnd[f] * 0.5)
                    last_cut[f] = t
            else:
                cwnd[f] += 1.0 / max(1.0, cwnd[f])
                win_t[f] += 1
                if kind == "mark":
                    win_m[f] += 1
        if mode == "ecn" and t - last_win >= BASE_RTT:
            for f in range(NF):
                frac = win_m[f] / max(1, win_t[f])
                alpha[f] = 0.875 * alpha[f] + 0.125 * frac
                cwnd[f] = max(8.0, cwnd[f] * (1 - alpha[f] / 2))
                win_m[f] = win_t[f] = 0
            last_win = t
        if dep_t is not None and dep_t <= t + 1e-9:
            arr, kind, mk, f = in_service
            in_service = None
            dep_t = None
            if kind == "int":
                if t >= WARMUP:
                    int_delays.append(t - arr)
            else:
                if t >= WARMUP:
                    bulk_done += 1
                notify(t, "mark" if mk else "ack", f)
            start_service(t)
        if next_int <= t + 1e-9:
            if len(queue) < buf:
                queue.append((t, "int", False, -1))
            else:
                drops += 1
            next_int += 20.0 + rng.uniform(-2, 2)
            if in_service is None:
                start_service(t)
        for f in range(NF):
            if inflight[f] < cwnd[f] and next_send[f] <= t + 1e-9:
                inflight[f] += 1
                if len(queue) < buf:
                    queue.append((t, "bulk", False, f))
                else:
                    drops += 1
                    notify(t, "drop", f)
                next_send[f] = t + BASE_RTT / max(1.0, cwnd[f])
                if in_service is None:
                    start_service(t)
        if len(queue) > maxq:
            maxq = len(queue)

    int_delays.sort()

    def pct(p):
        return round(int_delays[min(len(int_delays) - 1,
                                     int(p * len(int_delays)))], 2)

    return {"mode": mode, "seed": seed, "int_p50_ms": pct(0.5),
            "int_p99_ms": pct(0.99), "bulk_done": bulk_done,
            "drops": drops, "marks": marks, "max_queue": maxq}


def run(seeds=(1, 42, 777)):
    out = {}
    for mode in MODES:
        rows = [simulate(mode, s) for s in seeds]
        out[mode] = {
            "int_p50_ms": max(r["int_p50_ms"] for r in rows),
            "int_p99_ms": max(r["int_p99_ms"] for r in rows),
            "bulk_done_min": min(r["bulk_done"] for r in rows),
            "drops_max": max(r["drops"] for r in rows),
            "marks_max": max(r["marks"] for r in rows),
            "max_queue": max(r["max_queue"] for r in rows),
            "rows": rows,
        }
    out["sensitivity_buf256_taildrop"] = simulate("taildrop", 1, buf=256)
    out["sensitivity_buf256_codel"] = simulate("codel", 1, buf=256)
    return out


def gate(r):
    td, cd, ec = r["taildrop"], r["codel"], r["ecn"]
    return (
        td["int_p99_ms"] >= 90.0                 # gap reproduces
        and cd["int_p99_ms"] <= 20.0             # CoDel bounds tail
        and cd["int_p50_ms"] <= 2.0
        and cd["bulk_done_min"] >= 0.93 * td["bulk_done_min"]
        and ec["drops_max"] == 0                 # ECN: no loss
        and ec["bulk_done_min"] >= 0.97 * td["bulk_done_min"]
        and ec["int_p99_ms"] < td["int_p99_ms"]  # but weaker than drop
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    result = run()
    print(json.dumps(result, indent=1))
    print("GATE", "PASS" if gate(result) else "FAIL")
    if args.selftest and not gate(result):
        raise SystemExit(1)
