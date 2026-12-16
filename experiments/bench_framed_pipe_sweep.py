#!/usr/bin/env python3
"""P0 follow-up: pipelining depth sweep + loss/CPU/memory/TTFB harness.

Registered in AEGIS-PIR-TRANSPORT-P0-2026-12-15.md (sweep section)
before measurement. Same fixture/transport as bench_framed_rtt_pipe:
N=10,000 x 1 KiB, native nodes as separate processes, bench-local
delay proxy 10 ms/direction (20 ms RTT) in front of PIR nodes AND
the direct_framed baseline alike. Each round moves 64 records,
chunked by depth in {1,2,4,8,16,32,64}; PIR via fetch_many
(depth 1 = fetch), direct via pipelined framed sends of same depth.
Exact records asserted. Extra harness, same run:
- stall injection: second proxy set where each forwarded chunk has
  seeded p=0.02 chance of +40 ms extra delay (app-level, loss-LIKE
  head-of-line stall; NOT packet loss, no TCP retransmit/congestion
  emulation), depths 8 and 32, PIR and direct.
- CPU/memory: /proc utime+stime and VmRSS deltas for both node
  processes and client rusage over the whole run (node A also hosts
  the direct responder; attribution is raw, not per-record).
- TTFB: raw framed probes at depth 8 through the delay proxies:
  time to first answer byte vs full batch, PIR (both nodes) and
  direct, exact records verified.
Fixed-delay loopback only: not a WAN/congestion/loss claim.
Run: PYTHONPATH=src python3 experiments/bench_framed_pipe_sweep.py
"""
from __future__ import annotations
import json, os, queue, random, resource, select, socket, statistics
import sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient,
    make_query_pair)

N, R, TOTAL, ROUNDS, WARMUP, DELAY = 10_000, 1024, 64, 7, 2, 0.010
DEPTHS = [1, 2, 4, 8, 16, 32, 64]
STALL_P, STALL_S, SEED = 0.02, 0.040, 20261215


def _pump(src, dst, rng=None):
    q: queue.Queue = queue.Queue()

    def reader():
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                extra = STALL_S if (rng and rng.random() < STALL_P) else 0.0
                q.put((time.monotonic() + DELAY + extra, chunk))
        except OSError:
            pass
        q.put(None)

    def writer():
        while True:
            item = q.get()
            if item is None:
                break
            release, chunk = item
            wait = release - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                dst.sendall(chunk)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    threading.Thread(target=reader, daemon=True).start()
    threading.Thread(target=writer, daemon=True).start()


def proxy(target_port, stall=False):
    listener = socket.create_server(("127.0.0.1", 0))
    rng = random.Random(SEED + target_port) if stall else None

    def accept_loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            conn.setsockopt(6, 1, 1)
            upstream = socket.create_connection(
                ("127.0.0.1", target_port), timeout=30)
            upstream.setsockopt(6, 1, 1)
            _pump(conn, upstream, rng)
            _pump(upstream, conn, rng)

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener.getsockname()[1]


def proc_snapshot(pid):
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(") ", 1)[1].split()
    ticks = int(parts[11]) + int(parts[12])  # utime+stime
    rss_kib = 0
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss_kib = int(line.split()[1])
    return {"cpu_s": ticks / os.sysconf("SC_CLK_TCK"), "rss_mib": rss_kib / 1024}


def median_p95(ts):
    s = sorted(ts)
    return (round(statistics.median(s) * 1e3, 2),
            round(s[min(len(s) - 1, int(0.95 * len(s)))] * 1e3, 2))


def main():
    records = make_records(N, R)
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a.get("native") and info_b.get("native")
    ports = {"a": proxy(framed_a), "b": proxy(framed_b),
             "direct": proxy(direct_port)}
    stall_ports = {"a": proxy(framed_a, True), "b": proxy(framed_b, True),
                   "direct": proxy(direct_port, True)}
    frame = 4 + R
    cpu0 = {p: proc_snapshot(p) for p in (proc_a.pid, proc_b.pid)}
    ru0 = resource.getrusage(resource.RUSAGE_SELF)
    clients, socks = {}, {}
    for tag, pp in (("clean", ports), ("stall", stall_ports)):
        clients[tag] = PirFramedClient(
            (("127.0.0.1", pp["a"]), ("127.0.0.1", pp["b"])), N, R)
        s = socket.create_connection(("127.0.0.1", pp["direct"]), timeout=30)
        s.setsockopt(6, 1, 1)
        socks[tag] = s

    def pir(tag, depth, idxs):
        c = clients[tag]
        for k in range(0, TOTAL, depth):
            part = idxs[k:k + depth]
            got = ([c.fetch(part[0])] if depth == 1
                   else c.fetch_many(part))
            assert got == [records[i] for i in part]

    def direct(tag, depth, idxs):
        s = socks[tag]
        for k in range(0, TOTAL, depth):
            part = idxs[k:k + depth]
            s.sendall(b"".join(PIR_FRAME_QUERY_HEADER
                               + i.to_bytes(4, "big") for i in part))
            buf = b""
            while len(buf) < frame * depth:
                chunk = s.recv(frame * depth - len(buf))
                assert chunk
                buf += chunk
            for j, idx in enumerate(part):
                p = buf[j * frame:(j + 1) * frame]
                assert p[:4] == PIR_FRAME_ANSWER_HEADER
                assert p[4:] == records[idx]

    variants = ([(f"pir_d{d}", lambda i, d=d: pir("clean", d, i))
                 for d in DEPTHS]
                + [(f"direct_d{d}", lambda i, d=d: direct("clean", d, i))
                   for d in DEPTHS]
                + [(f"pir_stall_d{d}", lambda i, d=d: pir("stall", d, i))
                   for d in (8, 32)]
                + [(f"direct_stall_d{d}",
                    lambda i, d=d: direct("stall", d, i)) for d in (8, 32)])
    times = {name: [] for name, _ in variants}
    try:
        for rnd in range(ROUNDS + WARMUP):
            idxs = [((rnd * TOTAL + k) * 7919) % N for k in range(TOTAL)]
            rot = rnd % len(variants)
            for name, fn in variants[rot:] + variants[:rot]:
                t = time.perf_counter()
                fn(idxs)
                if rnd >= WARMUP:
                    times[name].append(time.perf_counter() - t)
        ttfb = ttfb_probe(ports, records)
    finally:
        for c in clients.values():
            c.close()
        for s in socks.values():
            s.close()
        cpu1 = {p: proc_snapshot(p) for p in (proc_a.pid, proc_b.pid)}
        proc_a.terminate()
        proc_b.terminate()
    ru1 = resource.getrusage(resource.RUSAGE_SELF)

    out = {"n": N, "record_bytes": R, "records_per_round": TOTAL,
           "rounds": ROUNDS, "delay_ms_per_direction": DELAY * 1e3,
           "stall": {"p_per_chunk": STALL_P, "extra_ms": STALL_S * 1e3,
                     "seed": SEED},
           "loadavg": [round(x, 2) for x in os.getloadavg()]}
    for name, ts in times.items():
        p50, p95 = median_p95(ts)
        out[name] = {"records_s_median": round(TOTAL / statistics.median(ts), 1),
                     "round_p50_ms": p50, "round_p95_ms": p95}
    pir_rates = {d: out[f"pir_d{d}"]["records_s_median"] for d in DEPTHS}
    best = max(pir_rates.values())
    out["pir_knee_depth_90pct_of_best"] = min(
        d for d in DEPTHS if pir_rates[d] >= 0.9 * best)
    out["pir_d32_vs_d8"] = round(pir_rates[32] / pir_rates[8], 3)
    out["pir_vs_direct_same_depth"] = {
        str(d): round(pir_rates[d] / out[f"direct_d{d}"]["records_s_median"], 4)
        for d in DEPTHS}
    out["stall_retention"] = {
        f"{kind}_d{d}": round(
            out[f"{kind}_stall_d{d}"]["records_s_median"]
            / out[f"{kind}_d{d}"]["records_s_median"], 3)
        for kind in ("pir", "direct") for d in (8, 32)}
    out["ttfb_depth8"] = ttfb
    out["cpu_mem"] = {
        "node_a": {"cpu_s_delta": round(cpu1[proc_a.pid]["cpu_s"]
                                        - cpu0[proc_a.pid]["cpu_s"], 2),
                   "rss_mib_end": round(cpu1[proc_a.pid]["rss_mib"], 1)},
        "node_b": {"cpu_s_delta": round(cpu1[proc_b.pid]["cpu_s"]
                                        - cpu0[proc_b.pid]["cpu_s"], 2),
                   "rss_mib_end": round(cpu1[proc_b.pid]["rss_mib"], 1)},
        "client_cpu_s_delta": round(
            (ru1.ru_utime + ru1.ru_stime) - (ru0.ru_utime + ru0.ru_stime), 2),
        "client_rss_mib_peak": round(ru1.ru_maxrss / 1024, 1)}
    out["criterion_pir_d32_ge_1p5x_d8"] = bool(out["pir_d32_vs_d8"] >= 1.5)
    print(json.dumps(out, indent=2))
    return 0


def _read_exact(s, n, first=None):
    buf = first or b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        assert chunk
        buf += chunk
    return buf


def ttfb_probe(ports, records, depth=8, samples=15):
    """Time to first answer byte vs full depth-8 batch, raw framed."""
    frame = 4 + R
    sa = socket.create_connection(("127.0.0.1", ports["a"]), timeout=30)
    sb = socket.create_connection(("127.0.0.1", ports["b"]), timeout=30)
    sd = socket.create_connection(("127.0.0.1", ports["direct"]), timeout=30)
    for s in (sa, sb, sd):
        s.setsockopt(6, 1, 1)
    pir_first, pir_full, dir_first, dir_full = [], [], [], []
    try:
        for rnd in range(samples + 2):
            idxs = [((rnd * depth + k) * 104729) % N for k in range(depth)]
            qa, qb = [], []
            for i in idxs:
                a, b = make_query_pair(N, i)
                qa.append(PIR_FRAME_QUERY_HEADER + a)
                qb.append(PIR_FRAME_QUERY_HEADER + b)
            t = time.perf_counter()
            sa.sendall(b"".join(qa))
            sb.sendall(b"".join(qb))
            ready, _, _ = select.select([sa, sb], [], [], 30)
            assert ready
            first = {id(s): s.recv(65536) for s in ready}
            t_first = time.perf_counter() - t
            got = {}
            for s in (sa, sb):
                got[id(s)] = _read_exact(s, frame * depth, first.get(id(s)))
            for j, idx in enumerate(idxs):
                pa = got[id(sa)][j * frame + 4:(j + 1) * frame]
                pb = got[id(sb)][j * frame + 4:(j + 1) * frame]
                assert bytes(x ^ y for x, y in zip(pa, pb)) == records[idx]
            if rnd >= 2:
                pir_first.append(t_first)
                pir_full.append(time.perf_counter() - t)
            t = time.perf_counter()
            sd.sendall(b"".join(PIR_FRAME_QUERY_HEADER
                                + i.to_bytes(4, "big") for i in idxs))
            head = sd.recv(65536)
            assert head
            t_first = time.perf_counter() - t
            buf = _read_exact(sd, frame * depth, head)
            for j, idx in enumerate(idxs):
                assert buf[j * frame + 4:(j + 1) * frame] == records[idx]
            if rnd >= 2:
                dir_first.append(t_first)
                dir_full.append(time.perf_counter() - t)
    finally:
        for s in (sa, sb, sd):
            s.close()
    return {"samples": samples,
            "pir_ttfb_p50_ms": median_p95(pir_first)[0],
            "pir_ttfb_p95_ms": median_p95(pir_first)[1],
            "pir_full_p50_ms": median_p95(pir_full)[0],
            "direct_ttfb_p50_ms": median_p95(dir_first)[0],
            "direct_ttfb_p95_ms": median_p95(dir_first)[1],
            "direct_full_p50_ms": median_p95(dir_full)[0]}


if __name__ == "__main__":
    raise SystemExit(main())
