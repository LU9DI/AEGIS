#!/usr/bin/env python3
"""Framed PIR vs direct_framed, 0.95 bar. Pre-registered in
AEGIS-PIR-FRAMED-VS-DIRECT-95-2026-12-15.md (commit before measuring):
per-regime PASS iff direct_p50/framed_p50 >= 0.95 in BOTH runs, exact
records; integral claim only if all regimes pass clean (p95 too).
Run: PYTHONPATH=src python3 experiments/bench_framed_vs_direct_95.py
"""
from __future__ import annotations
import json, os, queue, select, socket, statistics, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient,
    _xor_bytes, make_query_pair)

N, R = 10_000, 1024
REGIMES = [(0, 400), (1, 100), (5, 100), (20, 100)]  # RTT ms, n/run


def delay_proxy(target_port, delay):
    listener = socket.create_server(("127.0.0.1", 0))

    def pump(src, dst):
        q: queue.Queue = queue.Queue()

        def reader():
            try:
                while True:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    q.put((time.monotonic() + delay, chunk))
            except OSError:
                pass
            q.put(None)

        def writer():
            while True:
                item = q.get()
                if item is None:
                    break
                wait = item[0] - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                try:
                    dst.sendall(item[1])
                except OSError:
                    break

        threading.Thread(target=reader, daemon=True).start()
        threading.Thread(target=writer, daemon=True).start()

    def accept_loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            conn.setsockopt(6, 1, 1)
            up = socket.create_connection(("127.0.0.1", target_port), timeout=30)
            up.setsockopt(6, 1, 1)
            pump(conn, up)
            pump(up, conn)

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener.getsockname()[1]


def rss_mib(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return None


def pct(times, q):
    s = sorted(times)
    return s[min(len(s) - 1, int(q * len(s)))]


def read_exact(sock, n, buf=b""):
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        assert chunk
        buf += chunk
    return buf


def main():
    records = make_records(N, R)
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a.get("native") and info_b.get("native")
    mask = (N + 7) // 8
    out = {"loadavg_start": [round(x, 2) for x in os.getloadavg()],
           "wire_bytes": {"framed": 2 * (4 + mask) + 2 * (4 + R),
                          "direct": 8 + 4 + R},
           "regimes": {}}
    for rtt_ms, n in REGIMES:
        delay = rtt_ms / 2000.0
        pa = delay_proxy(framed_a, delay) if delay else framed_a
        pb = delay_proxy(framed_b, delay) if delay else framed_b
        pd = delay_proxy(direct_port, delay) if delay else direct_port
        client = PirFramedClient((("127.0.0.1", pa), ("127.0.0.1", pb)), N, R)
        dsock = socket.create_connection(("127.0.0.1", pd), timeout=30)
        dsock.setsockopt(6, 1, 1)
        # raw conns for TTFB probe (same framing/proxies)
        raw = []
        for p in (pa, pb):
            s = socket.create_connection(("127.0.0.1", p), timeout=30)
            s.setsockopt(6, 1, 1)
            raw.append(s)
        draw = socket.create_connection(("127.0.0.1", pd), timeout=30)
        draw.setsockopt(6, 1, 1)

        def direct(i, sock=dsock):
            sock.sendall(PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big"))
            buf = read_exact(sock, 4 + R)
            assert buf[:4] == PIR_FRAME_ANSWER_HEADER and buf[4:] == records[i]

        def framed(i):
            assert client.fetch(i) == records[i]

        targets = [(i * 7919) % N for i in range(n + 10)]
        for i in targets[:10]:
            framed(i); direct(i)
        runs = []
        for _run in range(2):
            times = {"framed": [], "direct": []}
            cpu = {"framed": 0.0, "direct": 0.0}
            for k, i in enumerate(targets[10:10 + n]):
                order = [("framed", framed), ("direct", direct)]
                if k % 2:
                    order.reverse()
                for name, fn in order:
                    c0, t0 = time.process_time(), time.perf_counter()
                    fn(i)
                    times[name].append(time.perf_counter() - t0)
                    cpu[name] += time.process_time() - c0
            run = {}
            for name in times:
                t = times[name]
                run[name] = {
                    "p50_ms": round(statistics.median(t) * 1e3, 4),
                    "p95_ms": round(pct(t, 0.95) * 1e3, 4),
                    "throughput_req_s": round(len(t) / sum(t), 1),
                    "client_cpu_ms_per_req": round(cpu[name] / len(t) * 1e3, 4)}
            run["ratio_p50"] = round(
                run["direct"]["p50_ms"] / run["framed"]["p50_ms"], 4)
            run["ratio_p95"] = round(
                run["direct"]["p95_ms"] / run["framed"]["p95_ms"], 4)
            runs.append(run)
        # TTFB probe, n=50 interleaved
        ttfb = {"framed": [], "direct": []}
        for k in range(50):
            i = targets[k]
            for name in (["framed", "direct"] if k % 2 == 0
                         else ["direct", "framed"]):
                if name == "direct":
                    t0 = time.perf_counter()
                    draw.sendall(PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big"))
                    first = draw.recv(4 + R)
                    ttfb[name].append(time.perf_counter() - t0)
                    buf = read_exact(draw, 4 + R, first)
                    assert buf[4:] == records[i]
                else:
                    qa, qb = make_query_pair(N, i)
                    t0 = time.perf_counter()
                    raw[0].sendall(PIR_FRAME_QUERY_HEADER + qa)
                    raw[1].sendall(PIR_FRAME_QUERY_HEADER + qb)
                    ready, _, _ = select.select(raw, [], [], 30)
                    first = {ready[0]: ready[0].recv(4 + R)}
                    ttfb[name].append(time.perf_counter() - t0)
                    ans = [read_exact(s, 4 + R, first.get(s, b"")) for s in raw]
                    assert _xor_bytes(ans[0][4:], ans[1][4:]) == records[i]
        entry = {"runs": runs,
                 "ttfb_p50_ms": {k: round(statistics.median(v) * 1e3, 4)
                                 for k, v in ttfb.items()},
                 "rss_mib": {"client": rss_mib(os.getpid()),
                             "node_a": rss_mib(proc_a.pid),
                             "node_b": rss_mib(proc_b.pid)}}
        if rtt_ms in (0, 20):  # pipelined depth-8 throughput, reported only
            idxs = targets[:8]
            for name, fn in (("framed", lambda: client.fetch_many(idxs)),
                             ("direct", lambda: [direct(i) for i in idxs])):
                t0 = time.perf_counter()
                for _ in range(25):
                    got = fn()
                    if name == "framed":
                        assert got == [records[i] for i in idxs]
                entry.setdefault("pipe8_req_s", {})[name] = round(
                    25 * 8 / (time.perf_counter() - t0), 1)
            # true direct pipe (all sent before reading)
            t0 = time.perf_counter()
            for _ in range(25):
                dsock.sendall(b"".join(
                    PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big") for i in idxs))
                buf = read_exact(dsock, (4 + R) * 8)
                for k, i in enumerate(idxs):
                    assert buf[k * (4 + R) + 4:(k + 1) * (4 + R)] == records[i]
            entry["pipe8_req_s"]["direct_true_pipe"] = round(
                200 / (time.perf_counter() - t0), 1)
        p50_pass = all(r["ratio_p50"] >= 0.95 for r in runs)
        entry["verdict"] = ("PASS" if p50_pass and
                            all(r["ratio_p95"] >= 0.95 for r in runs)
                            else "p50-only" if p50_pass else "FAIL")
        out["regimes"][f"rtt_{rtt_ms}ms"] = entry
        client.close()
        for s in [dsock, draw, *raw]:
            s.close()
    out["integral_95"] = all(e["verdict"] == "PASS"
                             for e in out["regimes"].values())
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
