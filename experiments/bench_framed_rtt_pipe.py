#!/usr/bin/env python3
"""P0 transport slice: pipelining depth under emulated RTT.

Registered in AEGIS-PIR-TRANSPORT-P0-2026-12-15.md before
measurement. Bench-local fixed-delay proxy (10 ms per direction)
in front of both PIR framed nodes and the direct_framed baseline:
same transport/workload/hardware. Variants move 8 records/round:
pir_seq (8x fetch), pir_pipe8 (fetch_many), direct_seq,
direct_pipe8. Exact records asserted. Fixed-delay loopback only:
not a WAN/congestion/loss claim.
Run: PYTHONPATH=src python3 experiments/bench_framed_rtt_pipe.py
"""
from __future__ import annotations
import json, os, queue, socket, statistics, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient)

N, R, DEPTH, ROUNDS, WARMUP, DELAY = 10_000, 1024, 8, 25, 3, 0.010


def _pump(src, dst):
    q: queue.Queue = queue.Queue()

    def reader():
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                q.put((time.monotonic() + DELAY, chunk))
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


def delay_proxy(target_port):
    listener = socket.create_server(("127.0.0.1", 0))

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
            _pump(conn, upstream)
            _pump(upstream, conn)

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener.getsockname()[1]


def main():
    records = make_records(N, R)
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a.get("native") and info_b.get("native")
    client = PirFramedClient(
        (("127.0.0.1", delay_proxy(framed_a)),
         ("127.0.0.1", delay_proxy(framed_b))), N, R)
    sock = socket.create_connection(
        ("127.0.0.1", delay_proxy(direct_port)), timeout=30)
    sock.setsockopt(6, 1, 1)
    frame = 4 + R

    def pir_seq(idxs):
        for i in idxs:
            assert client.fetch(i) == records[i]

    def pir_pipe(idxs):
        assert client.fetch_many(idxs) == [records[i] for i in idxs]

    def direct_read(count):
        buf = b""
        while len(buf) < frame * count:
            chunk = sock.recv(frame * count - len(buf))
            assert chunk
            buf += chunk
        return buf

    def direct_seq(idxs):
        for i in idxs:
            sock.sendall(PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big"))
            buf = direct_read(1)
            assert buf[:4] == PIR_FRAME_ANSWER_HEADER
            assert buf[4:] == records[i]

    def direct_pipe(idxs):
        sock.sendall(b"".join(
            PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big") for i in idxs))
        buf = direct_read(len(idxs))
        for k, idx in enumerate(idxs):
            part = buf[k * frame:(k + 1) * frame]
            assert part[:4] == PIR_FRAME_ANSWER_HEADER
            assert part[4:] == records[idx]

    variants = [("pir_seq", pir_seq), ("pir_pipe8", pir_pipe),
                ("direct_seq", direct_seq),
                ("direct_pipe8", direct_pipe)]
    times = {name: [] for name, _ in variants}
    try:
        for rnd in range(ROUNDS + WARMUP):
            idxs = [((rnd * DEPTH + k) * 7919) % N
                    for k in range(DEPTH)]
            order = variants[rnd % 4:] + variants[:rnd % 4]
            for name, fn in order:
                t = time.perf_counter()
                fn(idxs)
                if rnd >= WARMUP:
                    times[name].append(time.perf_counter() - t)
    finally:
        client.close()
        sock.close()
        proc_a.terminate()
        proc_b.terminate()

    out = {"n": N, "record_bytes": R, "depth": DEPTH,
           "rounds": ROUNDS, "delay_ms_per_direction": DELAY * 1e3,
           "loadavg": [round(x, 2) for x in os.getloadavg()]}
    for name, ts in times.items():
        s = sorted(ts)
        out[name] = {
            "records_s_median": round(DEPTH / statistics.median(s), 1),
            "round_p50_ms": round(statistics.median(s) * 1e3, 2),
            "round_p95_ms": round(
                s[min(len(s) - 1, int(0.95 * len(s)))] * 1e3, 2),
        }
    out["pir_pipe8_vs_pir_seq"] = round(
        out["pir_pipe8"]["records_s_median"]
        / out["pir_seq"]["records_s_median"], 3)
    out["direct_pipe8_vs_direct_seq"] = round(
        out["direct_pipe8"]["records_s_median"]
        / out["direct_seq"]["records_s_median"], 3)
    out["pir_pipe8_vs_direct_pipe8"] = round(
        out["pir_pipe8"]["records_s_median"]
        / out["direct_pipe8"]["records_s_median"], 4)
    out["wire_bytes_per_record"] = {
        "pir": 2 * (4 + (N + 7) // 8 + 4 + R), "direct": 4 + 4 + R}
    out["criterion_pipe8_ge_4x_seq"] = bool(
        out["pir_pipe8_vs_pir_seq"] >= 4.0)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
