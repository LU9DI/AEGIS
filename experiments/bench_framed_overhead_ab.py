#!/usr/bin/env python3
"""Interleaved A/B: pre-slice framed client fetch vs current library.

Pre-registered in AEGIS-PIR-FRAMED-OVERHEAD-2026-12-15.md: PASS iff
new median p50 <= old median / 1.03 in BOTH runs (n=400/variant/run,
exact record asserted, alternating order per round, same two native
nodes). The "old" fetch below is a verbatim copy of the pre-slice
send (select-before-send), read (recv/bytearray/slice) and mask
(per-query SystemRandom instantiation) code; only the client path
differs. Secondary: direct_framed on the same framing (index-
revealing baseline; 95% bar unchanged, expected to still FAIL).

Run: PYTHONPATH=src python3 experiments/bench_framed_overhead_ab.py
"""
from __future__ import annotations
import json, os, secrets, select, socket, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient,
    PirTransportError, _xor_bytes)

N, R, SAMPLES, RUNS = 10_000, 1024, 400, 2


def old_fetch(client, target):
    # Pre-slice mask generation (fresh SystemRandom per query).
    mask_size = (client.item_count + 7) // 8
    first = bytearray(secrets.SystemRandom().randbytes(mask_size))
    rem = client.item_count % 8
    if rem:
        first[-1] &= (1 << rem) - 1
    second = bytearray(first)
    second[target // 8] ^= 1 << (target % 8)
    payloads = [PIR_FRAME_QUERY_HEADER + bytes(first),
                PIR_FRAME_QUERY_HEADER + bytes(second)]
    conns = client._conns
    deadline = time.monotonic() + client._timeout
    # Pre-slice _ka_send_all: select for writability before sending.
    pending = [(c, memoryview(p)) for c, p in zip(conns, payloads)]
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PirTransportError("keep-alive send timed out")
        _, writable, _ = select.select(
            [], [c.sock for c, _ in pending], [], remaining)
        ready = set(writable)
        nxt = []
        for conn, view in pending:
            if conn.sock in ready:
                sent = conn.sock.send(view)
                if sent == 0:
                    raise PirTransportError("connection closed on send")
                view = view[sent:]
            if view:
                nxt.append((conn, view))
        pending = nxt
    # Pre-slice _framed_read_answers (count == 1).
    frame = len(PIR_FRAME_ANSWER_HEADER) + client.record_bytes
    bodies, pending_idx = {}, list(range(len(conns)))
    for i in pending_idx:
        if conns[i].buf:
            raise PirTransportError("unsolicited bytes on idle connection")
    while pending_idx:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PirTransportError("framed read timed out")
        readable, _, _ = select.select(
            [conns[i].sock for i in pending_idx], [], [], remaining)
        ready = set(readable)
        nxt = []
        for i in pending_idx:
            conn = conns[i]
            if conn.sock in ready:
                chunk = conn.sock.recv(frame - len(conn.buf) + 1)
                if not chunk:
                    raise PirTransportError("connection closed by peer")
                conn.buf += chunk
            if len(conn.buf) > frame:
                raise PirTransportError("trailing bytes after answer frame")
            if len(conn.buf) < frame:
                nxt.append(i)
            else:
                if bytes(conn.buf[:4]) != PIR_FRAME_ANSWER_HEADER:
                    raise PirTransportError("bad answer frame header")
                bodies[i] = bytes(conn.buf[4:frame])
                conn.buf.clear()
        pending_idx = nxt
    return _xor_bytes(bodies[0], bodies[1])


def direct_framed(port, records, targets):
    sock = socket.create_connection(("127.0.0.1", port), timeout=30)
    sock.setsockopt(6, 1, 1)
    times = []
    try:
        for i, idx in enumerate(targets):
            t = time.perf_counter()
            sock.sendall(PIR_FRAME_QUERY_HEADER + idx.to_bytes(4, "big"))
            frame = b""
            while len(frame) < 4 + R:
                chunk = sock.recv(4 + R - len(frame))
                assert chunk
                frame += chunk
            assert frame[:4] == PIR_FRAME_ANSWER_HEADER
            assert frame[4:] == records[idx]
            if i >= 10:
                times.append(time.perf_counter() - t)
    finally:
        sock.close()
    return statistics.median(times) * 1e3


def main():
    records = make_records(N, R)
    targets = [(i * 7919) % N for i in range(SAMPLES + 20)]
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a and info_a.get("native") and info_b.get("native"), \
        (info_a, info_b)
    out = {"n": N, "record_bytes": R, "samples_per_variant": SAMPLES,
           "loadavg_start": os.getloadavg(), "runs": []}
    try:
        for run in range(RUNS):
            old_client = PirFramedClient(
                (("127.0.0.1", framed_a), ("127.0.0.1", framed_b)), N, R)
            new_client = PirFramedClient(
                (("127.0.0.1", framed_a), ("127.0.0.1", framed_b)), N, R)
            try:
                for i in range(20):  # warmup, unmeasured
                    assert old_fetch(old_client, targets[i]) == records[targets[i]]
                    assert new_client.fetch(targets[i]) == records[targets[i]]
                old_times, new_times = [], []
                for i in range(SAMPLES):
                    idx = targets[i + 20]
                    pair = [(old_fetch, old_client, old_times),
                            (lambda c, t: c.fetch(t), new_client, new_times)]
                    if i % 2:
                        pair.reverse()  # ABBA: cancel drift/contention
                    for fn, client, acc in pair:
                        t = time.perf_counter()
                        assert fn(client, idx) == records[idx]
                        acc.append(time.perf_counter() - t)
            finally:
                old_client.close()
                new_client.close()
            old_p50 = statistics.median(old_times) * 1e3
            new_p50 = statistics.median(new_times) * 1e3
            direct_p50 = direct_framed(direct_port, records, targets[:210])
            out["runs"].append({
                "run": run + 1,
                "old_p50_ms": round(old_p50, 4),
                "new_p50_ms": round(new_p50, 4),
                "speedup_p50": round(old_p50 / new_p50, 4),
                "direct_framed_p50_ms": round(direct_p50, 4),
                "new_vs_direct_p50_ratio": round(new_p50 / direct_p50, 2),
                "passes_95pct_vs_direct": bool(
                    new_p50 <= direct_p50 / 0.95),
            })
    finally:
        proc_a.terminate()
        proc_b.terminate()
    out["loadavg_end"] = os.getloadavg()
    out["criterion"] = "new p50 <= old p50 / 1.03 in both runs"
    out["pass"] = all(r["speedup_p50"] >= 1.03 for r in out["runs"])
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
