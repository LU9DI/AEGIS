#!/usr/bin/env python3
"""Batch surface: PIR fetch_many batch8 vs direct pipelined batch8.

Registered in AEGIS-PIR-ALTERNATIVES-2026-12-15.md before
measurement: same framed transport/nodes, interleaved, exact
records asserted; report median records/s and ratio vs direct
batch (0.95x check is evidence for a surface decision, not a
single-fetch claim). Run:
  PYTHONPATH=src python3 experiments/bench_framed_batch_ab.py
"""
from __future__ import annotations
import json, os, socket, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient)

N, R, BATCH, BATCHES = 10_000, 1024, 8, 100


def main():
    records = make_records(N, R)
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a.get("native") and info_b.get("native")
    client = PirFramedClient(
        (("127.0.0.1", framed_a), ("127.0.0.1", framed_b)), N, R)
    sock = socket.create_connection(("127.0.0.1", direct_port), timeout=30)
    sock.setsockopt(6, 1, 1)
    frame = 4 + R

    def pir_batch(idxs):
        assert client.fetch_many(idxs) == [records[i] for i in idxs]

    def direct_batch(idxs):
        sock.sendall(b"".join(
            PIR_FRAME_QUERY_HEADER + i.to_bytes(4, "big") for i in idxs))
        buf = b""
        while len(buf) < frame * BATCH:
            chunk = sock.recv(frame * BATCH - len(buf))
            assert chunk
            buf += chunk
        for k, idx in enumerate(idxs):
            part = buf[k * frame:(k + 1) * frame]
            assert part[:4] == PIR_FRAME_ANSWER_HEADER
            assert part[4:] == records[idx]

    times = {"pir": [], "direct": []}
    try:
        for b in range(BATCHES + 10):
            idxs = [((b * BATCH + k) * 7919) % N for k in range(BATCH)]
            pair = [("pir", pir_batch), ("direct", direct_batch)]
            if b % 2:
                pair.reverse()
            for name, fn in pair:
                t = time.perf_counter()
                fn(idxs)
                if b >= 10:
                    times[name].append(time.perf_counter() - t)
    finally:
        client.close()
        sock.close()
        proc_a.terminate()
        proc_b.terminate()
    pir = BATCH / statistics.median(times["pir"])
    direct = BATCH / statistics.median(times["direct"])
    print(json.dumps({
        "n": N, "record_bytes": R, "batch": BATCH, "batches": BATCHES,
        "loadavg": os.getloadavg(),
        "pir_batch_records_s_median": round(pir, 1),
        "direct_batch_records_s_median": round(direct, 1),
        "pir_vs_direct_batch_ratio": round(pir / direct, 4),
        "reaches_0p95_of_direct_batch": bool(pir >= 0.95 * direct),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
