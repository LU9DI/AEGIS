#!/usr/bin/env python3
"""P0 slice 3 diagnostic: PIR p95 tail at depth 8, per-batch, n=120.

Registered in AEGIS-PIR-TRANSPORT-P0-2026-12-15.md (slice 3) before
measurement. Slice 2 rounds were n=7, so its p95 was the max; this
bench times single depth-8 batches, 120 measured + 10 warmup each,
order rotated, exact records asserted:
- pir_proxy / direct_proxy: through the slice-2 delay proxy
  (10 ms/direction, same transport for both);
- pir_direct_conn / direct_direct_conn: same nodes, no proxy
  (isolates proxy/RTT path from server/client path);
- pir_phases_proxy: raw framed PIR via proxy with client-side phase
  split mask/send/wait_first/read_rest/xor (wait_first includes
  proxy + server scan + first answer byte; read_rest is the spacing
  of the remaining per-frame answers).
No library/wire/model change; diagnostic only, no speedup claim.
Run: PYTHONPATH=src python3 experiments/bench_framed_tail.py
"""
from __future__ import annotations
import json, os, select, socket, statistics, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records, serve  # noqa: E402
from bench_framed_pipe_sweep import proxy  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient,
    _xor_bytes, make_query_pair)

N, R, DEPTH, SAMPLES, WARMUP = 10_000, 1024, 8, 120, 10


def pct(ts, q):
    s = sorted(ts)
    return s[min(len(s) - 1, int(q * len(s)))]


def summary(ts):
    p50, p95 = statistics.median(ts), pct(ts, 0.95)
    return {"n": len(ts), "p50_ms": round(p50 * 1e3, 3),
            "p95_ms": round(p95 * 1e3, 3),
            "p99_ms": round(pct(ts, 0.99) * 1e3, 3),
            "max_ms": round(max(ts) * 1e3, 3),
            "p95_over_p50": round(p95 / p50, 3),
            "over_2x_p50": sum(1 for t in ts if t > 2 * p50)}


def main():
    records = make_records(N, R)
    proc_a, _pa, framed_a, direct_port, info_a = serve("native", N, R)
    proc_b, _pb, framed_b, _db, info_b = serve("native", N, R)
    assert info_a.get("native") and info_b.get("native")
    px = {"a": proxy(framed_a), "b": proxy(framed_b),
          "direct": proxy(direct_port)}
    frame = 4 + R
    pir_px = PirFramedClient((("127.0.0.1", px["a"]),
                              ("127.0.0.1", px["b"])), N, R)
    pir_dc = PirFramedClient((("127.0.0.1", framed_a),
                              ("127.0.0.1", framed_b)), N, R)
    socks = {}
    for tag, port in (("proxy", px["direct"]), ("dc", direct_port)):
        s = socket.create_connection(("127.0.0.1", port), timeout=30)
        s.setsockopt(6, 1, 1)
        socks[tag] = s
    raw = [socket.create_connection(("127.0.0.1", px[k]), timeout=30)
           for k in ("a", "b")]
    for s in raw:
        s.setsockopt(6, 1, 1)
    phases = {k: [] for k in
              ("mask", "send", "wait_first", "read_rest", "xor", "total")}

    def direct(tag, idxs):
        s = socks[tag]
        s.sendall(b"".join(PIR_FRAME_QUERY_HEADER
                           + i.to_bytes(4, "big") for i in idxs))
        buf = b""
        while len(buf) < frame * DEPTH:
            chunk = s.recv(frame * DEPTH - len(buf))
            assert chunk
            buf += chunk
        for j, idx in enumerate(idxs):
            p = buf[j * frame:(j + 1) * frame]
            assert p[:4] == PIR_FRAME_ANSWER_HEADER and p[4:] == records[idx]

    def pir_phases(idxs, record):
        t0 = time.perf_counter()
        qa, qb = [], []
        for i in idxs:
            a, b = make_query_pair(N, i)
            qa.append(PIR_FRAME_QUERY_HEADER + a)
            qb.append(PIR_FRAME_QUERY_HEADER + b)
        t1 = time.perf_counter()
        raw[0].sendall(b"".join(qa))
        raw[1].sendall(b"".join(qb))
        t2 = time.perf_counter()
        ready, _, _ = select.select(raw, [], [], 30)
        assert ready
        first = {id(s): s.recv(65536) for s in ready}
        t3 = time.perf_counter()
        got = {}
        for s in raw:
            buf = first.get(id(s), b"")
            while len(buf) < frame * DEPTH:
                chunk = s.recv(frame * DEPTH - len(buf))
                assert chunk
                buf += chunk
            got[id(s)] = buf
        t4 = time.perf_counter()
        for j, idx in enumerate(idxs):
            pa = got[id(raw[0])][j * frame + 4:(j + 1) * frame]
            pb = got[id(raw[1])][j * frame + 4:(j + 1) * frame]
            assert _xor_bytes(pa, pb) == records[idx]
        t5 = time.perf_counter()
        if record:
            for k, dt in (("mask", t1 - t0), ("send", t2 - t1),
                          ("wait_first", t3 - t2), ("read_rest", t4 - t3),
                          ("xor", t5 - t4), ("total", t5 - t0)):
                phases[k].append(dt)

    variants = [
        ("pir_proxy", lambda i: pir_px.fetch_many(i) ==
         [records[k] for k in i] or (_ for _ in ()).throw(AssertionError)),
        ("direct_proxy", lambda i: direct("proxy", i)),
        ("pir_direct_conn", lambda i: pir_dc.fetch_many(i) ==
         [records[k] for k in i] or (_ for _ in ()).throw(AssertionError)),
        ("direct_direct_conn", lambda i: direct("dc", i)),
    ]
    times = {name: [] for name, _ in variants}
    try:
        for rnd in range(SAMPLES + WARMUP):
            idxs = [((rnd * DEPTH + k) * 7919) % N for k in range(DEPTH)]
            rot = rnd % (len(variants) + 1)
            order = variants[rot:] + variants[:rot]
            # phases probe rotates through the same round robin
            seq = order[:rot] + [("pir_phases_proxy", None)] + order[rot:]
            for name, fn in seq:
                if fn is None:
                    pir_phases(idxs, rnd >= WARMUP)
                    continue
                t = time.perf_counter()
                fn(idxs)
                if rnd >= WARMUP:
                    times[name].append(time.perf_counter() - t)
    finally:
        pir_px.close()
        pir_dc.close()
        for s in list(socks.values()) + raw:
            s.close()
        proc_a.terminate()
        proc_b.terminate()

    out = {"n_items": N, "record_bytes": R, "depth": DEPTH,
           "samples": SAMPLES, "loadavg": [round(x, 2)
                                           for x in os.getloadavg()]}
    for name, ts in times.items():
        out[name] = summary(ts)
    out["pir_phases_proxy"] = {k: summary(v) for k, v in phases.items()}
    tot = phases["total"]
    spread = pct(tot, 0.95) - statistics.median(tot)
    out["phase_tail_share"] = {
        k: round((pct(v, 0.95) - statistics.median(v)) / spread, 3)
        if spread > 0 else None
        for k, v in phases.items() if k != "total"}
    out["tail_real_pir_proxy_p95_over_p50_ge_1p5"] = bool(
        out["pir_proxy"]["p95_over_p50"] >= 1.5)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
