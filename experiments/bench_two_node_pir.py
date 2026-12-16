#!/usr/bin/env python3
"""Two-node PIR vs direct HTTP benchmark (loopback, reproducible).

Two HTTP nodes on 127.0.0.1 hold identical replicas of N records.
Modes, same fixtures/targets:
  direct_http_single   GET /record/<i> from node A (single server;
                       reveals the index -- measured baseline only.
                       Single-server information-theoretic PIR is
                       impossible; no such claim is made.)
  pir_two_node_http    POST a random mask to each node in parallel,
                       XOR answers (non-colluding replicas assumed).
  pir_merkle_http      same, over Merkle-bound records, verifying the
                       recovered record against the snapshot root.
  pir_fast_http        same as pir_two_node_http but nodes enable the
                       optional numpy subset-gather answer
                       (pir-fast extra; plain fallback, flagged in
                       output, when numpy is absent). Pre-registered:
                       >=1.5x plain PIR throughput in the same run;
                       95%-of-direct bar unchanged.
  pir_native_http      same, nodes enable the opt-in native (C/ctypes)
                       width-5 subset-XOR answer (plain fallback,
                       flagged in output, when no compiler).
                       Pre-registered: >=1.5x pir_fast_http
                       throughput in the same run; 95% bar unchanged.
  direct_ka_http       direct GET over one persistent keep-alive
                       connection (fair transport-matched baseline).
  pir_native_ka_http   native nodes via PirKeepAliveClient: reused
                       connections, selector dispatch. Pre-registered:
                       >=1.5x pir_native_http throughput same run;
                       95% bar judged vs direct_ka_http, unchanged.
                       Persistent connection links queries to one
                       transport session (metadata limitation).
  direct_framed        direct index lookup over the framed transport
                       (bench-local responder in the node process;
                       index-revealing baseline only).
  pir_native_framed    native nodes via PirFramedClient/PirFramedServer
                       (fixed-size frames, no HTTP parsing).
                       Pre-registered: >=1.20x pir_native_ka_http
                       throughput same run, 2 runs; 95% bar judged
                       vs direct_framed, unchanged. Unauthenticated
                       lab transport, session linkage as keep-alive.
  pir_native_framed_batch8
                       fetch_many batches of 8 over the framed client
                       (records/s; throughput mode, batch size/timing
                       visible, NOT the single-fetch 95% surface).
                       Pre-registered: >=1.50x pir_native_framed
                       records/s same run, 2 runs.
  single_answer_inproc one replica answer() in-process (component cost;
                       alone it retrieves nothing).

Reports p50/p95 latency, sequential throughput, bytes on the wire, and
the ratio vs direct HTTP against the pre-registered 95% bar
(throughput >= 0.95x direct AND p50 <= direct/0.95). Loopback only:
not a WAN, anonymity, or production claim.

Run: PYTHONPATH=src python3 experiments/bench_two_node_pir.py [--n 10000]
     [--record-bytes 1024] [--samples 200] [--json]
"""
from __future__ import annotations
import argparse, hashlib, http.client, json, multiprocessing, statistics, time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER,
    KeepAliveHttpConnection, PirFramedClient, PirFramedServer,
    PirKeepAliveClient, PirReferenceServer,
    build_merkle_bound_records, make_query_pair)



def make_records(n, r):
    return [hashlib.shake_256(i.to_bytes(4, "big")).digest(r)
            for i in range(n)]


def _node_main(kind, n, r, queue):
    # Each node is its own process (own GIL/CPU), building its replica
    # deterministically from the same fixture recipe.
    records = make_records(n, r)
    if kind == "merkle":
        records, _root = build_merkle_bound_records(records)
    pir = PirReferenceServer(records)
    fast_info = None
    if kind == "fast":
        try:
            import numpy
            fast_info = {"numpy": numpy.__version__,
                         "precompute_bytes_per_node":
                             pir.precompute_numpy_blocks(4)}
        except Exception as exc:  # flagged, never silently claimed
            fast_info = {"numpy": None, "error": type(exc).__name__}
    if kind == "native":
        try:
            fast_info = {"native": True,
                         "precompute_bytes_per_node":
                             pir.precompute_native_blocks(5)}
        except Exception as exc:  # flagged, never silently claimed
            fast_info = {"native": None, "error": type(exc).__name__}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # enables keep-alive modes;
        # per-request modes still close explicitly after each request

        def setup(self):
            super().setup()
            self.connection.setsockopt(6, 1, 1)  # TCP_NODELAY

        def log_message(self, *a):
            pass

        def do_GET(self):
            body = records[int(self.path.rsplit("/", 1)[1])]
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            mask = self.rfile.read(int(self.headers["Content-Length"]))
            body = pir.answer(mask)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    framed = PirFramedServer(pir)  # same replica, framed transport
    # Bench-local direct framed responder: header + 4B index ->
    # header + record. Index-revealing baseline only, not library.
    import socket, threading
    direct_srv = socket.create_server(("127.0.0.1", 0))

    def direct_loop():
        while True:
            conn, _ = direct_srv.accept()
            conn.setsockopt(6, 1, 1)
            threading.Thread(target=direct_conn, args=(conn,),
                             daemon=True).start()

    def direct_conn(conn):
        try:
            while True:
                frame = b""
                while len(frame) < 8:
                    chunk = conn.recv(8 - len(frame))
                    if not chunk:
                        return
                    frame += chunk
                assert frame[:4] == PIR_FRAME_QUERY_HEADER
                idx = int.from_bytes(frame[4:], "big")
                conn.sendall(PIR_FRAME_ANSWER_HEADER + records[idx])
        except (OSError, AssertionError, IndexError):
            pass
        finally:
            conn.close()
    threading.Thread(target=direct_loop, daemon=True).start()
    queue.put((srv.server_address[1], framed.port,
               direct_srv.getsockname()[1], fast_info))
    srv.serve_forever()


def serve(kind, n, r):
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    proc = ctx.Process(target=_node_main, args=(kind, n, r, queue),
                       daemon=True)
    proc.start()
    port, framed_port, direct_port, info = queue.get(timeout=60)
    return proc, port, framed_port, direct_port, info


def req(port, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.connect()
    c.sock.setsockopt(6, 1, 1)  # TCP_NODELAY: avoid 40ms delayed-ACK tail
    c.request(method, path, body=body)
    resp = c.getresponse()
    data = resp.read()
    c.close()
    assert resp.status == 200
    return data


def stats(times, wire_bytes):
    s = sorted(times)
    return {
        "p50_ms": round(statistics.median(s) * 1e3, 4),
        "p95_ms": round(s[min(len(s) - 1, int(0.95 * len(s)))] * 1e3, 4),
        "throughput_req_s": round(len(s) / sum(s), 2),
        "wire_bytes_per_req": wire_bytes,
    }


def bench(fn, samples, warmup=10):
    for i in range(warmup):
        fn(i)
    times = []
    for i in range(samples):
        t = time.perf_counter()
        fn(i)
        times.append(time.perf_counter() - t)
    return times


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=10_000)
    ap.add_argument("--record-bytes", type=int, default=1024)
    ap.add_argument("--samples", type=int, default=200)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    n, r, samples = args.n, args.record_bytes, args.samples
    records = make_records(n, r)
    targets = [(i * 7919) % n for i in range(samples + 10)]
    aug, root = build_merkle_bound_records(records)
    srv_a, port_a, _fa, direct_port, _ = serve("plain", n, r)
    srv_b, port_b, _fb, _db, _ = serve("plain", n, r)
    srv_ma, port_ma, _fma, _dma, _ = serve("merkle", n, r)
    srv_mb, port_mb, _fmb, _dmb, _ = serve("merkle", n, r)
    srv_fa, port_fa, _ffa, _dfa, fast_info = serve("fast", n, r)
    srv_fb, port_fb, _ffb, _dfb, _ = serve("fast", n, r)
    srv_na, port_na, framed_na, _dna, native_info = serve("native", n, r)
    srv_nb, port_nb, framed_nb, _dnb, _ = serve("native", n, r)
    pool = ThreadPoolExecutor(max_workers=2)
    results = {}
    try:
        def direct(i):
            assert req(port_a, "GET", f"/record/{targets[i]}") == records[targets[i]]
        results["direct_http_single"] = stats(
            bench(direct, samples), r)

        def pir(i):
            qa, qb = make_query_pair(n, targets[i])
            fa = pool.submit(req, port_a, "POST", "/pir", qa)
            fb = pool.submit(req, port_b, "POST", "/pir", qb)
            rec = (int.from_bytes(fa.result(), "little")
                   ^ int.from_bytes(fb.result(), "little")).to_bytes(r, "little")
            assert rec == records[targets[i]]
        results["pir_two_node_http"] = stats(
            bench(pir, samples), 2 * ((n + 7) // 8 + r))

        # Merkle mode measured through the library path over HTTP-shaped
        # replicas would need mask transport per augmented record; reuse
        # the same HTTP nodes holding augmented records + local verify.
        from anonlab.pir_commitment import InclusionProof, verify_inclusion
        depth = (len(aug[0]) - r) // 32

        def pir_merkle(i):
            idx = targets[i]
            qa, qb = make_query_pair(n, idx)
            fa = pool.submit(req, port_ma, "POST", "/pir", qa)
            fb = pool.submit(req, port_mb, "POST", "/pir", qb)
            got = (int.from_bytes(fa.result(), "little")
                   ^ int.from_bytes(fb.result(), "little")).to_bytes(len(aug[0]), "little")
            rec, path = got[:r], got[r:]
            siblings = tuple(
                ("left" if (idx >> lv) & 1 else "right",
                 path[lv * 32:(lv + 1) * 32]) for lv in range(depth))
            assert verify_inclusion(
                root, InclusionProof(idx, n, rec, siblings))
            assert rec == records[idx]
        results["pir_merkle_http"] = stats(
            bench(pir_merkle, samples), 2 * ((n + 7) // 8 + len(aug[0])))

        def pir_fast(i):
            qa, qb = make_query_pair(n, targets[i])
            fa = pool.submit(req, port_fa, "POST", "/pir", qa)
            fb = pool.submit(req, port_fb, "POST", "/pir", qb)
            rec = (int.from_bytes(fa.result(), "little")
                   ^ int.from_bytes(fb.result(), "little")).to_bytes(r, "little")
            assert rec == records[targets[i]]
        results["pir_fast_http"] = stats(
            bench(pir_fast, samples), 2 * ((n + 7) // 8 + r))

        def pir_native(i):
            qa, qb = make_query_pair(n, targets[i])
            fa = pool.submit(req, port_na, "POST", "/pir", qa)
            fb = pool.submit(req, port_nb, "POST", "/pir", qb)
            rec = (int.from_bytes(fa.result(), "little")
                   ^ int.from_bytes(fb.result(), "little")).to_bytes(r, "little")
            assert rec == records[targets[i]]
        results["pir_native_http"] = stats(
            bench(pir_native, samples), 2 * ((n + 7) // 8 + r))

        # Keep-alive transport slice (pre-registered in
        # AEGIS-PIR-TRANSPORT-2026-12-15.md): persistent connections,
        # selector dispatch; direct baseline over the SAME transport
        # so the 95% bar is judged keep-alive vs keep-alive.
        ka_direct = KeepAliveHttpConnection("127.0.0.1", port_a)
        try:
            def direct_ka(i):
                assert ka_direct.request(
                    "GET", f"/record/{targets[i]}", b"", r) == records[targets[i]]
            results["direct_ka_http"] = stats(bench(direct_ka, samples), r)
        finally:
            ka_direct.close()
        ka_client = PirKeepAliveClient(
            (("127.0.0.1", port_na), ("127.0.0.1", port_nb)), n, r)
        try:
            def pir_native_ka(i):
                assert ka_client.fetch(targets[i]) == records[targets[i]]
            results["pir_native_ka_http"] = stats(
                bench(pir_native_ka, samples), 2 * ((n + 7) // 8 + r))
        finally:
            ka_client.close()

        # Framed transport slice (pre-registered in
        # AEGIS-PIR-FRAMED-2026-12-15.md): fixed-size frames, no HTTP
        # parsing; direct baseline over the SAME framing.
        import socket as _socket
        direct_sock = _socket.create_connection(
            ("127.0.0.1", direct_port), timeout=30)
        direct_sock.setsockopt(6, 1, 1)
        try:
            def direct_framed(i):
                direct_sock.sendall(
                    PIR_FRAME_QUERY_HEADER
                    + targets[i].to_bytes(4, "big"))
                frame = b""
                while len(frame) < 4 + r:
                    chunk = direct_sock.recv(4 + r - len(frame))
                    assert chunk
                    frame += chunk
                assert frame[:4] == PIR_FRAME_ANSWER_HEADER
                assert frame[4:] == records[targets[i]]
            results["direct_framed"] = stats(
                bench(direct_framed, samples), r)
        finally:
            direct_sock.close()
        framed_client = PirFramedClient(
            (("127.0.0.1", framed_na), ("127.0.0.1", framed_nb)), n, r)
        try:
            def pir_native_framed(i):
                assert framed_client.fetch(targets[i]) == records[targets[i]]
            results["pir_native_framed"] = stats(
                bench(pir_native_framed, samples),
                2 * (4 + (n + 7) // 8 + 4 + r))
            batch = 8
            batches = max(1, samples // batch)
            def pir_native_framed_batch8(i):
                idxs = [targets[(i * batch + k) % len(targets)]
                        for k in range(batch)]
                got = framed_client.fetch_many(idxs)
                assert got == [records[j] for j in idxs]
            btimes = bench(pir_native_framed_batch8, batches,
                           warmup=2)
            bres = stats(btimes, 2 * (4 + (n + 7) // 8 + 4 + r))
            bres["throughput_req_s"] = round(
                batch * len(btimes) / sum(btimes), 2)  # records/s
            bres["batch_size"] = batch
            results["pir_native_framed_batch8"] = bres
        finally:
            framed_client.close()

        single = PirReferenceServer(records)
        # Random masks (~half the bits set): a zero mask would take an
        # unrealistically cheap path and flatter the component cost.
        import secrets
        masks = [secrets.token_bytes((n + 7) // 8)
                 for _ in range(samples + 10)]
        results["single_answer_inproc"] = stats(
            bench(lambda i: single.answer(masks[i]), samples), 0)
    finally:
        for s in (srv_a, srv_b, srv_ma, srv_mb, srv_fa, srv_fb, srv_na, srv_nb):
            s.terminate()
    d = results["direct_http_single"]
    for name, res in results.items():
        if name != "direct_http_single":
            res["throughput_vs_direct"] = round(
                res["throughput_req_s"] / d["throughput_req_s"], 4)
            res["p50_vs_direct"] = round(res["p50_ms"] / d["p50_ms"], 2)
    pir_res = results["pir_two_node_http"]
    fast_res = results["pir_fast_http"]
    verdict = {
        "bar": "throughput >= 0.95x direct AND p50 <= direct/0.95",
        "pir_passes_95pct": bool(
            pir_res["throughput_vs_direct"] >= 0.95
            and pir_res["p50_ms"] <= d["p50_ms"] / 0.95),
        "pir_fast_passes_95pct": bool(
            fast_res["throughput_vs_direct"] >= 0.95
            and fast_res["p50_ms"] <= d["p50_ms"] / 0.95),
        "pir_fast_vs_pir_throughput": round(
            fast_res["throughput_req_s"]
            / pir_res["throughput_req_s"], 4),
        "pir_fast_meets_preregistered_1p5x": bool(
            fast_info and fast_info.get("numpy")
            and fast_res["throughput_req_s"]
            >= 1.5 * pir_res["throughput_req_s"]),
        "pir_fast_setup": fast_info,
        "pir_native_passes_95pct": bool(
            results["pir_native_http"]["throughput_vs_direct"] >= 0.95
            and results["pir_native_http"]["p50_ms"] <= d["p50_ms"] / 0.95),
        "pir_native_vs_fast_throughput": round(
            results["pir_native_http"]["throughput_req_s"]
            / fast_res["throughput_req_s"], 4),
        "pir_native_meets_preregistered_1p5x_vs_fast": bool(
            native_info and native_info.get("native")
            and results["pir_native_http"]["throughput_req_s"]
            >= 1.5 * fast_res["throughput_req_s"]),
        "pir_native_setup": native_info,
        "pir_native_ka_vs_native_throughput": round(
            results["pir_native_ka_http"]["throughput_req_s"]
            / results["pir_native_http"]["throughput_req_s"], 4),
        "pir_native_ka_meets_preregistered_1p5x_vs_native": bool(
            native_info and native_info.get("native")
            and results["pir_native_ka_http"]["throughput_req_s"]
            >= 1.5 * results["pir_native_http"]["throughput_req_s"]),
        "pir_native_ka_vs_direct_ka_throughput": round(
            results["pir_native_ka_http"]["throughput_req_s"]
            / results["direct_ka_http"]["throughput_req_s"], 4),
        "pir_native_ka_passes_95pct_vs_direct_ka": bool(
            results["pir_native_ka_http"]["throughput_req_s"]
            >= 0.95 * results["direct_ka_http"]["throughput_req_s"]
            and results["pir_native_ka_http"]["p50_ms"]
            <= results["direct_ka_http"]["p50_ms"] / 0.95),
        "pir_native_framed_vs_ka_throughput": round(
            results["pir_native_framed"]["throughput_req_s"]
            / results["pir_native_ka_http"]["throughput_req_s"], 4),
        "pir_native_framed_meets_preregistered_1p2x_vs_ka": bool(
            native_info and native_info.get("native")
            and results["pir_native_framed"]["throughput_req_s"]
            >= 1.20 * results["pir_native_ka_http"]["throughput_req_s"]),
        "pir_native_framed_vs_direct_framed_throughput": round(
            results["pir_native_framed"]["throughput_req_s"]
            / results["direct_framed"]["throughput_req_s"], 4),
        "pir_native_framed_batch8_vs_framed_throughput": round(
            results["pir_native_framed_batch8"]["throughput_req_s"]
            / results["pir_native_framed"]["throughput_req_s"], 4),
        "pir_native_framed_batch8_meets_preregistered_1p5x": bool(
            native_info and native_info.get("native")
            and results["pir_native_framed_batch8"]["throughput_req_s"]
            >= 1.50 * results["pir_native_framed"]["throughput_req_s"]),
        "pir_native_framed_passes_95pct_vs_direct_framed": bool(
            results["pir_native_framed"]["throughput_req_s"]
            >= 0.95 * results["direct_framed"]["throughput_req_s"]
            and results["pir_native_framed"]["p50_ms"]
            <= results["direct_framed"]["p50_ms"] / 0.95),
    }
    out = {"n": n, "record_bytes": r, "samples": samples,
           "merkle_depth": (len(aug[0]) - r) // 32,
           "results": results, "verdict": verdict}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"N={n} R={r}B samples={samples} loopback HTTP, exact "
              f"record asserted every sample")
        for name, res in results.items():
            print(name, res)
        print("95% bar:", verdict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
