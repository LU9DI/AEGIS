#!/usr/bin/env python3
"""P0 slice 3b A/B: legacy per-frame server vs coalesced answers.

Registered in AEGIS-PIR-TRANSPORT-P0-2026-12-15.md (slice 3b)
before measurement. In-process native nodes (width 5), depth-8
batches, 120 measured + 10 warmup, order rotated, exact records:
legacy `_handle` (verbatim pre-3b logic) vs library
`PirFramedServer`, each as a two-node pair, direct connection and
through the slice-2 delay proxy; direct_framed reference through
the same proxy. Primary: coalesced no-proxy p50 <= 0.90x legacy
p50 in both runs, else the library change is reverted.
Run: PYTHONPATH=src python3 experiments/bench_framed_coalesce.py
"""
from __future__ import annotations
import json, os, socket, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from bench_two_node_pir import make_records  # noqa: E402
from bench_framed_pipe_sweep import proxy  # noqa: E402
from bench_framed_tail import summary  # noqa: E402
from anonlab.pir_two_server import (  # noqa: E402
    PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER, PirFramedClient,
    PirFramedServer, PirReferenceServer)

N, R, DEPTH, SAMPLES, WARMUP = 10_000, 1024, 8, 120, 10


class LegacyFramedServer(PirFramedServer):
    """Pre-3b _handle, verbatim: recv-loop + answer + sendall/frame."""

    def _handle(self, conn) -> None:
        frame_len = len(PIR_FRAME_QUERY_HEADER) + self._pir.query_bytes
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(self._timeout)
            for _ in range(self._max_requests):
                frame = bytearray(frame_len)
                view = memoryview(frame)
                got = 0
                while got < frame_len:
                    n = conn.recv_into(view[got:])
                    if n == 0:
                        return
                    got += n
                if bytes(frame[:4]) != PIR_FRAME_QUERY_HEADER:
                    return
                answer = self._pir.answer(bytes(frame[4:]))
                conn.sendall(PIR_FRAME_ANSWER_HEADER + answer)
        except (OSError, ValueError):
            pass
        finally:
            with self._lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass
            self._slots.release()


def node_pair(cls, records):
    servers = []
    for _ in range(2):
        pir = PirReferenceServer(records)
        pir.precompute_native_blocks(5)
        servers.append(cls(pir))
    return servers


def main():
    records = make_records(N, R)
    legacy = node_pair(LegacyFramedServer, records)
    coalesced = node_pair(PirFramedServer, records)
    # direct_framed reference: reuse bench node responder via serve()
    from bench_two_node_pir import serve
    proc, _p, _f, direct_port, _info = serve("native", N, R)
    px_direct = proxy(direct_port)
    clients = {}
    for tag, pair in (("legacy", legacy), ("coalesced", coalesced)):
        clients[f"{tag}_dc"] = PirFramedClient(
            tuple(("127.0.0.1", s.port) for s in pair), N, R)
        clients[f"{tag}_proxy"] = PirFramedClient(
            tuple(("127.0.0.1", proxy(s.port)) for s in pair), N, R)
    dsock = socket.create_connection(("127.0.0.1", px_direct), timeout=30)
    dsock.setsockopt(6, 1, 1)
    frame = 4 + R

    def pir(tag, idxs):
        assert clients[tag].fetch_many(idxs) == [records[i] for i in idxs]

    def direct(idxs):
        dsock.sendall(b"".join(PIR_FRAME_QUERY_HEADER
                               + i.to_bytes(4, "big") for i in idxs))
        buf = b""
        while len(buf) < frame * DEPTH:
            chunk = dsock.recv(frame * DEPTH - len(buf))
            assert chunk
            buf += chunk
        for j, idx in enumerate(idxs):
            assert buf[j * frame + 4:(j + 1) * frame] == records[idx]

    variants = [(t, lambda i, t=t: pir(t, i)) for t in
                ("legacy_dc", "coalesced_dc", "legacy_proxy",
                 "coalesced_proxy")] + [("direct_proxy", direct)]
    times = {name: [] for name, _ in variants}
    try:
        for rnd in range(SAMPLES + WARMUP):
            idxs = [((rnd * DEPTH + k) * 7919) % N for k in range(DEPTH)]
            rot = rnd % len(variants)
            for name, fn in variants[rot:] + variants[:rot]:
                t = time.perf_counter()
                fn(idxs)
                if rnd >= WARMUP:
                    times[name].append(time.perf_counter() - t)
    finally:
        for c in clients.values():
            c.close()
        dsock.close()
        for s in legacy + coalesced:
            s.close()
        proc.terminate()
    out = {"depth": DEPTH, "samples": SAMPLES,
           "loadavg": [round(x, 2) for x in os.getloadavg()]}
    for name, ts in times.items():
        out[name] = summary(ts)
    out["coalesced_vs_legacy_dc_p50"] = round(
        out["coalesced_dc"]["p50_ms"] / out["legacy_dc"]["p50_ms"], 3)
    out["criterion_p50_le_0p90x"] = bool(
        out["coalesced_vs_legacy_dc_p50"] <= 0.90)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
