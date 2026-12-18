#!/usr/bin/env python3
"""Warm pooled 3-hop dataplane rehearsal. Loopback only, NOT WAN evidence.

Preregistered 2026-12-18 before run (Gemini order): instrument per-hop
timestamps cold vs warm; TCP_NODELAY + 256KiB socket buffers; circuit
pooling (persistent client->hop->hop->hop->echo connections reused across
requests); batched framing/crypto (one sendmsg per frame, one keyed
BLAKE2b-128 tag verify+retag per hop, fail-closed: bad tag/length closes
the connection, nothing forwarded); native dataplane interface prepared
in experiments/native-dataplane/warm-pool-interface.md.

Honest targets, fixed before running:
  * warm paired overhead (aegis_ms - surface_ms) p95 <= 1.5 ms per size;
  * warm aegis p99 < 45 ms per size (absolute loopback ceiling only;
    NOT a 95%-of-surface tail claim -- see docs/WAN-METRIC-AUDIT-20261218.md);
  * ratio >= 0.95 ONLY under the declared WAN model RTT=80 ms added to
    both sides: ratio_model = (80+surface)/(80+aegis), p5 per size,
    warm cells only (cold excluded from this gate). Equal addition
    assumes zero detour vs direct; model arithmetic, not WAN measurement.
    Loopback ratio is reported but can never pass the 95 gate.
Sizes 64B/1KiB/32KiB/256KiB, cold n>=30, warm n>=60, interleaved order,
5 warmup pairs discarded. Report p50/p95/p99 absolute + paired overhead
+ loopback ratio + WAN-model ratio per size/mode. Errors counted, never
dropped silently; any error fails the run verdict.

Pooling correlation risk (declared, not solved): reusing one circuit
links requests by timing/size/volume at the guard and exit; an observer
correlating entry/exit gets more samples per circuit. Mitigations
(rotation budget, padding, mixing) are NOT implemented here; pooling is
a latency mechanism whose privacy cost must be bounded before any
production claim. No privacy/anonymity/WAN/ZK claim.
"""
import argparse, datetime, hashlib, hmac, json, socket, struct, threading, time

HOST = "127.0.0.1"
SIZES = [64, 1024, 32 * 1024, 256 * 1024]
HDR = struct.Struct(">IQ")          # payload_len, seq
TAG_LEN = 16
MAX_PAYLOAD = 1 << 20
BUF = 256 * 1024
KEYS = [hashlib.sha256(b"aegis-warm-hop-%d" % i).digest() for i in range(4)]
WAN_RTT_MS = 80.0


def _tag(key, hdr, payload_mv):
    h = hashlib.blake2b(digest_size=TAG_LEN, key=key)
    h.update(hdr); h.update(payload_mv)
    return h.digest()


def _tune(sock):
    if sock.family == socket.AF_INET:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUF)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, BUF)
    return sock


def _recv_exact_into(sock, buf, mv, n):
    got = 0
    while got < n:
        r = sock.recv_into(mv[got:n])
        if not r:
            raise ConnectionError("short frame")
        got += r
    return got


class _FrameConn:
    """One framed connection with a reusable buffer (no per-frame alloc
    beyond the payload view). Fail-closed on bad length/tag."""

    def __init__(self, sock):
        self.sock = _tune(sock)
        self.buf = bytearray(HDR.size + MAX_PAYLOAD + TAG_LEN)
        self.mv = memoryview(self.buf)

    def send_frame(self, key, seq, payload):
        hdr = HDR.pack(len(payload), seq)
        self.sock.sendmsg([hdr, payload, _tag(key, hdr, payload)])

    def recv_frame(self, key):
        _recv_exact_into(self.sock, self.buf, self.mv, HDR.size)
        n, seq = HDR.unpack(self.mv[:HDR.size])
        if n > MAX_PAYLOAD:
            raise ConnectionError("oversize frame")
        _recv_exact_into(self.sock, self.buf, self.mv[HDR.size:],
                         n + TAG_LEN)
        payload = self.mv[HDR.size:HDR.size + n]
        tag = bytes(self.mv[HDR.size + n:HDR.size + n + TAG_LEN])
        if not hmac.compare_digest(
                _tag(key, bytes(self.mv[:HDR.size]), payload), tag):
            raise ConnectionError("tag mismatch")  # fail closed
        return seq, payload

    def forward_frame(self, in_key, out_key, out_conn, stamps, hop):
        """Verify, retag, forward one frame; record hop timestamps."""
        t0 = time.perf_counter_ns()
        seq, payload = self.recv_frame(in_key)
        t1 = time.perf_counter_ns()
        hdr = HDR.pack(len(payload), seq)
        out_conn.sock.sendmsg([hdr, payload, _tag(out_key, hdr, payload)])
        t2 = time.perf_counter_ns()
        stamps.append({"hop": hop, "recv_verify_us": (t1 - t0) / 1e3,
                       "retag_send_us": (t2 - t1) / 1e3})
        return seq


def _serve(handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, 0)); srv.listen(64); srv.settimeout(0.5)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handler, args=(conn,),
                             daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], stop, srv


def _echo_handler(conn):
    fc = _FrameConn(conn)
    try:
        while True:
            seq, payload = fc.recv_frame(KEYS[3])
            fc.send_frame(KEYS[3], seq, payload)
    except (ConnectionError, OSError):
        pass
    finally:
        conn.close()


def _relay_handler(next_port, hop, stamps):
    # Synchronous request/response relay: no pump thread per direction,
    # one thread wakeup per hop per frame (tail-latency mechanism).
    def handler(conn):
        fc = _FrameConn(conn)
        try:
            up = _FrameConn(socket.create_connection((HOST, next_port),
                                                     timeout=10))
            while True:
                fc.forward_frame(KEYS[hop], KEYS[hop + 1], up, stamps, hop)
                seq, payload = up.recv_frame(KEYS[3])
                fc.send_frame(KEYS[3], seq, payload)
        except (ConnectionError, OSError):
            pass
        finally:
            conn.close()
    return handler


class Circuit:
    """Pooled persistent path. warm=True reuses; cold rebuilds per call."""

    def __init__(self, port, key_idx):
        self.port, self.key_idx, self.fc, self.seq = port, key_idx, None, 0

    def _open(self):
        self.fc = _FrameConn(socket.create_connection((HOST, self.port),
                                                      timeout=10))

    def request(self, payload, warm):
        if self.fc is None:
            self._open()
        self.seq += 1
        t0 = time.perf_counter()
        self.fc.send_frame(KEYS[self.key_idx], self.seq, payload)
        seq, got = self.fc.recv_frame(KEYS[3])
        ms = (time.perf_counter() - t0) * 1e3
        if seq != self.seq or bytes(got) != payload:
            raise ConnectionError("echo mismatch")
        if not warm:
            self.close()
        return ms

    def close(self):
        if self.fc is not None:
            try:
                self.fc.sock.close()
            except OSError:
                pass
            self.fc = None


def _pct(sorted_vals, q):
    if not sorted_vals:
        return None
    k = max(0, min(len(sorted_vals) - 1,
                   int(q / 100 * len(sorted_vals) + 0.999999) - 1))
    return sorted_vals[k]


def _stats(vals):
    s = sorted(vals)
    return {"n": len(s), "p5": _pct(s, 5), "p50": _pct(s, 50), "p95": _pct(s, 95),
            "p99": _pct(s, 99), "min": s[0], "max": s[-1]}


def run(n_warm=60, n_cold=30, warmup=5):
    stamps = []
    stops, srvs = [], []
    echo_port, stop, srv = _serve(_echo_handler)
    stops.append(stop); srvs.append(srv)
    port = echo_port
    for hop in (2, 1, 0):  # build exit->middle->guard
        port, stop, srv = _serve(_relay_handler(port, hop, stamps))
        stops.append(stop); srvs.append(srv)
    guard_port = port
    cells, errors = {}, 0
    try:
        for mode, n in (("cold", n_cold), ("warm", n_warm)):
            for size in SIZES:
                payload = bytes((i * 31 + size) % 256
                                for i in range(min(size, 4096))) * \
                    (size // min(size, 4096))
                payload = payload[:size]
                direct = Circuit(echo_port, 3)
                aegis = Circuit(guard_port, 0)
                pairs = []
                try:
                    for i in range(warmup + n):
                        order = [("surface", direct), ("aegis", aegis)]
                        if i % 2:
                            order.reverse()
                        got = {}
                        for side, circ in order:
                            try:
                                got[side] = circ.request(
                                    payload, warm=(mode == "warm"))
                            except (ConnectionError, OSError):
                                errors += 1
                                got[side] = None
                                circ.close()
                        if i >= warmup and None not in got.values():
                            pairs.append(got)
                finally:
                    direct.close(); aegis.close()
                surf = [p["surface"] for p in pairs]
                aeg = [p["aegis"] for p in pairs]
                over = [a - s for a, s in zip(aeg, surf)]
                ratio = [s / a for a, s in zip(aeg, surf)]
                wan = [(WAN_RTT_MS + s) / (WAN_RTT_MS + a)
                       for a, s in zip(aeg, surf)]
                cells[f"{mode}/{size}B"] = {
                    "surface_ms": _stats(surf), "aegis_ms": _stats(aeg),
                    "overhead_ms": _stats(over),
                    "loopback_ratio": _stats(ratio),
                    "wan80_model_ratio": _stats(wan),
                    "pairs": len(pairs)}
    finally:
        for stop in stops:
            stop.set()
        for srv in srvs:
            srv.close()
    hop_stats = {}
    for hop in range(3):
        rows = [s for s in stamps if s["hop"] == hop]
        if rows:
            hop_stats[f"hop{hop}"] = {
                "recv_verify_us": _stats([r["recv_verify_us"]
                                          for r in rows]),
                "retag_send_us": _stats([r["retag_send_us"]
                                         for r in rows]),
                "frames": len(rows)}
    verdict = {"errors": errors}
    verdict["warm_overhead_p95_le_1p5ms"] = all(
        cells[f"warm/{s}B"]["overhead_ms"]["p95"] <= 1.5 for s in SIZES)
    verdict["warm_aegis_p99_lt_45ms"] = all(
        cells[f"warm/{s}B"]["aegis_ms"]["p99"] < 45 for s in SIZES)
    verdict["wan80_model_ratio_p5_ge_0p95"] = all(
        cells[f"warm/{s}B"]["wan80_model_ratio"]["p5"] >= 0.95
        for s in SIZES)
    verdict["PASS_LOOPBACK_ONLY"] = bool(
        errors == 0 and verdict["warm_overhead_p95_le_1p5ms"]
        and verdict["warm_aegis_p99_lt_45ms"]
        and verdict["wan80_model_ratio_p5_ge_0p95"])
    return {
        "scope": "loopback_warm_pool_rehearsal_not_wan",
        "started_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "tool": "warm_dataplane.py pooled 3-hop vs direct, NODELAY, "
                "256KiB buffers, batched framing+keyed-BLAKE2b tag/hop",
        "targets_preregistered": {
            "warm_overhead_p95_ms_max": 1.5, "warm_aegis_p99_ms_max": 45,
            "wan_model_rtt_ms": WAN_RTT_MS, "wan_model_ratio_min": 0.95},
        "pooling_correlation_risk": "declared: circuit reuse links "
            "requests by timing/size/volume at guard+exit; rotation/"
            "padding/mixing NOT implemented; no privacy claim",
        "cells": cells, "hop_timestamps": hop_stats, "verdict": verdict}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-warm", type=int, default=60)
    ap.add_argument("--n-cold", type=int, default=30)
    ap.add_argument("--out")
    a = ap.parse_args()
    out = run(n_warm=a.n_warm, n_cold=a.n_cold)
    text = json.dumps(out, indent=1, sort_keys=True)
    if a.out:
        open(a.out, "w").write(text + "\n")
        print(json.dumps(out["verdict"], indent=1, sort_keys=True))
        for k, c in out["cells"].items():
            print(k, "surf p50/p95/p99 %.3f/%.3f/%.3f" % (
                c["surface_ms"]["p50"], c["surface_ms"]["p95"],
                c["surface_ms"]["p99"]),
                "aegis %.3f/%.3f/%.3f" % (c["aegis_ms"]["p50"],
                                          c["aegis_ms"]["p95"],
                                          c["aegis_ms"]["p99"]),
                "overhead p95 %.3f" % c["overhead_ms"]["p95"],
                "wan80 p50 %.4f" % c["wan80_model_ratio"]["p50"])
    else:
        print(text)
