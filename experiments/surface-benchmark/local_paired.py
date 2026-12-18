"""Loopback paired rehearsal for the surface denominator. NOT WAN evidence.

Preregistered 2026-12-18 (see README): direct TCP echo vs 3-hop local TCP
relay chain, same host/payload/time window, interleaved order, 3 warmup
pairs per path discarded, n>=30 kept pairs/path, thresholds unchanged
(0.95 / error<=1%). Path names are analogues by payload size only:
dns=64B, tls_handshake=connect+64B, first_byte=1KiB, page_load=256KiB,
pir_query=32KiB. No encryption/anonymity/WAN: verdict is capped at
PASS_LOOPBACK_ONLY by aggregate.evaluate and cannot pass the 95 gate.
"""
import argparse, datetime, json, socket, threading, time
from aggregate import evaluate, make_manifest
from gate import CRITICAL_PATHS

PAYLOADS = {"dns": 64, "tls_handshake": 64, "first_byte": 1024,
            "page_load": 256 * 1024, "pir_query": 32 * 1024}
HOST = "127.0.0.1"


def _serve(handler):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, 0)); srv.listen(64); srv.settimeout(0.5)
    stop = threading.Event()
    def loop():
        while not stop.is_set():
            try: conn, _ = srv.accept()
            except socket.timeout: continue
            threading.Thread(target=handler, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], stop, srv


def _echo(conn):
    with conn:
        while True:
            data = conn.recv(65536)
            if not data: return
            conn.sendall(data)


def _relay_to(port):
    def handler(conn):
        with conn, socket.create_connection((HOST, port)) as up:
            def pump(src, dst):
                try:
                    while True:
                        data = src.recv(65536)
                        if not data: break
                        dst.sendall(data)
                except OSError: pass
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass
            t = threading.Thread(target=pump, args=(conn, up), daemon=True); t.start()
            pump(up, conn); t.join(timeout=2)
    return handler


def _measure(port, payload):
    """One fresh connection: connect + echo payload. Returns (ms, mbps)."""
    t0 = time.perf_counter()
    with socket.create_connection((HOST, port), timeout=10) as s:
        s.sendall(payload); got = 0
        while got < len(payload):
            chunk = s.recv(min(65536, len(payload) - got))
            if not chunk: raise ConnectionError("short echo")
            got += len(chunk)
    sec = time.perf_counter() - t0
    return sec * 1000.0, len(payload) * 8 / sec / 1e6


def run(n=40, warmup=3):
    stops, srvs = [], []
    echo_port, stop, srv = _serve(_echo); stops.append(stop); srvs.append(srv)
    relay_port = echo_port
    for _ in range(3):  # 3-hop chain: entry -> hop -> hop -> echo
        relay_port, stop, srv = _serve(_relay_to(relay_port))
        stops.append(stop); srvs.append(srv)
    records = []
    try:
        for path in CRITICAL_PATHS:
            payload = bytes(PAYLOADS[path])
            for i in range(warmup + n):
                order = [(echo_port, "surface"), (relay_port, "aegis")]
                if i % 2: order.reverse()  # interleave to cancel drift bias
                got, error = {}, False
                for p, side in order:
                    try: got[side] = _measure(p, payload)
                    except OSError:
                        error = True; got[side] = (1.0, 0.001)
                if i < warmup: continue
                records.append({
                    "path": path, "pair_id": f"{path}-{i - warmup}",
                    "baseline": "direct_same_conditions",
                    "surface_ms": got["surface"][0], "aegis_ms": got["aegis"][0],
                    "surface_mbps": got["surface"][1], "aegis_mbps": got["aegis"][1],
                    "error": error})
    finally:
        for stop in stops: stop.set()
        for srv in srvs: srv.close()
    manifest = make_manifest("loopback", records, "local_paired.py direct-echo vs 3-hop-relay",
                             datetime.datetime.now(datetime.timezone.utc).isoformat())
    return {"manifest": manifest, "records": records,
            "result": evaluate(records, manifest)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--n", type=int, default=40)
    ap.add_argument("--out"); a = ap.parse_args()
    out = run(n=a.n)
    text = json.dumps(out, indent=1, sort_keys=True)
    if a.out:
        open(a.out, "w").write(text + "\n")
        print(json.dumps(out["result"], indent=1, sort_keys=True))
    else:
        print(text)
