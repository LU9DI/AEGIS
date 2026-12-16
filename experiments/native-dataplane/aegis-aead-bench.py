#!/usr/bin/env python3
"""Clean-room Python arm: nested AES-256-GCM 1/3-hop vs direct, shaped 100Mb/s."""
import os, socket, struct, threading, time, statistics, sys
sys.path.insert(0, os.path.expanduser("~/workspace/aegis95-work/pylibs"))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
KEYS = [AESGCM(bytes([i*37+j for j in range(32)])) for i in range(3)]
def nonce(c): return b"\0"*4 + struct.pack(">Q", c)
def listen():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0)); s.listen(64); return s, s.getsockname()
def sink():
    s, a = listen()
    def serve():
        while True:
            c, _ = s.accept()
            def h(c=c):
                total = 0
                while True:
                    d = c.recv(262144)
                    if not d: break
                    total += len(d)
                c.sendall(struct.pack(">Q", total)); c.close()
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start(); return a
def relay(nxt, layer, last):
    s, a = listen()
    def serve():
        while True:
            c, _ = s.accept()
            def h(c=c):
                u = socket.create_connection(nxt)
                def back():
                    try:
                        while True:
                            d = u.recv(65536)
                            if not d: break
                            c.sendall(d)
                    except OSError: pass
                threading.Thread(target=back, daemon=True).start()
                ctr = 0
                try:
                    while True:
                        hdr = b""
                        while len(hdr) < 4:
                            d = c.recv(4-len(hdr))
                            if not d: raise EOFError
                            hdr += d
                        n = struct.unpack(">I", hdr)[0]; ct = b""
                        while len(ct) < n:
                            d = c.recv(n-len(ct))
                            if not d: raise EOFError
                            ct += d
                        pt = KEYS[layer].decrypt(nonce(ctr), ct, None); ctr += 1
                        u.sendall(pt if last else struct.pack(">I", len(pt)) + pt)
                except (EOFError, OSError): pass
                try: u.shutdown(socket.SHUT_WR)
                except OSError: pass
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start(); return a
def transfer(addr, payload, hops, frame, rate=0):
    c = socket.create_connection(addr); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t0 = time.time(); sent = 0; ctr = [0]*hops
    for off in range(0, len(payload), frame):
        chunk = payload[off:off+frame]
        if hops == 0:
            data = chunk
        else:
            data = chunk
            for layer in range(hops-1, -1, -1):
                data = KEYS[layer].encrypt(nonce(ctr[layer]), data, None); ctr[layer] += 1
            data = struct.pack(">I", len(data)) + data
        sent += len(data)
        if rate:
            delay = t0 + sent*8/(rate*1e6) - time.time()
            if delay > 0: time.sleep(delay)
        c.sendall(data)
    c.shutdown(socket.SHUT_WR); c.recv(8); c.close()
    return time.time()-t0
def run(name, addr, payload, hops, frame, rate=0):
    transfer(addr, payload[:1<<20], hops, frame, rate)
    ds = [transfer(addr, payload, hops, frame, rate) for _ in range(5)]
    print(f"{name:28} {len(payload)*8/statistics.median(ds)/1e6:8.0f} Mb/s")
payload = os.urandom(16<<20); s = sink()
def chain(h):
    a = s
    for layer in range(h-1, -1, -1): a = relay(a, layer, layer == h-1)
    return a
run("py-direct", s, payload, 0, 262144)
run("py-aead1-64K", chain(1), payload, 1, 65536)
run("py-aead3-64K", chain(3), payload, 3, 65536)
run("py-aead3-256K", chain(3), payload, 3, 262144)
run("py-shaped100-direct", s, payload[:8<<20], 0, 262144, 100)
run("py-shaped100-aead3", chain(3), payload[:8<<20], 3, 65536, 100)
run("py-shaped100-aead1", chain(1), payload[:8<<20], 1, 65536, 100)
