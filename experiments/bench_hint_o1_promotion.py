"""O(1) lookup/promotion A/B: fast vs fast+o1_promotion.
Pre-registered AEGIS-PIR-CLIENT-O1-PROMOTION-2026-12-15.md.
Paired same targets, interleaved blocks, exact every query.
E2E same transport/framing, disclosed secondary. 95% FAILED."""
from __future__ import annotations
import multiprocessing as mp
import os, random, selectors, socket, struct, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss, bucket_answer)

N, C, REC, H, S = 10_000, 100, 1024, 2_000, 4
M, PER = N // C, C // S
WARM, NQ, BLOCK = 100, 2_000, 100
RECORDS: list[bytes] = []


def q(a):
    a = np.asarray(a, dtype=float) / 1e3
    return ({p: round(float(np.percentile(a, p)), 1)
             for p in (50, 95)}, round(float(a.mean()), 1))


def run_inproc(seed, backups, production_rng=False):
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    targets = [rng.randrange(N) for _ in range(WARM + NQ + 600)]

    def make(o1):
        kw = {} if production_rng else dict(
            rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True)
        return BackupSwapHintClient(
            records, chunks=C, hints=H, backups=backups,
            servers=S, single_sided=True,
            authenticate_answers=True, fast_client_layout=True,
            o1_promotion=o1, **kw)

    clients = {False: make(False), True: make(True)}
    assert clients[True].state_bytes() == \
        clients[False].state_bytes()
    bt = {False: [], True: []}; ft = {False: [], True: []}
    done = ti = 0
    while done < WARM + NQ:
        block = targets[ti:ti + BLOCK]; ti += BLOCK
        order = [False, True] if (done // BLOCK) % 2 == 0 \
            else [True, False]
        for o1 in order:
            c = clients[o1]
            for x in block:
                t0 = time.perf_counter_ns()
                try:
                    p = c.begin_query(x)
                except HintMiss:
                    continue
                t1 = time.perf_counter_ns()
                ans = [tuple(bucket_answer(
                    records, chunk_size=M, bucket=b)
                    for b in pair) for pair in c.server_buckets(p)]
                t2 = time.perf_counter_ns()
                assert c.finish_query(p, ans) == records[x]
                t3 = time.perf_counter_ns()
                bt[o1].append(t1 - t0); ft[o1].append(t3 - t2)
        done += BLOCK
    out = {}
    for o1 in (False, True):
        b = bt[o1][WARM:WARM + NQ]; f = ft[o1][WARM:WARM + NQ]
        assert len(b) == NQ, (o1, len(b))
        out[o1] = {"begin_us": q(b), "finish_us": q(f),
                   "total_us": q(np.array(b) + np.array(f))}
    tag = "production_rng" if production_rng else f"seed={seed}"
    print(f"inproc backups={backups} {tag} "
          f"loadavg={tuple(round(v,2) for v in os.getloadavg())}")
    for o1, name in ((False, "fast"), (True, "fast+o1")):
        print(f"  {name} {out[o1]}")
    gains = {}
    for part in ("finish_us", "total_us"):
        gains[part] = {
            "mean": round(100 * (1 - out[True][part][1]
                                 / out[False][part][1]), 1),
            "p95": round(100 * (1 - out[True][part][0][95]
                                / out[False][part][0][95]), 1)}
    print(f"  gain_pct {gains}")
    return gains


def frame(payload):
    return struct.pack(">I", len(payload)) + payload


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def server_main(s, pipe):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0)); ls.listen(1)
    pipe.send(ls.getsockname()[1]); pipe.close()
    conn, _ = ls.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ints = [int.from_bytes(r, "little") for r in RECORDS]
    while True:
        head = conn.recv(4)
        if not head:
            return
        (ln,) = struct.unpack(">I", head)
        payload = recv_exact(conn, ln)
        if payload[0] == 0:
            body = RECORDS[struct.unpack(">I", payload[1:5])[0]]
        else:
            coords = payload[1:1 + PER]
            bitmap = struct.unpack(
                ">I", payload[1 + PER:5 + PER])[0]
            acc = [0, 0]
            for j in range(PER):
                acc[(bitmap >> j) & 1] ^= \
                    ints[(s * PER + j) * M + coords[j]]
            body = acc[0].to_bytes(REC, "little") + \
                acc[1].to_bytes(REC, "little")
        conn.sendall(frame(body))


def encode_pir(client, pending):
    reqs = []
    for pair in client.server_buckets(pending):
        coords = bytearray(PER); bitmap = 0
        for b, bucket in enumerate(pair):
            for ch, local in bucket:
                coords[ch % PER] = local
                if b == 1:
                    bitmap |= 1 << (ch % PER)
        reqs.append(frame(b"\x01" + bytes(coords)
                          + struct.pack(">I", bitmap)))
    return reqs


def exchange(conns, reqs):
    sel = selectors.DefaultSelector()
    bufs = [b""] * len(conns); need = [None] * len(conns)
    done = [None] * len(conns); payloads = [None] * len(conns)
    for i, c in enumerate(conns):
        c.setblocking(False)
        sel.register(c, selectors.EVENT_READ, i)
    t0 = time.perf_counter_ns()
    for c, r in zip(conns, reqs):
        c.setblocking(True); c.sendall(r); c.setblocking(False)
    remaining = len(conns)
    while remaining:
        for key, _ in sel.select(timeout=10):
            i = key.data
            if done[i] is not None:
                continue
            data = conns[i].recv(65536)
            if not data:
                raise EOFError
            bufs[i] += data
            if need[i] is None and len(bufs[i]) >= 4:
                need[i] = 4 + struct.unpack(">I", bufs[i][:4])[0]
            if need[i] is not None and len(bufs[i]) >= need[i]:
                done[i] = time.perf_counter_ns() - t0
                payloads[i] = bufs[i][4:]
                remaining -= 1
    sel.close()
    for c in conns:
        c.setblocking(True)
    return done, payloads


def run_e2e(seed=7, warm=100, nq=1000):
    global RECORDS
    rng = random.Random(seed)
    RECORDS = [rng.randbytes(REC) for _ in range(N)]
    raw = [rng.randrange(N) for _ in range(warm + nq + 400)]

    def make(o1):
        return BackupSwapHintClient(
            RECORDS, chunks=C, hints=H, backups=warm + nq + 400,
            servers=S, single_sided=True,
            authenticate_answers=True, fast_client_layout=True,
            o1_promotion=o1, rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True)

    dry = make(False)
    targets = []
    for x in raw:
        if len(targets) >= warm + nq:
            break
        try:
            p = dry.begin_query(x)
        except HintMiss:
            continue
        ans = [tuple(bucket_answer(RECORDS, chunk_size=M,
                                   bucket=b) for b in pair)
               for pair in dry.server_buckets(p)]
        assert dry.finish_query(p, ans) == RECORDS[x]
        targets.append(x)
    ctx = mp.get_context("fork"); procs, conns = [], []
    for s in range(S):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=server_main,
                           args=(s, child), daemon=True)
        proc.start(); child.close()
        port = parent.recv(); parent.close()
        c = socket.create_connection(("127.0.0.1", port))
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        procs.append(proc); conns.append(c)
    clients = {False: make(False), True: make(True)}
    data = {k: [] for k in ("fast", "fast_o1", "direct")}
    misses = {False: 0, True: 0}
    try:
        for i, x in enumerate(targets):
            variants = ["fast", "fast_o1", "direct"]
            variants = variants[i % 3:] + variants[:i % 3]
            for v in variants:
                if v == "direct":
                    req = frame(b"\x00" + struct.pack(">I", x))
                    done, payloads = exchange([conns[0]], [req])
                    assert payloads[0] == RECORDS[x]
                    if i >= warm:
                        data[v].append(done[0])
                    continue
                o1 = v == "fast_o1"
                t_b = time.perf_counter_ns()
                try:
                    p = clients[o1].begin_query(x)
                except HintMiss:
                    misses[o1] += 1
                    continue
                reqs = encode_pir(clients[o1], p)
                begin_enc = time.perf_counter_ns() - t_b
                done, payloads = exchange(conns, reqs)
                answers = [(pl[:REC], pl[REC:2 * REC])
                           for pl in payloads]
                t_f = time.perf_counter_ns()
                assert clients[o1].finish_query(
                    p, answers) == RECORDS[x]
                finish = time.perf_counter_ns() - t_f
                if i >= warm:
                    data[v].append(begin_enc + max(done) + finish)
    finally:
        for c in conns:
            c.close()
        for proc in procs:
            proc.terminate(); proc.join(timeout=5)
    print(f"e2e seed={seed} loadavg="
          f"{tuple(round(v,2) for v in os.getloadavg())} "
          f"misses={misses}")
    for v in data:
        a = np.asarray(data[v], dtype=float) / 1e6
        print(f"  {v} n={len(a)} mean_ms={a.mean():.4f} "
              f"p50={np.percentile(a,50):.4f} "
              f"p95={np.percentile(a,95):.4f}")
    for p in (50, 95):
        pir = np.percentile(data["fast_o1"], p)
        direct = np.percentile(data["direct"], p)
        print(f"  p{p} ratio_direct/fast_o1_pir="
              f"{direct/pir:.3f} (95% needs 0.95: FAILED)")


if __name__ == "__main__":
    std = [run_inproc(s, WARM + NQ + 800) for s in (7, 777)]
    large = [run_inproc(s, 60_000) for s in (7, 777)]
    run_inproc(4242, WARM + NQ + 800, production_rng=True)
    ok_large = all(g["finish_us"]["mean"] >= 10
                   and g["finish_us"]["p95"] >= 10 for g in large)
    ok_std = all(g["total_us"]["mean"] >= -3 for g in std)
    print(f"bar large-B finish mean+p95>=10% both seeds: "
          f"{'PASS' if ok_large else 'FAIL'}; standard total "
          f"mean regression<=3%: {'PASS' if ok_std else 'FAIL'}")
    run_e2e()
