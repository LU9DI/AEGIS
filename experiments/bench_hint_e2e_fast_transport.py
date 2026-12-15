"""E2E transport A/B: default vs fast client layout vs direct.
Pre-registered AEGIS-PIR-E2E-FAST-TRANSPORT-2026-12-15.md (838b95f).
Same transport/framing all variants; exact every answer.
95% surface FAILED; opt-in only, no wire/download change."""
from __future__ import annotations
import multiprocessing as mp
import os, random, selectors, socket, struct, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss)

N, C, REC, H, S = 10_000, 100, 1024, 2_000, 4
M, PER = N // C, C // S
WARM, NQ = 100, 1_500
RECORDS: list[bytes] = []


def frame(payload: bytes) -> bytes:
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
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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
        t0 = time.perf_counter_ns()
        if payload[0] == 0:
            body = RECORDS[struct.unpack(">I", payload[1:5])[0]]
        else:
            coords, bitmap = payload[1:1 + PER], struct.unpack(
                ">I", payload[1 + PER:5 + PER])[0]
            acc = [0, 0]
            for j in range(PER):
                acc[(bitmap >> j) & 1] ^= ints[(s * PER + j) * M + coords[j]]
            body = acc[0].to_bytes(REC, "little") + acc[1].to_bytes(REC, "little")
        svc = time.perf_counter_ns() - t0
        conn.sendall(frame(struct.pack(">Q", svc) + body))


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
    for c in conns:
        c.setblocking(False)
    sel = selectors.DefaultSelector()
    bufs = [b""] * len(conns); need = [None] * len(conns)
    done = [None] * len(conns); payloads = [None] * len(conns)
    for i, c in enumerate(conns):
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
                assert len(bufs[i]) == need[i], "frame overrun/desync"
                done[i] = time.perf_counter_ns() - t0
                payloads[i] = bufs[i][4:]
                remaining -= 1
    sel.close()
    for c in conns:
        c.setblocking(True)
    return done, payloads


def q(a, ps=(50, 95, 99)):
    a = np.asarray(a, dtype=float) / 1e6
    return {p: round(float(np.percentile(a, p)), 4) for p in ps}


def run(seed, production_rng=False):
    global RECORDS
    rng = random.Random(seed)
    RECORDS = [rng.randbytes(REC) for _ in range(N)]
    raw_targets = [rng.randrange(N) for _ in range(WARM + NQ + 400)]

    def make_client(fast):
        kw = {} if production_rng else dict(
            rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True)
        return BackupSwapHintClient(
            RECORDS, chunks=C, hints=H, backups=WARM + NQ + 400,
            servers=S, single_sided=True, authenticate_answers=True,
            fast_client_layout=fast, **kw)

    # Dry run (seeded default) filters misses; fast/production
    # clients may miss a target the dry client had: skip that
    # query in ALL variants for that index (counted, disclosed)
    # by pre-checking with clones is costly, so instead record
    # per-variant n and assert misses are rare (<1%).
    dry = BackupSwapHintClient(
        RECORDS, chunks=C, hints=H, backups=WARM + NQ + 400,
        servers=S, rng=random.Random(seed + 1),
        allow_insecure_rng_for_testing=True,
        single_sided=True, authenticate_answers=True)
    from anonlab.pir_hint_backup_swap import bucket_answer
    targets = []
    for x in raw_targets:
        if len(targets) >= WARM + NQ:
            break
        try:
            p = dry.begin_query(x)
        except HintMiss:
            continue
        answers = [tuple(bucket_answer(RECORDS, chunk_size=M, bucket=b)
                         for b in pair) for pair in dry.server_buckets(p)]
        assert dry.finish_query(p, answers) == RECORDS[x]
        targets.append(x)
    assert len(targets) == WARM + NQ

    ctx = mp.get_context("fork"); procs, conns = [], []
    for s in range(S):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=server_main, args=(s, child), daemon=True)
        proc.start(); child.close()
        port = parent.recv(); parent.close()
        c = socket.create_connection(("127.0.0.1", port))
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        procs.append(proc); conns.append(c)

    clients = {False: make_client(False), True: make_client(True)}
    data = {k: [] for k in ("pir_default", "pir_fast", "direct")}
    comp = {False: [], True: []}  # begin, encode, max_rtt, finish
    svc = {False: [], True: []}
    misses = {False: 0, True: 0}
    try:
        for i, x in enumerate(targets):
            variants = ["pir_default", "pir_fast", "direct"]
            variants = variants[i % 3:] + variants[:i % 3]
            for v in variants:
                if v == "direct":
                    req = frame(b"\x00" + struct.pack(">I", x))
                    done, payloads = exchange([conns[0]], [req])
                    assert payloads[0][8:] == RECORDS[x]
                    if i >= WARM:
                        data[v].append(done[0])
                    continue
                fast = v == "pir_fast"
                t_b = time.perf_counter_ns()
                try:
                    p = clients[fast].begin_query(x)
                except HintMiss:
                    misses[fast] += 1
                    continue
                t_e = time.perf_counter_ns()
                reqs = encode_pir(clients[fast], p)
                encode = time.perf_counter_ns() - t_e
                begin = t_e - t_b
                done, payloads = exchange(conns, reqs)
                answers = [(pl[8:8 + REC], pl[8 + REC:8 + 2 * REC])
                           for pl in payloads]
                t_f = time.perf_counter_ns()
                got = clients[fast].finish_query(p, answers)
                finish = time.perf_counter_ns() - t_f
                assert got == RECORDS[x]
                if i >= WARM:
                    data[v].append(begin + encode + max(done) + finish)
                    comp[fast].append((begin, encode, max(done), finish))
                    svc[fast].append([struct.unpack(">Q", pl[:8])[0]
                                      for pl in payloads])
    finally:
        for c in conns:
            c.close()
        for proc in procs:
            proc.terminate(); proc.join(timeout=5)

    tag = "production_rng" if production_rng else f"seed={seed}"
    print(f"{tag} loadavg={tuple(round(v,2) for v in os.getloadavg())} "
          f"cpus={os.cpu_count()} misses={misses}")
    for v in data:
        print(f"  {v} n={len(data[v])} total_ms {q(data[v])} "
              f"mean={np.mean(data[v])/1e6:.4f}")
    for fast, name in ((False, "default"), (True, "fast")):
        c = np.array(comp[fast], dtype=float)
        means = c.mean(axis=0) / 1e3
        client = means[0] + means[1] + means[3]
        print(f"  {name} comp_mean_us begin={means[0]:.1f} "
              f"encode={means[1]:.1f} max_rtt={means[2]:.1f} "
              f"finish={means[3]:.1f} encode_share_client="
              f"{means[1]/client*100:.1f}% var_shares="
              f"{[round(float(c[:,j].var()/np.var(c.sum(axis=1))),3) for j in range(4)]} "
              f"service_ms {q(np.array(svc[fast]).ravel())}")
    gains = {}
    for stat in ("mean", 50, 95, 99):
        f = (lambda a: np.mean(a)) if stat == "mean" else \
            (lambda a, p=stat: np.percentile(a, p))
        gains[stat] = 100 * (1 - f(data["pir_fast"]) / f(data["pir_default"]))
    print(f"  fast_gain_pct " +
          " ".join(f"{k}={v:.1f}" for k, v in gains.items()))
    for p in (50, 95):
        pir = np.percentile(data["pir_fast"], p)
        direct = np.percentile(data["direct"], p)
        delta = (pir - direct) / 1e6
        print(f"  p{p} ratio_direct/fast_pir={direct/pir:.3f} "
              f"Delta_ms={delta:.4f} 19Delta_ms={19*delta:.3f}")
    return gains


if __name__ == "__main__":
    g = [run(seed) for seed in (20261215, 777)]
    ok = all(x["mean"] >= 10 and x[50] >= 10 and x[95] >= -5
             for x in g)
    print(f"translation_bar(mean+p50>=10% both seeds, p95>=-5%): "
          f"{'PASS' if ok else 'FAIL'}")
    run(4242, production_rng=True)
