"""Tail diagnosis + materialized-parity oracle ceiling.
Pre-registered AEGIS-PIR-TAIL-MATERIALIZED-2026-12-15.md (0a75d3d).
Same transport all variants: 4 forked server processes, loopback
TCP_NODELAY persistent conns, length-prefixed framing.
Lookup = oracle ceiling (answers for exact query sequence
precomputed; full bucket space ~101^25 entries infeasible).
95% surface FAILED; no ZK/joint-IT claim."""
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
WARM, NQ = 100, 1_500
RECORDS: list[bytes] = []
LOOKUP: list[dict] = []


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
    lookup = LOOKUP[s]
    while True:
        head = conn.recv(4)
        if not head:
            return
        (ln,) = struct.unpack(">I", head)
        payload = recv_exact(conn, ln)
        t0 = time.perf_counter_ns()
        mode = payload[0]
        if mode == 0:
            body = RECORDS[struct.unpack(">I", payload[1:5])[0]]
        elif mode == 2:
            body = lookup[payload[1:]]
        else:
            coords, bitmap = payload[1:1 + PER], struct.unpack(
                ">I", payload[1 + PER:5 + PER])[0]
            acc = [0, 0]
            for j in range(PER):
                acc[(bitmap >> j) & 1] ^= ints[(s * PER + j) * M + coords[j]]
            body = acc[0].to_bytes(REC, "little") + acc[1].to_bytes(REC, "little")
        svc = time.perf_counter_ns() - t0
        conn.sendall(frame(struct.pack(">Q", svc) + body))


def encode_pir(client, pending, mode):
    reqs = []
    for pair in client.server_buckets(pending):
        coords = bytearray(PER); bitmap = 0
        for b, bucket in enumerate(pair):
            for ch, local in bucket:
                coords[ch % PER] = local
                if b == 1:
                    bitmap |= 1 << (ch % PER)
        reqs.append(frame(bytes([mode]) + bytes(coords)
                          + struct.pack(">I", bitmap)))
    return reqs


def exchange(conns, reqs):
    """Send all, read full frames; return (completion_ns list rel t0,
    payloads). t0 = just before first send."""
    for c in conns:
        c.setblocking(False)
    sel = selectors.DefaultSelector()
    bufs = [b""] * len(conns); need = [None] * len(conns)
    done = [None] * len(conns); payloads = [None] * len(conns)
    for i, c in enumerate(conns):
        sel.register(c, selectors.EVENT_READ, i)
    t0 = time.perf_counter_ns()
    for c, r in zip(conns, reqs):  # small frames, kernel buffers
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


def run(seed):
    global RECORDS, LOOKUP
    rng = random.Random(seed)
    RECORDS = [rng.randbytes(REC) for _ in range(N)]
    raw_targets = [rng.randrange(N) for _ in range(WARM + NQ + 200)]

    def make_client():
        return BackupSwapHintClient(
            RECORDS, chunks=C, hints=H, backups=WARM + NQ + 400,
            servers=S, rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True,
            single_sided=True, authenticate_answers=True)

    # Dry run: filter misses, build oracle lookup, price it.
    t0 = time.perf_counter()
    dry = make_client(); targets = []; LOOKUP = [dict() for _ in range(S)]
    for x in raw_targets:
        if len(targets) >= WARM + NQ:
            break
        try:
            p = dry.begin_query(x)
        except HintMiss:
            continue
        answers = [tuple(bucket_answer(RECORDS, chunk_size=M, bucket=b)
                         for b in pair) for pair in dry.server_buckets(p)]
        for s, req in enumerate(encode_pir(dry, p, 2)):
            LOOKUP[s][req[5:]] = answers[s][0] + answers[s][1]
        assert dry.finish_query(p, answers) == RECORDS[x]
        targets.append(x)
    build_s = time.perf_counter() - t0
    entries = [len(d) for d in LOOKUP]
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

    clients = {1: make_client(), 2: make_client()}  # compute, lookup
    data = {k: [] for k in ("pir_c", "pir_l", "direct", "hedged")}
    per_srv = {1: [], 2: []}; svc = {1: [], 2: []}
    comp = []  # begin, max_rtt, finish, total (compute variant)
    try:
        for i, x in enumerate(targets):
            variants = ["pir_c", "pir_l", "direct", "hedged"]
            variants = variants[i % 4:] + variants[:i % 4]
            for v in variants:
                if v in ("pir_c", "pir_l"):
                    mode = 1 if v == "pir_c" else 2
                    t_b = time.perf_counter_ns()
                    p = clients[mode].begin_query(x)
                    reqs = encode_pir(clients[mode], p, mode)
                    begin = time.perf_counter_ns() - t_b
                    done, payloads = exchange(conns, reqs)
                    answers = []
                    for pl in payloads:
                        answers.append((pl[8:8 + REC], pl[8 + REC:8 + 2 * REC]))
                    t_f = time.perf_counter_ns()
                    got = clients[mode].finish_query(p, answers)
                    finish = time.perf_counter_ns() - t_f
                    assert got == RECORDS[x]
                    total = begin + max(done) + finish
                    if i >= WARM:
                        data[v].append(total)
                        per_srv[mode].append(done)
                        svc[mode].append([struct.unpack(">Q", pl[:8])[0]
                                          for pl in payloads])
                        if mode == 1:
                            comp.append((begin, max(done), finish, total))
                elif v == "direct":
                    t_b = time.perf_counter_ns()
                    req = frame(b"\x00" + struct.pack(">I", x))
                    done, payloads = exchange([conns[0]], [req])
                    assert payloads[0][8:] == RECORDS[x]
                    if i >= WARM:
                        data[v].append(done[0] + (time.perf_counter_ns() - t_b
                                                  - done[0]))
                else:  # hedged-direct: min-of-4, drain untimed
                    req = frame(b"\x00" + struct.pack(">I", x))
                    done, payloads = exchange(conns, [req] * S)
                    assert all(pl[8:] == RECORDS[x] for pl in payloads)
                    if i >= WARM:
                        data[v].append(min(done))
    finally:
        for c in conns:
            c.close()
        for proc in procs:
            proc.terminate(); proc.join(timeout=5)

    print(f"seed={seed} loadavg={tuple(round(v,2) for v in os.getloadavg())} "
          f"cpus={os.cpu_count()} lookup_entries/server={entries} "
          f"oracle_storage_MiB={sum(entries)*(2*REC)/2**20:.2f} "
          f"dryrun_build_s={build_s:.2f}")
    for v in data:
        print(f"  {v} total_ms {q(data[v])} mean={np.mean(data[v])/1e6:.4f}")
    for mode, name in ((1, "compute"), (2, "lookup")):
        ps = np.array(per_srv[mode], dtype=float)
        pooled = np.sort(ps.ravel())
        mx = ps.max(axis=1)
        pred = {p: round(float(np.percentile(pooled, 100 * (p / 100) ** 0.25)) / 1e6, 4)
                for p in (50, 95, 99)}
        at = {p: round(100 * float(np.searchsorted(pooled, np.percentile(mx, p))) / len(pooled), 2)
              for p in (50, 95)}
        corr = np.corrcoef(ps.T)
        off = corr[np.triu_indices(S, 1)]
        print(f"  {name} per-server_rtt_ms {q(pooled)} max4_ms {q(mx)} "
              f"iid_pred_max4 {pred} pooled_pct_at_max_p50/p95={at} "
              f"mean_pairwise_corr={off.mean():.3f} "
              f"service_ms {q(np.array(svc[mode]).ravel())} "
              f"max_service_ms {q(np.array(svc[mode]).max(axis=1))}")
    comp = np.array(comp, dtype=float)
    X = np.column_stack([np.ones(len(comp)), comp[:, :3]])
    beta, *_ = np.linalg.lstsq(X, comp[:, 3], rcond=None)
    resid = comp[:, 3] - X @ beta
    r2 = 1 - resid.var() / comp[:, 3].var()
    shares = {k: round(float(comp[:, j].var() / comp[:, 3].var()), 3)
              for j, k in enumerate(("begin", "max_rtt", "finish"))}
    mx = np.array(per_srv[1], dtype=float).max(axis=1)
    ps = np.array(per_srv[1], dtype=float)
    X2 = np.column_stack([np.ones(len(mx)), ps.mean(axis=1),
                          ps.max(axis=1) - ps.min(axis=1)])
    b2, *_ = np.linalg.lstsq(X2, mx, rcond=None)
    r22 = 1 - (mx - X2 @ b2).var() / mx.var()
    print(f"  OLS total~begin+max+finish beta={np.round(beta[1:],3)} R2={r2:.4f} "
          f"var_shares={shares} mean_ms begin={comp[:,0].mean()/1e6:.4f} "
          f"max={comp[:,1].mean()/1e6:.4f} finish={comp[:,2].mean()/1e6:.4f}")
    print(f"  OLS max4~mean4+spread beta={np.round(b2[1:],3)} R2={r22:.4f}")
    for p in (50, 95):
        pir = np.percentile(data["pir_c"], p); direct = np.percentile(data["direct"], p)
        delta = (pir - direct) / 1e6
        print(f"  p{p} ratio_direct/pir={direct/pir:.3f} Delta_ms={delta:.4f} "
              f"19Delta_ms={19*delta:.3f} (T_direct needed for 0.95)")
    e2e_gain = 1 - np.percentile(data["pir_l"], 95) / np.percentile(data["pir_c"], 95)
    svc_gain = 1 - np.percentile(np.array(svc[2]), 95) / np.percentile(np.array(svc[1]), 95)
    print(f"  materialized ceiling: e2e_p95_gain={e2e_gain*100:.1f}% "
          f"service_p95_gain={svc_gain*100:.1f}% useful_bar(e2e>=10%&svc>=50%)="
          f"{'PASS' if e2e_gain >= .10 and svc_gain >= .50 else 'FAIL'}")
    print(f"  hedged-direct p95 gain vs direct: "
          f"{(1-np.percentile(data['hedged'],95)/np.percentile(data['direct'],95))*100:.1f}%")


if __name__ == "__main__":
    for seed in (20261215, 777):
        run(seed)
