"""Iter2 fast wire-encode: in-process encode A/B + e2e.
Pre-registered AEGIS-PIR-E2E-FAST-TRANSPORT-2026-12-15.md iter2
(e533aee). Byte-identical frames asserted; same transport.
95% surface FAILED; opt-in only."""
from __future__ import annotations
import multiprocessing as mp
import os, random, socket, struct, sys, time
from pathlib import Path
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import bench_hint_e2e_fast_transport as base  # noqa: E402
from anonlab.pir_hint_backup_swap import (  # noqa: E402
    BackupSwapHintClient, HintMiss, bucket_answer)

N, C, REC, H, S, M, PER = base.N, base.C, base.REC, base.H, base.S, base.M, base.PER
WARM, NQ = base.WARM, base.NQ


def encode_fast(client, pending):
    return [base.frame(b"\x01" + coords + struct.pack(">I", bitmap))
            for coords, bitmap in client.encode_server_coords(pending)]


def run(seed, production_rng=False):
    rng = random.Random(seed)
    records = [rng.randbytes(REC) for _ in range(N)]
    base.RECORDS = records
    raw = [rng.randrange(N) for _ in range(WARM + NQ + 400)]

    def make(fast=True):
        kw = {} if production_rng else dict(
            rng=random.Random(seed + 1),
            allow_insecure_rng_for_testing=True)
        return BackupSwapHintClient(
            records, chunks=C, hints=H, backups=WARM + NQ + 400,
            servers=S, single_sided=True, authenticate_answers=True,
            fast_client_layout=fast, **kw)

    dry = make()
    targets = []
    for x in raw:
        if len(targets) >= WARM + NQ:
            break
        try:
            p = dry.begin_query(x)
        except HintMiss:
            continue
        ans = [tuple(bucket_answer(records, chunk_size=M, bucket=b)
                     for b in pair) for pair in dry.server_buckets(p)]
        assert dry.finish_query(p, ans) == records[x]
        targets.append(x)
    assert len(targets) == WARM + NQ

    # (a) in-process encode A/B on same pending queries.
    c = make()
    old_t, new_t = [], []
    for i, x in enumerate(targets):
        try:
            p = c.begin_query(x)
        except HintMiss:
            continue
        order = (0, 1) if i % 2 == 0 else (1, 0)
        frames = {}
        for which in order:
            t0 = time.perf_counter_ns()
            frames[which] = (base.encode_pir(c, p) if which == 0
                             else encode_fast(c, p))
            dt = time.perf_counter_ns() - t0
            if i >= WARM:
                (old_t if which == 0 else new_t).append(dt)
        assert frames[0] == frames[1], "frames not byte-identical"
        ans = [tuple(bucket_answer(records, chunk_size=M, bucket=b)
                     for b in pair) for pair in c.server_buckets(p)]
        assert c.finish_query(p, ans) == records[x]

    # (b) e2e fast+old-encode vs fast+fast-encode vs direct.
    ctx = mp.get_context("fork"); procs, conns = [], []
    for s in range(S):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=base.server_main, args=(s, child),
                           daemon=True)
        proc.start(); child.close()
        port = parent.recv(); parent.close()
        conn = socket.create_connection(("127.0.0.1", port))
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        procs.append(proc); conns.append(conn)
    clients = {0: make(), 1: make()}
    data = {0: [], 1: [], "direct": []}
    enc = {0: [], 1: []}
    misses = {0: 0, 1: 0}
    try:
        for i, x in enumerate(targets):
            variants = [0, 1, "direct"]
            variants = variants[i % 3:] + variants[:i % 3]
            for v in variants:
                if v == "direct":
                    req = base.frame(b"\x00" + struct.pack(">I", x))
                    done, payloads = base.exchange([conns[0]], [req])
                    assert payloads[0][8:] == records[x]
                    if i >= WARM:
                        data[v].append(done[0])
                    continue
                t_b = time.perf_counter_ns()
                try:
                    p = clients[v].begin_query(x)
                except HintMiss:
                    misses[v] += 1
                    continue
                t_e = time.perf_counter_ns()
                reqs = (base.encode_pir(clients[v], p) if v == 0
                        else encode_fast(clients[v], p))
                encode = time.perf_counter_ns() - t_e
                begin = t_e - t_b
                done, payloads = base.exchange(conns, reqs)
                answers = [(pl[8:8 + REC], pl[8 + REC:8 + 2 * REC])
                           for pl in payloads]
                t_f = time.perf_counter_ns()
                assert clients[v].finish_query(p, answers) == records[x]
                finish = time.perf_counter_ns() - t_f
                if i >= WARM:
                    data[v].append(begin + encode + max(done) + finish)
                    enc[v].append(encode)
    finally:
        for conn in conns:
            conn.close()
        for proc in procs:
            proc.terminate(); proc.join(timeout=5)

    def gain(old, new):
        return {k: round(100 * (1 - f(new) / f(old)), 1)
                for k, f in (("mean", np.mean),
                             ("p50", lambda a: np.percentile(a, 50)),
                             ("p95", lambda a: np.percentile(a, 95)))}
    tag = "production_rng" if production_rng else f"seed={seed}"
    print(f"{tag} loadavg={tuple(round(v,2) for v in os.getloadavg())} "
          f"misses={misses}")
    print(f"  encode_inproc_us old mean={np.mean(old_t)/1e3:.1f} "
          f"p95={np.percentile(old_t,95)/1e3:.1f} new "
          f"mean={np.mean(new_t)/1e3:.1f} "
          f"p95={np.percentile(new_t,95)/1e3:.1f} "
          f"gain={gain(old_t, new_t)}")
    for v, name in ((0, "fast_old_enc"), (1, "fast_new_enc"),
                    ("direct", "direct")):
        print(f"  {name} n={len(data[v])} total_ms {base.q(data[v])} "
              f"mean={np.mean(data[v])/1e6:.4f}" +
              (f" encode_mean_us={np.mean(enc[v])/1e3:.1f}"
               if v != "direct" else ""))
    g = gain(data[0], data[1])
    print(f"  e2e_gain_pct {g}")
    pir = np.percentile(data[1], 50); direct = np.percentile(data["direct"], 50)
    print(f"  p50 ratio_direct/pir={direct/pir:.3f} "
          f"19Delta_ms={19*(pir-direct)/1e6:.3f}")
    return gain(old_t, new_t), g


if __name__ == "__main__":
    res = [run(seed) for seed in (20261215, 777)]
    ok = all(a["mean"] >= 50 and a["p95"] >= 50 and
             b["mean"] >= 5 and b["p50"] >= 5 and b["p95"] >= -5
             for a, b in res)
    print(f"iter2_bar(encode mean+p95>=50%, e2e mean+p50>=5%, "
          f"p95>=-5%, both seeds): {'PASS' if ok else 'FAIL'}")
    run(4242, production_rng=True)
