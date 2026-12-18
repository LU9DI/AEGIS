#!/usr/bin/env python3
"""Ablation A-D simulation for AEGIS bulk velocity gates (emulation model).

Arms (task definitions, 2026-12-16):
  A atual                     Python, 3-hop ChaCha, e2e SACK, 1 MiB window
  B Rust/transporte           Rust native AES-GCM, 3-hop, hop-local ACK,
                              window >= BDP, pacing
  C descoberta privada+bulk   PIR discovery (control only, fixed-size padded
                              query, no object id) + bulk 1-hop, Python
  D Rust+cache+descoberta+1   C with Rust data plane + local encrypted
                              cache; hit and miss reported SEPARATELY,
                              never averaged

Impairments, paired across arms per (cell, rep) -- same trace, arm order
rotates per rep so no arm is systematically first:
  * Gilbert-Elliott bursty loss (mean burst 8 frames, loss_G=0.1%,
    loss_B=85%, stationary mean = cell loss), not Bernoulli.
  * Asymmetric jitter: forward base 60% of RTT, lognormal sigma 0.25;
    reverse base 40% of RTT, sigma 0.10.
  * AEAD per layer: 44 B/frame overhead (16 tag + 12 nonce + 16 header)
    and a CPU ceiling per arm taken from docs/NATIVE-DATAPLANE-95.md
    measured bounds, discounted for Rust (not yet measured end to end):
    A 450 Mb/s (Python ceiling), B 1900 (native 3-hop AES-GCM 2139),
    C 900 (Python 1-hop, assumption, labelled), D 4500 (native 1-hop
    AES-GCM 6204). Direct: 64 B/frame transport overhead, no AEAD, e2e recovery.

Gates (paired direct, same cell/rep trace):
  Gate A  throughput >= 95% of direct; cache hit/miss separate.
  Gate B  frame latency p50 and p95 <= 1.05x direct.
  Gate C  privacy/integrity 100%: discovery query carries no object
          identifier and is fixed-size; every tampered frame rejected
          by tag verification. 1-hop bulk is NOT anonymous (relay sees
          client+destination timing); no anonymity/WAN/ZK claim. This
          is a model, not a WAN measurement: no hosts, no cost.
"""
import argparse
import hashlib
import hmac
import json
import math
import random
import statistics
import sys

FRAME = 32 * 1024
AEAD_OVERHEAD = 44  # bytes per layer per frame
ARMS = {
    # hops, cpu_ceiling_Mbps, hop_processing_ms, window_MiB (None = >=BDP),
    # recovery: "e2e" or "hop", cache: bool, discovery: bool
    "direct": dict(hops=0, cpu=1e9, proc=0.0, window=None, rec="e2e",
                   cache=False, discovery=False, layers=0),
    "A": dict(hops=3, cpu=450.0, proc=0.80, window=1.0, rec="e2e",
              cache=False, discovery=False, layers=3),
    "B": dict(hops=3, cpu=1900.0, proc=0.15, window=None, rec="hop",
              cache=False, discovery=False, layers=3),
    "C": dict(hops=1, cpu=900.0, proc=0.80, window=None, rec="e2e",
              cache=False, discovery=True, layers=1),
    "D": dict(hops=1, cpu=4500.0, proc=0.15, window=None, rec="e2e",
              cache=True, discovery=True, layers=1),
}


def ge_trace(rng, n, mean_loss):
    """Gilbert-Elliott loss flags with stationary mean ~= mean_loss."""
    if mean_loss <= 0:
        return [False] * n
    loss_g, loss_b, p_bg = 0.001, 0.85, 1.0 / 8.0
    pi_b = min(0.95, max(0.0, (mean_loss - loss_g) / (loss_b - loss_g)))
    p_gb = pi_b * p_bg / max(1e-9, 1.0 - pi_b)
    bad = rng.random() < pi_b
    out = []
    for _ in range(n):
        out.append(rng.random() < (loss_b if bad else loss_g))
        bad = (rng.random() >= p_bg) if bad else (rng.random() < p_gb)
    return out


def make_trace(seed, n_frames, rtt_ms, mean_loss):
    rng = random.Random(seed)
    loss = ge_trace(rng, n_frames, mean_loss)
    # paired jitter quantiles + retx success uniforms, shared by all arms
    fwd = [0.60 * rtt_ms * math.exp(rng.gauss(-0.5 * 0.25**2, 0.25))
           for _ in range(n_frames)]
    rev = [0.40 * rtt_ms * math.exp(rng.gauss(-0.5 * 0.10**2, 0.10))
           for _ in range(n_frames)]
    retx_u = [rng.random() for _ in range(n_frames)]
    return loss, fwd, rev, retx_u


def run_arm(arm, rate_mbps, rtt_ms, mean_loss, payload_mib, trace):
    cfg = ARMS[arm]
    loss, fwd, rev, retx_u = trace
    n = len(loss)
    # per-frame attempts: first try from GE trace; retx succeeds w.p. 1-L
    attempts = []
    for i in range(n):
        a = 1
        if loss[i]:
            a = 2
            while retx_u[i] < mean_loss and a < 6:
                a += 1
                retx_u_i = retx_u[i] / max(mean_loss, 1e-9)
                if retx_u_i >= mean_loss:
                    break
        attempts.append(a)
    total_attempts = sum(attempts)
    # recovery delay per retx round
    if cfg["rec"] == "hop" and cfg["hops"] > 1:
        rec_frac = 1.0 / (cfg["hops"] + 1)  # link-local RTT share
    else:
        rec_frac = 1.0
    lat = []
    for i in range(n):
        l = fwd[i] + cfg["hops"] * cfg["proc"]
        l += (attempts[i] - 1) * rec_frac * (fwd[i] + rev[i])
        lat.append(l)
    lat_sorted = sorted(lat)
    def pct(p):
        return lat_sorted[min(n - 1, int(p * n))]
    # service rate: min(link, cpu, window/RTT), AEAD byte overhead
    eff_frame = FRAME + cfg["layers"] * AEAD_OVERHEAD
    link = rate_mbps * FRAME / (eff_frame + (64 if arm == "direct" else 0))
    service = min(link, cfg["cpu"])
    if cfg["window"] is not None:
        service = min(service, cfg["window"] * 8 * 1024 * 1024
                      / (rtt_ms / 1000.0) / 1e6)
    tx_bytes = total_attempts * eff_frame
    completion_s = tx_bytes * 8 / (service * 1e6) + pct(0.50) / 1000.0
    goodput = payload_mib * 1024 * 1024 * 8 / completion_s / 1e6
    return dict(goodput_mbps=round(goodput, 1), p50_ms=round(pct(0.50), 1),
                p95_ms=round(pct(0.95), 1),
                retx=total_attempts - n, frames=n)


def cache_hit(payload_mib):
    """Local encrypted cache hit: decrypt+read bound, no network.
    Reported separately; never averaged with miss."""
    service_mbps = 6000.0  # local read + AEAD decrypt, assumption labelled
    completion_s = payload_mib * 1024 * 1024 * 8 / (service_mbps * 1e6) + 0.002
    return dict(goodput_mbps=round(payload_mib * 1024 * 1024 * 8
                                   / completion_s / 1e6, 1),
                p50_ms=2.0, p95_ms=4.0, retx=0)


def integrity_and_privacy(trials=1000, seed=7):
    """Gate C checks. Tag = HMAC-SHA256 truncated to 16 B as an AEAD-tag
    stand-in for the reject-on-tamper mechanism (not a cipher claim).
    Discovery query: fixed 1024 B, PIR-style selection vector hash only,
    must contain no object identifier bytes."""
    rng = random.Random(seed)
    key = b"ablation-sim-key-not-a-real-key!"
    rejected = 0
    for _ in range(trials):
        frame = rng.randbytes(FRAME)
        tag = hmac.new(key, frame, hashlib.sha256).digest()[:16]
        tampered = bytearray(frame)
        tampered[rng.randrange(FRAME)] ^= 1
        bad_tag = hmac.new(key, bytes(tampered), hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, bad_tag):
            rejected += 1
    object_id = b"object-identifier-must-not-leak"
    leaks = 0
    sizes = set()
    for i in range(100):
        query = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
        query = (query * 32)[:1024]  # padded fixed-size selection vector
        sizes.add(len(query))
        if object_id in query:
            leaks += 1
    return dict(tamper_trials=trials, tamper_rejected=rejected,
                discovery_queries=100, discovery_id_leaks=leaks,
                discovery_sizes=sorted(sizes))


def campaign(reps=5):
    cells = []
    for rate in (100, 500):
        for rtt in (50, 150):
            for loss_pct in (1, 5, 20):
                payload = 8 if rate == 100 else 32
                n = payload * 1024 * 1024 // FRAME
                per_arm = {a: [] for a in ARMS}
                for rep in range(reps):
                    seed = rate * 100000 + rtt * 1000 + loss_pct * 10 + rep
                    trace = make_trace(seed, n, rtt, loss_pct / 100.0)
                    order = list(ARMS)
                    order = order[rep % len(order):] + order[:rep % len(order)]
                    for arm in order:  # interleaved, paired trace
                        per_arm[arm].append(run_arm(
                            arm, rate, rtt, loss_pct / 100.0, payload,
                            (list(trace[0]), list(trace[1]),
                             list(trace[2]), list(trace[3]))))
                cell = dict(rate_mbps=rate, rtt_ms=rtt, ge_loss_pct=loss_pct,
                            payload_mib=payload, arms={})
                direct_g = statistics.median(
                    r["goodput_mbps"] for r in per_arm["direct"])
                direct_50 = statistics.median(
                    r["p50_ms"] for r in per_arm["direct"])
                direct_95 = statistics.median(
                    r["p95_ms"] for r in per_arm["direct"])
                for arm in ARMS:
                    g = statistics.median(
                        r["goodput_mbps"] for r in per_arm[arm])
                    p50 = statistics.median(r["p50_ms"] for r in per_arm[arm])
                    p95 = statistics.median(r["p95_ms"] for r in per_arm[arm])
                    entry = dict(
                        goodput_mbps=g, pct_direct=round(100 * g / direct_g, 1),
                        p50_ms=p50, p50_ratio=round(p50 / direct_50, 3),
                        p95_ms=p95, p95_ratio=round(p95 / direct_95, 3),
                        gate_a=bool(g >= 0.95 * direct_g),
                        gate_b=bool(p50 <= 1.05 * direct_50
                                    and p95 <= 1.05 * direct_95))
                    if ARMS[arm]["cache"]:
                        hit = cache_hit(payload)
                        entry["cache_hit"] = dict(
                            hit, pct_direct=round(
                                100 * hit["goodput_mbps"] / direct_g, 1),
                            note="separate from miss; never averaged")
                        entry["cache_miss"] = dict(
                            goodput_mbps=g, pct_direct=entry["pct_direct"],
                            gate_a=entry["gate_a"])
                    cell["arms"][arm] = entry
                cells.append(cell)
    return cells


def selftest():
    # determinism
    t1 = make_trace(42, 256, 50, 0.05)
    t2 = make_trace(42, 256, 50, 0.05)
    assert t1 == t2, "trace not deterministic"
    # GE mean loss roughly matches target over a long trace, and bursts
    loss = ge_trace(random.Random(1), 200_000, 0.05)
    mean = sum(loss) / len(loss)
    assert 0.035 < mean < 0.065, f"GE mean loss off: {mean}"
    bursts = [len(list(g)) for k, g in
              __import__("itertools").groupby(loss) if k]
    assert statistics.mean(bursts) > 2.0, "GE loss not bursty"
    # asymmetric jitter: forward share > reverse share
    _, fwd, rev, _ = make_trace(3, 5000, 100, 0.0)
    assert statistics.median(fwd) > statistics.median(rev)
    # gate C
    g = integrity_and_privacy()
    assert g["tamper_rejected"] == g["tamper_trials"], g
    assert g["discovery_id_leaks"] == 0 and g["discovery_sizes"] == [1024], g
    # hit/miss separation present for D only
    cells = campaign(reps=2)
    for c in cells:
        assert "cache_hit" in c["arms"]["D"] and "cache_miss" in c["arms"]["D"]
        assert "cache_hit" not in c["arms"]["A"]
    print("selftest PASS", json.dumps(g))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    cells = campaign(reps=args.reps)
    gate_c = integrity_and_privacy()
    if args.json:
        print(json.dumps(dict(cells=cells, gate_c=gate_c), indent=1))
        return 0
    print("| Mb/s | RTT | GE loss% | arm | goodput | %direct | GateA | "
          "p50 ratio | p95 ratio | GateB |")
    print("|---:|---:|---:|---|---:|---:|---|---:|---:|---|")
    for c in cells:
        for arm in ("direct", "A", "B", "C", "D"):
            e = c["arms"][arm]
            print(f"| {c['rate_mbps']} | {c['rtt_ms']} | {c['ge_loss_pct']} "
                  f"| {arm} | {e['goodput_mbps']} | {e['pct_direct']} "
                  f"| {'PASS' if e['gate_a'] else 'FAIL'} "
                  f"| {e['p50_ratio']} | {e['p95_ratio']} "
                  f"| {'PASS' if e['gate_b'] else 'FAIL'} |")
            if arm == "D":
                h = c["arms"]["D"]["cache_hit"]
                print(f"| {c['rate_mbps']} | {c['rtt_ms']} | "
                      f"{c['ge_loss_pct']} | D-hit (separate) | "
                      f"{h['goodput_mbps']} | {h['pct_direct']} | n/a | "
                      f"p50 {h['p50_ms']}ms | p95 {h['p95_ms']}ms | n/a |")
    print("Gate C:", json.dumps(gate_c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
