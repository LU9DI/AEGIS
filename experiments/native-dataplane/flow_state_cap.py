#!/usr/bin/env python3
"""Per-flow state cap: segmented probationary/established LRU vs unbounded.

Gap: dataplane models keep per-flow dicts (outstanding/acked/send_t)
with no bound; a churn attacker minting flow ids grows relay state
without limit (memory DoS). Measured first: segmented cap alone
(probationary 25% / established 75%, promote >=3 pkts) FAILS --
2000 one-pkt flows/s churn probationary (128 slots, 64 ms) vs
legit 3rd packet ~320 ms: legit 182/200, 4261 evictions.
Slice: stateless cookie first (SYN-cookie style: no state until
peer echoes cookie on pkt 2), then segmented cap 512. Adapted
attacker returning cookies = sensitivity, reported honestly.
Paired seeded model, identical arrivals both arms, NOT WAN/netem,
no hosts/cost. Dedupe 2026-12-17: no kill-switch/per-flow-cap code
in repo (search 0). Gate: docs/FLOW-STATE-CAP-GATE.md.
No WAN/95%/ZK claim; 1-hop not anonymous vs relay; PIR control-only.
"""
import argparse, json, random
from collections import OrderedDict

ENTRY_BYTES = 512          # model estimate: ids+window+sack/send dicts
LEGIT, PKTS, PROMOTE = 200, 50, 3

def arrivals(seed, attack):
    """(t, flow, legit) identical for both arms. Legit: 200 flows x
    50 pkts over 10 s. Attack: `attack` one-packet flow ids churned
    uniformly over the same window."""
    rng = random.Random(seed)
    ev = []
    for f in range(LEGIT):
        t0 = rng.uniform(0, 2)
        for k in range(PKTS):
            ev.append((t0 + k * rng.uniform(0.12, 0.2), f"L{f}", True))
    for a in range(attack):
        ev.append((rng.uniform(0, 10), f"A{a}", False))
    return sorted(ev)

def simulate(mode, seed=20261217, attack=20000, adapted=False):
    """mode: unbounded | cap512 | cookie512. adapted: attacker
    returns cookie (2nd pkt), entering probationary."""
    if mode not in ("unbounded", "cap512", "cookie512"):
        raise ValueError("unknown mode: fail closed")
    cap = None if mode == "unbounded" else 512
    prob_cap = None if cap is None else cap // 4
    est_cap = None if cap is None else cap - prob_cap
    prob, est = OrderedDict(), OrderedDict()
    peak = ops = legit_evicted = 0
    promoted, lost_after = set(), set()
    ev = arrivals(seed, attack)
    if adapted:  # attacker 2nd packet echoing cookie, +50 ms
        ev = sorted(ev + [(t + 0.05, f, False) for t, f, l in ev if not l])
    seen_once = set()   # model-side only: cookie echo bookkeeping,
                        # NOT relay state (cookie is stateless HMAC)
    for t, flow, legit in ev:
        ops += 1
        if mode == "cookie512" and flow not in prob and flow not in est:
            if flow not in seen_once:
                seen_once.add(flow); continue  # pkt1: cookie, no state
        if flow in est:
            est.move_to_end(flow); est[flow] += 1
        elif flow in prob:
            prob.move_to_end(flow); prob[flow] += 1
            if prob[flow] >= PROMOTE and cap is not None:
                est[flow] = prob.pop(flow); ops += 1
                if legit: promoted.add(flow)
                while len(est) > est_cap:
                    old, _ = est.popitem(last=False); ops += 1
                    if old.startswith("L"):
                        legit_evicted += 1; lost_after.add(old)
        else:
            prob[flow] = 1
            if legit and cap is None: promoted.add(flow)
            if cap is not None:
                while len(prob) > prob_cap:
                    old, _ = prob.popitem(last=False); ops += 1
                    if old.startswith("L"): legit_evicted += 1
        peak = max(peak, len(prob) + len(est))
    return {"mode": mode, "peak_entries": peak,
            "peak_bytes": peak * ENTRY_BYTES,
            "legit_done": len(promoted - lost_after),
            "legit_evicted": legit_evicted,
            "attacker_retained": sum(1 for f in list(prob)+list(est)
                                     if f.startswith("A")),
            "ops": ops}

def run(seed=20261217, attack=20000):
    return {m: simulate(m, seed, attack)
            for m in ("unbounded", "cap512", "cookie512")}

def gate(res):
    b, c = res["unbounded"], res["cookie512"]
    return (c["peak_entries"] <= 512
            and c["legit_done"] >= 0.99 * b["legit_done"]
            and c["attacker_retained"] == 0
            and b["peak_entries"] > 10 * 512
            and c["legit_done"] > res["cap512"]["legit_done"]
            and res["cap512"]["legit_evicted"] > 1000)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--attack", type=int, default=20000)
    a = ap.parse_args()
    res = run(attack=a.attack)
    print(json.dumps(res, indent=1))
    print("GATE", "PASS" if gate(res) else "FAIL")
    if a.selftest:
        assert gate(res) and run() == res  # determinism
        try: simulate("bogus"); raise SystemExit("accepted bogus")
        except ValueError: pass
        s = simulate("cookie512", adapted=True)
        print("adapted-attacker sensitivity:", s)
        print("SELFTEST PASS")
