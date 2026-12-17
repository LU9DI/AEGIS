#!/usr/bin/env python3
"""Admission sketch vs cookie-echoing churn (follow-up to #212).

#212 cookie512 stops one-packet churn, but its own sensitivity row:
adapted attacker echoing the cookie (2 pkts/flow) re-enters
probationary churn, legit 178/200, 4,142 evictions; admission
bucket / frequency-sketch promotion was left unmeasured. This
measures it. Slice: cookie first (unchanged), then TinyLFU-style
admission to the probationary segment gated by a fixed-size
count-min sketch (8192 counters x 4 bit = 4 KiB, 2 hashes, cap 15,
halving aging every 8192 increments): when probationary is full a
candidate is admitted only if its sketch frequency estimate beats
the LRU victim's. One-shot adapted flows stay at freq = packets
sent; legit flows keep returning, so their estimate grows until
they win admission, then promote (>=4 probationary pkts) to the
established segment the attacker never reaches at 2-3 pkts/flow.
Paired seeded model, identical arrivals (flow_state_cap.arrivals),
NOT WAN/netem, no hosts/cost. Entry 512 B is a model estimate,
not RSS; ops are model counts, not measured CPU.
No WAN/95%/ZK claim; 1-hop not anonymous vs relay; PIR control-only.
Gate: docs/FLOW-ADMISSION-SKETCH-GATE.md.
"""
import argparse, hashlib, json
from collections import OrderedDict
from flow_state_cap import ENTRY_BYTES, arrivals, simulate

CAP, PROB_CAP, EST_CAP, PROMOTE = 512, 128, 384, 4
SKETCH_COUNTERS, SKETCH_BITS = 8192, 4
SKETCH_BYTES = SKETCH_COUNTERS * SKETCH_BITS // 8   # fixed, 4096

class Sketch:
    """Count-min, 2 hashes, saturating 4-bit counters, halving aging.
    Fixed memory regardless of flow count (the point vs a dict)."""
    def __init__(self, n=SKETCH_COUNTERS):
        self.n, self.c, self.inc, self._idx = n, [0] * n, 0, {}
    def _indices(self, flow):
        idx = self._idx.get(flow)  # model-side cache only; a real
        if idx is None:            # dataplane hashes per packet
            d = hashlib.blake2b(flow.encode(), digest_size=8).digest()
            idx = (int.from_bytes(d[:4], "little") % self.n,
                   int.from_bytes(d[4:], "little") % self.n)
            self._idx[flow] = idx
        return idx
    def add(self, flow):
        for i in self._indices(flow):
            if self.c[i] < 15: self.c[i] += 1
        self.inc += 1
        if self.inc >= self.n:     # aging: stale freq decays
            self.c = [x // 2 for x in self.c]; self.inc = 0
    def est(self, flow):
        return min(self.c[i] for i in self._indices(flow))

def simulate_sketch(attack_pkts=2, seed=20261217, attack=20000):
    """Cookie + sketch-gated probationary admission + segmented cap.
    attack_pkts: packets per attacker flow (1 = plain churn,
    >=2 = cookie-echoing adapted attacker, +50 ms spacing)."""
    if attack_pkts < 1:
        raise ValueError("attack_pkts < 1: fail closed")
    ev = arrivals(seed, attack)
    if attack_pkts > 1:
        ev = sorted(ev + [(t + 0.05 * k, f, False)
                          for t, f, legit in ev if not legit
                          for k in range(1, attack_pkts)])
    prob, est, sk = OrderedDict(), OrderedDict(), Sketch()
    seen = set()   # model-side cookie bookkeeping, NOT relay state
    peak = ops = legit_evicted = dropped = 0
    promoted, lost = set(), set()
    for _t, flow, legit in ev:
        ops += 3                   # pkt + 2 sketch hash/increments
        sk.add(flow)
        if flow in est:
            est.move_to_end(flow); est[flow] += 1; continue
        if flow in prob:
            prob.move_to_end(flow); prob[flow] += 1
            if prob[flow] >= PROMOTE:
                est[flow] = prob.pop(flow); ops += 1
                if legit: promoted.add(flow)
                while len(est) > EST_CAP:
                    old, _ = est.popitem(last=False); ops += 1
                    if old.startswith("L"):
                        legit_evicted += 1; lost.add(old)
            continue
        if flow not in seen:
            seen.add(flow); continue   # pkt 1: cookie, no state
        if len(prob) >= PROB_CAP:      # TinyLFU admission
            victim = next(iter(prob))
            if sk.est(flow) <= sk.est(victim):
                dropped += 1; continue  # no state; sketch still
            prob.pop(victim); ops += 1  # counted the packet, so a
            if victim.startswith("L"):  # returning legit retries
                legit_evicted += 1      # with a higher estimate
        prob[flow] = 1
        peak = max(peak, len(prob) + len(est))
    return {"attack_pkts": attack_pkts, "peak_entries": peak,
            "peak_bytes": peak * ENTRY_BYTES + SKETCH_BYTES,
            "sketch_bytes": SKETCH_BYTES,
            "legit_done": len(promoted - lost),
            "legit_evicted": legit_evicted,
            "attacker_retained": sum(1 for f in list(prob) + list(est)
                                     if f.startswith("A")),
            "attacker_established": sum(1 for f in est
                                        if f.startswith("A")),
            "candidates_dropped": dropped, "ops": ops,
            "events": len(ev)}

def run(seed=20261217, attack=20000):
    return {"baseline_cookie_adapted2":
                simulate("cookie512", seed, attack, adapted=True),
            **{f"sketch_k{k}": simulate_sketch(k, seed, attack)
               for k in (1, 2, 3, 5, 10)}}

def gate(res):
    b = res["baseline_cookie_adapted2"]
    return (b["legit_done"] <= 185            # #212 gap reproduces
            and all(res[f"sketch_k{k}"]["legit_done"] >= 198
                    and res[f"sketch_k{k}"]["peak_entries"] <= CAP
                    and res[f"sketch_k{k}"]["attacker_established"] == 0
                    and res[f"sketch_k{k}"]["legit_evicted"]
                        < b["legit_evicted"] // 10
                    for k in (2, 3))          # adapted attacker
            and res["sketch_k1"]["attacker_retained"] == 0
            and all(v["sketch_bytes"] == SKETCH_BYTES
                    for k, v in res.items() if k.startswith("sketch")))

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    res = run()
    print(json.dumps(res, indent=1))
    print("GATE", "PASS" if gate(res) else "FAIL")
    if a.selftest:
        assert gate(res) and run() == res     # determinism
        assert simulate_sketch(2, attack=0)["legit_done"] == 200
        for seed in (1, 42, 777):             # not seed-tuned
            assert simulate_sketch(3, seed=seed)["legit_done"] >= 198
        try:
            simulate_sketch(0); raise SystemExit("accepted bogus")
        except ValueError:
            pass
        print("SELFTEST PASS")
