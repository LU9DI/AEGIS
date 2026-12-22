#!/usr/bin/env python3
"""AEGIS C4'/C4-I admission simulation (CPU, local, deterministic).

Reproduces the PR #257 numbers and adds, per CRITERIO.md (declared
before this round): per-peer isolated token buckets and wire-observer
AUC under bulk deferral / interactive rejection. Follow-up 2
(CRITERIO-FOLLOWUP2.md, also pre-declared): AUC at n=1024 traces/class
with the Mann-Whitney null SE reported, and hierarchical peer+group
buckets bounding Sybil identities inside one group (ASN/IP/NAT).
Stdlib only.
Envelope: constant 1024 B cell / 4.096 ms slot (2 Mbps, profile O1),
interactive priority capped at 75% of slots while bulk is queued,
dummy cells fill idle slots. No WAN/ZK claim.

Run:  python3 experiments/c4-admission/sim_c4.py
Writes results.json next to this file; exits nonzero if a criterion fails.
"""
import json
import math
import random
import statistics
import sys
from collections import deque
from pathlib import Path

CELL = 1024
TICK = CELL * 8 / 2_000_000  # 0.004096 s
CAP_BULK = 128
CAP_INTER = 16
TOKEN_RATE = 150.0  # cells/s, ~82% of the 183/s sustainable ceiling
SEEDS = range(32)


def pct(v, q):
    if not v:
        return None
    s = sorted(v)
    return s[min(len(s) - 1, max(0, math.ceil(q * len(s)) - 1))]


def poisson(rng, rate, dur, start=0.0):
    t, out = start, []
    while True:
        t += rng.expovariate(rate)
        if t >= start + dur:
            break
        out.append(t)
    return out


def _schedule(qi, qb, tokens):
    """One slot decision under the 75% interactive cap. Returns kind."""
    if qi and (tokens >= 1.0 or not qb):
        return "inter"
    if qb:
        return "bulk"
    if qi:
        return "inter"
    return None


# --- R1a: C4' bulk admission (cap + deferred excess), as in PR #257 ---
def run_bulk(cap, scenario, seed):
    rng = random.Random(10000 + seed)
    if scenario == "burst":
        bulk, inter, horizon = [0.0] * 768, poisson(rng, 66.7, 3.0), 8.0
    elif scenario == "sustained":
        bulk = []
        for t in poisson(rng, (1_500_000 / 8 / CELL) / 16, 20.0):
            bulk += [t] * 16
        inter, horizon = poisson(rng, 25.0, 20.0), 25.0
    else:
        raise ValueError(scenario)
    qb, qi, deferred = deque(), deque(), deque()
    bi = ii = 0
    tokens = 8.0
    d_inter, bulk_served, max_qb, max_def, done = [], 0, 0, 0, None
    for k in range(int(horizon / TICK)):
        t = k * TICK
        while bi < len(bulk) and bulk[bi] <= t:
            (qb if len(qb) < cap else deferred).append(bulk[bi])
            bi += 1
        while ii < len(inter) and inter[ii] <= t:
            qi.append(inter[ii])
            ii += 1
        while deferred and len(qb) < cap:
            qb.append(deferred.popleft())
        max_qb, max_def = max(max_qb, len(qb)), max(max_def, len(deferred))
        tokens = min(8.0, tokens + 0.75)
        kind = _schedule(qi, qb, tokens)
        if kind == "inter":
            d_inter.append((t + TICK - qi.popleft()) * 1e3)
            if tokens >= 1.0:
                tokens -= 1.0
        elif kind == "bulk":
            qb.popleft()
            bulk_served += 1
            if bulk_served == len(bulk):
                done = t + TICK
        if done and t > done + 1:
            break
    return dict(inter_p95=pct(d_inter, 0.95), bulk_total=len(bulk),
                bulk_served=bulk_served, bulk_done_s=done, max_qb=max_qb,
                max_deferred=max_def, deferred_end=len(deferred))


# --- R1b: C4-I aggregate token bucket, excess rejected with signal ---
def run_token_aggregate(rate, burst, scenario, seed):
    rng = random.Random(10000 + seed)
    if scenario == "flood":
        bulk, inter, horizon = [0.0] * 768, poisson(rng, 400.0, 3.0), 12.0
    elif scenario == "normal":
        bulk, inter, horizon = [0.0] * 768, poisson(rng, 66.7, 3.0), 8.0
    else:
        raise ValueError(scenario)
    qb, qi, def_b = deque(), deque(), deque()
    bi = ii = 0
    tokens, atok = 8.0, float(burst)
    d_adm, bulk_served, max_qi, max_qb, rejected, done = [], 0, 0, 0, 0, None
    for k in range(int(horizon / TICK)):
        t = k * TICK
        atok = min(float(burst), atok + rate * TICK)
        while bi < len(bulk) and bulk[bi] <= t:
            (qb if len(qb) < CAP_BULK else def_b).append(bulk[bi])
            bi += 1
        while ii < len(inter) and inter[ii] <= t:
            if atok >= 1.0 and len(qi) < burst:
                qi.append(inter[ii])
                atok -= 1.0
            else:
                rejected += 1
            ii += 1
        while def_b and len(qb) < CAP_BULK:
            qb.append(def_b.popleft())
        max_qb, max_qi = max(max_qb, len(qb)), max(max_qi, len(qi))
        tokens = min(8.0, tokens + 0.75)
        kind = _schedule(qi, qb, tokens)
        if kind == "inter":
            d_adm.append((t + TICK - qi.popleft()) * 1e3)
            if tokens >= 1.0:
                tokens -= 1.0
        elif kind == "bulk":
            qb.popleft()
            bulk_served += 1
            if bulk_served == len(bulk):
                done = t + TICK
        if bi >= len(bulk) and ii >= len(inter) and not qb and not qi and not def_b:
            break
    return dict(adm_p95=pct(d_adm, 0.95), adm_n=len(d_adm),
                inter_total=len(inter), rejected=rejected,
                bulk_served=bulk_served, bulk_done_s=done,
                max_qi=max_qi, max_qb=max_qb)


# --- R2: per-peer isolated token buckets ---
class PerPeerBuckets:
    """One token bucket per registered peer; no borrowing of idle quota.

    A peer in flood can only spend its own tokens: other peers' balances
    are untouched by construction. Sybil identities would multiply quota
    (identity cost is outside this model)."""

    def __init__(self, peers, total_rate=TOKEN_RATE, burst=8):
        self.rate = total_rate / len(peers)
        self.burst = float(burst)
        self.tokens = {p: float(burst) for p in peers}
        self._last = 0.0

    def refill(self, t):
        dt = max(0.0, t - self._last)
        self._last = t
        for p in self.tokens:
            self.tokens[p] = min(self.burst, self.tokens[p] + self.rate * dt)

    def try_admit(self, peer, t):
        self.refill(t)
        if self.tokens[peer] >= 1.0:
            self.tokens[peer] -= 1.0
            return True
        return False


class HierarchicalPeerBuckets:
    """Per-peer bucket nested in a per-group bucket (anti-Sybil bound).

    peer_to_group maps each registered peer to its group (ASN, IP
    prefix or NAT; grouping is an operator/cohort input, outside this
    model). Group rate = total_rate / G (G groups), burst 8; peer rate
    = group rate / peers in its group, burst 8. Admission needs a
    token from both buckets and debits only if both have one.

    Formal bound: identities added inside one group do not multiply
    that group's quota -- group admissions in any window T are
    <= burst + (total_rate/G)*T + 1 regardless of identity count.
    Controlling g distinct groups still yields up to g/G of total
    admission: Sybil spread over many ASNs/IPs is NOT solved here,
    and identity/group cost stays outside the model. With one peer
    per group this is exactly PerPeerBuckets (150/P, burst 8).
    Declared cost: legitimate peers behind one NAT/ASN share the
    group quota."""

    def __init__(self, peer_to_group, total_rate=TOKEN_RATE, burst=8):
        self.peer_to_group = dict(peer_to_group)
        groups = {}
        for peer, group in self.peer_to_group.items():
            groups.setdefault(group, []).append(peer)
        self.group_rate = total_rate / len(groups)
        self.burst = float(burst)
        self.peer_rate = {p: self.group_rate / len(groups[g])
                          for p, g in self.peer_to_group.items()}
        self.peer_tokens = {p: float(burst) for p in self.peer_to_group}
        self.group_tokens = {g: float(burst) for g in groups}
        self._last = 0.0

    def refill(self, t):
        dt = max(0.0, t - self._last)
        self._last = t
        for p in self.peer_tokens:
            self.peer_tokens[p] = min(
                self.burst, self.peer_tokens[p] + self.peer_rate[p] * dt)
        for g in self.group_tokens:
            self.group_tokens[g] = min(
                self.burst, self.group_tokens[g] + self.group_rate * dt)

    def try_admit(self, peer, t):
        self.refill(t)
        group = self.peer_to_group[peer]
        if self.peer_tokens[peer] >= 1.0 and self.group_tokens[group] >= 1.0:
            self.peer_tokens[peer] -= 1.0
            self.group_tokens[group] -= 1.0
            return True
        return False


def run_sybil_scenario(seed, hierarchical, n_victims=4, n_sybil=20):
    """4 victims 25/s (own group each) + n_sybil identities in ONE
    group at 400/n_sybil per s each (400/s aggregate flood), 3 s,
    bulk burst 768. hierarchical=True: peer+group buckets (G=5, the
    attacker group gets 30/s however many identities it registers).
    hierarchical=False: flat per-peer control, 150/(4+n_sybil) each,
    so Sybil identities dilute the victims."""
    victims = [f"victim{i}" for i in range(n_victims)]
    sybils = [f"sybil{i}" for i in range(n_sybil)]
    peers = victims + sybils
    arrivals = []
    for i, peer in enumerate(peers):
        rng = random.Random(40000 + seed * 64 + i)
        rate = 25.0 if peer in victims else 400.0 / n_sybil
        arrivals += [(t, peer) for t in poisson(rng, rate, 3.0)]
    arrivals.sort()
    if hierarchical:
        buckets = HierarchicalPeerBuckets(
            {**{v: v for v in victims}, **{s_: "attacker" for s_ in sybils}})
    else:
        buckets = PerPeerBuckets(peers)
    qb, qi, def_b = deque(), deque(), deque()
    bi = ai = 0
    bulk = [0.0] * 768
    tokens = 8.0
    stats = {p: dict(offered=0, admitted=0, rejected=0, delays=[])
             for p in peers}
    bulk_served, max_qi, max_qb, done = 0, 0, 0, None
    for k in range(int(12.0 / TICK)):
        t = k * TICK
        while bi < len(bulk) and bulk[bi] <= t:
            (qb if len(qb) < CAP_BULK else def_b).append(bulk[bi])
            bi += 1
        while ai < len(arrivals) and arrivals[ai][0] <= t:
            arr, peer = arrivals[ai]
            ai += 1
            stats[peer]["offered"] += 1
            if len(qi) < CAP_INTER and buckets.try_admit(peer, t):
                qi.append((arr, peer))
                stats[peer]["admitted"] += 1
            else:
                stats[peer]["rejected"] += 1
        while def_b and len(qb) < CAP_BULK:
            qb.append(def_b.popleft())
        max_qb, max_qi = max(max_qb, len(qb)), max(max_qi, len(qi))
        tokens = min(8.0, tokens + 0.75)
        kind = _schedule(qi, qb, tokens)
        if kind == "inter":
            arr, peer = qi.popleft()
            stats[peer]["delays"].append((t + TICK - arr) * 1e3)
            if tokens >= 1.0:
                tokens -= 1.0
        elif kind == "bulk":
            qb.popleft()
            bulk_served += 1
            if bulk_served == len(bulk):
                done = t + TICK
        if ai >= len(arrivals) and not qb and not qi and not def_b:
            break
    for st in stats.values():
        st["p95_ms"] = pct(st.pop("delays"), 0.95)
    return dict(peers=stats, victims=victims, sybils=sybils,
                bulk_served=bulk_served, bulk_done_s=done,
                max_qi=max_qi, max_qb=max_qb)


def run_peer_scenario(seed, isolated, n_victims=4):
    """1 flood peer 400/s + n_victims peers 25/s, 3 s, bulk burst 768.

    isolated=True: per-peer buckets (150/P each, burst 8).
    isolated=False: aggregate control (150/s, burst 16, as PR #257)."""
    peers = ["flood"] + [f"victim{i}" for i in range(n_victims)]
    arrivals = []  # (t, peer)
    for i, peer in enumerate(peers):
        rng = random.Random(20000 + seed * 16 + i)
        rate = 400.0 if peer == "flood" else 25.0
        arrivals += [(t, peer) for t in poisson(rng, rate, 3.0)]
    arrivals.sort()
    bulk = [0.0] * 768
    buckets = PerPeerBuckets(peers) if isolated else None
    atok, aburst = 16.0, 16.0
    qb, qi, def_b = deque(), deque(), deque()  # qi: (arrival, peer)
    bi = ai = 0
    tokens = 8.0
    stats = {p: dict(offered=0, admitted=0, rejected=0, delays=[]) for p in peers}
    bulk_served, max_qi, max_qb, done = 0, 0, 0, None
    for k in range(int(12.0 / TICK)):
        t = k * TICK
        if not isolated:
            atok = min(aburst, atok + TOKEN_RATE * TICK)
        while bi < len(bulk) and bulk[bi] <= t:
            (qb if len(qb) < CAP_BULK else def_b).append(bulk[bi])
            bi += 1
        while ai < len(arrivals) and arrivals[ai][0] <= t:
            arr, peer = arrivals[ai]
            ai += 1
            stats[peer]["offered"] += 1
            if len(qi) >= CAP_INTER:
                stats[peer]["rejected"] += 1
            elif isolated and buckets.try_admit(peer, t):
                qi.append((arr, peer))
                stats[peer]["admitted"] += 1
            elif not isolated and atok >= 1.0:
                atok -= 1.0
                qi.append((arr, peer))
                stats[peer]["admitted"] += 1
            else:
                stats[peer]["rejected"] += 1
        while def_b and len(qb) < CAP_BULK:
            qb.append(def_b.popleft())
        max_qb, max_qi = max(max_qb, len(qb)), max(max_qi, len(qi))
        tokens = min(8.0, tokens + 0.75)
        kind = _schedule(qi, qb, tokens)
        if kind == "inter":
            arr, peer = qi.popleft()
            stats[peer]["delays"].append((t + TICK - arr) * 1e3)
            if tokens >= 1.0:
                tokens -= 1.0
        elif kind == "bulk":
            qb.popleft()
            bulk_served += 1
            if bulk_served == len(bulk):
                done = t + TICK
        if ai >= len(arrivals) and not qb and not qi and not def_b:
            break
    for s in stats.values():
        s["p95_ms"] = pct(s.pop("delays"), 0.95)
    return dict(peers=stats, bulk_served=bulk_served, bulk_done_s=done,
                max_qi=max_qi, max_qb=max_qb)


# --- R3: wire-observer AUC under deferral / rejection ---
def auc(pos, neg):
    """Mann-Whitney AUC, ties 0.5. Rank-based O(n log n), identical
    value to the pairwise definition (needed at n=1024/class)."""
    if not pos or not neg:
        return None
    tagged = sorted([(v, 1) for v in pos] + [(v, 0) for v in neg])
    rank_sum_pos, i = 0.0, 0
    while i < len(tagged):
        j = i
        while j < len(tagged) and tagged[j][0] == tagged[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0  # ranks i+1..j, averaged over ties
        rank_sum_pos += avg_rank * sum(t for _, t in tagged[i:j])
        i = j
    n, m = len(pos), len(neg)
    return (rank_sum_pos - n * (n + 1) / 2.0) / (n * m)


def auc_se_null(n, m):
    """SE of Mann-Whitney AUC under H0 (AUC=0.5, no ties):
    sqrt((n+m+1)/(12*n*m)). n=m=64 -> 0.0512, 512 -> 0.0180,
    1024 -> 0.0128. With ties the true SE is smaller, so this is
    the conservative (largest) SE to judge a deviation against."""
    return math.sqrt((n + m + 1) / (12.0 * n * m))


def trace_features(times_sizes, dur=10.0):
    ts = [t for t, _ in times_sizes]
    bins = [0] * int(dur / 0.1)
    for t, s in times_sizes:
        if 0 <= t < dur:
            bins[int(t / 0.1)] += s
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    return {"count": len(ts), "bytes100_mean": statistics.mean(bins),
            "bytes100_std": statistics.pstdev(bins), "bytes100_max": max(bins),
            "gap_mean_ms": statistics.mean(gaps) * 1e3 if gaps else 0,
            "gap_std_ms": statistics.pstdev(gaps) * 1e3 if gaps else 0}


def wire_kinds(variant, seed, horizon=10.0):
    """Slot kinds (inter/bulk/dummy) for one 10 s trace.

    variant: bulk_only | defer | reject_normal | reject_flood."""
    rng = random.Random(30000 + seed + (0 if variant == "bulk_only" else 1000))
    bulk = []
    for t in poisson(rng, (1_500_000 / 8 / CELL) / 16, horizon):
        bulk += [t] * 16
    if variant == "bulk_only":
        inter, admit = [], False
    elif variant == "defer":
        inter, admit = poisson(rng, 25.0, horizon), False
    elif variant == "reject_normal":
        inter, admit = poisson(rng, 66.7, horizon), True
    elif variant == "reject_flood":
        inter = poisson(rng, 400.0, 3.0) + poisson(rng, 25.0, horizon - 3.0, 3.0)
        admit = True
    else:
        raise ValueError(variant)
    qb, qi, def_b = deque(), deque(), deque()
    bi = ii = 0
    tokens, atok, kinds = 8.0, 16.0, []
    for k in range(int(horizon / TICK)):
        t = k * TICK
        atok = min(16.0, atok + TOKEN_RATE * TICK)
        while bi < len(bulk) and bulk[bi] <= t:
            (qb if len(qb) < CAP_BULK else def_b).append(bulk[bi])
            bi += 1
        while ii < len(inter) and inter[ii] <= t:
            if not admit or (atok >= 1.0 and len(qi) < CAP_INTER):
                qi.append(inter[ii])
                if admit:
                    atok -= 1.0
            ii += 1  # rejected excess never reaches the wire
        while def_b and len(qb) < CAP_BULK:
            qb.append(def_b.popleft())
        tokens = min(8.0, tokens + 0.75)
        kind = _schedule(qi, qb, tokens)
        if kind == "inter":
            qi.popleft()
            if tokens >= 1.0:
                tokens -= 1.0
        elif kind == "bulk":
            qb.popleft()
        kinds.append(kind or "dummy")
    return kinds


_KINDS_CACHE = {}


def wire_trace(variant, seed, padded=True):
    # padded and ablation traces share the same slot kinds; cache so
    # n=1024/class does not simulate every trace twice
    kinds = _KINDS_CACHE.get((variant, seed))
    if kinds is None:
        kinds = _KINDS_CACHE[(variant, seed)] = wire_kinds(variant, seed)
    # jitter stream independent per class/variant (paired seeds would make
    # padded traces literally identical and AUC trivially 0.5)
    offset = {"bulk_only": 500_000, "defer": 0,
              "reject_normal": 1_000_000, "reject_flood": 2_000_000}[variant]
    rng = random.Random(777_000 + seed + offset)
    out = []
    for k, kind in enumerate(kinds):
        if not padded and kind == "dummy":
            continue
        out.append((k * TICK + rng.gauss(0, 0.0002), CELL))
    return sorted(out)


def mean(rs, key):
    return round(statistics.mean(r[key] for r in rs), 4)


def main():
    out = {"criterion": "CRITERIO.md + CRITERIO-FOLLOWUP2.md "
                        "(both pre-declared 2026-12-22)",
           "model": {"cell_B": CELL, "tick_ms": TICK * 1e3,
                     "cap_bulk": CAP_BULK, "cap_inter": CAP_INTER,
                     "token_rate": TOKEN_RATE, "seeds": 32,
                     "auc_n_per_class": 1024,
                     "auc_seeds": "1000-2023 (fresh, not nested in n=64)",
                     "auc_se_null": round(auc_se_null(1024, 1024), 4)}}
    checks = {}

    burst = [run_bulk(CAP_BULK, "burst", s) for s in SEEDS]
    sust = [run_bulk(CAP_BULK, "sustained", s) for s in SEEDS]
    flood = [run_token_aggregate(TOKEN_RATE, 16, "flood", s) for s in SEEDS]
    normal = [run_token_aggregate(TOKEN_RATE, 16, "normal", s) for s in SEEDS]
    out["r1_reproduction"] = {
        "c4prime_burst": dict(p95_ms=mean(burst, "inter_p95"),
                              bulk_served=mean(burst, "bulk_served"),
                              bulk_done_s=mean(burst, "bulk_done_s"),
                              max_qb=max(r["max_qb"] for r in burst),
                              max_deferred=max(r["max_deferred"] for r in burst),
                              deferred_end_max=max(r["deferred_end"] for r in burst)),
        "c4prime_sustained": dict(p95_ms=mean(sust, "inter_p95"),
                                  bulk_served=mean(sust, "bulk_served"),
                                  bulk_total=mean(sust, "bulk_total"),
                                  max_qb=max(r["max_qb"] for r in sust),
                                  max_deferred=max(r["max_deferred"] for r in sust),
                                  deferred_end_max=max(r["deferred_end"] for r in sust)),
        "c4i_flood_token150": dict(p95_ms=mean(flood, "adm_p95"),
                                   admitted=mean(flood, "adm_n"),
                                   offered=mean(flood, "inter_total"),
                                   admitted_frac=round(statistics.mean(
                                       r["adm_n"] / r["inter_total"] for r in flood), 4),
                                   rejected=mean(flood, "rejected"),
                                   bulk_served=mean(flood, "bulk_served"),
                                   bulk_done_s=mean(flood, "bulk_done_s"),
                                   max_qi=max(r["max_qi"] for r in flood)),
        "c4i_normal_token150": dict(p95_ms=mean(normal, "adm_p95"),
                                    admitted=mean(normal, "adm_n"),
                                    rejected=mean(normal, "rejected"),
                                    bulk_served=mean(normal, "bulk_served")),
    }
    r1 = out["r1_reproduction"]
    checks["R1_burst_p95_10.63"] = abs(r1["c4prime_burst"]["p95_ms"] - 10.63) <= 0.05
    checks["R1_sustained_p95_8.48"] = abs(r1["c4prime_sustained"]["p95_ms"] - 8.48) <= 0.05
    checks["R1_flood_p95_25.10"] = abs(r1["c4i_flood_token150"]["p95_ms"] - 25.10) <= 0.05
    checks["R1_normal_zero_reject"] = r1["c4i_normal_token150"]["rejected"] == 0

    peer = {}
    for label, isolated in [("per_peer", True), ("aggregate_control", False)]:
        rs = [run_peer_scenario(s, isolated) for s in SEEDS]
        victims = [p for p in rs[0]["peers"] if p != "flood"]
        peer[label] = dict(
            victim_admitted_frac=round(statistics.mean(
                r["peers"][v]["admitted"] / r["peers"][v]["offered"]
                for r in rs for v in victims), 4),
            victim_p95_ms=round(statistics.mean(
                r["peers"][v]["p95_ms"] for r in rs for v in victims), 4),
            flood_admitted=mean([r["peers"]["flood"] for r in rs], "admitted"),
            flood_offered=mean([r["peers"]["flood"] for r in rs], "offered"),
            bulk_served=mean(rs, "bulk_served"),
            bulk_done_s=mean(rs, "bulk_done_s"),
            max_qi=max(r["max_qi"] for r in rs),
            max_qb=max(r["max_qb"] for r in rs))
    out["r2_peer_isolation"] = peer
    pp = peer["per_peer"]
    checks["R2_victim_frac>=0.95"] = pp["victim_admitted_frac"] >= 0.95
    checks["R2_victim_p95<=150"] = pp["victim_p95_ms"] <= 150
    checks["R2_flood<=99"] = pp["flood_admitted"] <= 99
    checks["R2_bulk_768_caps"] = (pp["bulk_served"] == 768
                                  and pp["max_qb"] <= CAP_BULK
                                  and pp["max_qi"] <= CAP_INTER)

    # F2: n=1024/class, fresh seeds 1000-2023 (CRITERIO-FOLLOWUP2.md).
    # At n=64 the null SE (0.0512) exceeded the 0.05 threshold itself.
    auc_seeds = range(1000, 2024)
    out["r3_auc"] = {}
    neg = {pad: [trace_features(wire_trace("bulk_only", s, pad))
                 for s in auc_seeds] for pad in (True, False)}
    for variant in ("defer", "reject_normal", "reject_flood"):
        entry = {"n_per_class": len(neg[True]),
                 "se_null": round(auc_se_null(1024, 1024), 4)}
        for pad, label in ((True, "padded"), (False, "no_padding_ablation")):
            pos = [trace_features(wire_trace(variant, s, pad))
                   for s in auc_seeds]
            entry[label] = {f: round(auc([x[f] for x in pos],
                                         [x[f] for x in neg[pad]]), 4)
                            for f in pos[0]}
            entry[label]["max_abs_dev"] = round(
                max(abs(v - 0.5) for v in entry[label].values()), 4)
            entry[label]["max_abs_dev_over_se"] = round(
                entry[label]["max_abs_dev"] / auc_se_null(1024, 1024), 2)
        out["r3_auc"][variant] = entry
        checks[f"R3_{variant}_maxdev<=0.05"] = entry["padded"]["max_abs_dev"] <= 0.05

    # F3: Sybil identities in one group vs flat per-peer control
    syb = {}
    for label, hier_flag in [("hierarchical_peer_group", True),
                             ("flat_per_peer_control", False)]:
        rs = [run_sybil_scenario(s, hier_flag) for s in SEEDS]
        syb[label] = dict(
            victim_admitted_frac=round(statistics.mean(
                r["peers"][v]["admitted"] / r["peers"][v]["offered"]
                for r in rs for v in r["victims"]), 4),
            victim_p95_ms=round(statistics.mean(
                r["peers"][v]["p95_ms"] for r in rs for v in r["victims"]), 4),
            attacker_group_admitted=round(statistics.mean(
                sum(r["peers"][x]["admitted"] for x in r["sybils"])
                for r in rs), 4),
            attacker_group_offered=round(statistics.mean(
                sum(r["peers"][x]["offered"] for x in r["sybils"])
                for r in rs), 4),
            bulk_served=mean(rs, "bulk_served"),
            bulk_done_s=mean(rs, "bulk_done_s"),
            max_qi=max(r["max_qi"] for r in rs),
            max_qb=max(r["max_qb"] for r in rs))
    out["r4_sybil_group_bound"] = syb
    hg = syb["hierarchical_peer_group"]
    checks["F3_victim_frac>=0.95"] = hg["victim_admitted_frac"] >= 0.95
    checks["F3_victim_p95<=150"] = hg["victim_p95_ms"] <= 150
    checks["F3_attacker_group<=99"] = hg["attacker_group_admitted"] <= 99
    checks["F3_bulk_768_caps"] = (hg["bulk_served"] == 768
                                  and hg["max_qb"] <= CAP_BULK
                                  and hg["max_qi"] <= CAP_INTER)

    out["checks"] = checks
    out["all_pass"] = all(checks.values())
    Path(__file__).with_name("results.json").write_text(
        json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    print("ALL PASS" if out["all_pass"] else "FAIL: " +
          ", ".join(k for k, v in checks.items() if not v))
    return 0 if out["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
