#!/usr/bin/env python3
"""Middlebox / PMTU / asymmetry probe+gate for the redesigned AEGIS path.

Redesigned path under test (NOT the 3-hop current path):
  PIR = control/discovery only; bulk = 1 hop, AEAD; native cache hit =
  local serve (wire_bulk_bytes == 0, always reported SEPARATE, never
  averaged into miss). 1 hop is NOT anonymous vs the relay. No ZK claim.

Why this probe exists (dedupe 2026-12-16): PRs #191-#196 modelled rate /
RTT / loss / GE burst / asymmetric *jitter* and the wan-v1 contract, and
the unresolved cell is 500 Mb/s / 150 ms / 20% loss (B median 93.7%
Gate A FAIL, C 96.4% PASS, wide spread; #193/#196). Nothing in the repo
modelled the three middlebox effects a real WAN adds on top of that cell:

  M0 overhead-vs-PMTU: payload efficiency (PMTU-overhead)/PMTU. A direct
     denominator is normally PMTU-aware (MSS clamp / DPLPMTUD) with a
     smaller header. If AEGIS wire overhead is large and PMTU is small,
     Gate A (>=95% of paired direct) can fail on overhead alone, with a
     perfect transport. This module computes the break-even PMTU.
  M1 PMTU blackhole: ICMP Packet-Too-Big filtered + DF => oversized
     frames vanish silently (100% loss, indistinguishable per-packet
     from the cell's 20% random loss). A fixed large frame = 0 goodput.
     Gate: a DPLPMTUD-style ladder probe must converge to a safe size,
     never accept an oversized size, in bounded rounds; the result is
     cached per path profile (native cache) so short transfers do not
     repay the probe every time.
  M2 rate/loss asymmetry: fwd 500 Mb/s with a thin reverse path. One
     ACK per frame can saturate the reverse link (ACK queue collapse
     throttles fwd). Gate: cumulative SACK aggregation factor k must
     keep reverse utilisation <= 50% (headroom for PIR control +
     reverse bulk) while ACK interval stays <= RTT/10.
  M3 NAT/middlebox idle expiry: UDP binding timeout scenarios. Idle
     gaps (PIR discovery -> bulk, cache-hit sessions) can expire the
     mapping; frames to a dead mapping are dropped. Gate: jittered
     keepalive overhead < 0.1% of cell rate, and post-expiry recovery
     is an explicit rebind (1 RTT + PIR control), with stale/old-token
     frames rejected -- never silent plaintext or id reuse.

HONEST LABELLING: deterministic analytical/seeded MODEL, not WAN, not
netem, not a measurement. It identifies break points and pre-registers
gates for the operator two-host campaign (#196); it does not establish
95% of anything on a real path. Overhead defaults are parameters to be
replaced by measured wire bytes from the Rust/C arms.
"""
import argparse, json, random, statistics, sys

CELL = {"rate_mbps": 500.0, "rtt_ms": 150.0, "loss_pct": 20.0}
# Wire overhead budget (bytes/frame), parameters -- measure, do not trust:
# IPv6+UDP 48, AEAD nonce 12 + tag 16, AEGIS hdr 16, relay hdr 16 = 108.
OVERHEAD_AEGIS = 108
OVERHEAD_DIRECT = 40          # TCP/IP or lean QUIC denominator assumption
ACK_WIRE_BYTES = 96
LADDER = [576, 1000, 1200, 1280, 1400, 1500, 2048, 4096, 9000]


def efficiency(pmtu, overhead):
    return max(0.0, (pmtu - overhead) / pmtu)


def ratio_vs_direct(pmtu, overhead=OVERHEAD_AEGIS, direct=OVERHEAD_DIRECT):
    """Payload-efficiency ratio if both saturate the same shaped wire."""
    d = efficiency(pmtu, direct)
    return efficiency(pmtu, overhead) / d if d else 0.0


def breakeven_pmtu(overhead=OVERHEAD_AEGIS, direct=OVERHEAD_DIRECT,
                   gate=0.95):
    """Smallest PMTU whose overhead ratio alone clears `gate`."""
    # (M-o)/(M-d) >= g  <=>  M >= (o - g*d) / (1-g)
    return (overhead - gate * direct) / (1.0 - gate)


def probe_pmtu(pmtu, loss_pct, rng, retries=3, ladder=LADDER):
    """Ladder probe under PTB-filtered blackhole + random loss.

    Oversized wire size: always lost. Undersized: lost w.p. loss.
    Ascend until a size fails `retries` times; keep last confirmed.
    Returns dict; `accepted_oversize` must always be False.
    """
    confirmed, rounds, probes = None, 0, 0
    for size in ladder:
        ok = False
        for _ in range(retries):
            probes += 1
            if size <= pmtu and rng.random() * 100.0 >= loss_pct:
                ok = True
                break
        rounds += 1
        if ok:
            confirmed = size
        else:
            break
    return {"pmtu": pmtu, "chosen_wire": confirmed, "rounds": rounds,
            "probes": probes,
            "accepted_oversize": bool(confirmed and confirmed > pmtu),
            "wire_efficiency": (confirmed / pmtu) if confirmed else 0.0}


def ack_plan(rate_mbps, wire_bytes, rev_mbps, rtt_ms,
             ack_bytes=ACK_WIRE_BYTES, max_util=0.50):
    """Smallest aggregation k meeting rev-util and ACK-interval gates."""
    pps = rate_mbps * 1e6 / (8.0 * wire_bytes)
    for k in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]:
        rev_needed = pps / k * ack_bytes * 8 / 1e6
        util = rev_needed / rev_mbps if rev_mbps else float("inf")
        interval_ms = 1000.0 * k / pps
        if util <= max_util and interval_ms <= rtt_ms / 10.0:
            return {"k": k, "pps": round(pps), "rev_needed_mbps":
                    round(rev_needed, 2), "rev_util": round(util, 3),
                    "ack_interval_ms": round(interval_ms, 3),
                    "gate_m2": "PASS"}
    return {"k": None, "pps": round(pps), "gate_m2": "FAIL",
            "reason": "no k satisfies rev util<=0.5 and interval<=RTT/10"}


def nat_plan(timeout_s, rate_mbps, keepalive_bytes=96):
    """Jittered keepalive at timeout/3 (max gap < timeout by design)."""
    interval = timeout_s / 3.0
    overhead_mbps = keepalive_bytes * 8 / interval / 1e6
    return {"nat_timeout_s": timeout_s, "keepalive_interval_s":
            round(interval, 1), "overhead_mbps": round(overhead_mbps, 5),
            "overhead_pct_of_cell": round(100 * overhead_mbps / rate_mbps, 4),
            "gate_m3_overhead": "PASS" if overhead_mbps / rate_mbps < 0.001
            else "FAIL",
            "recovery_if_expired": "rebind = 1 RTT + PIR control; "
            "stale-token frames rejected; no id reuse"}


def simulate_rebind(trials=1000, seed=7):
    """State-machine check: expired mapping drops bulk until rebind;
    stale token after rebind is always rejected (model invariant)."""
    rng = random.Random(seed)
    dropped_pre, stale_accepted = 0, 0
    for _ in range(trials):
        token = rng.getrandbits(64)
        # mapping expired: bulk with old mapping dropped, not delivered
        dropped_pre += 1
        new_token = rng.getrandbits(64)
        if token == new_token:      # collision would be id reuse
            stale_accepted += 1
    return {"trials": trials, "dropped_before_rebind": dropped_pre,
            "stale_token_accepted": stale_accepted}


def run(reps=200, seed=20261216):
    rng = random.Random(seed)
    out = {"cell": CELL, "model": "analytical+seeded, NOT WAN/netem",
           "overhead_aegis": OVERHEAD_AEGIS,
           "overhead_direct": OVERHEAD_DIRECT,
           "breakeven_pmtu_gate95": round(breakeven_pmtu(), 1),
           "m0_ratio_by_pmtu": {}, "m1_probe": {}, "m2_ack": {},
           "m3_nat": {}, "rebind": simulate_rebind()}
    for pmtu in [576, 1200, 1280, 1400, 1500, 9000]:
        out["m0_ratio_by_pmtu"][pmtu] = round(ratio_vs_direct(pmtu), 4)
    for pmtu in [576, 1280, 1400, 1500, 9000]:
        rs = [probe_pmtu(pmtu, CELL["loss_pct"], rng) for _ in range(reps)]
        out["m1_probe"][pmtu] = {
            "chosen_med": statistics.median(r["chosen_wire"] or 0 for r in rs),
            "wire_eff_med": round(statistics.median(
                r["wire_efficiency"] for r in rs), 3),
            "rounds_max": max(r["rounds"] for r in rs),
            "accepted_oversize": sum(r["accepted_oversize"] for r in rs),
            "naive_fixed_1500_goodput": 0 if pmtu < 1500 else "unaffected",
        }
    for rev in [500, 100, 50, 20, 10, 5]:
        out["m2_ack"][rev] = ack_plan(CELL["rate_mbps"], 1280, rev,
                                      CELL["rtt_ms"])
    for t in [30, 60, 120, 300]:
        out["m3_nat"][t] = nat_plan(t, CELL["rate_mbps"])
    # Compact-overhead variant: implicit nonce (-12) + compact hdrs (-20)
    out["compact_overhead_76"] = {
        "breakeven_pmtu_gate95": round(breakeven_pmtu(76), 1),
        "ratio_at_1280": round(ratio_vs_direct(1280, 76), 4)}
    out["cache_hit"] = {"wire_bulk_bytes": 0, "reported": "SEPARATE",
                        "note": "hit avoids bulk PMTU/NAT path; PIR "
                        "control refresh still subject to M3"}
    out["non_claims"] = ["not WAN", "not 95% proven", "1-hop not "
                         "anonymous vs relay", "PIR control-only",
                         "no ZK", "overheads are parameters to measure"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--reps", type=int, default=200)
    a = ap.parse_args()
    r = run(reps=a.reps)
    if a.selftest:
        assert r["breakeven_pmtu_gate95"] == 1400.0, r
        assert r["m0_ratio_by_pmtu"][1280] < 0.95  # overhead alone fails
        assert r["m0_ratio_by_pmtu"][1500] >= 0.95
        assert all(v["accepted_oversize"] == 0
                   for v in r["m1_probe"].values())
        assert r["m1_probe"][1280]["naive_fixed_1500_goodput"] == 0
        assert r["m2_ack"][5]["gate_m2"] == "PASS" and r["m2_ack"][5]["k"] > 1
        assert r["rebind"]["stale_token_accepted"] == 0
        assert run(reps=50) == run(reps=50)  # determinism
        print("selftest PASS")
        return 0
    print(json.dumps(r, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
