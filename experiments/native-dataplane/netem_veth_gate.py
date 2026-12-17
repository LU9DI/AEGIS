#!/usr/bin/env python3
"""Gate evaluator for netem_veth_pair.sh evidence (pre-registered in
docs/NETEM-VETH-GHA-GATE.md). Validity/integrity are hard gates;
efficacy is reported PASS/FAIL and a negative result is publishable
as-is -- it never authorizes a WAN/95%/ZK claim."""
import json, statistics, sys

def median(xs): return statistics.median(xs) if xs else 0.0

def evaluate(ev):
    prof, cal, runs = ev["profile"], ev["calibration"], ev["runs"]
    arms = {}
    for arm in ("direct", "aegis"):
        rs = [r for r in runs if r["arm"] == arm]
        arms[arm] = {
            "n": len(rs),
            "goodput_mbps_median": round(median([r["tx"]["goodput_mbps"] for r in rs]), 2),
            "lat_p99_ms_median": round(median([r["tx"]["lat_p99_ms"] for r in rs]), 2),
            "retx_median": median([r["tx"]["retx"] for r in rs]),
            "wall_s_median": round(median([r["tx"]["wall_s"] for r in rs]), 3),
        }
    tol = max(0.25 * prof["rtt_ms"], 5.0)
    validity = {
        "ping_rtt_within_tol": abs(cal["ping_rtt_ms_avg"] - prof["rtt_ms"]) <= tol,
        "qdisc_netem_present_both_egress": bool(cal["qdisc_netem_present"]),
        "all_runs_complete": bool(runs) and all(
            r["tx"]["complete"] == 1 and r["rx"]["complete"] == 1 for r in runs),
        "zero_verify_fail": all(r["rx"]["verify_fail"] == 0 for r in runs),
        "paired_blocks": arms["direct"]["n"] == arms["aegis"]["n"] > 0,
    }
    d, a = arms["direct"], arms["aegis"]
    ratio_g = a["goodput_mbps_median"] / d["goodput_mbps_median"] if d["goodput_mbps_median"] else 0
    ratio_p99 = a["lat_p99_ms_median"] / d["lat_p99_ms_median"] if d["lat_p99_ms_median"] else 0
    efficacy = {
        "goodput_ratio_aegis_over_direct": round(ratio_g, 3),
        "lat_p99_ratio_aegis_over_direct": round(ratio_p99, 3),
        "noninferior_goodput_ge_0.90": ratio_g >= 0.90,
        "noninferior_p99_le_1.10": ratio_p99 <= 1.10,
        "superior_goodput_gt_1.0": ratio_g > 1.0,
    }
    ev["arms"] = arms
    ev["gates"] = {
        "validity": validity,
        "validity_pass": all(validity.values()),
        "efficacy": efficacy,
        "efficacy_pass": efficacy["noninferior_goodput_ge_0.90"] and efficacy["noninferior_p99_le_1.10"],
        "non_claims": "netem emulation on one runner != WAN; no 95% claim; no ZK/privacy claim",
    }
    return ev

if __name__ == "__main__":
    with open(sys.argv[1]) as f: ev = evaluate(json.load(f))
    with open(sys.argv[2], "w") as f: json.dump(ev, f, indent=2)
    print(json.dumps(ev["gates"], indent=2))
    sys.exit(0 if ev["gates"]["validity_pass"] else 1)
