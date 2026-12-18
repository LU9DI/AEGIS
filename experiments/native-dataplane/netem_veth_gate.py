#!/usr/bin/env python3
"""Gate evaluator for netem_veth_pair.sh evidence (pre-registered in
docs/NETEM-VETH-GHA-GATE.md). Validity/integrity are hard gates;
efficacy is reported PASS/FAIL and a negative result is publishable
as-is -- it never authorizes a WAN/95%/ZK claim."""
import json, re, statistics, sys

def median(xs): return statistics.median(xs) if xs else 0.0

def _qdisc_rate_mbit(text):
    m = re.search(r"rate ([\d.]+)([KMG]?)bit", text or "")
    if not m: return None
    return float(m.group(1)) * {"": 1e-6, "K": 1e-3, "M": 1.0, "G": 1e3}[m.group(2)]

def _qdisc_delay_ms(text):
    m = re.search(r"delay ([\d.]+)(us|ms|s)\b", text or "")
    if not m: return None
    return float(m.group(1)) * {"us": 1e-3, "ms": 1.0, "s": 1e3}[m.group(2)]

def asymmetry_applied(prof, cal):
    """Hard validity for asymmetric profiles: applied qdisc on tx egress
    (FWD data) vs rx egress (REV ACK) must match the pre-registered
    per-direction rate/delay, so a symmetric fallback cannot pass as
    asymmetric evidence. Legacy/symmetric evidence: vacuously True."""
    dirs = prof.get("directions")
    if not prof.get("asymmetric") or not dirs: return True
    f, r = dirs["fwd_data_tx_to_rx"], dirs["rev_ack_rx_to_tx"]
    got = (_qdisc_rate_mbit(cal.get("qdisc_tx")), _qdisc_rate_mbit(cal.get("qdisc_rx")),
           _qdisc_delay_ms(cal.get("qdisc_tx")), _qdisc_delay_ms(cal.get("qdisc_rx")))
    want = (f["rate_mbit"], r["rate_mbit"], f["delay_ms"], r["delay_ms"])
    return all(g is not None and abs(g - w) <= max(0.05 * w, 0.5) for g, w in zip(got, want))

def evaluate(ev):
    prof, cal, runs = ev["profile"], ev["calibration"], ev["runs"]
    arms = {}
    for arm in ("direct", "aegis"):
        rs = [r for r in runs if r["arm"] == arm]
        arms[arm] = {
            "n": len(rs),
            "goodput_mbps_median": round(median([r["tx"]["goodput_mbps"] for r in rs]), 2),
            "lat_p50_ms_median": round(median([r["tx"].get("lat_p50_ms", 0) for r in rs]), 2),
            "lat_p95_ms_median": round(median([r["tx"].get("lat_p95_ms", 0) for r in rs]), 2),
            "lat_p99_ms_median": round(median([r["tx"]["lat_p99_ms"] for r in rs]), 2),
            "retx_median": median([r["tx"]["retx"] for r in rs]),
            "wall_s_median": round(median([r["tx"]["wall_s"] for r in rs]), 3),
        }
    tol = max(0.25 * prof["rtt_ms"], 5.0)
    # Calibration estimator (2026-12-18): median of post-warm-up samples,
    # SAME tolerance as the old mean -- a one-off transient (ARP/qdisc
    # settle) must not invalidate, and a systematically misapplied delay
    # still fails. Hard floor on received samples so a degenerate
    # few-survivor median cannot pass. Legacy evidence without the
    # median fields keeps the original mean check, unchanged.
    if "ping_rtt_ms_median" in cal:
        ping_ok = (cal.get("ping_samples_received", 0) >= 20
                   and abs(cal["ping_rtt_ms_median"] - prof["rtt_ms"]) <= tol)
    else:
        ping_ok = abs(cal["ping_rtt_ms_avg"] - prof["rtt_ms"]) <= tol
    validity = {
        "ping_rtt_within_tol": ping_ok,
        "qdisc_netem_present_both_egress": bool(cal["qdisc_netem_present"]),
        "all_runs_complete": bool(runs) and all(
            r["tx"]["complete"] == 1 and r["rx"]["complete"] == 1 for r in runs),
        "zero_verify_fail": all(r["rx"]["verify_fail"] == 0 for r in runs),
        "paired_blocks": arms["direct"]["n"] == arms["aegis"]["n"] > 0,
        "asymmetry_applied_as_registered": asymmetry_applied(prof, cal),
    }
    d, a = arms["direct"], arms["aegis"]
    ratio_g = a["goodput_mbps_median"] / d["goodput_mbps_median"] if d["goodput_mbps_median"] else 0
    ratio_p99 = a["lat_p99_ms_median"] / d["lat_p99_ms_median"] if d["lat_p99_ms_median"] else 0
    efficacy = {
        "goodput_ratio_aegis_over_direct": round(ratio_g, 3),
        "lat_p50_ratio_aegis_over_direct": round(a["lat_p50_ms_median"] / d["lat_p50_ms_median"], 3) if d["lat_p50_ms_median"] else 0,
        "lat_p95_ratio_aegis_over_direct": round(a["lat_p95_ms_median"] / d["lat_p95_ms_median"], 3) if d["lat_p95_ms_median"] else 0,
        "lat_p99_ratio_aegis_over_direct": round(ratio_p99, 3),
        "noninferior_goodput_ge_0.90": ratio_g >= 0.90,
        "noninferior_p99_le_1.10": ratio_p99 <= 1.10,
        "superior_goodput_gt_1.0": ratio_g > 1.0,
    }
    ev["arms"] = arms
    _bytes = int(prof.get("bytes", 0)); _frame = int(prof.get("frame", 1200))
    _frames = -(-_bytes // _frame) if _frame else 0
    _pad = _frames * _frame - _bytes if _bytes else 0
    ev["evidence_manifest"] = {
        "schema": "evidence_manifest/v1",
        "scope": "netem_veth_single_runner_not_wan",
        "license_spdx": None,
        "overhead": {
            "unit": "bytes",
            "payload_bytes": _bytes,
            "frame_bytes": _frame,
            "frames": _frames,
            "framing_bytes_per_frame": 24,
            "aead_tag_bytes_per_hop_frame": 16,
            "padding_minimum": {
                "policy": "pad_final_partial_frame_to_fixed_frame_bytes",
                "status": "budget_declared_not_yet_in_wan_harness",
                "padding_bytes": _pad,
                "max_padding_bytes_per_flow": _frame - 1,
                "padding_ratio_dimensionless": round(_pad / _bytes, 6) if _bytes else 0,
                "budget_ratio_max_dimensionless": 0.01,
                "within_budget": (_pad / _bytes <= 0.01) if _bytes else False,
                "fingerprint_note": "fixed-size frames hide final-frame size only; timing/count fingerprint remains, no privacy claim",
            },
        },
        "latency_unit": "ms",
        "latency_percentiles_reported": [50, 95, 99],
    }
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
