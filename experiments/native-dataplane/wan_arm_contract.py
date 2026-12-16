#!/usr/bin/env python3
"""Pairable arm contract (wan-v1) + Gate A/B/C evaluation.

Every ablation arm -- direct / A atual / B Rust / C descoberta+1 salto /
D Rust+cache+descoberta+1 salto -- must emit ONE JSON object per run with
the fields below, so arms are paired by (cell_id, rep) against direct and
never compared across different impairment. This is what makes arm B
(Rust) pairable: under external impairment (real netem / two-host WAN,
``--impair=off`` in the binary) it emits the same row shape as the C
harness; under userspace GE/jitter it must refuse (exit 3, NOT_RUN)
instead of emitting unpaired numbers.

Gates (task definitions, vs paired direct, median of per-rep ratios):
  Gate A  throughput >= 95% of paired direct, cache hit/miss SEPARATE
          (hit is local serve, wire_bulk_bytes == 0, never averaged
          into miss and never lifts a failing miss cell).
  Gate B  lat_rx p50 and p95 ratio <= 1.05 -- only when every paired
          row has lat_measured=true; otherwise NOT_RUN, never PASS.
  Gate C  privacy/integrity 100%: verify_fail == 0 on every row and
          hit rows carry wire_bulk_bytes == 0. 1-hop bulk is NOT
          anonymous; PIR/Pirex is control/discovery only. This module
          proves neither anonymity nor ZK.
"""
import argparse, json, statistics, subprocess, sys

ARMS = {"direct", "A", "B", "C", "D-miss", "D-hit"}
REQUIRED = {
    "interface": str, "arm": str, "cell_id": str, "rep": int,
    "rate_mbps": (int, float), "rtt_ms": (int, float),
    "ge_mean_loss_pct": (int, float), "hops": int, "bytes": int,
    "goodput_mbps": (int, float), "lat_rx_p50_ms": (int, float),
    "lat_rx_p95_ms": (int, float), "lat_measured": bool,
    "verify_fail": int, "cache": str, "wire_bulk_bytes": int,
    "discovery_ms": (int, float), "impair": str,
}

def validate_row(row):
    """Return list of contract violations (empty = pairable row)."""
    errs = []
    if not isinstance(row, dict):
        return ["row is not a JSON object"]
    for key, types in REQUIRED.items():
        if key not in row:
            errs.append(f"missing {key}")
        elif isinstance(row[key], bool) and types is not bool:
            errs.append(f"{key} must not be bool")
        elif not isinstance(row[key], types):
            errs.append(f"{key} wrong type {type(row[key]).__name__}")
    if errs:
        return errs
    if row["interface"] != "wan-v1":
        errs.append(f"interface {row['interface']!r} != 'wan-v1'")
    if row["arm"] not in ARMS:
        errs.append(f"arm {row['arm']!r} not in {sorted(ARMS)}")
    if row["cache"] not in ("hit", "miss", "none"):
        errs.append(f"cache {row['cache']!r} invalid")
    if row["cache"] == "hit" and row["wire_bulk_bytes"] != 0:
        errs.append("cache hit must have wire_bulk_bytes == 0")
    if row["cache"] != "hit" and row["wire_bulk_bytes"] <= 0:
        errs.append("miss/direct must have wire_bulk_bytes > 0")
    if row["goodput_mbps"] <= 0 or row["bytes"] <= 0:
        errs.append("goodput_mbps and bytes must be > 0")
    if row["verify_fail"] < 0:
        errs.append("verify_fail must be >= 0")
    if row["lat_measured"] and row["lat_rx_p50_ms"] > row["lat_rx_p95_ms"]:
        errs.append("lat p50 > p95")
    if row["arm"] == "D-hit" and row["cache"] != "hit":
        errs.append("D-hit arm must be cache=hit")
    if row["arm"] == "D-miss" and row["cache"] != "miss":
        errs.append("D-miss arm must be cache=miss")
    return errs

def evaluate(rows):
    """Gate A/B/C per (cell_id, arm). Returns list of verdict dicts."""
    for row in rows:
        errs = validate_row(row)
        if errs:
            raise ValueError(f"invalid row {row.get('arm')}/{row.get('cell_id')}: {errs}")
    direct = {(r["cell_id"], r["rep"]): r for r in rows if r["arm"] == "direct"}
    verdicts = []
    cells = sorted({r["cell_id"] for r in rows})
    for cell in cells:
        for arm in sorted({r["arm"] for r in rows if r["cell_id"] == cell} - {"direct"}):
            rs = [r for r in rows if r["cell_id"] == cell and r["arm"] == arm]
            pairs = [(r, direct[(cell, r["rep"])]) for r in rs
                     if (cell, r["rep"]) in direct]
            if len(pairs) != len(rs) or not pairs:
                verdicts.append({"cell_id": cell, "arm": arm, "gate_a": "NOT_RUN",
                                 "gate_b": "NOT_RUN", "gate_c": "NOT_RUN",
                                 "reason": "unpaired reps vs direct"})
                continue
            ratios = [100.0 * r["goodput_mbps"] / d["goodput_mbps"] for r, d in pairs]
            hit = all(r["cache"] == "hit" for r in rs)
            gate_a = "SEPARATE" if hit else (
                "PASS" if statistics.median(ratios) >= 95.0 else "FAIL")
            if all(r["lat_measured"] and d["lat_measured"] for r, d in pairs):
                p50 = statistics.median(r["lat_rx_p50_ms"] / d["lat_rx_p50_ms"]
                                        for r, d in pairs)
                p95 = statistics.median(r["lat_rx_p95_ms"] / d["lat_rx_p95_ms"]
                                        for r, d in pairs)
                gate_b = "PASS" if p50 <= 1.05 and p95 <= 1.05 else "FAIL"
            else:
                p50 = p95 = None
                gate_b = "NOT_RUN"
            gate_c = "PASS" if (all(r["verify_fail"] == 0 for r in rs)
                                and all(r["wire_bulk_bytes"] == 0
                                        for r in rs if r["cache"] == "hit")) else "FAIL"
            verdicts.append({
                "cell_id": cell, "arm": arm, "reps": len(rs),
                "ratio_med_pct": round(statistics.median(ratios), 1),
                "ratio_min_pct": round(min(ratios), 1),
                "ratio_max_pct": round(max(ratios), 1),
                "p50_ratio": None if p50 is None else round(p50, 3),
                "p95_ratio": None if p95 is None else round(p95, 3),
                "gate_a": gate_a, "gate_b": gate_b, "gate_c": gate_c,
            })
    return verdicts

def probe_rust(binary):
    """Validate arm-B binary speaks wan-v1 (--selftest). Returns dict."""
    out = subprocess.run([binary, "--selftest"], capture_output=True,
                         text=True, timeout=60)
    if out.returncode != 0:
        return {"status": "NOT_RUN", "reason": f"selftest exit {out.returncode}: "
                f"{out.stderr.strip()[:200]}"}
    try:
        row = json.loads(out.stdout.strip().splitlines()[-1])
    except Exception as exc:  # noqa: BLE001 - report, do not crash campaign
        return {"status": "NOT_RUN", "reason": f"selftest not JSON: {exc}"}
    if row.get("selftest") != "PASS" or row.get("tamper_rejected") != 1 \
            or row.get("interface") != "wan-v1":
        return {"status": "NOT_RUN", "reason": f"selftest contract mismatch: {row}"}
    return {"status": "READY", "selftest": row}

def run_b_arm(binary, cell_id, rep, rate, rtt, nbytes, frame, hops=3,
              discovery_ms=0.0, cache="miss", impair="off", peer="",
              ge_mean_loss_pct=0.0):
    """Run Rust arm B once. Exit 3 from the binary = honest NOT_RUN
    (userspace impairment it cannot reproduce); never fabricate a row."""
    args = [binary, "--interface=wan-v1", "--arm=B", f"--cell-id={cell_id}",
            f"--rep={rep}", f"--rate-mbps={rate}", f"--rtt-ms={rtt}",
            f"--bytes={nbytes}", f"--frame={frame}", f"--hops={hops}",
            f"--discovery-ms={discovery_ms}", f"--cache={cache}",
            f"--impair={impair}", f"--ge-mean-loss-pct={ge_mean_loss_pct}"]
    if peer:
        args.append(f"--peer={peer}")
    out = subprocess.run(args, capture_output=True, text=True, timeout=300)
    if out.returncode == 3:
        return {"status": "NOT_RUN", "arm": "B", "cell_id": cell_id, "rep": rep,
                "reason": out.stdout.strip()[-300:]}
    if out.returncode != 0:
        raise RuntimeError(f"B arm exit {out.returncode}: {out.stderr[:300]}")
    row = json.loads(out.stdout.strip().splitlines()[-1])
    errs = validate_row(row)
    if errs:
        raise ValueError(f"B arm row violates wan-v1: {errs}")
    return row

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("jsonl", help="one wan-v1 JSON row per line")
    a = ap.parse_args()
    rows = [json.loads(line) for line in open(a.jsonl) if line.strip()]
    verdicts = evaluate(rows)
    print("| cell | arm | reps | %direct med (min-max) | p50 | p95 | A>=95 | B<=1.05 | C |")
    print("|---|---|---:|---|---:|---:|---|---|---|")
    failed = []
    for v in verdicts:
        print(f"| {v['cell_id']} | {v['arm']} | {v.get('reps', 0)} | "
              f"{v.get('ratio_med_pct')} ({v.get('ratio_min_pct')}-{v.get('ratio_max_pct')}) | "
              f"{v.get('p50_ratio')} | {v.get('p95_ratio')} | {v['gate_a']} | "
              f"{v['gate_b']} | {v['gate_c']} |")
        if "FAIL" in (v["gate_a"], v["gate_b"], v["gate_c"]):
            failed.append(f"{v['cell_id']}/{v['arm']}")
    print("failing cells: " + (", ".join(failed) if failed else "none"))
    print("hit/miss separate; 1-hop not anonymous; PIR control-only; "
          "no WAN/ZK claim from this table alone")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
