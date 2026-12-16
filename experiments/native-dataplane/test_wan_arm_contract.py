#!/usr/bin/env python3
"""Tests for wan_arm_contract (stdlib only, no cargo/network)."""
import json, os, stat, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wan_arm_contract import evaluate, probe_rust, run_b_arm, validate_row

def row(arm, rep, goodput, cell="500/150/20", cache="none", wire=1000,
        p50=152.0, p95=380.0, lat=True, vf=0, hops=0):
    return {"interface": "wan-v1", "arm": arm, "cell_id": cell, "rep": rep,
            "rate_mbps": 500, "rtt_ms": 150, "ge_mean_loss_pct": 20.0,
            "hops": hops, "bytes": 1 << 20, "goodput_mbps": goodput,
            "lat_rx_p50_ms": p50, "lat_rx_p95_ms": p95, "lat_measured": lat,
            "verify_fail": vf, "cache": cache, "wire_bulk_bytes": wire,
            "discovery_ms": 0.0, "impair": "userspace"}

def test_unresolved_cell_identified():
    # Printed outlier rerun (WAN-NETEM-HARNESS-95.md): 500/150/20
    # direct 239.8/229.2/230.3, B 215.8/238.0/215.8 -> median 93.7% FAIL,
    # C 231.2/223.8/196.2 -> median 96.4% PASS. Gate must name B failing.
    rows = []
    for i, (d, b, c) in enumerate(zip([239.8, 229.2, 230.3],
                                      [215.8, 238.0, 215.8],
                                      [231.2, 223.8, 196.2])):
        rows.append(row("direct", i, d))
        rows.append(row("B", i, b, hops=3))
        rows.append(row("C", i, c, hops=1))
    v = {(x["cell_id"], x["arm"]): x for x in evaluate(rows)}
    assert v[("500/150/20", "B")]["gate_a"] == "FAIL", v
    assert v[("500/150/20", "B")]["ratio_med_pct"] == 93.7, v
    assert v[("500/150/20", "C")]["gate_a"] == "PASS", v
    assert v[("500/150/20", "C")]["ratio_med_pct"] == 96.4, v

def test_hit_never_lifts_miss():
    rows = [row("direct", 0, 100.0, cell="100/50/5"),
            row("D-miss", 0, 90.0, cell="100/50/5", cache="miss", hops=1),
            row("D-hit", 0, 5000.0, cell="100/50/5", cache="hit", wire=0, hops=1)]
    v = {x["arm"]: x for x in evaluate(rows)}
    assert v["D-miss"]["gate_a"] == "FAIL" and v["D-hit"]["gate_a"] == "SEPARATE", v

def test_gate_b_not_run_when_latency_unmeasured():
    rows = [row("direct", 0, 100.0), row("B", 0, 99.0, lat=False, hops=3)]
    v = evaluate(rows)[0]
    assert v["gate_a"] == "PASS" and v["gate_b"] == "NOT_RUN", v

def test_gate_c_and_contract_violations():
    rows = [row("direct", 0, 100.0), row("C", 0, 99.0, vf=1, hops=1)]
    assert evaluate(rows)[0]["gate_c"] == "FAIL"
    assert validate_row(row("D-hit", 0, 1.0, cache="hit", wire=10))  # hit w/ wire
    bad = row("B", 0, 99.0); del bad["verify_fail"]
    assert validate_row(bad)
    assert validate_row(row("B", 0, 99.0, hops=3)) == []

def test_unpaired_is_not_run():
    rows = [row("direct", 0, 100.0), row("B", 1, 99.0, hops=3)]
    assert evaluate(rows)[0]["gate_a"] == "NOT_RUN"

FAKE = """#!/usr/bin/env python3
import json, sys
args = dict(a[2:].split("=", 1) for a in sys.argv[1:] if "=" in a)
if "--selftest" in sys.argv:
    print(json.dumps({"selftest": "PASS", "tamper_rejected": 1,
                      "interface": "wan-v1", "arm": "B"})); sys.exit(0)
if args.get("impair") != "off":
    print(json.dumps({"status": "NOT_RUN", "reason": "userspace impairment"}))
    sys.exit(3)
print(json.dumps({"interface": "wan-v1", "arm": "B", "cell_id": args["cell-id"],
  "rep": int(args["rep"]), "rate_mbps": float(args["rate-mbps"]),
  "rtt_ms": float(args["rtt-ms"]), "ge_mean_loss_pct": 0.0,
  "hops": int(args["hops"]), "bytes": int(args["bytes"]),
  "goodput_mbps": 99.0, "lat_rx_p50_ms": 0.0, "lat_rx_p95_ms": 0.0,
  "lat_measured": False, "verify_fail": 0, "cache": args["cache"],
  "wire_bulk_bytes": 12345, "discovery_ms": 0.0, "impair": "off"}))
"""

def test_probe_and_run_b_arm_with_fake_binary():
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(FAKE); path = f.name
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    try:
        assert probe_rust(path)["status"] == "READY"
        r = run_b_arm(path, "100/50/0", 0, 100, 50, 1 << 20, 16384)
        assert r["arm"] == "B" and validate_row(r) == [], r
        nr = run_b_arm(path, "100/50/5", 0, 100, 50, 1 << 20, 16384,
                       impair="userspace")
        assert nr["status"] == "NOT_RUN", nr
    finally:
        os.unlink(path)

if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn(); print(f"PASS {name}")
    print("test_wan_arm_contract: PASS")
