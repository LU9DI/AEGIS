#!/usr/bin/env python3
"""Synthetic checks for netem_veth_gate (no netem/root needed)."""
from netem_veth_gate import evaluate

def ev(ping=61.0, aegis_g=40.0, complete=1, vfail=0):
    runs = []
    for arm, g, p99 in (("direct", 30.0, 500.0), ("aegis", aegis_g, 300.0)):
        for b in range(3):
            runs.append({"block": b, "arm": arm,
                         "tx": {"goodput_mbps": g, "lat_p99_ms": p99, "retx": 10,
                                "wall_s": 1.0, "complete": complete},
                         "rx": {"complete": complete, "verify_fail": vfail}})
    return {"profile": {"rtt_ms": 60}, "calibration": {"ping_rtt_ms_avg": ping,
            "qdisc_netem_present": True}, "runs": runs}

assert evaluate(ev())["gates"]["validity_pass"]
assert evaluate(ev())["gates"]["efficacy_pass"]
assert not evaluate(ev(ping=120.0))["gates"]["validity_pass"]      # calibration off
assert not evaluate(ev(complete=0))["gates"]["validity_pass"]      # incomplete run
assert not evaluate(ev(vfail=1))["gates"]["validity_pass"]         # integrity
neg = evaluate(ev(aegis_g=10.0))["gates"]                          # negative result
assert neg["validity_pass"] and not neg["efficacy_pass"]           # publishable, not hidden
print("PASS netem_veth_gate synthetic gates")
