#!/usr/bin/env python3
"""Synthetic checks for netem_veth_gate (no netem/root needed)."""
from netem_veth_gate import evaluate

def ev(ping=61.0, aegis_g=40.0, complete=1, vfail=0):
    runs = []
    for arm, g, p99 in (("direct", 30.0, 500.0), ("aegis", aegis_g, 300.0)):
        for b in range(3):
            runs.append({"block": b, "arm": arm,
                         "tx": {"goodput_mbps": g, "lat_p50_ms": p99/5, "lat_p95_ms": p99/2, "lat_p99_ms": p99, "retx": 10,
                                "wall_s": 1.0, "complete": complete},
                         "rx": {"complete": complete, "verify_fail": vfail}})
    return {"profile": {"rtt_ms": 60, "bytes": 4194304, "frame": 1200}, "calibration": {"ping_rtt_ms_avg": ping,
            "qdisc_netem_present": True}, "runs": runs}

assert evaluate(ev())["gates"]["validity_pass"]
assert evaluate(ev())["gates"]["efficacy_pass"]
assert not evaluate(ev(ping=120.0))["gates"]["validity_pass"]      # calibration off
assert not evaluate(ev(complete=0))["gates"]["validity_pass"]      # incomplete run
mixed = ev(); mixed["runs"][0]["tx"]["complete"] = 0               # lossy-mobile
mixed["runs"][0]["rx"].update(complete=1, received=3496, dup=10)   # block0 signature
assert not evaluate(mixed)["gates"]["validity"]["all_runs_complete"]
assert not evaluate(mixed)["gates"]["validity_pass"]  # gate NOT loosened post-hoc
assert not evaluate(ev(vfail=1))["gates"]["validity_pass"]         # integrity
neg = evaluate(ev(aegis_g=10.0))["gates"]                          # negative result
assert neg["validity_pass"] and not neg["efficacy_pass"]           # publishable, not hidden
print("PASS netem_veth_gate synthetic gates")

# --- asymmetric profiles (2026-12-17): applied qdisc must match register ---
def ev_asym(qtx=None, qrx=None, aegis_g=14.0):
    e = ev(ping=80.0, aegis_g=aegis_g)
    for r in e["runs"]:
        if r["arm"] == "direct": r["tx"].update(goodput_mbps=15.0, lat_p99_ms=290.0)
        else: r["tx"]["lat_p99_ms"] = 300.0
    e["profile"] = {"name": "asym-ack-throttled", "rtt_ms": 80, "asymmetric": True,
        "directions": {
            "fwd_data_tx_to_rx": {"rate_mbit": 50, "delay_ms": 20, "jitter_ms": 2, "loss": "0.5%", "reorder_pct": 1},
            "rev_ack_rx_to_tx": {"rate_mbit": 2, "delay_ms": 60, "jitter_ms": 10, "loss": "2%", "reorder_pct": 2}}}
    e["calibration"]["qdisc_tx"] = qtx if qtx is not None else \
        "qdisc tbf 1: root rate 50Mbit burst 64Kb\nqdisc netem 10: parent 1:1 delay 20ms 2ms loss 0.5%"
    e["calibration"]["qdisc_rx"] = qrx if qrx is not None else \
        "qdisc tbf 1: root rate 2Mbit burst 64Kb\nqdisc netem 10: parent 1:1 delay 60ms 10ms loss 2%"
    return e

assert evaluate(ev_asym())["gates"]["validity_pass"]                 # asym applied
assert evaluate(ev_asym())["gates"]["efficacy_pass"]
sym = evaluate(ev_asym(qrx="qdisc tbf 1: root rate 50Mbit\nqdisc netem 10: delay 20ms 2ms"))["gates"]
assert not sym["validity"]["asymmetry_applied_as_registered"]        # symmetric fallback
assert not sym["validity_pass"]                                      # cannot pass as asym
assert not evaluate(ev_asym(qtx="", qrx=""))["gates"]["validity_pass"]  # no qdisc evidence
neg_asym = evaluate(ev_asym(aegis_g=10.0))["gates"]                  # negative asym result
assert neg_asym["validity_pass"] and not neg_asym["efficacy_pass"]
print("PASS netem_veth_gate asymmetric gates")

_m = evaluate(ev())["evidence_manifest"]
assert _m["overhead"]["unit"] == "bytes" and _m["latency_unit"] == "ms"
assert _m["latency_percentiles_reported"] == [50, 95, 99]
assert _m["overhead"]["padding_minimum"]["padding_bytes"] == 896
assert _m["overhead"]["padding_minimum"]["within_budget"]
_e = evaluate(ev())["gates"]["efficacy"]
assert _e["lat_p50_ratio_aegis_over_direct"] == 0.6
assert _e["lat_p95_ratio_aegis_over_direct"] == 0.6
print("PASS netem_veth_gate p50/p95/p99 + padding manifest units")

# --- ping calibration transient (2026-12-18): median, same tolerance ---
def ev_ping(avg, median, received):
    e = ev(ping=avg)
    e["calibration"].update(ping_rtt_ms_median=median,
                            ping_samples_received=received)
    return e

# one-off transient skews mean to 120 but median is on-target: valid
assert evaluate(ev_ping(120.0, 61.0, 37))["gates"]["validity_pass"]
# systematically misapplied delay: median off-target still invalid
assert not evaluate(ev_ping(120.0, 120.0, 37))["gates"]["validity_pass"]
# degenerate few-survivor median cannot pass
assert not evaluate(ev_ping(61.0, 61.0, 10))["gates"]["validity_pass"]
# efficacy thresholds untouched by the calibration fix
neg_ping = evaluate({**ev_ping(120.0, 61.0, 37),
                     "runs": ev(aegis_g=10.0)["runs"]})["gates"]
assert neg_ping["validity_pass"] and not neg_ping["efficacy_pass"]
print("PASS netem_veth_gate ping median transient, efficacy unchanged")
