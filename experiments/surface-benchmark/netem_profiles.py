#!/usr/bin/env python3
"""Fast/Shielded/Streaming vs surface + Tor reference: deterministic
simulation harness + evidence_manifest/v1 (preregistered 2026-12-18,
docs/NETEM-THREE-PROFILES-20261218.md).

Honesty contract: this is a declared fluid model, NOT netem, NOT WAN,
NOT measured Tor. tc netem is not permitted in the local VM; the real
netem path is experiments/surface-benchmark/netem-three-profiles.workflow.yml
(ready to move to .github/workflows/; workflow push returned 403) (veth pair,
AEGIS_HOPS=3 approximates the Fast dataplane only; Shielded/Streaming
netem arms are BLOCKED until shaping/cover exists in wan_harness.c).
The Tor arm is a declared reference model for sensitivity; any claim
vs real Tor stays BLOCKED without a provenance-carrying measurement
(--tor-measurements). 95% of surface is a Fast-only goal under a
declared WAN profile, never a claim from simulation/netem/loopback.
Loopback input: warm 256KiB overhead p95 max 0.70/0.80/1.45ms over
three runs vs 1.5ms target (PR #242); model uses the worst, 1.45ms.
"""
import argparse, hashlib, json, math, os, platform, subprocess, sys

SCHEMA = "evidence_manifest/v1"
SEED = 20261218
N = 60
PAYLOADS = (1024, 262144)
# Declared scenarios from netem-protocol.md (N1/N2/N3).
SCENARIOS = {
    "N1_lan_clean": {"rtt_ms": 2.0, "jitter_ms": 0.2, "loss": 0.0,
                     "reorder": 0.0, "rate_mbit": 1000.0},
    "N2_wan_declared": {"rtt_ms": 120.0, "jitter_ms": 30.0, "loss": 0.01,
                        "reorder": 0.0, "rate_mbit": 100.0},
    "N3_harsh": {"rtt_ms": 200.0, "jitter_ms": 80.0, "loss": 0.05,
                 "reorder": 0.02, "rate_mbit": 50.0},
}
# Arm parameters are declared assumptions/targets, not measurements
# (except fast proc_ms_256kib: worst loopback p95 from PR #242).
ARMS = {
    "surface": {"hops": 0, "wire_ratio": 1.0, "route_overhead_ms": 0.0,
                "proc_ms_256kib": 0.0, "recovery_rtt_factor": 1.0,
                "sacrifices": "privacy (direct denominator)"},
    "tor_reference_model": {"hops": 3, "wire_ratio": None,  # 512B cells
                "route_overhead_ms": 60.0, "proc_ms_256kib": 6.0,
                "recovery_rtt_factor": 2.0,
                "sacrifices": "latency (declared model, NOT measured Tor)"},
    # Fast correction preregistered 2026-12-18
    # (docs/NETEM-FAST256-CORRECTION-20261218.md): wire derived from
    # real framing (hdr12+tag16 per 128KiB chunk) + <=1% light
    # anti-WF padding budget; shaping release window <=0.5ms.
    # Route 2ms and proc 1.45ms (worst loopback p95) unchanged.
    "aegis_fast": {"hops": 3, "wire_ratio": None,  # derived, see wire_bytes
                "padding_budget_ratio": 0.01, "frame_overhead_bytes": 28,
                "frame_chunk_bytes": 131072,
                "route_overhead_ms": 2.0, "proc_ms_256kib": 1.45,
                "recovery_rtt_factor": 0.25, "shaping_ms": (0.0, 0.5),
                "sacrifices": "strong anonymity / temporal-correlation resistance"},
    "aegis_shielded": {"hops": 3, "wire_ratio": 2.25,
                "route_overhead_ms": 2.0, "proc_ms_256kib": 1.45,
                "recovery_rtt_factor": 0.25, "mix_mean_ms_per_hop": 700.0,
                "sacrifices": "latency and bandwidth"},
    "aegis_streaming": {"hops": 3, "wire_ratio": 1.15,
                "route_overhead_ms": 2.0, "proc_ms_256kib": 1.45,
                "recovery_rtt_factor": 0.25, "startup_ms": (2000.0, 3000.0),
                "sacrifices": "initial latency and strong anonymity"},
}
# Pre-fixed thresholds (docs/NETEM-THREE-PROFILES-20261218.md).
THRESHOLDS = {
    "fast_n2_latency_ratio_p5_min": 0.95, "fast_wire_ratio_max": 1.50,
    "shielded_wire_ratio_range": (2.0, 2.5),
    "shielded_added_delay_p50_ms_range": (1000.0, 5000.0),
    "shielded_steady_goodput_ratio_min": 0.35,
    "streaming_wire_ratio_max": 1.20, "streaming_startup_p95_ms_max": 3000.0,
    "streaming_steady_goodput_ratio_min": 0.80,
}

class Rng:
    """Own LCG+Box-Muller: deterministic across Python versions."""
    def __init__(self, seed): self.s = (seed * 2654435761 + 1) & (2**64 - 1)
    def unit(self):
        self.s = (self.s * 6364136223846793005 + 1442695040888963407) & (2**64 - 1)
        return (self.s >> 11) / 2**53
    def gauss(self, mu, sigma):
        u1 = max(self.unit(), 1e-12); u2 = self.unit()
        return mu + sigma * math.sqrt(-2 * math.log(u1)) * math.cos(2 * math.pi * u2)
    def uniform(self, lo, hi): return lo + (hi - lo) * self.unit()
    def exp(self, mean): return -mean * math.log(1.0 - self.unit())

def wire_bytes(arm, payload):
    if arm == "tor_reference_model":  # 512B cells, 498B usable (declared)
        return math.ceil(payload / 498) * 512
    p = ARMS[arm]
    if p["wire_ratio"] is None:  # Fast: derived framing + padding budget
        chunks = max(1, math.ceil(payload / p["frame_chunk_bytes"]))
        return payload * (1 + p["padding_budget_ratio"]) \
            + chunks * p["frame_overhead_bytes"]
    return payload * p["wire_ratio"]

def sample(arm, scen, payload, common, rng):
    """One paired sample. `common` carries shared jitter/loss draws so
    arms see identical conditions (paired denominator)."""
    p = ARMS[arm]; wb = wire_bytes(arm, payload)
    serial_ms = wb * 8 / (scen["rate_mbit"] * 1e6) * 1000
    loss = common["loss_rate"]
    recovery_ms = (loss / (1 - loss)) * p["recovery_rtt_factor"] * scen["rtt_ms"] \
        if loss < 1 else float("inf")
    added = p["route_overhead_ms"] + p["proc_ms_256kib"] * payload / 262144
    if "shaping_ms" in p: added += rng.uniform(*p["shaping_ms"])
    if "mix_mean_ms_per_hop" in p:
        added += sum(rng.exp(p["mix_mean_ms_per_hop"]) for _ in range(p["hops"]))
    startup = rng.uniform(*p["startup_ms"]) if "startup_ms" in p else 0.0
    latency = max(scen["rtt_ms"] + common["jitter_ms"], 0.1) + serial_ms \
        + recovery_ms + added + startup
    steady_mbps = scen["rate_mbit"] / (wb / payload) * (1 - scen["loss"])
    return {"latency_ms": latency, "added_ms": added, "startup_ms": startup,
            "wire_ratio": wb / payload, "steady_goodput_mbps": steady_mbps}

def pct(xs, q):
    xs = sorted(xs); k = max(0, min(len(xs) - 1, math.ceil(q / 100 * len(xs)) - 1))
    return xs[k]

def simulate(seed=SEED, n=N):
    cells = {}
    for si, (sname, scen) in enumerate(SCENARIOS.items()):
        for payload in PAYLOADS:
            per_arm = {a: [] for a in ARMS}
            for i in range(n):
                crng = Rng(seed + si * 1000003 + payload + i * 7919)
                frames = max(1, math.ceil(payload / 1200))
                loss_rate = min(0.9, max(0.0, crng.gauss(
                    scen["loss"], math.sqrt(scen["loss"] * (1 - scen["loss"]) / frames)
                    if scen["loss"] else 0.0)))
                common = {"jitter_ms": crng.gauss(0, scen["jitter_ms"]),
                          "loss_rate": loss_rate}
                for arm in ARMS:
                    per_arm[arm].append(sample(arm, scen, payload, common,
                                               Rng(seed + i * 97 + len(arm))))
            surf = per_arm["surface"]
            cell = {}
            for arm, rows in per_arm.items():
                ratios = [s["latency_ms"] / r["latency_ms"]
                          for s, r in zip(surf, rows)]
                cell[arm] = {
                    "n": n, "hops": ARMS[arm]["hops"],
                    "sacrifices": ARMS[arm]["sacrifices"],
                    "latency_ms": {q: round(pct([r["latency_ms"] for r in rows], v), 3)
                                   for q, v in (("p5", 5), ("p50", 50), ("p95", 95), ("p99", 99))},
                    "latency_ratio_vs_surface": {
                        "p5": round(pct(ratios, 5), 4), "p50": round(pct(ratios, 50), 4)},
                    "added_ms_p50": round(pct([r["added_ms"] for r in rows], 50), 3),
                    "startup_ms_p95": round(pct([r["startup_ms"] for r in rows], 95), 3),
                    "wire_ratio": round(rows[0]["wire_ratio"], 4),
                    "steady_goodput_mbps": round(rows[0]["steady_goodput_mbps"], 3),
                    "steady_goodput_ratio_vs_surface": round(
                        rows[0]["steady_goodput_mbps"] / surf[0]["steady_goodput_mbps"], 4),
                }
            cells[f"{sname}/{payload}B"] = cell
    return cells

def evaluate(cells):
    t = THRESHOLDS; failed = []
    for payload in PAYLOADS:
        c = cells[f"N2_wan_declared/{payload}B"]["aegis_fast"]
        if c["latency_ratio_vs_surface"]["p5"] < t["fast_n2_latency_ratio_p5_min"]:
            failed.append(f"fast N2/{payload}B latency ratio p5 "
                          f"{c['latency_ratio_vs_surface']['p5']} < 0.95")
    fast = cells["N2_wan_declared/262144B"]["aegis_fast"]
    if fast["wire_ratio"] > t["fast_wire_ratio_max"]: failed.append("fast wire ratio")
    sh = cells["N2_wan_declared/1024B"]["aegis_shielded"]
    lo, hi = t["shielded_wire_ratio_range"]
    if not lo <= sh["wire_ratio"] <= hi: failed.append("shielded wire ratio")
    lo, hi = t["shielded_added_delay_p50_ms_range"]
    if not lo <= sh["added_ms_p50"] <= hi: failed.append("shielded added delay p50")
    if sh["steady_goodput_ratio_vs_surface"] < t["shielded_steady_goodput_ratio_min"]:
        failed.append("shielded steady goodput ratio")
    st = cells["N2_wan_declared/262144B"]["aegis_streaming"]
    if st["wire_ratio"] > t["streaming_wire_ratio_max"]: failed.append("streaming wire ratio")
    if st["startup_ms_p95"] > t["streaming_startup_p95_ms_max"]:
        failed.append("streaming startup p95")
    if st["steady_goodput_ratio_vs_surface"] < t["streaming_steady_goodput_ratio_min"]:
        failed.append("streaming steady goodput ratio")
    return failed

def breakeven():
    """Max total added overhead (ms) for latency ratio >=0.95 at a
    declared surface RTT: rtt*(1/0.95-1). At RTT 20ms even the 1.45ms
    loopback proc overhead alone breaks 95% -- declared, not hidden."""
    return {f"rtt_{r}ms": round(r * (1 / 0.95 - 1), 3) for r in (20, 40, 80, 120)}

def bottleneck(cells):
    """Derived diagnosis (not a gate change): where Fast loses the
    0.95 budget in N2, and the wire ratio that would fit at median."""
    out = {}
    for payload in PAYLOADS:
        surf = cells[f"N2_wan_declared/{payload}B"]["surface"]["latency_ms"]["p50"]
        fast = cells[f"N2_wan_declared/{payload}B"]["aegis_fast"]
        serial_surf = payload * 8 / (SCENARIOS["N2_wan_declared"]["rate_mbit"] * 1e6) * 1000
        fixed = 2.0 + 1.45 * payload / 262144 + 0.25  # route+proc+shaping median
        budget = surf * (1 / 0.95 - 1)
        out[f"N2/{payload}B"] = {
            "surface_p50_ms": surf, "fast_p50_ms": fast["latency_ms"]["p50"],
            "added_budget_ms_for_0.95_at_p50": round(budget, 3),
            "fixed_added_ms_route_proc_shaping": round(fixed, 3),
            "serial_diff_ms_at_fast_wire": round(
                (wire_bytes("aegis_fast", payload) / payload - 1) * serial_surf, 3),
            "max_wire_ratio_for_0.95_at_p50": round(
                1 + (budget - fixed) / serial_surf, 4) if serial_surf else None,
            "surface_p5_ms": cells[f"N2_wan_declared/{payload}B"]["surface"]["latency_ms"]["p5"],
            "added_budget_ms_for_0.95_at_surface_p5": round(
                cells[f"N2_wan_declared/{payload}B"]["surface"]["latency_ms"]["p5"]
                * (1 / 0.95 - 1), 3),
            "note": "p5 ratio gate is tail-sensitive: common negative jitter "
                    "shrinks the surface denominator while fixed added "
                    "overhead stays; median passes, p5 is the binding gate"}
    return out

def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":"))

def build_manifest(cells, commit_sha, dirty, tor_measured=None):
    failed = evaluate(cells)
    config = {"seed": SEED, "n_per_cell": N, "payloads": list(PAYLOADS),
              "scenarios": SCENARIOS,
              "arms": {k: {kk: vv for kk, vv in v.items()} for k, v in ARMS.items()},
              "thresholds": {k: list(v) if isinstance(v, tuple) else v
                             for k, v in THRESHOLDS.items()}}
    tor = ({"status": "MEASURED_INPUT_SUPPLIED", "data": tor_measured}
           if tor_measured else
           {"status": "BLOCKED",
            "reason": "no measured Tor input with provenance; "
                      "tor_reference_model is a declared model, not Tor"})
    manifest = {
        "schema": SCHEMA, "scope": "simulation_deterministic_not_netem_not_wan",
        "commit_sha": commit_sha, "dirty": bool(dirty),
        "license_spdx": None, "cost": {"mode": "zero", "actual_cost_usd": 0},
        "seeds": [SEED],
        "environment": {"python": platform.python_version(),
                        "platform": platform.system(),
                        "netem_local": "not permitted in VM (setns EPERM); "
                                       "real netem via GitHub Actions workflow"},
        "config": config, "metrics": cells,
        "breakeven_added_overhead_ms_for_0.95": breakeven(),
        "tor_comparison": tor,
        "netem_arms": {"aegis_fast": "harness-ready (veth, AEGIS_HOPS=3)",
                       "aegis_shielded": "BLOCKED: no cover/mix shaping in wan_harness.c",
                       "aegis_streaming": "BLOCKED: no fixed-block startup in wan_harness.c"},
        "gates": {"failed": failed,
                  "simulation_verdict": "FAIL_SIMULATION" if failed
                                        else "PASS_SIMULATION_ONLY",
                  "external_claim_verdict": "BLOCKED",
                  "max_verdict_while_license_null": "PASS_WITH_RESTRICTIONS"},
        "non_claims": "simulation != netem != WAN; no 95%-of-surface claim; "
                      "no Tor comparison claim; no anonymity/ZK claim; "
                      "loopback overhead (PR #242) is not WAN evidence",
    }
    manifest["analysis"] = bottleneck(cells)
    manifest["inputs_sha256"] = hashlib.sha256(canonical(
        {k: manifest[k] for k in ("config", "metrics", "gates", "analysis")}).encode()).hexdigest()
    return manifest

def validate_manifest(m):
    """Fail-closed. Returns (ok, errors, claim_verdict). Simulation
    verdict is separate; a claim needs wan_paired scope + clean tree +
    license, none of which this harness can mint."""
    e = []
    if not isinstance(m, dict): return False, ["manifest dict required"], "INVALID"
    if m.get("schema") != SCHEMA: e.append("schema must be evidence_manifest/v1")
    sha = m.get("commit_sha", "")
    if not (isinstance(sha, str) and len(sha) == 40
            and all(c in "0123456789abcdef" for c in sha)):
        e.append("commit_sha must be 40-hex")
    for k in ("config", "metrics", "gates", "analysis", "seeds", "environment",
              "inputs_sha256", "non_claims"):
        if k not in m: e.append(f"missing {k}")
    if not e:
        want = hashlib.sha256(canonical(
            {k: m[k] for k in ("config", "metrics", "gates", "analysis")}).encode()).hexdigest()
        if want != m["inputs_sha256"]: e.append("inputs_sha256 mismatch (tampered)")
    if e: return False, e, "INVALID"
    if m.get("scope") != "wan_paired" or m.get("dirty"):
        return True, [], "BLOCKED"
    if not m.get("license_spdx"):
        return True, [], "PASS_WITH_RESTRICTIONS"
    return True, [], "PASS"

def load_tor_measurements(path):
    with open(path) as f: data = json.load(f)
    for k in ("source", "commit_sha", "metrics"):
        if k not in data:
            raise ValueError(f"tor measurements missing {k}: provenance required")
    data["sha256"] = hashlib.sha256(canonical(data).encode()).hexdigest()
    return data

def git_state():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                      text=True).strip()
        dirty = bool(subprocess.check_output(
            ["git", "status", "--porcelain"], text=True).strip())
        return sha, dirty
    except Exception:
        return "0" * 40, True

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="netem-three-profiles-manifest.json")
    ap.add_argument("--commit-sha"); ap.add_argument("--clean", action="store_true")
    ap.add_argument("--tor-measurements")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 on gate failure (default: validity hard, "
                         "efficacy reported, negative result publishable)")
    a = ap.parse_args(argv)
    sha, dirty = git_state()
    if a.commit_sha: sha = a.commit_sha
    if a.clean: dirty = False
    tor = load_tor_measurements(a.tor_measurements) if a.tor_measurements else None
    manifest = build_manifest(simulate(), sha, dirty, tor)
    ok, errors, claim = validate_manifest(manifest)
    with open(a.out, "w") as f: json.dump(manifest, f, indent=2)
    for cell, arms in manifest["metrics"].items():
        print(cell, {arm: (v["latency_ms"]["p50"],
                           v["latency_ratio_vs_surface"]["p5"],
                           v["steady_goodput_ratio_vs_surface"])
                     for arm, v in arms.items()})
    print("breakeven_added_ms", manifest["breakeven_added_overhead_ms_for_0.95"])
    print("gates", manifest["gates"], "manifest_ok", ok, errors, "claim", claim)
    print("tor", manifest["tor_comparison"]["status"], "| evidence:", a.out)
    if not ok: return 1
    return 1 if (a.strict and manifest["gates"]["failed"]) else 0

if __name__ == "__main__":
    sys.exit(main())
