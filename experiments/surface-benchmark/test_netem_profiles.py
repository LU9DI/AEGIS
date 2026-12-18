#!/usr/bin/env python3
"""Synthetic/deterministic checks for netem_profiles (no netem/root).
Run: python3 experiments/surface-benchmark/test_netem_profiles.py"""
import copy, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from netem_profiles import (ARMS, build_manifest, simulate, validate_manifest)

cells = simulate()
assert cells == simulate(), "deterministic: same seed, same cells"
m = build_manifest(cells, "a" * 40, dirty=True)
ok, errors, claim = validate_manifest(m)
assert ok and not errors and claim == "BLOCKED", (ok, errors, claim)
assert m["schema"] == "evidence_manifest/v1" and m["license_spdx"] is None
assert m["cost"] == {"mode": "zero", "actual_cost_usd": 0}
assert m["tor_comparison"]["status"] == "BLOCKED"  # no invented Tor data
assert "BLOCKED" in m["netem_arms"]["aegis_shielded"]
assert "BLOCKED" in m["netem_arms"]["aegis_streaming"]
# Trilemma: every AEGIS profile declares a sacrifice, none claims all.
for arm in ("aegis_fast", "aegis_shielded", "aegis_streaming"):
    assert ARMS[arm]["hops"] == 3 and ARMS[arm]["sacrifices"]
assert ARMS["aegis_shielded"]["wire_ratio"] >= 2.0
assert ARMS["aegis_streaming"]["wire_ratio"] <= 1.20
# Fast256 correction preregistered 2026-12-18 (docs/NETEM-FAST256-
# CORRECTION-20261218.md): wire derived from real framing + <=1%
# padding budget, shaping window <=0.5ms, gate unchanged 0.95.
# Prior negative 0.9386 stays in the previous doc/manifest.
fast256 = cells["N2_wan_declared/262144B"]["aegis_fast"]
assert ARMS["aegis_fast"]["padding_budget_ratio"] <= 0.01
assert ARMS["aegis_fast"]["shaping_ms"][1] <= 0.5
assert fast256["wire_ratio"] <= 1.02, fast256["wire_ratio"]
assert cells["N2_wan_declared/1024B"]["aegis_fast"]["latency_ratio_vs_surface"]["p5"] >= 0.95
assert fast256["latency_ratio_vs_surface"]["p5"] >= 0.95, fast256
assert m["gates"]["simulation_verdict"] == "PASS_SIMULATION_ONLY"
assert m["gates"]["failed"] == []
assert m["gates"]["external_claim_verdict"] == "BLOCKED"
# Shielded/Streaming declared costs land in their preregistered bands.
sh = cells["N2_wan_declared/1024B"]["aegis_shielded"]
assert 1000 <= sh["added_ms_p50"] <= 5000 and sh["steady_goodput_ratio_vs_surface"] >= 0.35
st = cells["N2_wan_declared/262144B"]["aegis_streaming"]
assert st["startup_ms_p95"] <= 3000 and st["steady_goodput_ratio_vs_surface"] >= 0.80
# Tor reference is labelled a model everywhere it appears.
assert "NOT measured Tor" in ARMS["tor_reference_model"]["sacrifices"]
# Tamper / schema / sha are fail-closed INVALID.
for mut in (lambda x: x["metrics"].__setitem__("x", 1),
            lambda x: x.__setitem__("schema", "evidence_manifest/v2"),
            lambda x: x.__setitem__("commit_sha", "abc"),
            lambda x: x.pop("analysis")):
    bad = copy.deepcopy(m); mut(bad)
    assert validate_manifest(bad)[2] == "INVALID", mut
assert validate_manifest(None)[2] == "INVALID"
# Even a clean wan_paired-shaped manifest is capped while license null.
wan = build_manifest(cells, "b" * 40, dirty=False); wan["scope"] = "wan_paired"
assert validate_manifest(wan)[2] == "PASS_WITH_RESTRICTIONS"
# Committed evidence matches a fresh deterministic run (metrics+gates).
committed = json.loads((Path(__file__).parent /
                        "netem-fast256-correction-20261218.json").read_text())
assert committed["metrics"] == cells and committed["gates"] == m["gates"]
assert validate_manifest(committed)[0]
print("PASS netem_profiles deterministic simulation + manifest caps")
