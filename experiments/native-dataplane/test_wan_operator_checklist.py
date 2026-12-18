#!/usr/bin/env python3
"""Synthetic checks for wan_operator_checklist (no hosts/traffic needed)."""
import copy
from wan_operator_checklist import example, manifest, validate

def verdict(c):
    return manifest(c, validate(c))

complete = verdict(example("complete"))
assert complete["verdict"] == "READY" and complete["blocked_checks"] == []
assert len(complete["checklist_sha256"]) == 64
assert "no 95%/ZK/anonymity claim" in complete["non_claims"]

incomplete = verdict(example("incomplete"))
assert incomplete["verdict"] == "BLOCKED"
for name in ("lucas_hosts_cost_authorized", "clock_synced_offset_lt_5ms",
             "netem_both_directions_rtt_half", "abort_criteria_complete",
             "analysis_script_committed"):
    assert name in incomplete["blocked_checks"], name

# Fail-closed: empty/garbage checklists never pass.
assert verdict({})["verdict"] == "BLOCKED"
assert verdict(None)["verdict"] == "BLOCKED"
assert verdict({"interface": "wan-checklist-v1"})["verdict"] == "BLOCKED"

# Phase 2 (real WAN) additionally requires a positive cost ceiling.
c = copy.deepcopy(example("complete")); c["phase"] = 2
assert "cost_ceiling_declared" in verdict(c)["blocked_checks"]
c["authorization"]["cost_ceiling"] = 50
assert verdict(c)["verdict"] == "READY"

# Mismatched pinning / shared relay without limitation ack block alone.
c = copy.deepcopy(example("complete"))
c["hosts"]["receiver"]["build_sha256"] = "e" * 64
assert verdict(c)["blocked_checks"] == ["same_build_hash"]
c = copy.deepcopy(example("complete"))
c["hosts"]["relay"] = {"mode": "shared_with_receiver"}
assert verdict(c)["blocked_checks"] == ["relay_topology_declared"]
c["hosts"]["relay"]["limitation_ack"] = True
assert verdict(c)["verdict"] == "READY"

# Loosened validity thresholds (post-hoc gate drift) block.
c = copy.deepcopy(example("complete"))
c["gates"]["validity"]["cpu_max_pct"] = 99
assert verdict(c)["blocked_checks"] == ["gate_validity_preregistered"]
print("PASS wan_operator_checklist synthetic gates")
