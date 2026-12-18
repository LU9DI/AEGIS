#!/usr/bin/env python3
"""Executable WAN/operator readiness checklist (fail-closed, pre-flight).

Turns the pre-registration in docs/WAN-NETEM-PAIRED-EXPERIMENT.md (paired
hosts, pinned build, clock, PMTU/MTU, qdisc baseline, profile hashes,
pre-registered gates, results destination, abort criteria) plus the
two-host operator contract (wan_two_host_operator.sh: Lucas authorizes
hosts/cost before --apply) into a machine-checkable gate that runs BEFORE
any host is touched. It contacts nothing and sends no traffic: it only
validates a checklist JSON the operator fills in and emits an evidence
manifest (canonical SHA-256 of the checklist + per-check verdicts).

Verdict READY means "pre-conditions recorded and internally consistent",
never that a campaign ran. Phase 1 is netem emulation on a low-latency
pair, phase 2 is real inter-region WAN; both still need Lucas's host/cost
decision recorded in the checklist itself. No WAN/95%/ZK/anonymity claim
is made or implied by a READY verdict; non_claims_ack must be true.

Exit codes: 0 READY, 2 BLOCKED (any check fails), 1 unreadable input.
Usage:
  wan_operator_checklist.py checklist.json [--manifest out.json]
  wan_operator_checklist.py --example complete|incomplete
  wan_operator_checklist.py --selftest
"""
import argparse, copy, hashlib, json, re, sys

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def validate(c):
    """Return list of (check, ok, detail); fail-closed on missing/wrong types."""
    out = []

    def chk(name, ok, detail=""):
        out.append((name, bool(ok), detail))

    if not isinstance(c, dict):
        return [("checklist_is_object", False, type(c).__name__)]
    chk("interface", c.get("interface") == "wan-checklist-v1", str(c.get("interface")))
    chk("campaign_id", isinstance(c.get("campaign_id"), str) and bool(c["campaign_id"]))
    phase = c.get("phase")
    chk("phase_1_netem_or_2_real_wan", phase in (1, 2), str(phase))
    chk("non_claims_ack", c.get("non_claims_ack") is True,
        "emulation!=WAN; no 95%/ZK/anonymity claim from readiness")

    auth = c.get("authorization") or {}
    chk("lucas_hosts_cost_authorized", auth.get("lucas_authorized") is True,
        "hosts/cost are Lucas's gate (wan_two_host_operator.sh --apply)")
    chk("cost_ceiling_declared", _num(auth.get("cost_ceiling")) and auth["cost_ceiling"] >= 0
        and (phase != 2 or auth["cost_ceiling"] > 0), str(auth.get("cost_ceiling")))
    chk("operator_named", isinstance(auth.get("operator"), str) and bool(auth["operator"]))

    hosts = c.get("hosts") or {}
    s, r = hosts.get("sender") or {}, hosts.get("receiver") or {}
    chk("paired_hosts_distinct",
        s.get("host_id") and r.get("host_id") and s["host_id"] != r["host_id"],
        f"{s.get('host_id')} vs {r.get('host_id')}")
    chk("same_pinned_commit", bool(HEX40.match(str(s.get("commit", ""))))
        and s.get("commit") == r.get("commit"), str(s.get("commit")))
    chk("same_build_hash", bool(HEX64.match(str(s.get("build_sha256", ""))))
        and s.get("build_sha256") == r.get("build_sha256"))
    chk("host_capacity", all(_num(h.get("vcpu")) and h["vcpu"] >= 4
        and _num(h.get("nic_gbps")) and h["nic_gbps"] >= 1 for h in (s, r)),
        "design: >=4 dedicated vCPU, >=1 Gbps NIC per host")
    relay = hosts.get("relay") or {}
    chk("relay_topology_declared", relay.get("mode") in ("separate", "shared_with_receiver")
        and (relay.get("mode") == "separate" or relay.get("limitation_ack") is True),
        "shared relay = recorded limitation, 1 hop is not anonymity vs relay")
    if phase == 1:
        chk("phase1_base_rtt_lt_2ms", _num(c.get("base_rtt_ms")) and c["base_rtt_ms"] < 2,
            str(c.get("base_rtt_ms")))

    clock = c.get("clock") or {}
    chk("clock_synced_offset_lt_5ms", all(
        (clock.get(h) or {}).get("ntp") in ("chrony", "ntp")
        and _num((clock.get(h) or {}).get("offset_ms"))
        and abs(clock[h]["offset_ms"]) < 5 for h in ("sender", "receiver")),
        "Gate A validity: offset < 5 ms, recorded per block")

    net = c.get("network") or {}
    chk("mtu_matched_or_pmtu_profile", _num(net.get("mtu_sender"))
        and net.get("mtu_sender") == net.get("mtu_receiver") and net["mtu_sender"] >= 576,
        f"{net.get('mtu_sender')}/{net.get('mtu_receiver')}")
    chk("pmtu_probe_recorded", _num(net.get("pmtu_bytes")) and net["pmtu_bytes"] >= 576,
        str(net.get("pmtu_bytes")))
    chk("firewall_experiment_ports_only", net.get("firewall_ports_only") is True)

    q = c.get("qdisc") or {}
    chk("qdisc_baseline_recorded", all(isinstance(q.get(h), str) and q[h]
                                       for h in ("baseline_sender", "baseline_receiver")))
    if phase == 1:
        chk("netem_both_directions_rtt_half", q.get("netem_both_egress") is True
            and q.get("sch_netem_available") is True
            and q.get("fq_codel_disabled") is True,
            "one-sided netem breaks pairing; fq/fq_codel masks impairment")
    chk("qdisc_teardown_recorded", isinstance(q.get("teardown"), str) and "qdisc del" in q["teardown"])
    chk("no_ssh_lockout", q.get("netem_on_ssh_interface") is False
        or q.get("console_alternative_ack") is True,
        "never netem the SSH/prod interface without alternative console")

    profs = c.get("profiles")
    chk("profiles_hashed", isinstance(profs, list) and bool(profs) and all(
        isinstance(p, dict) and p.get("name") and HEX64.match(str(p.get("sha256", "")))
        and _num(p.get("reps")) and p["reps"] >= (30 if p.get("primary") else 15)
        for p in profs), "profile change = new pre-registration; 30/15 blocks")
    chk("seeds_preregistered", isinstance(c.get("seeds"), list) and bool(c["seeds"])
        and all(isinstance(x, int) and not isinstance(x, bool) for x in c["seeds"]))

    gates = c.get("gates") or {}
    va = gates.get("validity") or {}
    chk("gate_validity_preregistered",
        _num(va.get("r0_tolerance_pct")) and 0 < va["r0_tolerance_pct"] <= 10
        and _num(va.get("clock_offset_max_ms")) and va["clock_offset_max_ms"] <= 5
        and _num(va.get("cpu_max_pct")) and va["cpu_max_pct"] <= 85
        and va.get("integrity_sha256_pct") == 100
        and _num(va.get("max_invalid_block_pct")) and va["max_invalid_block_pct"] <= 20,
        "Gate A thresholds frozen before first valid datum")
    chk("gate_efficacy_preregistered", isinstance(gates.get("efficacy"), dict)
        and bool(gates["efficacy"]) and gates.get("frozen_before_data") is True)
    arms = c.get("arms")
    chk("arms_flags_exist_or_dropped", isinstance(arms, list) and bool(arms) and all(
        isinstance(a, dict) and a.get("name")
        and (a.get("ablation_flag_exists") is True or a.get("dropped") is True)
        for a in arms), "no improvised per-arm builds")

    res = c.get("results") or {}
    chk("results_destination_declared", isinstance(res.get("destination"), str)
        and bool(res["destination"]) and res.get("format") == "wan-v1-jsonl"
        and res.get("publish_raw_and_hashes") is True)
    chk("analysis_script_committed", bool(HEX64.match(str(res.get("analysis_sha256", "")))),
        "analysis frozen before collection; extras labelled exploratory")

    abort = c.get("abort_criteria")
    need = {"validity_gate", "cpu_saturation", "integrity_failure", "ssh_lockout_risk"}
    chk("abort_criteria_complete", isinstance(abort, list) and need <= set(abort),
        f"missing {sorted(need - set(abort or []))}")
    return out


def manifest(c, checks):
    canon = json.dumps(c, sort_keys=True, separators=(",", ":")).encode()
    blocked = [n for n, ok, _ in checks if not ok]
    return {
        "interface": "wan-checklist-manifest-v1",
        "campaign_id": c.get("campaign_id") if isinstance(c, dict) else None,
        "phase": c.get("phase") if isinstance(c, dict) else None,
        "checklist_sha256": hashlib.sha256(canon).hexdigest(),
        "verdict": "BLOCKED" if blocked else "READY",
        "blocked_checks": blocked,
        "checks": [{"check": n, "ok": ok, "detail": d} for n, ok, d in checks],
        "non_claims": "readiness only; no campaign ran; emulation is not WAN; "
                      "no 95%/ZK/anonymity claim; hosts/cost remain Lucas's gate",
    }


def example(kind):
    c = {
        "interface": "wan-checklist-v1", "campaign_id": "dry-run-example",
        "phase": 1, "non_claims_ack": True, "base_rtt_ms": 0.8,
        "authorization": {"lucas_authorized": True, "cost_ceiling": 0,
                          "operator": "example-operator"},
        "hosts": {
            "sender": {"host_id": "host-x", "commit": "a" * 40,
                       "build_sha256": "b" * 64, "vcpu": 4, "nic_gbps": 1},
            "receiver": {"host_id": "host-y", "commit": "a" * 40,
                         "build_sha256": "b" * 64, "vcpu": 4, "nic_gbps": 1},
            "relay": {"mode": "separate"}},
        "clock": {"sender": {"ntp": "chrony", "offset_ms": 1.2},
                  "receiver": {"ntp": "chrony", "offset_ms": -2.0}},
        "network": {"mtu_sender": 1500, "mtu_receiver": 1500, "pmtu_bytes": 1500,
                    "firewall_ports_only": True},
        "qdisc": {"baseline_sender": "qdisc noqueue 0: root",
                  "baseline_receiver": "qdisc noqueue 0: root",
                  "netem_both_egress": True, "sch_netem_available": True,
                  "fq_codel_disabled": True,
                  "teardown": "sudo tc qdisc del dev eth0 root",
                  "netem_on_ssh_interface": False},
        "profiles": [{"name": "P2", "sha256": "c" * 64, "primary": True, "reps": 30}],
        "seeds": [20261217],
        "gates": {"validity": {"r0_tolerance_pct": 10, "clock_offset_max_ms": 5,
                               "cpu_max_pct": 85, "integrity_sha256_pct": 100,
                               "max_invalid_block_pct": 20},
                  "efficacy": {"noninferiority_ci_lower_min": 0.98},
                  "frozen_before_data": True},
        "arms": [{"name": "A", "ablation_flag_exists": True},
                 {"name": "D", "dropped": True}],
        "results": {"destination": "experiments/native-dataplane/results/",
                    "format": "wan-v1-jsonl", "publish_raw_and_hashes": True,
                    "analysis_sha256": "d" * 64},
        "abort_criteria": ["validity_gate", "cpu_saturation",
                           "integrity_failure", "ssh_lockout_risk"],
    }
    if kind == "incomplete":
        c["authorization"]["lucas_authorized"] = False
        c["clock"]["receiver"]["offset_ms"] = 42.0
        c["qdisc"]["netem_both_egress"] = False
        c["abort_criteria"] = ["validity_gate"]
        del c["results"]["analysis_sha256"]
    return c


def selftest():
    ok = manifest(example("complete"), validate(example("complete")))
    assert ok["verdict"] == "READY" and not ok["blocked_checks"], ok
    bad = manifest(example("incomplete"), validate(example("incomplete")))
    assert bad["verdict"] == "BLOCKED"
    for name in ("lucas_hosts_cost_authorized", "clock_synced_offset_lt_5ms",
                 "netem_both_directions_rtt_half", "abort_criteria_complete",
                 "analysis_script_committed"):
        assert name in bad["blocked_checks"], (name, bad["blocked_checks"])
    # Single-field sabotage battery: every load-bearing field blocks alone.
    paths = [("non_claims_ack",), ("base_rtt_ms",), ("seeds",),
             ("hosts", "receiver", "commit"), ("network", "pmtu_bytes"),
             ("profiles",), ("gates", "frozen_before_data")]
    for path in paths:
        c = copy.deepcopy(example("complete"))
        node = c
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = None
        assert manifest(c, validate(c))["verdict"] == "BLOCKED", path
    assert validate(None)[0][1] is False and validate({})[0][1] is False
    # Manifest hash is canonical: key order does not change it.
    c = example("complete")
    shuffled = dict(reversed(list(c.items())))
    assert manifest(c, [])["checklist_sha256"] == manifest(shuffled, [])["checklist_sha256"]
    print("PASS wan_operator_checklist selftest (READY complete, BLOCKED incomplete/sabotage)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("checklist", nargs="?")
    ap.add_argument("--manifest")
    ap.add_argument("--example", choices=("complete", "incomplete"))
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return 0
    if a.example:
        print(json.dumps(example(a.example), indent=2, sort_keys=True))
        return 0
    if not a.checklist:
        ap.error("checklist path, --example or --selftest required")
    try:
        with open(a.checklist) as f:
            c = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"unreadable checklist: {exc}", file=sys.stderr)
        return 1
    m = manifest(c, validate(c))
    print(json.dumps(m, indent=2, sort_keys=True))
    if a.manifest:
        with open(a.manifest, "w") as f:
            json.dump(m, f, indent=2, sort_keys=True)
            f.write("\n")
    return 0 if m["verdict"] == "READY" else 2


if __name__ == "__main__":
    sys.exit(main())
