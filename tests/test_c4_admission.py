"""Tests for the C4'/C4-I admission simulation (experiments/c4-admission).

The simulation is research code, not imported by the package; it is
loaded by path. Criteria are pre-declared in
experiments/c4-admission/CRITERIO.md. No WAN/ZK claim.
"""
import importlib.util
from pathlib import Path

_SIM = Path(__file__).resolve().parents[1] / "experiments" / "c4-admission" / "sim_c4.py"
_spec = importlib.util.spec_from_file_location("sim_c4", _SIM)
sim = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sim)


def test_bulk_cap_bounds_internal_queue_and_drains_deferred():
    r = sim.run_bulk(128, "burst", 0)
    assert r["max_qb"] <= 128
    assert r["bulk_served"] == 768
    assert r["deferred_end"] == 0
    assert r["inter_p95"] <= 150


def test_aggregate_token_flood_protects_admitted_latency():
    r = sim.run_token_aggregate(150.0, 16, "flood", 0)
    assert r["adm_p95"] <= 150
    assert r["rejected"] > 0  # excess rejected with signal, counted
    assert r["bulk_served"] == 768
    assert r["max_qi"] <= 16 and r["max_qb"] <= 128


def test_aggregate_token_normal_rejects_nothing():
    for seed in range(4):
        r = sim.run_token_aggregate(150.0, 16, "normal", seed)
        assert r["rejected"] == 0
        assert r["adm_p95"] <= 150


def test_per_peer_bucket_flood_cannot_spend_victim_tokens():
    buckets = sim.PerPeerBuckets(["flood", "victim"], total_rate=150.0, burst=8)
    admitted = sum(buckets.try_admit("flood", 0.0) for _ in range(1000))
    assert admitted == 8  # only its own burst
    assert buckets.tokens["victim"] == 8.0  # untouched
    assert buckets.try_admit("victim", 0.0)


def test_per_peer_isolation_victims_survive_flood_aggregate_does_not():
    for seed in range(4):
        iso = sim.run_peer_scenario(seed, isolated=True)
        agg = sim.run_peer_scenario(seed, isolated=False)
        for label, r in (("iso", iso), ("agg", agg)):
            victims = [p for p in r["peers"] if p != "flood"]
            frac = sum(r["peers"][v]["admitted"] for v in victims) / sum(
                r["peers"][v]["offered"] for v in victims)
            if label == "iso":
                assert frac >= 0.95, (seed, frac)
                assert all(r["peers"][v]["p95_ms"] <= 150 for v in victims)
                # flood bounded by its own bucket: 30/s*3s + burst 8 + 1
                assert r["peers"]["flood"]["admitted"] <= 99
            else:
                assert frac < 0.60, (seed, frac)  # aggregate starves victims
        assert iso["bulk_served"] == 768
        assert iso["max_qb"] <= 128 and iso["max_qi"] <= 16


def test_auc_known_values():
    assert sim.auc([2, 3], [0, 1]) == 1.0
    assert sim.auc([1, 1], [1, 1]) == 0.5
    assert sim.auc([0], [1]) == 0.0


def test_padded_wire_is_constant_regardless_of_admission():
    for variant in ("bulk_only", "defer", "reject_normal", "reject_flood"):
        trace = sim.wire_trace(variant, 0, padded=True)
        assert len(trace) == int(10.0 / sim.TICK)
        assert all(size == 1024 for _, size in trace)
    # without padding the dummy is gone and counts differ by class mix
    assert len(sim.wire_trace("reject_flood", 0, padded=False)) > len(
        sim.wire_trace("bulk_only", 0, padded=False))
