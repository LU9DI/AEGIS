"""Tests for the C4'/C4-I admission simulation (experiments/c4-admission).

The simulation is research code, not imported by the package; it is
loaded by path. Criteria are pre-declared in
experiments/c4-admission/CRITERIO.md. No WAN/ZK claim.
"""
import importlib.util
from pathlib import Path

_SIM = Path(__file__).resolve().parent / "sim_c4.py"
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


def test_auc_rank_matches_pairwise_definition_and_se():
    import random
    rng = random.Random(7)
    for _ in range(50):
        pos = [rng.choice([0, 1, 1, 2, 3]) for _ in range(13)]  # ties
        neg = [rng.choice([0, 1, 2, 2, 3]) for _ in range(11)]
        brute = sum(1.0 if p > n else 0.5 if p == n else 0.0
                    for p in pos for n in neg) / (len(pos) * len(neg))
        assert abs(sim.auc(pos, neg) - brute) < 1e-12
    # null SE: at n=64 it exceeded the 0.05 criterion; n=1024 -> ~0.0128
    assert abs(sim.auc_se_null(64, 64) - 0.0512) < 0.0005
    assert abs(sim.auc_se_null(1024, 1024) - 0.0128) < 0.0005
    assert 0.05 / sim.auc_se_null(1024, 1024) > 3.5


def test_sybil_identities_in_one_group_do_not_multiply_quota():
    # 100 identities, one group, plus one victim in its own group:
    # group burst is 8 no matter how many identities ask at t=0
    mapping = {f"sybil{i}": "attacker" for i in range(100)}
    mapping["victim"] = "victim"
    buckets = sim.HierarchicalPeerBuckets(mapping)
    admitted = sum(buckets.try_admit(f"sybil{i}", 0.0)
                   for i in range(100) for _ in range(10))
    assert admitted == 8
    assert buckets.group_tokens["victim"] == 8.0  # untouched
    assert buckets.try_admit("victim", 0.0)
    # sustained: over 3 s the group admits <= burst + rate*T + 1
    buckets = sim.HierarchicalPeerBuckets(mapping)
    total, t = 0, 0.0
    while t < 3.0:
        for i in range(100):
            total += buckets.try_admit(f"sybil{i}", t)
        t += 0.01
    assert total <= 8 + (150.0 / 2) * 3 + 1  # G=2 groups -> 75/s


def test_sybil_many_groups_is_the_declared_limit():
    # NOT anti-Sybil across groups: 10 groups x 1 identity each get
    # 10 group bursts. Identity/group cost is outside the model;
    # this test pins the limit so no claim can exceed it.
    mapping = {f"peer{i}": f"group{i}" for i in range(10)}
    buckets = sim.HierarchicalPeerBuckets(mapping)
    admitted = sum(buckets.try_admit(f"peer{i}", 0.0)
                   for i in range(10) for _ in range(20))
    assert admitted == 80


def test_sybil_scenario_hierarchy_protects_victims_flat_dilutes():
    for seed in range(4):
        hier = sim.run_sybil_scenario(seed, hierarchical=True)
        flat = sim.run_sybil_scenario(seed, hierarchical=False)
        for label, r in (("hier", hier), ("flat", flat)):
            frac = sum(r["peers"][v]["admitted"] for v in r["victims"]) / sum(
                r["peers"][v]["offered"] for v in r["victims"])
            attacker = sum(r["peers"][x]["admitted"] for x in r["sybils"])
            if label == "hier":
                assert frac >= 0.95, (seed, frac)
                assert all(r["peers"][v]["p95_ms"] <= 150
                           for v in r["victims"])
                # 20 identities, one group: same 99 cap as one flood peer
                assert attacker <= 99, (seed, attacker)
            else:
                assert frac < 0.60, (seed, frac)  # Sybil dilution
        assert hier["bulk_served"] == 768
        assert hier["max_qb"] <= 128 and hier["max_qi"] <= 16
