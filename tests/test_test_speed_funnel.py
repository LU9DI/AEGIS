from __future__ import annotations

import itertools
import tempfile
import unittest
from pathlib import Path

from anonlab.test_speed_funnel import (
    ArtifactCache,
    BernoulliEValue,
    GateSpec,
    SeedPartition,
    SeedPartitionError,
    cache_key,
    default_plan,
    evaluate_fail_fast,
    seed_bank,
    validate_preregistered_manifest,
    validate_seed_partition,
)


class SeedPartitionTests(unittest.TestCase):
    def test_seed_partitions_disjoint_and_stable(self):
        a, b = seed_bank("manifest-v1", 2, 8), seed_bank("manifest-v1", 2, 8)
        self.assertEqual(a, b)
        self.assertFalse(set(a.triage) & set(a.gate))
        self.assertEqual(a["triage"], a.triage)
        # Rotation = fresh holdout.
        self.assertNotEqual(seed_bank("manifest-v2", 2, 8).gate, a.gate)

    def test_overlap_between_triage_and_gate_is_rejected(self):
        # The trap: a seed used to iterate/triage must never reappear in
        # the final gate, not even one seed among many fresh ones.
        with self.assertRaises(SeedPartitionError):
            validate_seed_partition([11, 22], [33, 22, 44])
        with self.assertRaises(SeedPartitionError):
            SeedPartition(triage=(11, 22), gate=(22,))
        with self.assertRaises(SeedPartitionError):
            validate_seed_partition([7], [7])

    def test_duplicates_within_each_set_are_rejected(self):
        with self.assertRaises(SeedPartitionError):
            validate_seed_partition([11, 11], [33, 44])
        with self.assertRaises(SeedPartitionError):
            validate_seed_partition([11, 22], [33, 33])
        with self.assertRaises(SeedPartitionError):
            SeedPartition(triage=(1, 2), gate=(3, 3))

    def test_empty_or_malformed_seed_sets_are_rejected(self):
        for triage, gate in [
            ([], [1]),
            ([1], []),
            ([], []),
            (None, [1]),
            ([1], None),
            ("12", [3]),
            ([1], "34"),
            ([True], [2]),  # bool is an int subclass; still not a seed
            ([1], [False]),
            ([1.0], [2]),
            ([-1], [2]),
            ([1], [-2]),
        ]:
            with self.subTest(triage=triage, gate=gate):
                with self.assertRaises(SeedPartitionError):
                    validate_seed_partition(triage, gate)

    def test_seed_bank_rejects_bad_manifest_or_counts(self):
        for args in [("", 2, 8), ("  ", 2, 8), (None, 2, 8), ("m", 0, 8), ("m", 2, 0),
                     ("m", -1, 8), ("m", True, 8), ("m", 2, 1.5)]:
            with self.subTest(args=args):
                with self.assertRaises(SeedPartitionError):
                    seed_bank(*args)

    def test_preregistered_manifest_accepts_derived_disjoint_seeds(self):
        bank = seed_bank("manifest-v1", 2, 8)
        manifest = {
            "manifest_id": "manifest-v1",
            "triage_seeds": list(bank.triage),
            "gate_seeds": list(bank.gate),
        }
        self.assertEqual(validate_preregistered_manifest(manifest), bank)

    def test_preregistered_manifest_rejects_overlap(self):
        bank = seed_bank("manifest-v1", 2, 8)
        manifest = {
            "manifest_id": "manifest-v1",
            "triage_seeds": list(bank.triage),
            # One triage seed smuggled into the gate holdout.
            "gate_seeds": [bank.triage[0], *bank.gate[1:]],
        }
        with self.assertRaises(SeedPartitionError):
            validate_preregistered_manifest(manifest)

    def test_preregistered_manifest_rejects_swapped_gate_seeds(self):
        # Disjoint but not derived from manifest_id: chosen after the fact.
        bank = seed_bank("manifest-v1", 2, 8)
        manifest = {
            "manifest_id": "manifest-v1",
            "triage_seeds": list(bank.triage),
            "gate_seeds": [seed + 1 for seed in bank.gate],
        }
        with self.assertRaises(SeedPartitionError):
            validate_preregistered_manifest(manifest)

    def test_preregistered_manifest_rejects_missing_keys(self):
        for manifest in [{}, {"manifest_id": "m"}, {"triage_seeds": [1], "gate_seeds": [2]}]:
            with self.subTest(manifest=manifest):
                with self.assertRaises(SeedPartitionError):
                    validate_preregistered_manifest(manifest)


class FailFastGateTests(unittest.TestCase):
    def test_fail_fast_matches_full_evaluation_all_sequences(self):
        for n, maxf in [(8, 0), (8, 1), (8, 2), (5, 1)]:
            spec = GateSpec(n, maxf)
            for seq in itertools.product([True, False], repeat=n):
                full = "pass" if seq.count(False) <= maxf else "fail"
                result = evaluate_fail_fast(iter(seq), spec)
                self.assertEqual(result["verdict"], full, (seq, result))
                if full == "pass":
                    # Never early-pass: success needs every gate seed.
                    self.assertEqual(result["seeds_run"], n)
                    self.assertFalse(result["early"])
                self.assertEqual(result["seeds_run"] + result["seeds_saved"], n)

    def test_jit64_like_first_seed_tail_failure_aborts(self):
        result = evaluate_fail_fast(iter([False] + [True] * 7), GateSpec(8, 0))
        self.assertEqual(
            result, {"verdict": "fail", "seeds_run": 1, "seeds_saved": 7, "early": True}
        )

    def test_incomplete_and_malformed_inputs(self):
        self.assertEqual(evaluate_fail_fast(iter([True]), GateSpec(8, 0))["verdict"], "incomplete")
        with self.assertRaises(ValueError):
            evaluate_fail_fast(iter([1, True]), GateSpec(2, 0))
        for args in [(0, 0), (8, 8), (8, -1), (True, 0)]:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    GateSpec(*args)

    def test_evalue_validation(self):
        with self.assertRaises(ValueError):
            BernoulliEValue(0.8, 0.5)
        with self.assertRaises(ValueError):
            BernoulliEValue(0.5, 0.8, alpha=1.0)


class CacheTests(unittest.TestCase):
    def test_cache_invalidation_on_any_input_change(self):
        base = dict(
            kind="simulation",
            config={"jit": 64, "size": 262144},
            code_commit="abc123",
            sim_version="1.0",
            manifest_hash="m1",
            seed=42,
        )
        key = cache_key(**base)
        for change in [
            {"config": {"jit": 32, "size": 262144}},
            {"code_commit": "def456"},
            {"sim_version": "1.1"},
            {"manifest_hash": "m2"},
            {"seed": 43},
            {"deps_lock_hash": "x"},
        ]:
            self.assertNotEqual(cache_key(**{**base, **change}), key, change)
        # Config key order must not matter.
        self.assertEqual(cache_key(**{**base, "config": {"size": 262144, "jit": 64}}), key)

    def test_measurements_not_cacheable(self):
        for kind in ["latency", "loopback_overhead", "netem_measurement", "wan_measurement"]:
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError):
                    cache_key(kind, {}, "c", "1", "m", 1)

    def test_cache_hit_and_corruption_is_miss(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = ArtifactCache(Path(directory))
            calls = []
            key = cache_key("simulation", {}, "c", "1", "m", 1)
            artifact, hit = cache.get_or_compute(key, lambda: calls.append(1) or {"p95": 1.0})
            self.assertFalse(hit)
            self.assertEqual(artifact, {"p95": 1.0})
            artifact, hit = cache.get_or_compute(key, lambda: calls.append(1) or {"p95": 9.9})
            self.assertTrue(hit)
            self.assertEqual(artifact, {"p95": 1.0})
            self.assertEqual(len(calls), 1)
            (Path(directory) / f"{key}.json").write_text(
                '{"artifact": {"p95": 0.1}, "artifact_sha256": "bad"}'
            )
            artifact, hit = cache.get_or_compute(key, lambda: {"p95": 2.0})
            self.assertFalse(hit)
            self.assertEqual(artifact, {"p95": 2.0})
            # Unparseable entry is also a miss, never evidence, never a crash.
            (Path(directory) / f"{key}.json").write_text("not json")
            artifact, hit = cache.get_or_compute(key, lambda: {"p95": 3.0})
            self.assertFalse(hit)
            self.assertEqual(artifact, {"p95": 3.0})

    def test_cache_key_must_be_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = ArtifactCache(Path(directory))
            with self.assertRaises(ValueError):
                cache.get_or_compute("../escape", lambda: {})


class PlanTests(unittest.TestCase):
    def test_triage_cannot_approve_and_latency_stages_serial(self):
        plan = default_plan()
        self.assertFalse(plan[0].can_approve_gate)
        self.assertFalse(plan[1].can_approve_gate)
        self.assertTrue(
            all(not stage.parallel_safe for stage in plan if "netem" in stage.name or "WAN" in stage.name)
        )


if __name__ == "__main__":
    unittest.main()
