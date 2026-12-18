"""Tests for the opt-in idempotency-key deduplication gate."""

import unittest

from idempotency_dedup_gate import (
    Decision,
    IdempotencyDedupGate,
    run_paired_model,
)

AUTH = {"authenticated": True}


def enabled_gate(**kw):
    kw.setdefault("authenticated_control", True)
    return IdempotencyDedupGate(enabled=True, **kw)


class LegacyOffTest(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        gate = IdempotencyDedupGate()  # default off, garbage tolerated
        for i in range(3):
            r = gate.begin("p", "op", "k", "fp", now=float(i))
            self.assertIs(r.decision, Decision.EXECUTE)
        self.assertTrue(gate.complete("p", "op", "k", "r", now=3.0))
        self.assertTrue(gate.abort("p", "op", "k", now=4.0))
        self.assertEqual(gate.stats()["entries"], 0)

    def test_off_ignores_invalid_policy(self):
        gate = IdempotencyDedupGate(enabled=False, ttl_s=-5, max_entries=0)
        r = gate.begin("", "", "", "", now=0.0)
        self.assertIs(r.decision, Decision.EXECUTE)


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            IdempotencyDedupGate(enabled=True)

    def test_invalid_config_refused(self):
        for kw in ({"ttl_s": 0.5}, {"ttl_s": 90_000.0},
                   {"in_flight_ttl_s": 0.01},
                   {"ttl_s": 10.0, "in_flight_ttl_s": 20.0},
                   {"max_entries": 0},
                   {"max_entries": 10, "max_entries_per_principal": 11}):
            with self.assertRaises(ValueError, msg=str(kw)):
                enabled_gate(**kw)

    def test_unauthenticated_calls_refused_state_intact(self):
        gate = enabled_gate()
        with self.assertRaises(ValueError):
            gate.begin("p", "op", "k", "fp", now=0.0)
        gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        with self.assertRaises(ValueError):
            gate.complete("p", "op", "k", "poison", now=1.0)
        with self.assertRaises(ValueError):
            gate.abort("p", "op", "k", now=1.0)
        # Original claim untouched: still in-flight, completes normally.
        r = gate.begin("p", "op", "k", "fp", now=2.0, **AUTH)
        self.assertIs(r.decision, Decision.IN_FLIGHT)
        self.assertTrue(gate.complete("p", "op", "k", "real", now=3.0, **AUTH))
        self.assertEqual(gate.stats()["unauthenticated_refused"], 3)

    def test_invalid_inputs_and_clock_regression(self):
        gate = enabled_gate()
        for args in (("", "op", "k", "fp"), ("p", "", "k", "fp"),
                     ("p", "op", "", "fp"), ("p", "op", "k", ""),
                     ("p", "op", "x" * 257, "fp")):
            with self.assertRaises(ValueError, msg=str(args)):
                gate.begin(*args, now=0.0, **AUTH)
        gate.begin("p", "op", "k", "fp", now=10.0, **AUTH)
        with self.assertRaises(ValueError):
            gate.begin("p", "op", "k2", "fp", now=9.0, **AUTH)


class DedupSemanticsTest(unittest.TestCase):
    def test_execute_inflight_replay(self):
        gate = enabled_gate()
        r1 = gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        self.assertIs(r1.decision, Decision.EXECUTE)
        r2 = gate.begin("p", "op", "k", "fp", now=1.0, **AUTH)
        self.assertIs(r2.decision, Decision.IN_FLIGHT)
        self.assertTrue(gate.complete("p", "op", "k", "res-1", now=2.0, **AUTH))
        r3 = gate.begin("p", "op", "k", "fp", now=3.0, **AUTH)
        self.assertIs(r3.decision, Decision.REPLAY)
        self.assertEqual(r3.result_ref, "res-1")

    def test_conflict_on_fingerprint_mismatch(self):
        gate = enabled_gate()
        gate.begin("p", "op", "k", "fp-a", now=0.0, **AUTH)
        r = gate.begin("p", "op", "k", "fp-b", now=1.0, **AUTH)
        self.assertIs(r.decision, Decision.CONFLICT)
        gate.complete("p", "op", "k", "res", now=2.0, **AUTH)
        r = gate.begin("p", "op", "k", "fp-b", now=3.0, **AUTH)
        self.assertIs(r.decision, Decision.CONFLICT)

    def test_principal_and_operation_scoping(self):
        gate = enabled_gate()
        gate.begin("alice", "op", "k", "fp", now=0.0, **AUTH)
        gate.complete("alice", "op", "k", "res-a", now=1.0, **AUTH)
        # Same key, other principal / other operation: independent.
        r = gate.begin("bob", "op", "k", "fp", now=2.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)
        r = gate.begin("alice", "op2", "k", "fp", now=2.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)

    def test_ttl_expiry_reopens_execution(self):
        gate = enabled_gate(ttl_s=100.0, in_flight_ttl_s=10.0)
        gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        gate.complete("p", "op", "k", "res", now=1.0, **AUTH)
        r = gate.begin("p", "op", "k", "fp", now=100.0, **AUTH)
        self.assertIs(r.decision, Decision.REPLAY)
        r = gate.begin("p", "op", "k", "fp", now=101.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)  # honest negative
        self.assertEqual(gate.stats()["expired"], 1)

    def test_stale_in_flight_takeover_counted(self):
        gate = enabled_gate(ttl_s=100.0, in_flight_ttl_s=10.0)
        gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        r = gate.begin("p", "op", "k", "fp", now=9.0, **AUTH)
        self.assertIs(r.decision, Decision.IN_FLIGHT)
        r = gate.begin("p", "op", "k", "fp", now=10.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)
        self.assertEqual(gate.stats()["in_flight_takeover"], 1)

    def test_abort_releases_only_in_flight(self):
        gate = enabled_gate()
        gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        self.assertTrue(gate.abort("p", "op", "k", now=1.0, **AUTH))
        r = gate.begin("p", "op", "k", "fp", now=2.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)
        gate.complete("p", "op", "k", "res", now=3.0, **AUTH)
        self.assertFalse(gate.abort("p", "op", "k", now=4.0, **AUTH))
        r = gate.begin("p", "op", "k", "fp", now=5.0, **AUTH)
        self.assertIs(r.decision, Decision.REPLAY)

    def test_complete_unknown_and_duplicate(self):
        gate = enabled_gate()
        self.assertFalse(gate.complete("p", "op", "nope", "r", now=0.0, **AUTH))
        gate.begin("p", "op", "k", "fp", now=0.0, **AUTH)
        self.assertTrue(gate.complete("p", "op", "k", "r1", now=1.0, **AUTH))
        self.assertTrue(gate.complete("p", "op", "k", "r1", now=2.0, **AUTH))
        self.assertFalse(gate.complete("p", "op", "k", "r2", now=3.0, **AUTH))
        r = gate.begin("p", "op", "k", "fp", now=4.0, **AUTH)
        self.assertEqual(r.result_ref, "r1")  # first result wins


class CapacityTest(unittest.TestCase):
    def test_global_capacity_fails_closed_no_eviction(self):
        gate = enabled_gate(max_entries=2, max_entries_per_principal=2)
        gate.begin("p", "op", "k1", "fp", now=0.0, **AUTH)
        gate.complete("p", "op", "k1", "r1", now=1.0, **AUTH)
        gate.begin("p", "op", "k2", "fp", now=2.0, **AUTH)
        r = gate.begin("p", "op", "k3", "fp", now=3.0, **AUTH)
        self.assertIs(r.decision, Decision.REJECTED_CAPACITY)
        # Completed entry was NOT evicted to make room.
        r = gate.begin("p", "op", "k1", "fp", now=4.0, **AUTH)
        self.assertIs(r.decision, Decision.REPLAY)

    def test_per_principal_cap_bounds_one_flooder(self):
        gate = enabled_gate(max_entries=100, max_entries_per_principal=2)
        gate.begin("mallory", "op", "k1", "fp", now=0.0, **AUTH)
        gate.begin("mallory", "op", "k2", "fp", now=0.0, **AUTH)
        r = gate.begin("mallory", "op", "k3", "fp", now=0.0, **AUTH)
        self.assertIs(r.decision, Decision.REJECTED_CAPACITY)
        r = gate.begin("alice", "op", "k1", "fp", now=0.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)

    def test_expiry_frees_capacity(self):
        gate = enabled_gate(ttl_s=10.0, in_flight_ttl_s=5.0,
                            max_entries=1, max_entries_per_principal=1)
        gate.begin("p", "op", "k1", "fp", now=0.0, **AUTH)
        gate.complete("p", "op", "k1", "r", now=1.0, **AUTH)
        r = gate.begin("p", "op", "k2", "fp", now=5.0, **AUTH)
        self.assertIs(r.decision, Decision.REJECTED_CAPACITY)
        r = gate.begin("p", "op", "k2", "fp", now=11.0, **AUTH)
        self.assertIs(r.decision, Decision.EXECUTE)


class PairedModelTest(unittest.TestCase):
    def test_model_direction_and_negatives(self):
        m = run_paired_model()
        s1 = m["response_loss_retry"]
        self.assertGreater(s1["legacy_duplicate_rate"], 0.15)
        self.assertEqual(s1["gate_duplicate_rate"], 0.0)
        self.assertEqual(s1["gate_executions_per_op"], 1.0)
        self.assertAlmostEqual(s1["success_legacy"], s1["success_gate"],
                               places=9)
        # Honest negatives are present and material, not hidden.
        self.assertGreater(
            m["ttl_expiry_negative"]["late_retry_duplicate_rate"], 0.05)
        self.assertGreater(
            m["key_flooding_negative"]["legit_rejected_rate"], 0.5)
        s4 = m["in_flight_latency_negative"]
        self.assertGreater(s4["gate_mean_latency_ms"],
                           s4["legacy_mean_latency_ms"])
        self.assertGreater(
            m["restart_negative"]["gate_duplicate_rate"], 0.03)

    def test_model_deterministic(self):
        self.assertEqual(run_paired_model(), run_paired_model())


if __name__ == "__main__":
    unittest.main()
