"""Standalone unittest suite for the parser-differential guard."""

import unicodedata
import unittest

from parser_differential_guard import (
    ParserDifferentialGuard, run_paired_model)

GOOD = [("op", "refresh"), ("epoch", 42), ("replica", "replica-1"),
        ("urgent", False)]


def enabled(**overrides):
    config = dict(enabled=True, authenticated_control=True)
    config.update(overrides)
    return ParserDifferentialGuard(**config)


def check(guard, pairs=GOOD, **overrides):
    return guard.check(pairs, authenticated_peer=True, **overrides)


class LegacyExactTest(unittest.TestCase):
    def test_off_admits_everything_and_ignores_config_and_input(self):
        guard = ParserDifferentialGuard(
            enabled=False, schema={"BAD NAME": ("nope", None)},
            required=(), max_fields=-1)
        self.assertEqual(guard.check(None).action, "admit")
        self.assertEqual(
            guard.check([("epoch", 1), ("epoch", 2)]).action, "admit")
        self.assertEqual(guard.counters, {})


class FailClosedTest(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            ParserDifferentialGuard(enabled=True)
        with self.assertRaises(ValueError):
            ParserDifferentialGuard(enabled=True, authenticated_control=1)

    def test_invalid_schema_rejected(self):
        for overrides in (
                dict(schema={}),
                dict(schema={"Epoch": ("int", (0, 9))}),
                dict(schema={"epoch": ("float", None)}),
                dict(schema={"epoch": ("int", (9, 0))}),
                dict(schema={"epoch": ("int", (True, 9))}),
                dict(schema={"op": ("enum", ("Refresh",))}),
                dict(schema={"op": ("enum", ("a", "a"))}),
                dict(schema={"urgent": ("bool", 1)}),
                dict(required=("nope",)),
                dict(required=("op", "op")),
                dict(max_fields=0),
                dict(max_fields=True)):
            with self.assertRaises(ValueError, msg=str(overrides)):
                enabled(**overrides)

    def test_unauthenticated_peer_denied(self):
        guard = enabled()
        self.assertEqual(guard.check(GOOD).action,
                         "deny_unauthenticated_peer")
        self.assertEqual(guard.check(GOOD, authenticated_peer=1).action,
                         "deny_unauthenticated_peer")

    def test_malformed_api_types_raise(self):
        guard = enabled()
        for bad in (None, "op=refresh", [("op",)], [(1, "refresh")],
                    [["op", "refresh"]]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                check(guard, bad)


class PolicyTest(unittest.TestCase):
    def test_conformant_message_admitted_any_order(self):
        guard = enabled()
        self.assertEqual(check(guard).action, "admit")
        self.assertEqual(check(guard, list(reversed(GOOD))).action, "admit")
        self.assertEqual(
            check(guard, [("op", "probe"), ("epoch", 0)]).action, "admit")

    def test_conflicting_and_agreeing_duplicates_denied(self):
        guard = enabled()
        self.assertEqual(check(guard, GOOD + [("epoch", 43)]).action,
                         "deny_duplicate_field")
        self.assertEqual(check(guard, GOOD + [("epoch", 42)]).action,
                         "deny_duplicate_field")

    def test_unknown_field_denied_never_ignored(self):
        guard = enabled()
        self.assertEqual(check(guard, GOOD + [("admin_override", True)]).action,
                         "deny_unknown_field")
        self.assertEqual(check(guard, GOOD + [("trace_id", "x")]).action,
                         "deny_unknown_field")

    def test_name_variants_denied_not_normalised(self):
        guard = enabled()
        for variant in ("EPOCH", "Epoch", " epoch", "epoch ",
                        "e\u0301poch"):  # combining-acute lookalike
            self.assertEqual(
                check(guard, GOOD + [(variant, 0)]).action,
                "deny_name_variant" if variant.strip().casefold() == "epoch"
                else "deny_unknown_field", msg=repr(variant))

    def test_type_confusion_denied(self):
        guard = enabled()
        cases = [
            [("op", "refresh"), ("epoch", True)],     # bool is not int
            [("op", "refresh"), ("epoch", 42.0)],     # float is not int
            [("op", "refresh"), ("epoch", "42")],     # str is not int
            [("op", "refresh"), ("epoch", 42), ("urgent", 1)],
            [("op", 1), ("epoch", 42)],
            [("op", "refresh"), ("epoch", 42), ("replica", 7)],
        ]
        for pairs in cases:
            self.assertEqual(check(guard, pairs).action,
                             "deny_type_confusion", msg=repr(pairs))

    def test_int_range_bounds(self):
        guard = enabled()
        for value in (-1, 2**31, 2**63 + 7):
            self.assertEqual(
                check(guard, [("op", "refresh"), ("epoch", value)]).action,
                "deny_int_out_of_range", msg=str(value))
        self.assertEqual(
            check(guard, [("op", "refresh"), ("epoch", 2**31 - 1)]).action,
            "admit")

    def test_enum_exact(self):
        guard = enabled()
        for value in ("Refresh", "refresh ", "admin", ""):
            self.assertEqual(
                check(guard, [("op", value), ("epoch", 1)]).action,
                "deny_enum_value", msg=repr(value))

    def test_string_rules(self):
        guard = enabled()
        base = [("op", "refresh"), ("epoch", 1)]
        self.assertEqual(
            check(guard, base + [("replica", "x" * 65)]).action,
            "deny_string_too_long")
        decomposed = unicodedata.normalize("NFD", "réplica")
        self.assertEqual(
            check(guard, base + [("replica", decomposed)]).action,
            "deny_noncanonical_string")
        self.assertEqual(
            check(guard, base + [("replica", "a\x00b")]).action,
            "deny_noncanonical_string")

    def test_nested_values_denied(self):
        guard = enabled()
        base = [("op", "refresh"), ("epoch", 1)]
        for value in (["replica-1"], {"id": 1}, ("replica-1",)):
            self.assertEqual(
                check(guard, base + [("replica", value)]).action,
                "deny_nested_value", msg=repr(value))

    def test_missing_required_and_field_cap(self):
        guard = enabled()
        self.assertEqual(check(guard, [("op", "refresh")]).action,
                         "deny_missing_required")
        small = enabled(max_fields=2)
        self.assertEqual(check(small, GOOD).action, "deny_too_many_fields")

    def test_counters_track_decisions(self):
        guard = enabled()
        check(guard)
        check(guard, GOOD + [("epoch", 1)])
        self.assertEqual(guard.counters,
                         {"admit": 1, "deny_duplicate_field": 1})


class PairedModelTest(unittest.TestCase):
    def test_direction_residual_and_legit_cost(self):
        result = run_paired_model()
        self.assertEqual(result["messages"], 20000)
        # Legacy admits everything; guard cuts attacker admission to the
        # schema-conformant residual, which stays > 0 (honest negative).
        self.assertEqual(result["attacker_legacy_admit"],
                         result["attacker_total"])
        self.assertLess(result["attacker_guard_admit"],
                        result["attacker_total"] * 0.2)
        self.assertGreater(result["attacker_guard_admit"], 0)
        # Legit migration debt is a real, quantified cost, not zero.
        self.assertLess(result["legit_guard_admit"], result["legit_total"])
        self.assertGreater(result["legit_guard_admit"],
                           result["legit_total"] * 0.8)

    def test_deterministic(self):
        self.assertEqual(run_paired_model(), run_paired_model())


if __name__ == "__main__":
    unittest.main()
