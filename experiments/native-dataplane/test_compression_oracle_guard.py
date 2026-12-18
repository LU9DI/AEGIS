"""Tests for compression_oracle_guard (standalone unittest, no pytest)."""
import unittest

from compression_oracle_guard import (
    CompressionOracleGuard,
    padded_length,
    run_paired_model,
)

SECRET = ("token", "secret", 32)
ATTACKER = ("echo", "attacker_influenced", 64)
PUBLIC = ("catalog", "public", 2048)
INTERNAL = ("epoch", "internal", 16)


def enabled(**kw):
    kw.setdefault("authenticated_control", True)
    return CompressionOracleGuard(enabled=True, **kw)


class LegacyTests(unittest.TestCase):
    def test_off_is_exact_legacy(self):
        g = CompressionOracleGuard()
        d = g.decide(fields=[SECRET, ATTACKER])
        self.assertEqual((d.action, d.pad_to_bucket), ("legacy", False))
        self.assertEqual(g.counters, {})

    def test_off_ignores_malformed_and_bad_config(self):
        g = CompressionOracleGuard(enabled=False, bucket_bytes=-5)
        d = g.decide(fields=[("x", "bogus", -1)], dictionary_scope="bogus")
        self.assertEqual(d.action, "legacy")
        self.assertEqual(g.counters, {})


class FailClosedTests(unittest.TestCase):
    def test_enable_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            CompressionOracleGuard(enabled=True)

    def test_bad_bucket_rejected(self):
        for bad in (0, 15, 4097, True, "64"):
            with self.assertRaises(ValueError):
                enabled(bucket_bytes=bad)

    def test_unauthenticated_labels_store_and_pad(self):
        g = enabled()
        d = g.decide(authenticated_labels=False, fields=[PUBLIC])
        self.assertEqual((d.action, d.pad_to_bucket), ("store", True))
        self.assertEqual(g.counters["store_unauthenticated_labels"], 1)

    def test_malformed_raises(self):
        g = enabled()
        bad = [
            dict(fields=[]),
            dict(fields=[("a", "bogus", 1)]),
            dict(fields=[("a", "public", -1)]),
            dict(fields=[("a", "public", True)]),
            dict(fields=[("a", "public", 1), ("a", "public", 2)]),
            dict(fields=[("", "public", 1)]),
            dict(fields=[PUBLIC], dictionary_scope="bogus"),
            dict(fields=[PUBLIC], shared_context="yes"),
            dict(fields=42),
        ]
        for kw in bad:
            with self.assertRaises(ValueError, msg=str(kw)):
                g.decide(authenticated_labels=True, **kw)


class PolicyTests(unittest.TestCase):
    def test_secret_with_attacker_never_compresses(self):
        g = enabled()
        for scope in ("shared", "per_session", "per_message", "none"):
            d = g.decide(authenticated_labels=True,
                         fields=[SECRET, ATTACKER],
                         dictionary_scope=scope, shared_context=False,
                         can_isolate_context=True)
            self.assertEqual((d.action, d.pad_to_bucket), ("store", True))

    def test_secret_shared_dictionary_isolated_when_possible(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[SECRET, PUBLIC],
                     dictionary_scope="per_session",
                     can_isolate_context=True)
        self.assertEqual(d.action, "compress_isolated")
        self.assertTrue(d.pad_to_bucket)

    def test_secret_shared_dictionary_stores_without_isolation(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[SECRET],
                     dictionary_scope="shared", can_isolate_context=False)
        self.assertEqual(d.action, "store")

    def test_secret_shared_context_alone_triggers_isolation(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[SECRET],
                     dictionary_scope="none", shared_context=True,
                     can_isolate_context=True)
        self.assertEqual(d.action, "compress_isolated")
        self.assertEqual(d.reason, "secret_shared_dictionary_isolated")

    def test_secret_alone_per_message_compresses_isolated_padded(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[SECRET],
                     dictionary_scope="per_message", shared_context=False)
        self.assertEqual((d.action, d.pad_to_bucket, d.reason),
                         ("compress_isolated", True, "secret_alone"))

    def test_internal_with_attacker_isolated_or_stored(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[INTERNAL, ATTACKER],
                     can_isolate_context=True)
        self.assertEqual(d.action, "compress_isolated")
        d = g.decide(authenticated_labels=True, fields=[INTERNAL, ATTACKER],
                     can_isolate_context=False)
        self.assertEqual(d.action, "store")

    def test_public_and_attacker_keep_shared_compression(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[PUBLIC, ATTACKER])
        self.assertEqual((d.action, d.pad_to_bucket),
                         ("compress_shared", False))

    def test_internal_alone_may_share(self):
        g = enabled()
        d = g.decide(authenticated_labels=True, fields=[INTERNAL, PUBLIC])
        self.assertEqual(d.action, "compress_shared")

    def test_counters_track_decisions(self):
        g = enabled()
        g.decide(authenticated_labels=True, fields=[PUBLIC])
        g.decide(authenticated_labels=True, fields=[SECRET, ATTACKER])
        self.assertEqual(g.counters,
                         {"compress_shared": 1,
                          "store_secret_with_attacker": 1})


class PaddingTests(unittest.TestCase):
    def test_padded_length(self):
        self.assertEqual(padded_length(0, 64), 0)
        self.assertEqual(padded_length(1, 64), 64)
        self.assertEqual(padded_length(64, 64), 64)
        self.assertEqual(padded_length(65, 64), 128)
        with self.assertRaises(ValueError):
            padded_length(10, 0)
        with self.assertRaises(ValueError):
            padded_length(-1, 64)


class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run_paired_model()

    def test_legacy_oracle_recovers_secret(self):
        o = self.r["oracle"]["legacy_shared"]
        self.assertEqual(o["full_recovery_rate"], 1.0)
        self.assertLess(o["mean_queries"], 300)

    def test_padding_alone_only_delays_oracle(self):
        leg = self.r["oracle"]["legacy_shared"]
        pad = self.r["oracle"]["pad_only"]
        self.assertEqual(pad["full_recovery_rate"], 1.0)
        self.assertGreater(pad["mean_queries"], 5 * leg["mean_queries"])

    def test_guard_kills_oracle_to_chance(self):
        o = self.r["oracle"]["guard"]
        self.assertEqual(o["full_recovery_rate"], 0.0)
        self.assertLess(o["mean_recovered_frac"], 0.15)  # chance = 1/16

    def test_guard_keeps_most_compression_win(self):
        b = self.r["legit_mean_wire_bytes_per_msg"]
        self.assertGreater(b["guard"], b["legacy"])       # honest cost
        self.assertLess(b["guard"], 0.55 * b["store_all"])  # win retained

    def test_deterministic(self):
        self.assertEqual(run_paired_model(trials=50, legit_n=500),
                         run_paired_model(trials=50, legit_n=500))


if __name__ == "__main__":
    unittest.main()
