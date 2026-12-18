"""Tests for hash_flood_guard (standalone unittest, nothing installed)."""

import unittest

from hash_flood_guard import HashFloodGuard, paired_model

SECRET = b"s" * 32


def enabled(**kw):
    kw.setdefault("secret_key", SECRET)
    return HashFloodGuard(enabled=True, authenticated_control=True, **kw)


class LegacyOff(unittest.TestCase):
    def test_off_allows_everything_unvalidated(self):
        g = HashFloodGuard()
        self.assertTrue(g.admit("anything").allowed)
        self.assertTrue(g.admit(None).allowed)      # not even validated
        self.assertTrue(g.admit("").allowed)
        self.assertTrue(g.remove(object()).allowed)
        self.assertEqual(g.stats(), {"enabled": False, "entries": 0})


class FailClosedConstruction(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            HashFloodGuard(enabled=True, secret_key=SECRET)

    def test_enabling_requires_long_secret(self):
        for bad in (None, b"", b"short", "x" * 32):
            with self.assertRaises(ValueError):
                HashFloodGuard(enabled=True, authenticated_control=True,
                               secret_key=bad)

    def test_bad_parameters_rejected(self):
        for kw in ({"num_buckets": 1000}, {"num_buckets": 8},
                   {"num_buckets": True}, {"max_chain": 0},
                   {"max_entries": 4}):
            with self.assertRaises(ValueError):
                enabled(**kw)


class Admission(unittest.TestCase):
    def test_unauthenticated_caller_denied_no_fallback(self):
        g = enabled()
        d = g.admit("id-1")  # authenticated defaults False
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "unauthenticated_caller")
        self.assertEqual(g.stats()["entries"], 0)

    def test_admit_duplicate_remove(self):
        g = enabled()
        self.assertEqual(g.admit("id-1", authenticated=True).reason,
                         "admitted")
        dup = g.admit(b"id-1", authenticated=True)
        self.assertTrue(dup.allowed)
        self.assertEqual(dup.reason, "already_present")
        self.assertEqual(g.stats()["entries"], 1)
        self.assertTrue(g.remove("id-1", authenticated=True).allowed)
        self.assertFalse(g.remove("id-1", authenticated=True).allowed)
        self.assertEqual(g.stats()["entries"], 0)

    def test_malformed_raises_state_untouched(self):
        g = enabled()
        g.admit("id-1", authenticated=True)
        for bad in (None, 42, "", b"", "x" * 257):
            with self.assertRaises(ValueError):
                g.admit(bad, authenticated=True)
        self.assertEqual(g.stats()["entries"], 1)
        self.assertEqual(g.stats()["admitted"], 1)

    def test_decision_exposes_no_bucket_oracle(self):
        g = enabled()
        d = g.admit("id-1", authenticated=True)
        self.assertFalse(hasattr(d, "bucket"))
        self.assertFalse(hasattr(d, "chain"))

    def test_chain_cap_denies_fail_closed(self):
        # Tiny table + cap 1: by pigeonhole some admission must hit cap.
        g = enabled(num_buckets=16, max_chain=1, max_entries=1000)
        results = [g.admit(f"id-{i}", authenticated=True)
                   for i in range(64)]
        denied = [d for d in results if not d.allowed]
        self.assertTrue(denied)
        self.assertTrue(all(d.reason == "chain_cap" for d in denied))
        self.assertEqual(g.stats()["max_chain_observed"], 1)
        # Denied keys were not inserted: retrying still denies, and
        # removing an admitted key frees exactly its slot.
        self.assertEqual(g.stats()["entries"],
                         sum(d.allowed for d in results))

    def test_capacity_full_denies(self):
        g = enabled(num_buckets=1024, max_chain=16, max_entries=16)
        for i in range(16):
            # Spread is not guaranteed; retry with fresh ids until full.
            j = 0
            while not g.admit(f"cap-{i}-{j}", authenticated=True).allowed:
                j += 1
        d = g.admit("one-too-many", authenticated=True)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "capacity_full")

    def test_remove_frees_chain_slot(self):
        g = enabled(num_buckets=16, max_chain=1, max_entries=1000)
        admitted, denied_key = [], None
        for i in range(64):
            d = g.admit(f"id-{i}", authenticated=True)
            if d.allowed:
                admitted.append(f"id-{i}")
            elif denied_key is None:
                denied_key = f"id-{i}"
        self.assertIsNotNone(denied_key)
        # Removing every admitted key must let the denied key in.
        for k in admitted:
            g.remove(k, authenticated=True)
        self.assertTrue(g.admit(denied_key, authenticated=True).allowed)


class PairedModel(unittest.TestCase):
    def test_model_direction_small(self):
        r = paired_model(trials=3, num_buckets=256, benign=1024,
                         attacker=128, fresh=1024, max_chain=12)
        arms = r["arms_mean_per_trial"]
        # Legacy: precomputed collisions really pile into one chain.
        self.assertGreaterEqual(arms["legacy_unkeyed"]["max_chain"], 128)
        self.assertGreater(arms["legacy_unkeyed"]["attacker_mean_probe"],
                           50)
        # Secret key: same attacker set spreads, cap never binds hard.
        self.assertLess(arms["guard_secret"]["max_chain"], 20)
        # Leaked key: cap bounds chain, most attacker keys denied.
        self.assertLessEqual(arms["guard_leaked"]["max_chain"], 12)
        self.assertLess(arms["guard_leaked"]["attacker_admitted"], 32)


if __name__ == "__main__":
    unittest.main()
