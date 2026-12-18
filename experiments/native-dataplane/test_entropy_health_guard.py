"""Standalone unittest suite for entropy_health_guard (no pytest)."""

import math
import random
import unittest

from entropy_health_guard import EntropyHealthGuard, run_paired_model


def guard(**kw):
    return EntropyHealthGuard(enabled=True, authenticated_control=True, **kw)


class LegacyOffTest(unittest.TestCase):
    def test_off_admits_everything_and_keeps_no_state(self):
        g = EntropyHealthGuard()
        self.assertTrue(g.submit(bytes([1]) * 4096).admitted)
        self.assertTrue(g.submit(b"").admitted)  # malformed ignored off
        self.assertTrue(g.submit("not bytes").admitted)
        self.assertTrue(g.submit(None, authenticated=False).admitted)
        self.assertTrue(g.reset())
        self.assertTrue(g.reset(authenticated=False))
        self.assertFalse(g.latched_failed)
        self.assertTrue(all(v == 0 for v in g.counters().values()))

    def test_off_ignores_malformed_config(self):
        g = EntropyHealthGuard(
            enabled=False,
            min_entropy_bits="high",
            alpha_bits=float("nan"),
            apt_window=-1,
            max_resets="many",
        )
        self.assertTrue(g.submit(bytes([9]) * 100).admitted)

    def test_enabled_must_be_bool(self):
        with self.assertRaises(ValueError):
            EntropyHealthGuard(enabled="yes")


class FailClosedTest(unittest.TestCase):
    def test_enabling_requires_authenticated_control(self):
        with self.assertRaises(ValueError):
            EntropyHealthGuard(enabled=True)
        with self.assertRaises(ValueError):
            EntropyHealthGuard(enabled=True, authenticated_control=1)

    def test_invalid_config_rejected_when_enabled(self):
        for kw in (
            {"min_entropy_bits": 0.5},
            {"min_entropy_bits": 8.5},
            {"min_entropy_bits": float("inf")},
            {"min_entropy_bits": True},
            {"alpha_bits": 4},
            {"alpha_bits": 64},
            {"apt_window": 32},
            {"apt_window": 16384},
            {"apt_window": 512.0},
            {"max_resets": -1},
            {"max_resets": True},
        ):
            with self.assertRaises(ValueError, msg=str(kw)):
                guard(**kw)

    def test_unauthenticated_calls_refused_and_change_nothing(self):
        g = guard()
        g.submit(bytes([7]) * 5, authenticated=True)  # run 5 of cutoff 6
        forged = g.submit(bytes(range(256)) * 2, authenticated=False)
        self.assertFalse(forged.admitted)
        self.assertEqual(forged.state, "refused")
        # Forged healthy batch did not break the run: next 7 latches RCT.
        decision = g.submit(bytes([7]), authenticated=True)
        self.assertEqual(decision.state, "latched_failed")
        self.assertFalse(g.reset(authenticated=False))
        self.assertTrue(g.latched_failed)
        self.assertEqual(g.counters()["unauthenticated_refused"], 2)

    def test_invalid_samples_rejected_when_enabled(self):
        g = guard()
        for bad in (b"", "abc", 123, None, [1, 2, 3]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                g.submit(bad, authenticated=True)
        self.assertEqual(g.counters()["batches_submitted"], 0)


class PolicyTest(unittest.TestCase):
    def test_default_cutoffs(self):
        g = guard()  # H=4, alpha=2^-20, window 512
        self.assertEqual(g.rct_cutoff, 6)  # 1 + ceil(20/4)
        # Smallest c with P[Bin(512, 1/16) >= c] <= 2^-28.
        self.assertTrue(55 <= g.apt_cutoff <= 75)

    def test_rct_latches_at_cutoff_and_denies_whole_batch(self):
        g = guard()
        decision = g.submit(bytes([3]) * 64, authenticated=True)
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.samples_seen, 6)
        self.assertEqual(g.counters()["rct_failures"], 1)
        # Latched: even healthy batches denied until reset.
        healthy = g.submit(bytes(range(256)), authenticated=True)
        self.assertFalse(healthy.admitted)
        self.assertEqual(healthy.samples_seen, 0)

    def test_rct_run_spans_batch_boundaries(self):
        g = guard()
        self.assertTrue(g.submit(bytes([4]) * 3, authenticated=True).admitted)
        self.assertTrue(g.submit(bytes([4]) * 2, authenticated=True).admitted)
        self.assertFalse(g.submit(bytes([4]), authenticated=True).admitted)

    def test_apt_latches_on_biased_window_without_rct(self):
        g = guard()
        # Hot byte every other sample: no run >1, but count crosses cutoff.
        stream = bytes([0xA5, 1, 0xA5, 2] * 200)
        decision = g.submit(stream, authenticated=True)
        self.assertFalse(decision.admitted)
        self.assertEqual(g.counters()["apt_failures"], 1)
        self.assertEqual(g.counters()["rct_failures"], 0)
        self.assertLessEqual(decision.samples_seen, 2 * g.apt_cutoff)

    def test_apt_window_resets_counts(self):
        g = guard(apt_window=64, min_entropy_bits=8.0, alpha_bits=8.0)
        # Just under cutoff per window, repeated: never latches.
        per_window_hot = g.apt_cutoff - 1
        for _ in range(20):
            window = bytearray(range(64))
            for i in range(per_window_hot):
                window[2 * i] = 0xA5
            self.assertTrue(g.submit(bytes(window), authenticated=True).admitted)
        self.assertFalse(g.latched_failed)

    def test_counter_passes_both_tests_known_negative(self):
        g = guard()
        stream = bytes(i % 256 for i in range(65536))
        for off in range(0, len(stream), 1024):
            self.assertTrue(
                g.submit(stream[off : off + 1024], authenticated=True).admitted
            )

    def test_reset_budget_exhaustion_latches_permanently(self):
        g = guard(max_resets=2)
        for _ in range(2):
            g.submit(bytes([9]) * 64, authenticated=True)
            self.assertTrue(g.latched_failed)
            self.assertTrue(g.reset(authenticated=True))
            self.assertFalse(g.latched_failed)
        g.submit(bytes([9]) * 64, authenticated=True)
        self.assertFalse(g.reset(authenticated=True))
        self.assertTrue(g.latched_failed)
        self.assertEqual(g.counters()["resets"], 2)
        self.assertEqual(g.counters()["reset_budget_exhausted"], 1)

    def test_reset_when_healthy_is_free_noop(self):
        g = guard(max_resets=0)
        self.assertTrue(g.reset(authenticated=True))
        self.assertEqual(g.counters()["resets"], 0)

    def test_healthy_uniform_stream_admitted_seeded(self):
        rng = random.Random(20261218)
        g = guard()
        for _ in range(64):
            chunk = bytes(rng.randrange(256) for _ in range(1024))
            self.assertTrue(g.submit(chunk, authenticated=True).admitted)

    def test_cutoff_monotonic_in_claim_and_alpha(self):
        strict = guard(min_entropy_bits=8.0, alpha_bits=40.0)
        lax = guard(min_entropy_bits=1.0, alpha_bits=8.0)
        self.assertLess(strict.rct_cutoff, lax.rct_cutoff + 10)
        self.assertEqual(lax.rct_cutoff, 9)  # 1 + ceil(8/1)
        self.assertEqual(strict.rct_cutoff, 6)  # 1 + ceil(40/8)
        # Higher claimed H -> lower tolerated frequency -> lower APT cutoff.
        self.assertLess(
            guard(min_entropy_bits=8.0).apt_cutoff,
            guard(min_entropy_bits=2.0).apt_cutoff,
        )


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model()

    def test_stuck_detected_counter_not(self):
        r = self.results
        self.assertTrue(r["stuck_constant"]["guard"]["latched"])
        self.assertEqual(
            r["stuck_constant"]["guard"]["samples_to_detection"],
            r["cutoffs_default"]["rct_cutoff"],
        )
        self.assertFalse(r["deterministic_counter"]["guard"]["latched"])

    def test_healthy_no_false_latch_and_biased_detected(self):
        r = self.results
        self.assertEqual(r["healthy_uniform"]["guard_false_latches"], 0)
        self.assertEqual(r["biased_p0.5"]["guard_detected"], r["biased_p0.5"]["trials"])
        self.assertEqual(
            r["markov_repeat_0.9"]["guard_detected"],
            r["markov_repeat_0.9"]["trials"],
        )

    def test_masking_and_reset_abuse_bounded(self):
        r = self.results
        self.assertFalse(r["unauthenticated_masking"]["forged_batch_admitted"])
        self.assertTrue(r["unauthenticated_masking"]["stuck_source_still_detected"])
        self.assertFalse(r["unauthenticated_masking"]["forged_reset_accepted"])
        self.assertTrue(r["reset_abuse"]["permanently_latched"])
        self.assertTrue(r["disabled_is_legacy"]["counters_all_zero"])

    def test_model_deterministic(self):
        again = run_paired_model()
        self.assertEqual(again, self.results)


if __name__ == "__main__":
    unittest.main()
