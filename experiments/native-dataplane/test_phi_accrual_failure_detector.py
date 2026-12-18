import unittest

from phi_accrual_failure_detector import (
    PhiAccrualFailureDetector,
    run_paired_model,
)


def enabled_detector(**kwargs):
    kwargs.setdefault("authenticated_heartbeats", True)
    return PhiAccrualFailureDetector(enabled=True, **kwargs)


def feed(detector, replica="r", intervals=(), start=0.0):
    t = start
    detector.record_heartbeat(replica, t)
    for interval in intervals:
        t += interval
        detector.record_heartbeat(replica, t)
    return t


class LegacyModeTest(unittest.TestCase):
    def test_off_is_exact_fixed_timeout(self):
        detector = PhiAccrualFailureDetector()
        feed(detector, intervals=[1000.0] * 20)
        self.assertFalse(detector.check("r", 20_000.0 + 2999.0).suspect)
        verdict = detector.check("r", 20_000.0 + 3000.0)
        self.assertTrue(verdict.suspect)
        self.assertIsNone(verdict.phi)
        self.assertEqual(verdict.reason, "legacy")
        self.assertEqual(verdict.samples, 0)

    def test_off_ignores_authentication_and_history(self):
        detector = PhiAccrualFailureDetector()
        self.assertTrue(
            detector.record_heartbeat("r", 0.0, authenticated=False))
        # Irregular history does not move the fixed timeout.
        feed(detector, intervals=[5000.0, 100.0, 5000.0], start=0.0)
        self.assertFalse(detector.check("r", 10_100.0 + 2999.0).suspect)
        self.assertTrue(detector.check("r", 10_100.0 + 3000.0).suspect)

    def test_unknown_replica_is_suspect_both_modes(self):
        for detector in (PhiAccrualFailureDetector(), enabled_detector()):
            verdict = detector.check("ghost", 1000.0)
            self.assertTrue(verdict.suspect)
            self.assertIsNone(verdict.silence_ms)


class FailClosedTest(unittest.TestCase):
    def test_enabling_without_authenticated_heartbeats_refused(self):
        with self.assertRaises(ValueError):
            PhiAccrualFailureDetector(enabled=True)

    def test_unauthenticated_heartbeat_counted_and_ignored(self):
        detector = enabled_detector()
        last = feed(detector, intervals=[1000.0] * 20)
        # A forged heartbeat must not keep a dead replica looking alive.
        self.assertFalse(detector.record_heartbeat(
            "r", last + 2500.0, authenticated=False))
        self.assertEqual(detector.counters["unauthenticated_ignored"], 1)
        self.assertTrue(detector.check("r", last + 2500.0).suspect)

    def test_warming_up_falls_back_to_legacy_timeout(self):
        detector = enabled_detector(min_samples=10)
        last = feed(detector, intervals=[1000.0] * 5)
        verdict = detector.check("r", last + 1500.0)
        self.assertFalse(verdict.suspect)
        self.assertEqual(verdict.reason, "warming_up")
        self.assertIsNone(verdict.phi)
        self.assertTrue(detector.check("r", last + 3000.0).suspect)

    def test_replica_cap_fail_closed(self):
        detector = enabled_detector(max_replicas=2)
        self.assertTrue(detector.record_heartbeat("a", 0.0))
        self.assertTrue(detector.record_heartbeat("b", 0.0))
        self.assertFalse(detector.record_heartbeat("c", 0.0))
        self.assertEqual(detector.counters["replica_cap_ignored"], 1)
        self.assertTrue(detector.check("c", 0.0).suspect)


class PhiBehaviourTest(unittest.TestCase):
    def test_regular_replica_suspected_well_before_legacy_timeout(self):
        detector = enabled_detector()
        last = feed(detector, intervals=[1000.0] * 30)
        self.assertFalse(detector.check("r", last + 1100.0).suspect)
        verdict = detector.check("r", last + 1500.0)
        self.assertTrue(verdict.suspect)
        self.assertGreaterEqual(verdict.phi, 8.0)
        self.assertEqual(verdict.reason, "phi")

    def test_jittery_replica_tolerated_longer_than_regular(self):
        regular = enabled_detector()
        last_r = feed(regular, intervals=[1000.0] * 30)
        jittery = enabled_detector()
        intervals = [400.0, 1600.0] * 15  # same mean, large variance
        last_j = feed(jittery, intervals=intervals)
        self.assertTrue(regular.check("r", last_r + 2000.0).suspect)
        self.assertFalse(jittery.check("r", last_j + 2000.0).suspect)

    def test_phi_grows_with_silence(self):
        detector = enabled_detector()
        last = feed(detector, intervals=[900.0, 1100.0] * 15)
        phis = [detector.check("r", last + s).phi
                for s in (1000.0, 1300.0, 1600.0, 2000.0)]
        self.assertEqual(phis, sorted(phis))
        self.assertLess(phis[0], 1.0)

    def test_std_floor_prevents_hypersensitivity(self):
        # Perfectly regular beats: without a floor any jitter is
        # infinitely suspicious. With the floor, +100 ms is not.
        detector = enabled_detector()
        last = feed(detector, intervals=[1000.0] * 30)
        self.assertFalse(detector.check("r", last + 1100.0).suspect)

    def test_acceptable_pause_shifts_phi(self):
        plain = enabled_detector()
        last_p = feed(plain, intervals=[1000.0] * 30)
        paused = enabled_detector(acceptable_pause_ms=2000.0)
        last_q = feed(paused, intervals=[1000.0] * 30)
        self.assertTrue(plain.check("r", last_p + 1500.0).suspect)
        self.assertFalse(paused.check("r", last_q + 1500.0).suspect)

    def test_sample_cap_bounds_variance_poisoning(self):
        capped = enabled_detector(max_sample_ms=2000.0)
        intervals = [1000.0] * 29 + [60_000.0]
        last = feed(capped, intervals=intervals)
        # One 60 s delay, capped to 2 s in the window, must not make
        # the detector blind: 3 s of silence is still suspicious.
        self.assertTrue(capped.check("r", last + 3000.0).suspect)

    def test_duplicate_heartbeat_ignored(self):
        detector = enabled_detector()
        feed(detector, intervals=[1000.0] * 15)
        self.assertFalse(detector.record_heartbeat("r", 15_000.0))
        self.assertEqual(detector.counters["duplicate_ignored"], 1)

    def test_window_is_bounded(self):
        detector = enabled_detector(max_samples=20, min_samples=10)
        last = feed(detector, intervals=[1000.0] * 100)
        self.assertEqual(detector.check("r", last).samples, 20)


class ValidationTest(unittest.TestCase):
    def test_invalid_config_refused(self):
        for kwargs in (
            {"legacy_timeout_ms": 0.0},
            {"phi_threshold": -1.0},
            {"min_samples": 1},
            {"max_samples": 5, "min_samples": 10},
            {"acceptable_pause_ms": -1.0},
            {"max_replicas": 0},
        ):
            with self.assertRaises(ValueError):
                enabled_detector(**kwargs)

    def test_invalid_inputs_and_clock_regression_refused(self):
        detector = enabled_detector()
        feed(detector, intervals=[1000.0] * 15)
        with self.assertRaises(ValueError):
            detector.record_heartbeat("", 20_000.0)
        with self.assertRaises(ValueError):
            detector.record_heartbeat("r", float("nan"))
        with self.assertRaises(ValueError):
            detector.record_heartbeat("r", 14_000.0)
        with self.assertRaises(ValueError):
            detector.check("r", 14_000.0)


class PairedModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_paired_model()

    def test_regular_dead_detected_faster_than_legacy(self):
        r = self.results["regular_dead"]
        self.assertLess(r["phi"]["detection_ms"],
                        r["legacy"]["detection_ms"])
        self.assertEqual(r["phi"]["detected_trials"], 40)

    def test_jittery_alive_fewer_false_suspects(self):
        r = self.results["jittery_alive"]
        self.assertLess(r["phi"]["suspect_fraction"],
                        r["legacy"]["suspect_fraction"])
        self.assertLessEqual(r["phi"]["episodes"], r["legacy"]["episodes"])

    def test_honest_negatives(self):
        # Jittery death: phi waits longer than the fixed timeout.
        r = self.results["jittery_dead"]
        self.assertGreater(r["phi"]["detection_ms"],
                           r["legacy"]["detection_ms"])
        # Batched/delayed heartbeats are learned as normal: no false
        # suspicion while alive, but detection is far slower.
        b = self.results["batched_dead"]
        self.assertEqual(b["phi"]["suspect_fraction"], 0.0)
        self.assertGreater(b["phi"]["detection_ms"],
                           3 * b["legacy"]["detection_ms"])
        # Pauses: phi does not eliminate false suspicion.
        p = self.results["pause_alive"]
        self.assertGreater(p["phi"]["suspect_fraction"], 0.0)
        self.assertGreater(self.results["pause_dead"]["phi"]
                           ["detection_ms"],
                           self.results["pause_dead"]["legacy"]
                           ["detection_ms"])

    def test_deterministic(self):
        again = run_paired_model(trials=5)
        repeat = run_paired_model(trials=5)
        self.assertEqual(again, repeat)


if __name__ == "__main__":
    unittest.main()
