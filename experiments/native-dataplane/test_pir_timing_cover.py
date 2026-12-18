#!/usr/bin/env python3
"""Tests for pir_timing_cover (opt-in, default off, model only)."""
import unittest

from pir_timing_cover import (CoverError, CoverPolicy, Mode,
                              TimingCoverScheduler, paired_model)

KEY = b"k" * 32
RNG = lambda n: b"\x00" * n  # noqa: E731 - deterministic test rng


def sched(mode, **kw):
    return TimingCoverScheduler(CoverPolicy(mode=mode, **kw), KEY, rng=RNG)


class TestPolicy(unittest.TestCase):
    def test_default_is_off(self):
        self.assertIs(CoverPolicy().mode, Mode.OFF)

    def test_invalid_policy_refused(self):
        for kw in ({"slot_seconds": 0}, {"slot_seconds": float("inf")},
                   {"batch": 0}, {"frame_len": 10},
                   {"batch": 4, "max_queue": 2}):
            with self.assertRaises(CoverError):
                CoverPolicy(**kw)

    def test_short_key_refused(self):
        with self.assertRaises(CoverError):
            TimingCoverScheduler(CoverPolicy(), b"short", rng=RNG)


class TestOffMode(unittest.TestCase):
    def test_immediate_emission_unchanged(self):
        s = sched(Mode.OFF)
        out = s.submit(b"q" * 32, 3.2)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].emit_at, 3.2)
        self.assertFalse(out[0].is_dummy)
        self.assertEqual(s.advance(10.0), [])


class TestActiveMode(unittest.TestCase):
    def test_quantized_to_slot_boundary_with_dummy_fill(self):
        s = sched(Mode.ACTIVE)
        self.assertEqual(s.submit(b"q" * 32, 3.2), [])
        self.assertEqual(s.advance(3.9), [])
        out = s.advance(4.0)
        self.assertEqual([e.emit_at for e in out], [4.0, 4.0])
        self.assertEqual([e.is_dummy for e in out], [False, True])
        self.assertAlmostEqual(out[0].real_latency, 0.8)

    def test_no_dummy_only_slots_when_idle(self):
        s = sched(Mode.ACTIVE)
        s.submit(b"q" * 32, 3.2)
        out = s.advance(60.0)
        self.assertEqual(len(out), 2)  # cover stops; leak is modelled

    def test_burst_drains_at_batch_rate_never_bursts(self):
        s = sched(Mode.ACTIVE)
        for i in range(12):
            s.submit(b"q" * 32, 10.1 + 0.01 * i)
        out = s.advance(60.0)
        per_slot = {}
        for e in out:
            per_slot[e.emit_at] = per_slot.get(e.emit_at, 0) + 1
        self.assertTrue(all(v == 2 for v in per_slot.values()))
        self.assertAlmostEqual(max(e.real_latency for e in out), 5.8)

    def test_queue_full_fail_closed(self):
        s = sched(Mode.ACTIVE, batch=1, max_queue=2)
        s.submit(b"q", 0.1)
        s.submit(b"q", 0.2)
        with self.assertRaises(CoverError):
            s.submit(b"q", 0.3)


class TestAlwaysMode(unittest.TestCase):
    def test_cover_from_slot_zero_before_first_query(self):
        s = sched(Mode.ALWAYS)
        s.submit(b"q" * 32, 58.8)
        out = s.advance(60.0, window_end=60.0)
        self.assertEqual(len(out), 120)
        self.assertEqual(out[0].emit_at, 1.0)
        real = [e for e in out if not e.is_dummy]
        self.assertEqual(len(real), 1)
        self.assertEqual(real[0].emit_at, 59.0)  # not back-dated

    def test_idle_still_covers(self):
        s = sched(Mode.ALWAYS)
        out = s.advance(60.0, window_end=60.0)
        self.assertEqual(len(out), 120)
        self.assertTrue(all(e.is_dummy for e in out))


class TestWireForm(unittest.TestCase):
    def test_real_and_dummy_same_length_and_header(self):
        s = sched(Mode.ACTIVE)
        s.submit(b"q" * 32, 3.2)
        real, dummy = s.advance(4.0)
        self.assertEqual(len(real.frame), len(dummy.frame))
        self.assertEqual(real.frame[:13], dummy.frame[:13])
        self.assertEqual(s.verify_frame(real.frame), 3)
        self.assertEqual(s.verify_frame(dummy.frame), 3)

    def test_tamper_and_truncation_refused(self):
        s = sched(Mode.OFF)
        frame = bytearray(s.submit(b"q" * 32, 1.0)[0].frame)
        frame[20] ^= 1
        with self.assertRaises(CoverError):
            s.verify_frame(bytes(frame))
        with self.assertRaises(CoverError):
            s.verify_frame(bytes(frame[:-1]))

    def test_oversize_payload_refused(self):
        s = sched(Mode.ACTIVE)
        with self.assertRaises(CoverError):
            s.submit(b"x" * 2000, 1.0)


class TestClock(unittest.TestCase):
    def test_regression_refused(self):
        s = sched(Mode.ACTIVE)
        s.submit(b"q", 5.0)
        with self.assertRaises(CoverError):
            s.advance(4.0)
        with self.assertRaises(CoverError):
            s.submit(b"q", float("nan"))


class TestPairedModel(unittest.TestCase):
    def test_exact_accuracies_and_costs(self):
        m = paired_model()["modes"]
        self.assertEqual(m["off"]["identification_accuracy"], 1.0)
        # Honest negative: active-only quantization does NOT hide class.
        self.assertEqual(m["active"]["identification_accuracy"], 1.0)
        self.assertEqual(m["always"]["identification_accuracy"], 0.25)
        for stats in m["always"]["per_class"].values():
            self.assertEqual(stats["emitted"], 120)
        self.assertEqual(m["active"]["per_class"]["sparse"]["emitted"], 12)
        self.assertAlmostEqual(
            m["always"]["per_class"]["bursty"]["max_added_latency_s"], 5.8)


if __name__ == "__main__":
    unittest.main()
