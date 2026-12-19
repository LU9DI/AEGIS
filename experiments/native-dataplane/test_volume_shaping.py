"""Tests for volume_shaping (round-36 preregistered thresholds)."""

import unittest

from volume_shaping import (
    KIND_COVER,
    KIND_REAL,
    Receiver,
    Shaper,
    ShapingError,
    ShapingPolicy,
    encode_cell,
    evaluate,
)

KEY = b"k" * 32
CTX = b"session-1/epoch-7"
POLICY = ShapingPolicy(enabled=True)
PAD = lambda n: b"\x00" * n  # noqa: E731 - deterministic test pad


def run_session(real_cells, policy=POLICY):
    shaper = Shaper(policy, key=KEY, context=CTX, pad_source=PAD)
    data = b"x" * (real_cells * policy.capacity)
    assert shaper.enqueue(data) == real_cells
    target = shaper.finish()
    cells = shaper.run_to_completion()
    return shaper, target, cells


class TestPreregArms(unittest.TestCase):
    def test_thresholds(self):
        result = evaluate()
        arms = result["arms"]
        # Positive control: detector must perfectly identify unshaped.
        self.assertEqual(arms["A_unshaped"]["identification_accuracy"], 1.0)
        # Fixed-size padding alone still leaks volume via count.
        self.assertEqual(
            arms["B_fixed_size_only"]["identification_accuracy"], 1.0)
        c = arms["C_constant_rate_quantized"]
        self.assertEqual(c["observed_totals_cells"], [128, 128, 128, 256])
        self.assertLessEqual(c["identification_accuracy"], 0.500)
        self.assertLessEqual(c["aggregate_wire_over_real"], 1.50)
        self.assertTrue(result["prereg_thresholds"]["pass"])

    def test_negative_control_same_class_identical_features(self):
        features = []
        for _ in range(3):
            shaper, target, cells = run_session(64)
            features.append((target, tuple(shaper.ticks),
                             tuple(len(c) for c in cells)))
        self.assertEqual(len(set(features)), 1)

    def test_quantized_totals_and_constant_rate_all_classes(self):
        for real, expected in [(16, 128), (64, 128), (128, 128), (256, 256)]:
            shaper, target, cells = run_session(real)
            self.assertEqual(target, expected)
            self.assertEqual(len(cells), expected)
            self.assertTrue(all(len(c) == POLICY.cell_wire for c in cells))
            self.assertTrue(all(t == POLICY.cells_per_tick
                                for t in shaper.ticks))
            receiver = Receiver(POLICY, key=KEY, context=CTX)
            for cell in cells:
                receiver.feed(cell)
            self.assertTrue(receiver.closed)
            self.assertEqual(bytes(receiver.payload),
                             b"x" * (real * POLICY.capacity))

    def test_idle_gaps_still_constant_rate(self):
        shaper = Shaper(POLICY, key=KEY, context=CTX, pad_source=PAD)
        shaper.enqueue(b"a" * POLICY.capacity)
        first = shaper.tick()          # 1 real + 63 cover
        idle = shaper.tick()           # all cover, rate does not drop
        shaper.enqueue(b"b" * POLICY.capacity)
        target = shaper.finish()
        rest = shaper.run_to_completion()
        self.assertEqual(len(first), POLICY.cells_per_tick)
        self.assertEqual(len(idle), POLICY.cells_per_tick)
        self.assertEqual(target % POLICY.quantum_cells, 0)
        self.assertTrue(all(t == POLICY.cells_per_tick
                            for t in shaper.ticks))
        receiver = Receiver(POLICY, key=KEY, context=CTX)
        for cell in first + idle + rest:
            receiver.feed(cell)
        self.assertTrue(receiver.closed)
        self.assertEqual(bytes(receiver.payload),
                         b"a" * POLICY.capacity + b"b" * POLICY.capacity)


class TestAdversarial(unittest.TestCase):
    def test_default_disabled(self):
        with self.assertRaises(ShapingError):
            Shaper(ShapingPolicy(), key=KEY, context=CTX)
        with self.assertRaises(ShapingError):
            ShapingPolicy().session_total(16)

    def test_tamper_and_kind_flip_rejected(self):
        _, _, cells = run_session(16)
        for idx in (0, 20):  # real cell and cover cell
            bad = bytearray(cells[idx])
            bad[6] ^= 1  # kind byte region / header
            receiver = Receiver(POLICY, key=KEY, context=CTX)
            for cell in cells[:idx]:
                receiver.feed(cell)
            with self.assertRaises(ShapingError):
                receiver.feed(bytes(bad))

    def test_replay_and_gap_rejected(self):
        _, _, cells = run_session(16)
        receiver = Receiver(POLICY, key=KEY, context=CTX)
        receiver.feed(cells[0])
        with self.assertRaises(ShapingError):
            receiver.feed(cells[0])  # replay
        receiver2 = Receiver(POLICY, key=KEY, context=CTX)
        with self.assertRaises(ShapingError):
            receiver2.feed(cells[1])  # gap

    def test_premature_final_and_off_quantum_close_rejected(self):
        # Authenticated but non-canonical: final at cell 64 (< floor 128).
        cells = [encode_cell(POLICY, key=KEY, context=CTX, kind=KIND_COVER,
                             seq=i, final=(i == 63), pad_source=PAD)
                 for i in range(64)]
        receiver = Receiver(POLICY, key=KEY, context=CTX)
        with self.assertRaises(ShapingError):
            for cell in cells:
                receiver.feed(cell)

    def test_cover_with_payload_and_wrong_context_rejected(self):
        with self.assertRaises(ShapingError):
            encode_cell(POLICY, key=KEY, context=CTX, kind=KIND_COVER,
                        seq=0, final=False, payload=b"x", pad_source=PAD)
        cell = encode_cell(POLICY, key=KEY, context=CTX, kind=KIND_REAL,
                           seq=0, final=False, payload=b"x", pad_source=PAD)
        receiver = Receiver(POLICY, key=KEY, context=b"other-session")
        with self.assertRaises(ShapingError):
            receiver.feed(cell)

    def test_queue_cap_fail_closed_no_burst(self):
        small = ShapingPolicy(enabled=True, max_queue_cells=4)
        shaper = Shaper(small, key=KEY, context=CTX, pad_source=PAD)
        with self.assertRaises(ShapingError):
            shaper.enqueue(b"x" * (5 * small.capacity))

    def test_enqueue_after_finish_rejected(self):
        shaper = Shaper(POLICY, key=KEY, context=CTX, pad_source=PAD)
        shaper.finish()
        with self.assertRaises(ShapingError):
            shaper.enqueue(b"x")


if __name__ == "__main__":
    unittest.main()
