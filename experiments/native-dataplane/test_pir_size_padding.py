"""Tests for pir_size_padding (opt-in PIR size-bucket framing)."""

import unittest

from pir_size_padding import (
    DIRECTION_QUERY,
    DIRECTION_RESPONSE,
    OVERHEAD,
    PaddingError,
    PaddingPolicy,
    decode,
    encode,
    paired_model,
)

KEY = b"k" * 32
CTX = b"replica-1/epoch-7"
POLICY = PaddingPolicy(buckets=(512, 1024, 4096, 32768), enabled=True)


def enc(payload, **kw):
    kw.setdefault("key", KEY)
    kw.setdefault("context", CTX)
    kw.setdefault("direction", DIRECTION_QUERY)
    return encode(POLICY, payload, **kw)


def dec(frame, **kw):
    kw.setdefault("key", KEY)
    kw.setdefault("context", CTX)
    kw.setdefault("direction", DIRECTION_QUERY)
    return decode(POLICY, frame, **kw)


class RoundTripTests(unittest.TestCase):
    def test_round_trip_sizes_and_canonical_buckets(self):
        for size, bucket in [(0, 512), (256, 512), (466, 512), (467, 1024),
                             (1024, 4096), (16384, 32768)]:
            frame = enc(b"x" * size)
            self.assertEqual(len(frame), bucket)
            self.assertEqual(dec(frame), b"x" * size)

    def test_max_payload_exact_fit(self):
        payload = b"y" * (32768 - OVERHEAD)
        self.assertEqual(dec(enc(payload)), payload)

    def test_pad_is_random_by_default(self):
        self.assertNotEqual(enc(b"same"), enc(b"same"))


class FailClosedTests(unittest.TestCase):
    def test_disabled_by_default(self):
        with self.assertRaises(PaddingError):
            encode(PaddingPolicy(), b"x", key=KEY, context=CTX,
                   direction=DIRECTION_QUERY)
        with self.assertRaises(PaddingError):
            decode(PaddingPolicy(), b"x" * 512, key=KEY, context=CTX,
                   direction=DIRECTION_QUERY)

    def test_oversize_rejected_no_fragmentation(self):
        with self.assertRaises(PaddingError):
            enc(b"x" * (32768 - OVERHEAD + 1))

    def test_short_key_and_empty_context_rejected(self):
        with self.assertRaises(PaddingError):
            enc(b"x", key=b"short")
        with self.assertRaises(PaddingError):
            enc(b"x", context=b"")

    def test_bad_policy_rejected(self):
        for buckets in [(), (1024, 512), (512, 512), (OVERHEAD,), (10,)]:
            with self.assertRaises(PaddingError):
                PaddingPolicy(buckets=buckets, enabled=True)

    def test_tamper_anywhere_rejected(self):
        frame = bytearray(enc(b"payload"))
        for pos in (0, 5, 10, 20, len(frame) - 40, len(frame) - 1):
            bad = bytearray(frame)
            bad[pos] ^= 1
            with self.assertRaises(PaddingError, msg=f"pos {pos}"):
                dec(bytes(bad))

    def test_truncated_and_extended_rejected(self):
        frame = enc(b"payload")
        with self.assertRaises(PaddingError):
            dec(frame[:-1])
        with self.assertRaises(PaddingError):
            dec(frame + b"\x00")

    def test_reflection_and_cross_context_rejected(self):
        frame = enc(b"payload")
        with self.assertRaises(PaddingError):
            dec(frame, direction=DIRECTION_RESPONSE)
        with self.assertRaises(PaddingError):
            dec(frame, context=b"replica-2/epoch-7")
        with self.assertRaises(PaddingError):
            dec(frame, key=b"z" * 32)

    def test_non_canonical_bucket_rejected_even_with_valid_tag(self):
        # Sender with the key frames a small payload in a big bucket to
        # signal its class: build it by hand via a single-bucket policy.
        big_only = PaddingPolicy(buckets=(4096,), enabled=True)
        frame = encode(big_only, b"small", key=KEY, context=CTX,
                       direction=DIRECTION_QUERY)
        self.assertEqual(len(frame), 4096)
        with self.assertRaises(PaddingError):
            dec(frame)  # canonical bucket for 5 bytes is 512, not 4096

    def test_unknown_direction_rejected(self):
        with self.assertRaises(PaddingError):
            enc(b"x", direction=3)


class PairedModelTests(unittest.TestCase):
    def test_exact_enumeration(self):
        classes = [256, 1024, 4096, 16384]
        pow2 = PaddingPolicy(
            buckets=(512, 1024, 2048, 4096, 8192, 16384, 32768), enabled=True)
        fixed = PaddingPolicy(buckets=(32768,), enabled=True)
        arms = paired_model(classes, {"unpadded": None, "pow2": pow2,
                                      "fixed": fixed})
        # Unpadded: exact length identifies the class every time.
        self.assertEqual(arms["unpadded"]["identification_accuracy"], 1.0)
        self.assertEqual(arms["unpadded"]["distinct_wire_lengths"], 4)
        # Pow2 buckets: 256->512, 1024->2048? (1024+46>1024) ->2048,
        # 4096->8192, 16384->32768: still all distinct here.
        self.assertEqual(arms["pow2"]["distinct_wire_lengths"], 4)
        self.assertEqual(arms["pow2"]["identification_accuracy"], 1.0)
        # Fixed bucket: one wire length, guess = uniform prior 1/4.
        self.assertEqual(arms["fixed"]["distinct_wire_lengths"], 1)
        self.assertEqual(arms["fixed"]["identification_accuracy"], 0.25)
        self.assertGreater(arms["fixed"]["mean_wire_over_payload"],
                           arms["pow2"]["mean_wire_over_payload"])

    def test_neighbouring_classes_merge_under_coarse_buckets(self):
        classes = [300, 400, 5000, 6000]
        coarse = PaddingPolicy(buckets=(1024, 8192), enabled=True)
        arms = paired_model(classes, {"unpadded": None, "coarse": coarse})
        self.assertEqual(arms["coarse"]["distinct_wire_lengths"], 2)
        self.assertEqual(arms["coarse"]["identification_accuracy"], 0.5)

    def test_duplicate_classes_rejected(self):
        with self.assertRaises(PaddingError):
            paired_model([256, 256], {"unpadded": None})


if __name__ == "__main__":
    unittest.main()
