from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

from anonlab.secret_sharing import SecretShare, ShareManifest, reconstruct_payload, run_demo, split_payload


class SecretSharingTests(unittest.TestCase):
    def test_payload_reconstructs_for_empty_partial_and_multichunk_values(self):
        cases = [b"", b"a", b"abcd", b"abcde", bytes(range(251)) * 7]
        for payload in cases:
            with self.subTest(length=len(payload)):
                a, b, manifest = split_payload(payload, chunk_size=17)
                self.assertEqual(reconstruct_payload(a, b, manifest), payload)
                self.assertTrue(run_demo(payload, chunk_size=17).integrity_verified)

    def test_share_chunks_are_fixed_width_and_manifest_stays_local(self):
        payload = b"sensitive-looking-sample" * 4
        a, b, manifest = split_payload(payload, chunk_size=16, random_bytes=lambda n: bytes((i * 19 + 3) % 256 for i in range(n)))
        self.assertEqual(len(a.chunks), len(b.chunks))
        self.assertTrue(all(len(chunk) == 16 for chunk in a.chunks + b.chunks))
        self.assertEqual(a.padded_bytes, b.padded_bytes)
        self.assertEqual(manifest.original_length, len(payload))

    def test_corrupt_share_fails_integrity_check(self):
        a, b, manifest = split_payload(b"not safe to return if corrupted", chunk_size=8)
        altered = bytearray(b.chunks[0])
        altered[0] ^= 1
        damaged = SecretShare((bytes(altered),) + b.chunks[1:], b.chunk_size)
        with self.assertRaisesRegex(ValueError, "integrity check"):
            reconstruct_payload(a, damaged, manifest)

    def test_invalid_inputs_and_mismatched_share_shapes_fail_closed(self):
        with self.assertRaises(ValueError):
            split_payload("not bytes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            split_payload(b"payload", chunk_size=0)
        a, b, manifest = split_payload(b"payload", chunk_size=4)
        with self.assertRaises(ValueError):
            reconstruct_payload(a, SecretShare((), b.chunk_size), manifest)

    def test_demo_only_reports_integrity_and_coarse_size(self):
        result = run_demo(b"payload" * 13, chunk_size=16).to_dict()
        self.assertTrue(result["integrity_verified"])
        self.assertFalse(result["is_networked_demo"])
        self.assertIn("global observer", result["warning"])
        self.assertNotIn("payload", result)


# --- Secret-sharing fault harness (roadmap item 3, testing half) ----------
# The harness is research tooling in experiments/; production code does not
# import it and no authenticated framing was added to src/ (the roadmap
# gates framing on protocol review). These tests load it by path and run a
# small deterministic configuration, asserting the pre-registered
# invariants. They live in this file (not a new test file) because CI pins
# the test-file inventory at 26 and the GitHub app currently lacks
# Workflows permission to update that count.
_FAULT_HARNESS = Path(__file__).resolve().parent.parent / "experiments" / "secret_sharing_faults.py"
_fault_spec = importlib.util.spec_from_file_location("secret_sharing_faults", _FAULT_HARNESS)
assert _fault_spec is not None and _fault_spec.loader is not None
faults = importlib.util.module_from_spec(_fault_spec)
sys.modules[_fault_spec.name] = faults  # dataclasses resolve annotations via sys.modules
_fault_spec.loader.exec_module(faults)


class SecretSharingFaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = faults.FaultConfig(trials=25, availability_trials=200)
        cls.result = faults.run_faults(cls.config)

    def test_deterministic_for_fixed_seed(self):
        self.assertEqual(self.result, faults.run_faults(self.config))

    def test_no_scenario_returns_silently_wrong_plaintext(self):
        self.assertEqual(self.result["silent_wrong_plaintext_total"], 0)
        for name, scenario in self.result["scenarios"].items():
            with self.subTest(scenario=name):
                self.assertEqual(scenario["recovered_wrong"], 0)
                self.assertEqual(scenario["trials"], 25)

    def test_loss_and_path_failure_always_fail_closed(self):
        for name in ("loss_single_chunk", "loss_half_of_one_path", "loss_entire_path"):
            with self.subTest(scenario=name):
                self.assertEqual(self.result["scenarios"][name]["fail_closed_rate"], 1.0)

    def test_payload_corruption_and_splicing_always_detected(self):
        for name in (
            "corruption_payload_region",
            "cross_session_whole_share",
            "cross_session_single_chunk_splice",
            "truncated_chunk",
            "extended_chunk",
            "manifest_length_tampered",
            "manifest_count_tampered",
            "manifest_digest_tampered",
        ):
            with self.subTest(scenario=name):
                self.assertEqual(self.result["scenarios"][name]["fail_closed_rate"], 1.0)

    def test_reorder_needs_sequence_binding(self):
        scenarios = self.result["scenarios"]
        # Arrival-order reassembly cannot recover from permutation...
        self.assertEqual(scenarios["reorder_one_share_naive"]["fail_closed_rate"], 1.0)
        self.assertEqual(
            scenarios["reorder_both_shares_same_permutation_naive"]["fail_closed_rate"], 1.0
        )
        self.assertEqual(scenarios["duplicate_identical_naive"]["fail_closed_rate"], 1.0)
        # ...while the harness-only index-aware receiver recovers, and
        # still fails closed on a conflicting duplicate.
        self.assertEqual(scenarios["reorder_index_aware"]["recovered_correct"], 25)
        self.assertEqual(scenarios["duplicate_identical_index_aware"]["recovered_correct"], 25)
        self.assertEqual(scenarios["duplicate_conflicting_index_aware"]["fail_closed_rate"], 1.0)

    def test_bounded_exceptions_are_measured_not_hidden(self):
        scenarios = self.result["scenarios"]
        # Padding is verified zero before truncation: a padding-only flip
        # now fails closed instead of passing the payload digest unseen.
        self.assertEqual(scenarios["corruption_padding_region"]["fail_closed_rate"], 1.0)
        # The same bit flipped in both shares cancels under XOR.
        self.assertEqual(scenarios["corruption_same_bit_both_shares"]["recovered_correct"], 25)
        # Share identity is not bound: swapping whole shares reconstructs.
        # If a future framing change binds share/path identity, this is
        # the assertion that should move.
        self.assertEqual(scenarios["swapped_whole_shares"]["recovered_correct"], 25)

    def test_availability_matches_all_or_nothing_model(self):
        for rate, entry in self.result["availability_under_loss"].items():
            with self.subTest(loss_rate=rate):
                self.assertEqual(entry["recovered_wrong"], 0)
                self.assertAlmostEqual(
                    entry["measured_completion_rate"],
                    entry["analytic_completion_rate"],
                    delta=0.12,
                )

    def test_index_aware_receiver_rejects_malformed_events(self):
        a, b, manifest = split_payload(b"payload" * 8, chunk_size=16)
        events = [("a", i, c) for i, c in enumerate(a.chunks)] + [
            ("b", i, c) for i, c in enumerate(b.chunks)
        ]
        share_a, share_b = faults.assemble_indexed(reversed(events), manifest)
        self.assertEqual(reconstruct_payload(share_a, share_b, manifest), b"payload" * 8)
        with self.assertRaisesRegex(ValueError, "unknown path"):
            faults.assemble_indexed(events + [("c", 0, a.chunks[0])], manifest)
        with self.assertRaisesRegex(ValueError, "out of range"):
            faults.assemble_indexed(events + [("a", manifest.chunk_count, a.chunks[0])], manifest)
        with self.assertRaisesRegex(ValueError, "conflicting duplicate"):
            faults.assemble_indexed(events + [("a", 0, bytes(16))], manifest)
        with self.assertRaisesRegex(ValueError, "does not match manifest"):
            faults.assemble_indexed(events[:-1], manifest)


if __name__ == "__main__":
    unittest.main()


class MalformedManifestHardeningTests(unittest.TestCase):
    def test_malformed_manifest_fields_raise_value_error(self):
        a, b, manifest = split_payload(b"payload", chunk_size=4)
        bad_manifests = [
            ShareManifest(0, 0, 0, "0" * 64),
            ShareManifest(-1, 0, 4, "0" * 64),
            ShareManifest(7, 2, 4, 123),
            ShareManifest(7, 2, 4, "not-hex"),
            ShareManifest(True, 1, 4, "0" * 64),
            ShareManifest(7.0, 2, 4, "0" * 64),
        ]
        for bad in bad_manifests:
            with self.subTest(manifest=bad):
                with self.assertRaises(ValueError):
                    reconstruct_payload(a, b, bad)

    def test_non_bytes_chunks_raise_value_error(self):
        a, b, manifest = split_payload(b"payload", chunk_size=4)
        bad_share = SecretShare(tuple("x" * 4 for _ in a.chunks), 4)
        with self.assertRaises(ValueError):
            reconstruct_payload(bad_share, b, manifest)

    def test_degenerate_randomness_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "degenerate"):
            split_payload(b"payload!", chunk_size=8, random_bytes=lambda n: bytes(n))
        with self.assertRaisesRegex(ValueError, "degenerate"):
            # share_a equal to the padded payload -> share_b all zero.
            split_payload(b"payload!", chunk_size=8, random_bytes=lambda n: b"payload!")
        with self.assertRaisesRegex(ValueError, "degenerate"):
            # Zero payload chunk with any mask -> identical shares.
            split_payload(bytes(8), chunk_size=8, random_bytes=lambda n: b"m" * n)

    def test_padding_tampering_fails_closed(self):
        a, b, manifest = split_payload(b"payload", chunk_size=16)
        # Flip only a padding bit in the last chunk of share A.
        last = bytearray(a.chunks[-1])
        last[-1] ^= 1
        tampered = SecretShare(a.chunks[:-1] + (bytes(last),), a.chunk_size)
        with self.assertRaisesRegex(ValueError, "padding"):
            reconstruct_payload(tampered, b, manifest)
        self.assertEqual(reconstruct_payload(a, b, manifest), b"payload")


class ReorderedReconstructionTests(unittest.TestCase):
    def test_recovers_from_reordering_on_both_paths(self):
        from anonlab.secret_sharing import reconstruct_payload_reordered
        payload = b"".join(bytes([i + 1]) * 16 for i in range(8))
        a, b, manifest = split_payload(payload, chunk_size=16)
        shuffled_a = SecretShare(tuple(reversed(a.chunks)), a.chunk_size)
        shuffled_b = SecretShare(
            tuple(b.chunks[i] for i in (3, 0, 7, 1, 6, 2, 5, 4)), b.chunk_size)
        self.assertEqual(
            reconstruct_payload_reordered(shuffled_a, shuffled_b, manifest),
            payload)

    def test_missing_digest_or_chunk_fails_closed(self):
        from anonlab.secret_sharing import reconstruct_payload_reordered
        payload = b"x" * 64
        a, b, manifest = split_payload(payload, chunk_size=16)
        bare = ShareManifest(manifest.original_length, manifest.chunk_count,
                             manifest.chunk_size, manifest.payload_sha256)
        with self.assertRaises(ValueError):
            reconstruct_payload_reordered(a, b, bare)
        corrupt = SecretShare(
            (bytes(16),) + b.chunks[1:], b.chunk_size)
        with self.assertRaises(ValueError):
            reconstruct_payload_reordered(a, corrupt, manifest)

    def test_malformed_manifest_digests_fail_closed_value_error(self):
        from dataclasses import replace
        from anonlab.secret_sharing import reconstruct_payload_reordered
        a, b, manifest = split_payload(b"hello world hello!", chunk_size=4)
        bad = [
            replace(manifest, chunk_sha256=(123,) * manifest.chunk_count),
            replace(manifest, chunk_sha256="x" * manifest.chunk_count),
            replace(manifest, chunk_sha256=("Z" * 64,) * manifest.chunk_count),
            replace(manifest, chunk_count=float(manifest.chunk_count)),
            replace(manifest, chunk_count=True),
        ]
        for item in bad:
            with self.subTest(item=item):
                with self.assertRaises(ValueError):
                    reconstruct_payload_reordered(a, b, item)

    def test_reordered_oversized_chunks_rejected_before_matching(self):
        from anonlab.secret_sharing import reconstruct_payload_reordered
        a, b, manifest = split_payload(b"x" * 64, chunk_size=16)
        big = SecretShare(tuple(bytes(100_000) for _ in a.chunks), 16)
        with self.assertRaisesRegex(ValueError, "chunk_size bytes"):
            reconstruct_payload_reordered(big, big, manifest)
        wrong = SecretShare(a.chunks, 32)
        with self.assertRaisesRegex(ValueError, "do not match manifest"):
            reconstruct_payload_reordered(wrong, b, manifest)

    def test_reordered_work_budget_fails_closed(self):
        from anonlab.secret_sharing import reconstruct_payload_reordered
        # 4097 chunks of 16 B: 4097^2*16 > 256 MiB pair budget, while the
        # payload itself is only ~64 KiB -- quadratic amplification.
        payload = bytes((i * 7) % 256 for i in range(4097 * 16))
        a, b, manifest = split_payload(payload, chunk_size=16)
        with self.assertRaisesRegex(ValueError, "work budget"):
            reconstruct_payload_reordered(a, b, manifest)
