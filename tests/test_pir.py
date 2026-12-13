from __future__ import annotations

import unittest
from pathlib import Path

from anonlab.pir import (
    MAX_DATABASE_BYTES,
    MAX_RECORDS,
    MAX_RECORD_BYTES,
    _pack_queries_from_mask,
    answer_query,
    create_queries,
    recover_record,
    retrieve_for_demo,
)


class TwoServerPIRTests(unittest.TestCase):
    def setUp(self):
        self.records = [bytes([i, i ^ 0xA5, (i * 7) & 255, 0xCC]) for i in range(16)]

    def test_end_to_end_recovers_requested_fixed_width_record(self):
        for index, record in enumerate(self.records):
            with self.subTest(index=index):
                result = retrieve_for_demo(self.records, index)
                self.assertEqual(result.record, record)
                self.assertEqual(result.query_bytes_per_server, 2)
                self.assertEqual(result.response_bytes_per_server, len(record))

    def test_each_single_server_query_distribution_is_index_independent(self):
        # Exhaustive proof for a tiny toy DB: flipping the requested bit is a
        # permutation over all masks, so either server's query is uniform.
        n = 4
        universe = 1 << n
        for index in range(n):
            server_a = []
            server_b = []
            for mask in range(universe):
                a, b = _pack_queries_from_mask(n, index, mask)
                server_a.append(a)
                server_b.append(b)
            self.assertEqual(set(server_a), {x.to_bytes(1, "little") for x in range(universe)})
            self.assertEqual(set(server_b), {x.to_bytes(1, "little") for x in range(universe)})
            self.assertEqual(len(set(server_a)), universe)
            self.assertEqual(len(set(server_b)), universe)

    def test_real_query_pair_has_same_length_and_no_index_field(self):
        query = create_queries(19, 13)
        self.assertEqual(len(query.server_a), len(query.server_b))
        self.assertFalse(hasattr(query, "index"))
        self.assertEqual(query.record_count, 19)

    def test_reconstruction_and_query_canonicality_validation(self):
        self.assertEqual(recover_record(b"\x01\x02", b"\x03\x01"), b"\x02\x03")
        with self.assertRaises(ValueError):
            answer_query(b"\xff", self.records[:3])  # unused high bits set
        with self.assertRaises(ValueError):
            answer_query(b"", self.records)
        with self.assertRaises(ValueError):
            create_queries(3, 3)

    def test_database_rows_must_be_equal_width_nonempty_bytes(self):
        with self.assertRaises(ValueError):
            answer_query(b"\x00", [b"a", b"bb"])
        with self.assertRaises(ValueError):
            answer_query(b"\x00", [b"", b""])

    def test_resource_bounds_reject_oversized_inputs_before_allocation(self):
        # A huge record_count must be rejected by validation, not by trying
        # to allocate a mask/query of that size (1 << record_count).
        with self.assertRaises(ValueError):
            create_queries(MAX_RECORDS + 1, 0, _mask_value_for_testing=0)
        with self.assertRaises(ValueError):
            _pack_queries_from_mask(MAX_RECORDS + 1, 0, 0)
        # Boundary itself stays usable.
        query = create_queries(MAX_RECORDS, MAX_RECORDS - 1, _mask_value_for_testing=0)
        self.assertEqual(len(query.server_a), MAX_RECORDS // 8)
        # Oversized rows / answers are rejected like in pir_two_server.
        with self.assertRaises(ValueError):
            answer_query(b"\x01", [b"x" * (MAX_RECORD_BYTES + 1)])
        with self.assertRaises(ValueError):
            recover_record(b"x" * (MAX_RECORD_BYTES + 1), b"y" * (MAX_RECORD_BYTES + 1))
        # Database-wide cap: many individually-legal rows can still exceed it.
        row = b"x" * MAX_RECORD_BYTES
        rows = [row] * (MAX_DATABASE_BYTES // MAX_RECORD_BYTES + 1)
        with self.assertRaises(ValueError):
            answer_query(bytes((len(rows) + 7) // 8), rows)
        with self.assertRaises(ValueError):
            retrieve_for_demo(rows, 0)
        # Records must be a tuple/list of bytes, not e.g. a bytes/str blob.
        with self.assertRaises(ValueError):
            answer_query(b"\x01", b"abcd")
        with self.assertRaises(ValueError):
            retrieve_for_demo("abcd", 0)

    def test_command_demo_is_marked_local_and_non_fhe(self):
        result = retrieve_for_demo(self.records, 0).to_dict()
        self.assertFalse(result["uses_fhe"])
        self.assertFalse(result["is_networked_demo"])
        self.assertIn("colluding", result["warning"])

    def test_leakage_probe_preregistered_criterion(self):
        import importlib.util
        path = Path(__file__).resolve().parent.parent / "experiments" / "pir_leakage_probe.py"
        spec = importlib.util.spec_from_file_location("pir_leakage_probe", path)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        result = mod.probe(8)
        self.assertTrue(result["sizes_constant"])
        self.assertEqual(result["rows_scanned"], [8])
        self.assertLessEqual(result["best_guess_accuracy"], result["random_accuracy"] + 1e-9)
        self.assertFalse(result["privacy_claim"])
        self.assertLessEqual(result["server_b_best_guess_accuracy"], result["random_accuracy"] + 1e-9)
        # Popcounts alone do not identify index even colluding; full XOR does.
        self.assertLess(result["colluding_popcount_accuracy"], 1.0)
        # Repeated queries to server B: intersection observable must not
        # beat random index guessing nor link same-vs-different above 0.5.
        repeated = mod.repeated_query_probe(4)
        self.assertLessEqual(repeated["repeated_best_guess_accuracy"],
                             repeated["random_accuracy"] + 1e-9)
        self.assertLessEqual(repeated["same_vs_different_balanced_accuracy"], 0.5 + 1e-9)
        self.assertFalse(repeated["privacy_claim"])
        # Exact method must reproduce the brute-force n=4 result, then n=12.
        exact4 = mod.repeated_query_probe_exact(4)
        self.assertAlmostEqual(exact4["repeated_best_guess_accuracy"],
                               repeated["repeated_best_guess_accuracy"])
        self.assertAlmostEqual(exact4["same_vs_different_balanced_accuracy"],
                               repeated["same_vs_different_balanced_accuracy"])
        exact12 = mod.repeated_query_probe_exact(12)
        self.assertEqual(exact12["cases_per_index_pair"], 4096 ** 2)
        self.assertLessEqual(exact12["repeated_best_guess_accuracy"],
                             exact12["random_accuracy"] + 1e-12)
        self.assertLessEqual(exact12["same_vs_different_balanced_accuracy"], 0.5 + 1e-12)
        self.assertTrue(exact12["criterion_passed"])
        self.assertFalse(exact12["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.repeated_query_probe_exact(1)
        # Mask reuse (fresh-mask violation) must be detected as linkage:
        # same-vs-different separates perfectly, index guess stays random.
        reuse = mod.mask_reuse_probe(12)
        self.assertEqual(reuse["cases"], 144 * 4096)
        self.assertEqual(reuse["same_vs_different_balanced_accuracy"], 1.0)
        self.assertLessEqual(reuse["repeated_best_guess_accuracy"],
                             reuse["random_accuracy"] + 1e-12)
        self.assertTrue(reuse["reuse_linkage_detected"])
        self.assertTrue(reuse["fresh_mask_assumption_required"])
        self.assertFalse(reuse["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.mask_reuse_probe(True)
        # Fresh but fixed-weight mask: full-query observable must leak
        # (1/7 at n=12, w=6) while the uniform-mask control stays 1/12.
        fixed = mod.fixed_weight_mask_probe(12, 6)
        self.assertEqual(fixed["uniform_mask_cases"], 12 * 4096)
        self.assertAlmostEqual(fixed["uniform_mask_best_guess_accuracy"], 1 / 12)
        self.assertEqual(fixed["fixed_weight_cases"], 12 * 924)
        self.assertAlmostEqual(fixed["fixed_weight_best_guess_accuracy"], 1 / 7)
        self.assertTrue(fixed["fixed_weight_leakage_detected"])
        self.assertTrue(fixed["uniform_mask_assumption_required"])
        self.assertFalse(fixed["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.fixed_weight_mask_probe(12, 13)
        with self.assertRaises(ValueError):
            mod.fixed_weight_mask_probe(12, True)

        # Fresh independent but biased bits (p=1/4): every mask possible,
        # yet full-query guess must leak exactly 2038103/8388608 > 1/12,
        # while the p=1/2 control stays exactly 1/12.
        biased = mod.biased_bit_mask_probe(12, 1, 4)
        self.assertEqual(biased["cases"], 12 * 4096)
        self.assertAlmostEqual(biased["unbiased_mask_best_guess_accuracy"], 1 / 12)
        self.assertEqual(biased["biased_mask_best_guess_accuracy_exact"],
                         "2038103/8388608")
        self.assertGreater(biased["biased_mask_best_guess_accuracy"], 1 / 12)
        self.assertTrue(biased["biased_mask_leakage_detected"])
        self.assertTrue(biased["unbiased_mask_assumption_required"])
        self.assertFalse(biased["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.biased_bit_mask_probe(12, 1, 1)
        with self.assertRaises(ValueError):
            mod.biased_bit_mask_probe(12, True, 4)

        # Fresh, marginally unbiased, but pair-correlated bits: the unequal
        # pair identifies the index's pair, so best guess is exactly 1/2
        # vs 1/12 control -- unbiased marginals do not suffice.
        corr = mod.correlated_pair_mask_probe(12)
        self.assertEqual(corr["cases"], 12 * 64)
        self.assertAlmostEqual(corr["independent_mask_best_guess_accuracy"], 1 / 12)
        self.assertEqual(corr["correlated_pair_best_guess_accuracy_exact"], "1/2")
        self.assertTrue(corr["correlated_pair_leakage_detected"])
        self.assertTrue(corr["independent_mask_assumption_required"])
        self.assertFalse(corr["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.correlated_pair_mask_probe(11)
        with self.assertRaises(ValueError):
            mod.correlated_pair_mask_probe(True)

        # Even-parity mask: pairwise independent, support half the space,
        # yet full-query best guess stays exactly 1/12 -- joint uniformity
        # is not necessary for this single-query observable.
        parity = mod.even_parity_mask_probe(12)
        self.assertEqual(parity["cases"], 12 * 2048)
        self.assertEqual(parity["mask_support_size"], 2048)
        self.assertFalse(parity["mask_jointly_uniform"])
        self.assertAlmostEqual(parity["independent_mask_best_guess_accuracy"], 1 / 12)
        self.assertEqual(parity["even_parity_best_guess_accuracy_exact"], "1/12")
        self.assertFalse(parity["even_parity_leakage_detected"])
        self.assertFalse(parity["joint_uniformity_necessary_for_this_observable"])
        self.assertFalse(parity["privacy_claim"])
        with self.assertRaises(ValueError):
            mod.even_parity_mask_probe(2)
        with self.assertRaises(ValueError):
            mod.even_parity_mask_probe(True)
        odd = mod.odd_parity_mask_probe(12)
        self.assertEqual(odd["odd_parity_best_guess_accuracy_exact"], "1/12")
        self.assertFalse(odd["odd_parity_leakage_detected"])
        self.assertFalse(odd["privacy_claim"])
        with self.assertRaises(ValueError): mod.odd_parity_mask_probe(True)
        olink = mod.odd_parity_two_query_linkage_probe(8)
        self.assertEqual(olink["odd_parity_balanced_accuracy_exact"], "1/2")
        fb = mod.fixed_bit_mask_probe(12)
        self.assertTrue(fb["fixed_bit_leakage_detected"])
        self.assertNotEqual(fb["fixed_bit_best_guess_accuracy_exact"], "1/12")
        with self.assertRaises(ValueError): mod.fixed_bit_mask_probe(True)
        flink = mod.fixed_bit_two_query_linkage_probe(8)
        self.assertTrue(flink["linkage_leakage_detected"])
        self.assertNotEqual(flink["fixed_bit_balanced_accuracy_exact"], "1/2")
        self.assertFalse(olink["linkage_leakage_detected"])
        self.assertFalse(olink["privacy_claim"])
        link = mod.even_parity_two_query_linkage_probe(8)
        self.assertEqual(link["even_parity_balanced_accuracy_exact"], "1/2")
        self.assertFalse(link["linkage_leakage_detected"])
        self.assertFalse(link["privacy_claim"])
        nz = mod.nonzero_mask_probe(12)
        self.assertEqual(nz["nonzero_mask_best_guess_accuracy_exact"], "1024/12285")
        self.assertTrue(nz["nonzero_mask_leakage_detected"])
        self.assertFalse(nz["privacy_claim"])
        with self.assertRaises(ValueError): mod.nonzero_mask_probe(True)
        nlink = mod.nonzero_two_query_linkage_probe(8)
        self.assertEqual(nlink["nonzero_balanced_accuracy_exact"], "1/2")
        self.assertFalse(nlink["linkage_leakage_detected"])
        self.assertFalse(nlink["privacy_claim"])
        na = mod.not_all_ones_mask_probe(12)
        self.assertEqual(na["not_all_ones_mask_best_guess_accuracy_exact"], "1024/12285")
        self.assertTrue(na["not_all_ones_mask_leakage_detected"])
        self.assertFalse(na["privacy_claim"])
        with self.assertRaises(ValueError): mod.not_all_ones_mask_probe(True)
        nalink = mod.not_all_ones_two_query_linkage_probe(8)
        self.assertEqual(nalink["not_all_ones_balanced_accuracy_exact"], "1/2")
        self.assertFalse(nalink["linkage_leakage_detected"])
        self.assertFalse(nalink["privacy_claim"])

        iw = mod.interior_weight_mask_probe(12)
        self.assertEqual(iw["interior_weight_mask_best_guess_accuracy_exact"], "512/6141")
        self.assertTrue(iw["interior_weight_mask_leakage_detected"])
        self.assertFalse(iw["privacy_claim"])
        with self.assertRaises(ValueError): mod.interior_weight_mask_probe(True)

        iwlink = mod.interior_weight_two_query_linkage_probe(8)
        self.assertEqual(iwlink["interior_weight_balanced_accuracy_exact"], "1/2")
        self.assertFalse(iwlink["linkage_leakage_detected"])
        self.assertFalse(iwlink["privacy_claim"])

        ew = mod.extreme_weight_mask_probe(12)
        self.assertEqual(ew["extreme_weight_mask_best_guess_accuracy_exact"], "1")
        self.assertTrue(ew["extreme_weight_mask_leakage_detected"])
        self.assertFalse(ew["privacy_claim"])
        with self.assertRaises(ValueError): mod.extreme_weight_mask_probe(True)

        ewlink = mod.extreme_weight_two_query_linkage_probe(8)
        self.assertEqual(ewlink["extreme_weight_balanced_accuracy_exact"], "1")
        self.assertTrue(ewlink["linkage_leakage_detected"])
        self.assertFalse(ewlink["privacy_claim"])

        lw = mod.low_weight_mask_probe(12)
        self.assertEqual(lw["low_weight_mask_best_guess_accuracy_exact"], "79/156")
        self.assertTrue(lw["low_weight_mask_leakage_detected"])
        self.assertFalse(lw["privacy_claim"])
        with self.assertRaises(ValueError): mod.low_weight_mask_probe(True)

        lwlink = mod.low_weight_two_query_linkage_probe(8)
        self.assertEqual(lwlink["low_weight_balanced_accuracy_exact"], "50/81")
        self.assertTrue(lwlink["linkage_leakage_detected"])
        self.assertFalse(lwlink["privacy_claim"])

    def test_production_mask_fresh_jointly_uniform(self):
        # Pre-registered: FAIL if production path reuses a mask, conditions
        # it, or draws other than record_count fresh uniform bits per query.
        from unittest import mock
        import anonlab.pir as pir
        calls = []
        seq = iter(range(8))  # exhaustive masks for n=3
        def fake_randbits(n):
            calls.append(n); return next(seq)
        with mock.patch.object(pir.secrets, "randbits", fake_randbits):
            pairs = [pir.create_queries(3, 1) for _ in range(8)]
        self.assertEqual(calls, [3] * 8)  # fresh draw, exactly n bits, per query
        self.assertEqual({p.server_a for p in pairs},
                         {bytes([m]) for m in range(8)})  # full uniform support
        self.assertTrue(all(p.server_b == bytes([int.from_bytes(p.server_a, "little") ^ 0b010])
                            for p in pairs))

if __name__ == "__main__":
    unittest.main()
