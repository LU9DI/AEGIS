from __future__ import annotations
from collections import Counter
import importlib.util
from pathlib import Path
import random
import sys
import unittest

from anonlab.pir_two_server import PirReferenceServer, make_query_pair, retrieve_two_server_pir


def mask_bytes(value: int, item_count: int) -> bytes:
    return value.to_bytes((item_count + 7) // 8, "little")


class TwoServerPirTests(unittest.TestCase):
    def test_retrieves_each_record_correctly(self):
        records = tuple(bytes([i, i ^ 0x55, i ^ 0xAA, 255 - i]) for i in range(32))
        a, b = PirReferenceServer(records), PirReferenceServer(records)
        for index, expected in enumerate(records):
            transfer = retrieve_two_server_pir(a, b, index, rng=random.Random(index), allow_insecure_rng_for_testing=True)
            self.assertEqual(transfer.record, expected)
            self.assertEqual(transfer.query_bytes_per_server, 4)
            self.assertEqual(transfer.response_bytes_per_server, len(expected))

    def test_each_servers_query_mask_distribution_is_independent_of_target(self):
        n = 4
        masks = [mask_bytes(mask, n) for mask in range(1 << n)]
        per_target_a = []
        per_target_b = []
        for target in range(n):
            pairs = [make_query_pair(n, target, rng=FakeMaskRng(mask), allow_insecure_rng_for_testing=True) for mask in range(1 << n)]
            per_target_a.append(Counter(a for a, _ in pairs))
            per_target_b.append(Counter(b for _, b in pairs))
        for counts in per_target_a[1:]:
            self.assertEqual(counts, per_target_a[0])
        for counts in per_target_b[1:]:
            self.assertEqual(counts, per_target_b[0])
        self.assertEqual(set(per_target_a[0]), set(masks))
        self.assertEqual(set(per_target_b[0]), set(masks))

    def test_collusion_recovers_one_hot_target_mask(self):
        n = 13
        target = 9
        q_a, q_b = make_query_pair(n, target, rng=random.Random(7), allow_insecure_rng_for_testing=True)
        xor = bytes(a ^ b for a, b in zip(q_a, q_b, strict=True))
        self.assertEqual(xor, (1 << target).to_bytes((n + 7) // 8, "little"))

    def test_query_lengths_and_responses_are_fixed_for_all_indices(self):
        records = tuple(bytes([idx]) * 64 for idx in range(11))
        a, b = PirReferenceServer(records), PirReferenceServer(records)
        observations = [retrieve_two_server_pir(a, b, index, rng=random.Random(index), allow_insecure_rng_for_testing=True) for index in range(11)]
        self.assertEqual({r.query_bytes_per_server for r in observations}, {2})
        self.assertEqual({r.response_bytes_per_server for r in observations}, {64})

    def test_rejects_invalid_records_masks_and_indexes(self):
        with self.assertRaises(ValueError):
            PirReferenceServer([])
        with self.assertRaises(ValueError):
            PirReferenceServer([b"a", b"ab"])
        with self.assertRaises(ValueError):
            PirReferenceServer([b"a", "b"])  # type: ignore[list-item]
        server = PirReferenceServer([b"aa", b"bb", b"cc"])
        with self.assertRaises(ValueError):
            server.answer(b"")
        with self.assertRaises(ValueError):
            server.answer(b"\xf8")
        with self.assertRaises(ValueError):
            make_query_pair(3, 3)
        with self.assertRaises(ValueError):
            retrieve_two_server_pir(server, PirReferenceServer([b"xx", b"yy"]), 0)

    def test_rejects_unbounded_database_size(self):
        with self.assertRaises(ValueError):
            PirReferenceServer([b"x" * 1_048_576 for _ in range(65)])


def _load_cost_benchmark():
    path = Path(__file__).resolve().parent.parent / "experiments" / "pir_cost_benchmark.py"
    spec = importlib.util.spec_from_file_location("pir_cost_benchmark", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PirCostBenchmarkTests(unittest.TestCase):
    """Roadmap item 6 harness: PIR vs plain encrypted fetch baselines."""

    @classmethod
    def setUpClass(cls):
        cls.bench = _load_cost_benchmark()
        cls.result = cls.bench.run_benchmark(
            cls.bench.CostConfig(item_counts=(16, 256), record_bytes=(256, 4096), repeats=2)
        )

    def test_analytic_formulas_exact(self):
        costs = self.bench.analytic_costs(256, 4096)
        self.assertEqual(costs["pir_two_server"]["upload_bytes"], 64)
        self.assertEqual(costs["pir_two_server"]["download_bytes"], 8192)
        self.assertEqual(costs["pir_two_server"]["expected_server_xor_bytes_per_replica"], 524288)
        self.assertFalse(costs["pir_two_server"]["server_learns_index"])
        self.assertTrue(costs["plain_encrypted_fetch"]["server_learns_index"])
        self.assertEqual(costs["full_download"]["download_bytes"], 256 * 4096)
        with self.assertRaises(ValueError):
            self.bench.analytic_costs(0, 4096)

    def test_measured_wire_and_correctness_match_hypotheses(self):
        summary = self.result["summary"]
        self.assertTrue(summary["all_correct"])
        self.assertTrue(summary["all_wire_matches_analytic"])
        self.assertTrue(summary["plain_always_fewer_bytes_than_pir"])
        self.assertTrue(summary["pir_always_fewer_bytes_than_full_in_grid"])
        self.assertEqual(summary["crossover_n_at_record_4096"], 2)

    def test_privacy_premium_quantified(self):
        for cell in self.result["cells"]:
            with self.subTest(n=cell["item_count"], r=cell["record_bytes"]):
                self.assertGreater(cell["pir_total_vs_plain_ratio"], 1.0)
                self.assertLess(cell["pir_total_vs_full_ratio"], 1.0)
                self.assertEqual(
                    cell["pir_server_work_vs_plain_factor"], cell["item_count"] / 2
                )
                self.assertGreater(cell["measured_pir"]["median_ms"], 0)


class FakeMaskRng:
    """Exhaustively expose every q1 mask; never used outside privacy tests."""
    def __init__(self, value: int) -> None:
        self.value = value
    def randbytes(self, n: int) -> bytes:
        return self.value.to_bytes(n, "little")



class DistinctReplicaHardeningTests(unittest.TestCase):
    def test_same_server_twice_is_rejected(self):
        server = PirReferenceServer([b"aa", b"bb"])
        with self.assertRaisesRegex(ValueError, "distinct"):
            retrieve_two_server_pir(server, server, 0)

    def test_predictable_rng_rejected_on_production_path(self):
        # Pre-registered: seeded RNG gave linkage 12/12 and known-seed
        # index recovery 12/12 at n=12; production path must refuse it (fail closed).
        class EvilSystemRandom(random.SystemRandom):
            def randbytes(self, n): return bytes(n)
        for bad in (random.Random(42), EvilSystemRandom(), FakeMaskRng(0)):
            with self.subTest(rng=type(bad).__name__), self.assertRaisesRegex(ValueError, "SystemRandom"):
                make_query_pair(12, 3, rng=bad)
        with self.assertRaises(ValueError):
            make_query_pair(12, 3, rng=random.Random(1), allow_insecure_rng_for_testing=1)
        qa, qb = make_query_pair(12, 3, rng=random.SystemRandom())
        self.assertEqual(int.from_bytes(bytes(a ^ b for a, b in zip(qa, qb)), "little"), 1 << 3)
        a = PirReferenceServer([b"aa", b"bb"]); b = PirReferenceServer([b"aa", b"bb"])
        with self.assertRaisesRegex(ValueError, "SystemRandom"):
            retrieve_two_server_pir(a, b, 0, rng=random.Random(0))

    def test_rng_output_is_validated_fail_closed(self):
        class ShortRng:
            def randbytes(self, n):
                return bytes(n - 1)

        class TextRng:
            def randbytes(self, n):
                return "x" * n

        for bad in (ShortRng(), TextRng()):
            with self.subTest(rng=type(bad).__name__), self.assertRaises(ValueError):
                make_query_pair(16, 3, rng=bad, allow_insecure_rng_for_testing=True)


class PirDemoDatabaseCapTests(unittest.TestCase):
    def test_demos_reject_oversized_database_before_allocating(self):
        from anonlab import pir_demo, pir_rpc_demo

        with self.assertRaises(SystemExit):
            pir_demo.main(["--items", "4096", "--record-bytes", "1048576", "--index", "0"])
        with self.assertRaises(SystemExit):
            pir_rpc_demo.main(["--records", "4096", "--record-bytes", "1048576", "--index", "0"])

if __name__ == "__main__":
    unittest.main()

def test_abort_probe_n8_positive_control():
    import importlib.util, pathlib
    p = pathlib.Path(__file__).parent.parent / "experiments/pir_abort_probe.py"
    spec = importlib.util.spec_from_file_location("pir_abort_probe", p)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    r = m.probe()
    assert r["control_detected"] is True
    assert r["verdict"] in ("PASSOU", "FALHOU")

def test_collusion_distinguisher_probe_n64():
    import importlib.util, pathlib
    p = pathlib.Path(__file__).parent.parent / "experiments/pir_collusion_distinguisher_probe.py"
    spec = importlib.util.spec_from_file_location("pir_collusion_distinguisher_probe", p)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    r = m.probe(samples=300)
    assert r["control_detected"] is True
    assert r["leaking_pairs"] == ["AB", "CD"]  # intra-pair collusion only
    for pair in ("AC", "AD", "BC", "BD"):
        assert r["collusion_2_of_4"][pair]["leakage"] is False


def _gf_mul_naive(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = (a << 1) ^ (0x11D if a & 0x80 else 0)
        a &= 0xFF
        b >>= 1
    return result


class GroupedCoefficientAnswerTests(unittest.TestCase):
    """Grouped answer must equal the naive per-record formula exactly."""

    def _naive(self, coeffs, records):
        acc = bytearray(len(records[0]))
        for coeff, record in zip(coeffs, records, strict=True):
            for i, byte in enumerate(record):
                acc[i] ^= _gf_mul_naive(coeff, byte)
        return bytes(acc)

    def test_1d_and_2d_match_naive(self):
        rng = random.Random(20261214)
        for n in (1, 2, 63, 64, 65, 100, 257):
            records = tuple(rng.randbytes(13) for _ in range(n))
            server = PirReferenceServer(records)
            rows, cols = server.threshold_2d_dimensions(n)
            for trial in range(6):
                coeffs = bytearray(rng.randbytes(n))
                if trial == 0:
                    coeffs[0] = 0
                    if n > 1:
                        coeffs[1] = 1
                self.assertEqual(server.answer_gf256(bytes(coeffs)),
                                 self._naive(coeffs, records), f"1D n={n}")
                query = bytearray(rng.randbytes(rows + cols))
                if trial == 0:
                    query[0] = 0  # zero row
                if trial == 1:
                    query[0] = 1
                    query[rows] = 1  # coeff 1 at (0,0)
                expanded = [_gf_mul_naive(query[i // cols], query[rows + i % cols])
                            for i in range(n)]
                self.assertEqual(server.answer_gf256_2d(bytes(query)),
                                 self._naive(expanded, records), f"2D n={n}")


    def test_window4_large_record_matches_oracle(self):
        # Cycle 107/108: window-4 path only for large-record/
        # few-item shapes; identical to per-record scaled
        # oracle inside, at, and outside the condition.
        from anonlab.pir_two_server import gf256_table
        rng = random.Random(107)
        for n, rb, expect_window4 in (
                (64, 32768, True), (512, 32768, True),
                (513, 32768, False), (64, 32767, False),
                (256, 65536, True)):
            records = tuple(rng.randbytes(rb) for _ in range(n))
            server = PirReferenceServer(records)
            coeffs = bytearray(rng.randbytes(n))
            coeffs[0] = 0
            coeffs[1] = 1
            coeffs[2] = 255
            calls = []
            original = server._gf256_linear_answer_window4
            server._gf256_linear_answer_window4 = \
                lambda c: (calls.append(1), original(c))[1]
            # Direct dispatch: the 513x32768 shape is over
            # the threshold work cap answer_gf256 enforces.
            got = server._gf256_linear_answer(bytes(coeffs))
            self.assertEqual(bool(calls), expect_window4,
                             (n, rb))
            acc = 0
            for coeff, record in zip(coeffs, records):
                if coeff:
                    acc ^= int.from_bytes(
                        record if coeff == 1 else
                        record.translate(gf256_table(coeff)),
                        "little")
            self.assertEqual(got, acc.to_bytes(rb, "little"),
                             (n, rb))
            # 2D on a window-4 shape matches expanded coeffs.
            if expect_window4 and n == 64:
                rows, cols = server.threshold_2d_dimensions(n)
                query = rng.randbytes(rows + cols)
                expanded = bytes(
                    _gf_mul_naive(query[i // cols],
                                  query[rows + i % cols])
                    for i in range(n))
                self.assertEqual(
                    server.answer_gf256_2d(query),
                    server.answer_gf256(expanded))


class SingleRepresentationMaskTests(unittest.TestCase):
    """Mask answer over int records must equal naive bytewise XOR."""

    def test_mask_matches_naive(self):
        rng = random.Random(20261214)
        for n in (1, 7, 8, 9, 63, 65, 257):
            records = tuple(rng.randbytes(13) for _ in range(n))
            server = PirReferenceServer(records)
            for _ in range(6):
                mask = bytearray(rng.randbytes((n + 7) // 8))
                if n % 8:
                    mask[-1] &= (1 << (n % 8)) - 1
                acc = bytearray(13)
                for i, record in enumerate(records):
                    if mask[i // 8] & (1 << (i % 8)):
                        for j, byte in enumerate(record):
                            acc[j] ^= byte
                self.assertEqual(server.answer(bytes(mask)), bytes(acc), f"n={n}")
            self.assertFalse(hasattr(server, "_records"))


class ShardOptInAndPrecomputeTests(unittest.TestCase):
    """Cycles 1248-1267 benchmark attack: declared shard
    opt-in and bounded answer-block precomputation."""

    def test_shard_requires_declared_opt_in(self):
        from anonlab.pir_two_server import (
            make_shard_server_pairs,
            retrieve_two_server_pir_sharded)
        records = tuple(bytes([i]) * 8 for i in range(20))
        with self.assertRaises(ValueError):
            make_shard_server_pairs(records, 8)
        with self.assertRaises(ValueError):
            make_shard_server_pairs(
                records, 8, declared_shard_opt_in=1)
        pairs = make_shard_server_pairs(
            records, 8, declared_shard_opt_in=True)
        self.assertEqual([p[0].item_count for p in pairs],
                         [8, 8, 4])
        with self.assertRaises(ValueError):
            retrieve_two_server_pir_sharded(
                pairs, 17, shard_size=8)
        for index in (0, 7, 8, 17, 19):
            got = retrieve_two_server_pir_sharded(
                pairs, index, shard_size=8,
                declared_shard_opt_in=True,
                rng=random.Random(index),
                allow_insecure_rng_for_testing=True)
            self.assertEqual(got.record, records[index])
        with self.assertRaises(ValueError):
            retrieve_two_server_pir_sharded(
                pairs, 20, shard_size=8,
                declared_shard_opt_in=True)

    def test_precompute_blocks_exact_and_capped(self):
        rng = random.Random(20261214)
        for n, rb in ((1, 5), (7, 13), (65, 32), (257, 16)):
            records = tuple(rng.randbytes(rb) for _ in range(n))
            plain = PirReferenceServer(records)
            fast = PirReferenceServer(records)
            estimated = fast.precompute_answer_blocks(4)
            self.assertGreater(estimated, 0)
            for _ in range(6):
                mask = bytearray(rng.randbytes((n + 7) // 8))
                if n % 8:
                    mask[-1] &= (1 << (n % 8)) - 1
                self.assertEqual(fast.answer(bytes(mask)),
                                 plain.answer(bytes(mask)))
        big = PirReferenceServer(
            tuple(rng.randbytes(4096) for _ in range(1024)))
        self.assertEqual(big.precompute_answer_blocks(4),
                         256 * 16 * 4096)
        with self.assertRaises(ValueError):
            big.precompute_answer_blocks(8)  # 128 MiB > cap
        with self.assertRaises(ValueError):
            big.precompute_answer_blocks(True)

    def test_shard_precompute_amortized_exact(self):
        """Cycles 1268-1287: declared shard + precompute."""
        from anonlab.pir_two_server import (
            make_shard_server_pairs,
            retrieve_two_server_pir_sharded)
        rng = random.Random(20261214)
        records = tuple(rng.randbytes(64) for _ in range(130))
        with self.assertRaises(ValueError):
            make_shard_server_pairs(
                records, 64, precompute_block_records=8)
        pairs = make_shard_server_pairs(
            records, 64, declared_shard_opt_in=True,
            precompute_block_records=8)
        self.assertEqual([p[0].item_count for p in pairs],
                         [64, 64, 2])
        for index in (0, 63, 64, 129):
            got = retrieve_two_server_pir_sharded(
                pairs, index, shard_size=64,
                declared_shard_opt_in=True,
                rng=random.Random(index),
                allow_insecure_rng_for_testing=True)
            self.assertEqual(got.record, records[index])
        with self.assertRaises(ValueError):
            make_shard_server_pairs(
                records, 64, declared_shard_opt_in=True,
                precompute_block_records=3)

    def test_mask_pool_and_shard_plan_exact(self):
        """Cycles 1288-1307: client/mask overhead attack."""
        from anonlab.pir_two_server import (
            PirMaskPool, PirShardPlan, make_shard_server_pairs,
            retrieve_two_server_pir_sharded)
        rng = random.Random(20261214)
        records = tuple(rng.randbytes(64) for _ in range(130))
        pairs = make_shard_server_pairs(
            records, 64, declared_shard_opt_in=True)
        with self.assertRaises(ValueError):
            PirShardPlan(pairs, shard_size=64)
        with self.assertRaises(ValueError):
            PirShardPlan(pairs[:-1] + ((pairs[-1][0],),),
                         shard_size=64, declared_shard_opt_in=True)
        plan = PirShardPlan(pairs, shard_size=64,
                            declared_shard_opt_in=True)
        self.assertEqual(plan.total_records, 130)
        pool = PirMaskPool(1024)
        masks = {pool.next_mask(16) for _ in range(200)}
        self.assertEqual(len(masks), 200)  # single-use slices
        for index in (0, 63, 64, 129):
            self.assertEqual(
                plan.retrieve(index, mask_pool=pool).record,
                records[index])
            self.assertEqual(
                retrieve_two_server_pir_sharded(
                    pairs, index, shard_size=64,
                    declared_shard_opt_in=True,
                    mask_pool=pool).record,
                records[index])
        with self.assertRaises(ValueError):
            plan.retrieve(130, mask_pool=pool)
        with self.assertRaises(ValueError):
            plan.retrieve(0, rng=random.Random(1),
                          allow_insecure_rng_for_testing=True,
                          mask_pool=pool)
        with self.assertRaises(ValueError):
            PirMaskPool(True)
        with self.assertRaises(ValueError):
            pool.next_mask(2049)  # > MAX_RECORDS/8 mask cap (16384/8)
        pool.close()
        with self.assertRaises(ValueError):
            pool.next_mask(4)
        # Query-pair masks from the pool XOR to the one-hot.
        pool2 = PirMaskPool(1024)
        qa, qb = pool2.query_pair(130, 65)
        self.assertEqual(
            bytes(a ^ b for a, b in zip(qa, qb)),
            (1 << 65).to_bytes(17, "little"))
        with self.assertRaises(ValueError):
            pool2.query_pair(130, 130)

    def test_shard_plan_precompute_aggregate_cap_exact(self):
        """Cycles 1308-1327: PIR answer-block attack."""
        from anonlab.pir_two_server import (
            PirMaskPool, PirShardPlan, make_shard_server_pairs)
        rng = random.Random(20261214)
        records = tuple(rng.randbytes(4096) for _ in range(1024))
        pairs = make_shard_server_pairs(
            records, 32, declared_shard_opt_in=True)
        # Width 8 aggregate: 64 servers x 4 blocks x 256 x
        # 4096 = 256 MiB > 64 MiB cap: refuse, mutate none.
        with self.assertRaises(ValueError):
            PirShardPlan(pairs, shard_size=32,
                         declared_shard_opt_in=True,
                         precompute_block_records=8)
        self.assertTrue(all(
            server._block_xors is None
            for pair in pairs for server in pair))
        with self.assertRaises(ValueError):
            PirShardPlan(pairs, shard_size=32,
                         declared_shard_opt_in=True,
                         precompute_block_records=True)
        plan = PirShardPlan(pairs, shard_size=32,
                            declared_shard_opt_in=True,
                            precompute_block_records=4)
        self.assertEqual(plan.estimated_precompute_bytes,
                         64 * 8 * 16 * 4096)
        pool = PirMaskPool(65536)
        for index in (0, 31, 32, 777, 1023):
            self.assertEqual(
                plan.retrieve(index, mask_pool=pool).record,
                records[index])
        # Already-precomputed servers refuse a second plan
        # precomputation instead of double-spending memory.
        with self.assertRaises(ValueError):
            PirShardPlan(pairs, shard_size=32,
                         declared_shard_opt_in=True,
                         precompute_block_records=2)
        # Full-database block answers (width 2/4/8) exact.
        from anonlab.pir_two_server import (
            PirReferenceServer, retrieve_two_server_pir)
        small = tuple(rng.randbytes(64) for _ in range(130))
        for width in (2, 4, 8):
            a = PirReferenceServer(small)
            b = PirReferenceServer(small)
            a.precompute_answer_blocks(width)
            b.precompute_answer_blocks(width)
            for index in (0, 65, 129):
                self.assertEqual(
                    retrieve_two_server_pir(
                        a, b, index, mask_pool=pool).record,
                    small[index])

    def test_shard_plan_retrieve_covered_pattern_exact(self):
        """Cycles 1328-1347: covered-shard PIR attack."""
        from anonlab.pir_two_server import (
            PirReferenceServer, PirShardPlan)

        class Counting(PirReferenceServer):
            def __init__(self, records):
                super().__init__(records)
                self.answers = 0

            def answer(self, query_mask):
                self.answers += 1
                return super().answer(query_mask)

        rng = random.Random(20261214)
        records = tuple(rng.randbytes(64) for _ in range(256))
        pairs = tuple(
            (Counting(records[base:base + 32]),
             Counting(records[base:base + 32]))
            for base in range(0, 256, 32))
        plan = PirShardPlan(pairs, shard_size=32,
                            declared_shard_opt_in=True)
        # Full cover: every pair touched once per server,
        # exact record, pattern shows no single shard.
        got = plan.retrieve_covered(
            200, rng=random.Random(7),
            allow_insecure_rng_for_testing=True)
        self.assertEqual(got.record, records[200])
        self.assertEqual(got.server_count, 16)
        self.assertTrue(all(
            server.answers == 1
            for pair in pairs for server in pair))
        # Cover 3: exactly 3 pairs touched, target included.
        got = plan.retrieve_covered(
            200, cover_count=3, rng=random.Random(8),
            allow_insecure_rng_for_testing=True)
        self.assertEqual(got.record, records[200])
        touched = [i for i, pair in enumerate(pairs)
                   if pair[0].answers == 2]
        self.assertEqual(len(touched), 3)
        self.assertIn(200 // 32, touched)
        self.assertTrue(all(
            pair[0].answers == pair[1].answers
            for pair in pairs))
        # Invalid cover / seeded RNG without opt-in refuse
        # before touching any server.
        before = [pair[0].answers for pair in pairs]
        for call in (
                lambda: plan.retrieve_covered(
                    200, cover_count=0),
                lambda: plan.retrieve_covered(
                    200, cover_count=9),
                lambda: plan.retrieve_covered(
                    200, cover_count=True),
                lambda: plan.retrieve_covered(
                    256),
                lambda: plan.retrieve_covered(
                    200, rng=random.Random(1))):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(
            [pair[0].answers for pair in pairs], before)


class CanaryCheckedPirTests(unittest.TestCase):
    """Pre-registered 2026-12-15: 7 canaries, cheat-1-of-8 detection
    >=80%/800 seeded trials (theory 87.5%); cheat-all 100/100;
    honest false-positive 0/200. Detection only, not verifiable PIR."""

    def setUp(self):
        self.records = tuple(bytes([i]) * 8 for i in range(32))
        self.canaries = {i: self.records[i] for i in range(1, 8)}

    def _run(self, server_a, seed):
        from anonlab.pir_two_server import retrieve_two_server_pir_checked
        return retrieve_two_server_pir_checked(
            server_a, PirReferenceServer(self.records), 20, self.canaries,
            rng=random.Random(seed), allow_insecure_rng_for_testing=True)

    def _cheater(self, mode, at=None):
        records = self.records

        class Cheater(PirReferenceServer):
            def __init__(self):
                super().__init__(records)
                self.calls = 0

            def answer(self, query_mask):
                self.calls += 1
                honest = super().answer(query_mask)
                if mode in ("all", "omit", "short") or self.calls - 1 == at:
                    if mode == "omit":
                        return bytes(len(honest))
                    if mode == "short":
                        return honest[:-1]
                    return bytes([honest[0] ^ 1]) + honest[1:]
                return honest
        return Cheater()

    def test_honest_no_false_positive_and_record_correct(self):
        for seed in range(200):
            out = self._run(PirReferenceServer(self.records), seed)
            self.assertEqual(out.record, self.records[20])
            self.assertEqual((out.canary_count, out.query_count), (7, 8))

    def test_cheat_all_omit_and_short_detected(self):
        from anonlab.pir_two_server import PirCanaryError
        for mode in ("all", "omit", "short"):
            for seed in range(100 if mode == "all" else 10):
                with self.assertRaises(PirCanaryError):
                    self._run(self._cheater(mode), seed)

    def test_cheat_one_of_eight_detection_rate(self):
        from anonlab.pir_two_server import PirCanaryError
        detected = 0
        for trial in range(800):
            rng = random.Random(10_000 + trial)
            try:
                self._run(self._cheater("one", at=rng.randrange(8)),
                          20_000 + trial)
            except PirCanaryError:
                detected += 1
        print(f"canary cheat-1-of-8 detection: {detected}/800")
        self.assertGreaterEqual(detected, 640)  # pre-registered >=80%

    def test_validation_fails_closed(self):
        from anonlab.pir_two_server import retrieve_two_server_pir_checked
        a = PirReferenceServer(self.records)
        b = PirReferenceServer(self.records)
        for bad in ({}, {20: self.records[20]}, {1: b"short"},
                    {99: self.records[1]}):
            with self.assertRaises(ValueError):
                retrieve_two_server_pir_checked(a, b, 20, bad)
        with self.assertRaises(ValueError):  # seeded rng on prod path
            retrieve_two_server_pir_checked(
                a, b, 20, self.canaries, rng=random.Random(1))


class MerkleBoundPirTests(unittest.TestCase):
    """Deterministic result verification; not ZK, not proof of computation."""

    def setUp(self):
        import hashlib
        self.records = [hashlib.shake_256(i.to_bytes(4, "big")).digest(256)
                        for i in range(1000)]
        from anonlab.pir_two_server import build_merkle_bound_records
        self.aug, self.root = build_merkle_bound_records(self.records)

    def test_honest_retrieval_verifies(self):
        from anonlab.pir_two_server import (
            retrieve_two_server_pir_merkle_checked)
        a, b = PirReferenceServer(self.aug), PirReferenceServer(self.aug)
        for idx in (0, 1, 500, 999):
            t = retrieve_two_server_pir_merkle_checked(
                a, b, idx, self.root, 256)
            self.assertEqual(t.record, self.records[idx])
            self.assertEqual((t.depth, t.proof_bytes), (10, 320))

    def test_any_answer_corruption_detected(self):
        from anonlab.pir_two_server import (
            PirCanaryError, retrieve_two_server_pir_merkle_checked)
        honest = PirReferenceServer(self.aug)
        for pos in (0, 255, 256, len(self.aug[0]) - 1):
            class Cheat(PirReferenceServer):
                def answer(self, q, _pos=pos):
                    r = bytearray(super().answer(q))
                    r[_pos] ^= 1
                    return bytes(r)
            with self.assertRaises(PirCanaryError):
                retrieve_two_server_pir_merkle_checked(
                    Cheat(self.aug), honest, 42, self.root, 256)

    def test_wrong_root_and_shape_fail_closed(self):
        from anonlab.pir_two_server import (
            PirCanaryError, retrieve_two_server_pir_merkle_checked)
        a, b = PirReferenceServer(self.aug), PirReferenceServer(self.aug)
        with self.assertRaises(PirCanaryError):
            retrieve_two_server_pir_merkle_checked(
                a, b, 42, bytes(32), 256)
        plain = PirReferenceServer(self.records)
        with self.assertRaises(ValueError):
            retrieve_two_server_pir_merkle_checked(
                plain, plain, 42, self.root, 256)

    def test_ten_thousand_records_accepted(self):
        # Cap raised 4096 -> 16384 for the 10k two-node benchmark;
        # the 64 MiB database cap still bounds memory/work.
        server = PirReferenceServer([b"x" * 16] * 10_000)
        self.assertEqual(server.item_count, 10_000)
        with self.assertRaises(ValueError):
            PirReferenceServer([b"x" * 16] * 16_385)

    def test_bench_script_smoke(self):
        import json, subprocess, sys
        out = subprocess.run(
            [sys.executable, "experiments/bench_two_node_pir.py",
             "--n", "64", "--record-bytes", "64", "--samples", "5",
             "--json"], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        data = json.loads(out.stdout)
        self.assertIn("pir_passes_95pct", data["verdict"])
        self.assertEqual(
            set(data["results"]),
            {"direct_http_single", "pir_two_node_http", "pir_merkle_http",
             "pir_fast_http", "pir_native_http", "direct_ka_http",
             "pir_native_ka_http", "direct_framed",
             "pir_native_framed", "pir_native_framed_batch8",
             "single_answer_inproc"})


class PirFastAnswerTests(unittest.TestCase):
    """2026-12-15 throughput slice: identical answers, opt-in only."""

    def test_block_widths_exact_after_map_reduce(self):
        import secrets
        records = [secrets.token_bytes(37) for _ in range(101)]
        plain = PirReferenceServer(records)
        masks = []
        for _ in range(20):
            mask = bytearray(secrets.token_bytes(plain.query_bytes))
            mask[-1] &= (1 << (101 % 8)) - 1
            masks.append(bytes(mask))
        for width in (2, 4, 8):
            fast = PirReferenceServer(records)
            fast.precompute_answer_blocks(width)
            for mask in masks:
                self.assertEqual(fast.answer(mask), plain.answer(mask))

    def test_numpy_fast_exact_and_capped(self):
        try:
            import numpy  # noqa: F401
        except ImportError:
            self.skipTest("numpy optional extra absent")
        import secrets
        # Odd record count and non-multiple-of-8 record length.
        records = [secrets.token_bytes(37) for _ in range(101)]
        plain = PirReferenceServer(records)
        fast = PirReferenceServer(records)
        self.assertGreater(fast.precompute_numpy_blocks(4), 0)
        for _ in range(20):
            mask = bytearray(secrets.token_bytes(plain.query_bytes))
            mask[-1] &= (1 << (101 % 8)) - 1
            self.assertEqual(fast.answer(bytes(mask)),
                             plain.answer(bytes(mask)))
        # Flat-row gather edge masks: none / all valid bits set.
        for mask in (bytes(plain.query_bytes),
                     bytes([0xFF] * (plain.query_bytes - 1)
                           + [(1 << (101 % 8)) - 1])):
            self.assertEqual(fast.answer(mask), plain.answer(mask))
        with self.assertRaises(ValueError):
            fast.precompute_numpy_blocks(4)
        with self.assertRaises(ValueError):
            PirReferenceServer(records).precompute_numpy_blocks(8)

    def test_native_fast_exact_and_capped(self):
        import os, secrets, shutil
        if not any(shutil.which(c) for c in
                   (os.environ.get("CC"), "cc", "gcc", "clang") if c):
            self.skipTest("no C compiler for native PIR answer")
        # Odd record count (not a multiple of width 5) and
        # non-multiple-of-8 record length.
        records = [secrets.token_bytes(37) for _ in range(101)]
        plain = PirReferenceServer(records)
        for width in (2, 4, 5, 8):
            fast = PirReferenceServer(records)
            self.assertGreater(fast.precompute_native_blocks(width), 0)
            masks = [bytes(plain.query_bytes),
                     bytes([0xFF] * (plain.query_bytes - 1)
                           + [(1 << (101 % 8)) - 1])]
            for _ in range(20):
                mask = bytearray(secrets.token_bytes(plain.query_bytes))
                mask[-1] &= (1 << (101 % 8)) - 1
                masks.append(bytes(mask))
            for mask in masks:
                self.assertEqual(fast.answer(mask), plain.answer(mask))
            with self.assertRaises(ValueError):
                fast.precompute_native_blocks(width)
            with self.assertRaises(ValueError):
                fast.precompute_numpy_blocks(4)
        with self.assertRaises(ValueError):
            PirReferenceServer(records).precompute_native_blocks(True)
        with self.assertRaises(ValueError):
            PirReferenceServer(records).precompute_native_blocks(9)
        # Width 8 at the bench fixture exceeds the memory cap.
        big = PirReferenceServer([bytes(1024)] * 10000)
        with self.assertRaises(ValueError):
            big.precompute_native_blocks(8)
        self.assertEqual(big.precompute_native_blocks(5), 65_536_000)


class PirKeepAliveClientTests(unittest.TestCase):
    """Persistent-connection transport: exactness, reuse, fail-closed."""

    def _serve(self, records, connections, bad_length=False):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        pir = PirReferenceServer(records)

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                connections.append(1)

            def log_message(self, *a):
                pass

            def do_POST(self):
                mask = self.rfile.read(int(self.headers["Content-Length"]))
                body = pir.answer(mask)
                if bad_length:
                    body = body + b"x"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def test_fetch_exact_and_reuses_one_connection_per_node(self):
        from anonlab.pir_two_server import PirKeepAliveClient
        records = [bytes([i]) * 64 for i in range(50)]
        conns_a, conns_b = [], []
        pa = self._serve(records, conns_a)
        pb = self._serve(records, conns_b)
        with PirKeepAliveClient(
                (("127.0.0.1", pa), ("127.0.0.1", pb)), 50, 64) as client:
            for idx in (0, 1, 49, 25, 25):
                self.assertEqual(client.fetch(idx), records[idx])
        self.assertEqual((len(conns_a), len(conns_b)), (1, 1))

    def test_same_endpoint_refused(self):
        from anonlab.pir_two_server import PirKeepAliveClient
        with self.assertRaises(ValueError):
            PirKeepAliveClient(
                (("127.0.0.1", 9), ("127.0.0.1", 9)), 50, 64)

    def test_bad_length_fails_closed_and_client_not_reused(self):
        from anonlab.pir_two_server import (
            PirKeepAliveClient, PirTransportError)
        records = [bytes([i]) * 64 for i in range(50)]
        pa = self._serve(records, [], bad_length=True)
        pb = self._serve(records, [])
        client = PirKeepAliveClient(
            (("127.0.0.1", pa), ("127.0.0.1", pb)), 50, 64)
        with self.assertRaises(PirTransportError):
            client.fetch(3)
        with self.assertRaises(PirTransportError):
            client.fetch(3)


class PirFramedTransportTests(unittest.TestCase):
    """Framed transport: exactness, reuse, fail-closed hardening."""

    def _pair(self, records, **kw):
        from anonlab.pir_two_server import PirFramedServer
        a = PirFramedServer(PirReferenceServer(records), **kw)
        b = PirFramedServer(PirReferenceServer(records), **kw)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def test_fetch_exact_and_reuses_connections(self):
        from anonlab.pir_two_server import PirFramedClient
        records = [bytes([i]) * 64 for i in range(50)]
        a, b = self._pair(records)
        with PirFramedClient(
                (("127.0.0.1", a.port), ("127.0.0.1", b.port)),
                50, 64) as client:
            for idx in (0, 1, 49, 25, 25):
                self.assertEqual(client.fetch(idx), records[idx])
            self.assertEqual((len(a._conns), len(b._conns)), (1, 1))

    def test_same_endpoint_refused(self):
        from anonlab.pir_two_server import PirFramedClient
        with self.assertRaises(ValueError):
            PirFramedClient(
                (("127.0.0.1", 9), ("127.0.0.1", 9)), 50, 64)

    def test_bad_frames_close_without_oracle(self):
        import socket
        from anonlab.pir_two_server import PIR_FRAME_QUERY_HEADER
        records = [bytes([i]) * 64 for i in range(50)]
        a, _b = self._pair(records)
        mask_len = (50 + 7) // 8
        for payload in (b"XX\x01\x01" + bytes(mask_len),          # magic
                        b"AP\x02\x01" + bytes(mask_len),          # version
                        PIR_FRAME_QUERY_HEADER
                        + bytes(mask_len - 1) + b"\xc0"):         # bits> N
            with socket.create_connection(
                    ("127.0.0.1", a.port), timeout=5) as s:
                s.sendall(payload)
                self.assertEqual(s.recv(4096), b"")  # closed, no reply

    def test_bad_answer_header_fails_closed_and_not_reused(self):
        import socket, threading
        from anonlab.pir_two_server import (
            PirFramedClient, PirTransportError)
        records = [bytes([i]) * 64 for i in range(50)]
        a, _b = self._pair(records)
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def evil():
            conn, _ = listener.accept()
            conn.recv(4096)
            conn.sendall(b"AP\x01\x09" + bytes(64))  # wrong type
            conn.close()
        threading.Thread(target=evil, daemon=True).start()
        client = PirFramedClient(
            (("127.0.0.1", a.port),
             ("127.0.0.1", listener.getsockname()[1])), 50, 64)
        with self.assertRaises(PirTransportError):
            client.fetch(3)
        with self.assertRaises(PirTransportError):
            client.fetch(3)

    def test_connection_cap_and_request_bound(self):
        import socket
        from anonlab.pir_two_server import (
            PIR_FRAME_QUERY_HEADER, PirFramedClient, PirTransportError)
        records = [bytes([i]) * 64 for i in range(50)]
        a, b = self._pair(records, max_connections=1,
                          max_requests_per_connection=2)
        held = socket.create_connection(("127.0.0.1", a.port), timeout=5)
        self.addCleanup(held.close)
        # Second connection to a capped node is closed immediately.
        with socket.create_connection(
                ("127.0.0.1", a.port), timeout=5) as s:
            s.sendall(PIR_FRAME_QUERY_HEADER + bytes(7))
            try:  # closed at cap; RST ok (unread frame in flight)
                self.assertEqual(s.recv(4096), b"")
            except ConnectionResetError:
                pass
        held.close()
        # Request bound: third fetch on one connection fails closed.
        import time
        for _ in range(100):  # wait for the held slot to free
            if not a._conns:
                break
            time.sleep(0.01)
        client = PirFramedClient(
            (("127.0.0.1", a.port), ("127.0.0.1", b.port)), 50, 64)
        self.assertEqual(client.fetch(1), records[1])
        self.assertEqual(client.fetch(2), records[2])
        with self.assertRaises(PirTransportError):
            client.fetch(3)


class PirFramedBatchTests(unittest.TestCase):
    """Batch fetch: exactness, validate-before-dispatch, fail-closed."""

    def _pair(self, records, **kw):
        from anonlab.pir_two_server import PirFramedServer
        a = PirFramedServer(PirReferenceServer(records), **kw)
        b = PirFramedServer(PirReferenceServer(records), **kw)
        self.addCleanup(a.close); self.addCleanup(b.close)
        return a, b

    def test_batch_exact_duplicates_and_pool(self):
        from anonlab.pir_two_server import PirFramedClient, PirMaskPool
        records = [bytes([i]) * 64 for i in range(50)]
        a, b = self._pair(records)
        pool = PirMaskPool(4096); self.addCleanup(pool.close)
        with PirFramedClient((("127.0.0.1", a.port),
                              ("127.0.0.1", b.port)), 50, 64,
                             mask_pool=pool) as client:
            idxs = [0, 49, 25, 25, 1]
            self.assertEqual(client.fetch_many(idxs),
                             [records[i] for i in idxs])
            self.assertEqual(client.fetch(7), records[7])  # still usable
            self.assertEqual(client.fetch_many([3]), [records[3]])

    def test_invalid_batch_dispatches_nothing(self):
        from anonlab.pir_two_server import PirFramedClient
        records = [bytes([i]) * 64 for i in range(50)]
        a, b = self._pair(records)
        with PirFramedClient((("127.0.0.1", a.port),
                              ("127.0.0.1", b.port)), 50, 64) as client:
            for bad in ([], [1] * 65, [1, 50], [1, -1], [1, True],
                        [1, "2"], "12", None):
                with self.assertRaises(ValueError):
                    client.fetch_many(bad)
            # No bytes were sent: stream still in sync, exact fetch.
            self.assertEqual(client.fetch(9), records[9])
            self.assertEqual(client.fetch_many([2, 3]),
                             [records[2], records[3]])

    def test_coalesced_drain_partial_and_deviation(self):
        # Slice 3b: frames arriving in one segment are answered in
        # order; a partial frame is retained across segments; a
        # deviating frame after a good one yields the good answer
        # then close (legacy observable semantics, no error oracle).
        import socket
        from anonlab.pir_two_server import (
            PIR_FRAME_ANSWER_HEADER, PIR_FRAME_QUERY_HEADER,
            make_query_pair)
        records = [bytes([i]) * 64 for i in range(50)]
        a, _b = self._pair(records)
        qa, _qb = make_query_pair(50, 7)
        frame = PIR_FRAME_QUERY_HEADER + qa
        with socket.create_connection(("127.0.0.1", a.port),
                                      timeout=5) as s:
            s.sendall(frame + frame[:3])  # one whole + partial
            got = b""
            while len(got) < 68:
                got += s.recv(4096)
            self.assertEqual(got[:4], PIR_FRAME_ANSWER_HEADER)
            s.sendall(frame[3:] + b"BAD!" + qa)  # complete, then bad
            got = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                got += chunk
            self.assertEqual(len(got), 68)  # good answer, then close
            self.assertEqual(got[:4], PIR_FRAME_ANSWER_HEADER)

    def test_bad_answer_in_batch_fails_closed_no_partial(self):
        import socket, threading
        from anonlab.pir_two_server import (
            PirFramedClient, PirTransportError)
        records = [bytes([i]) * 64 for i in range(50)]
        a, _b = self._pair(records)
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        def evil():
            conn, _ = listener.accept()
            conn.recv(65536)
            conn.sendall(b"AP\x01\x02" + bytes(64)
                         + b"AP\x01\x09" + bytes(64))  # 2nd frame bad
            conn.close()
        threading.Thread(target=evil, daemon=True).start()
        client = PirFramedClient(
            (("127.0.0.1", a.port),
             ("127.0.0.1", listener.getsockname()[1])), 50, 64)
        with self.assertRaises(PirTransportError):
            client.fetch_many([1, 2])
        with self.assertRaises(PirTransportError):
            client.fetch_many([1])
