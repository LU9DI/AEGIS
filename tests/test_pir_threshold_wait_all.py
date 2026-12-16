"""Wait-all threshold PIR: constant shape + suspected-faulty ids.

Positive control: default early-exit answers 3 and cancels the 2
slow replicas; wait_for_all must answer 5 with 0 cancellations.
"""
import asyncio
import hashlib
import itertools
import secrets
import ssl
import time
import unittest
from unittest import mock

from anonlab import pir_rpc
from anonlab.pir_rpc import (
    ExperimentalPirAbort,
    PirRpcEndpoint,
    PirRpcError,
    augment_records_experimental,
    retrieve_experimental_pir_threshold_2d_authenticated_encrypted,
    retrieve_experimental_pir_threshold_authenticated_encrypted,
    retrieve_experimental_pir_threshold_batch_authenticated_encrypted,
)
from anonlab.pir_two_server import PirReferenceServer

N, EPOCH, DATA_BYTES = 64, 7, 48
DATA = tuple(hashlib.sha256(f"wait-rec-{i}".encode()).digest()
             + i.to_bytes(16, "big") for i in range(N))
SNAPSHOT = "c" * 64


class WaitAllTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.authority_key = secrets.token_bytes(32)
        self.reference = PirReferenceServer(augment_records_experimental(
            DATA, epoch=EPOCH, authority_key=self.authority_key))
        self.cancelled = []
        self.calls = 0
        self._cached_endpoints = None

    def _endpoints(self):
        # Cached: endpoint/TLS-context setup is outside the
        # release-floor wrapper and must not pollute timing tests.
        if self._cached_endpoints is None:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._cached_endpoints = tuple(PirRpcEndpoint(
                f"wait-{i}", "127.0.0.1", 22000 + i,
                secrets.token_bytes(32), ssl_context=ctx,
                server_hostname=f"wait-{i}.test") for i in range(5))
        return self._cached_endpoints

    def _fake(self, liars=(), down=(), delays=None, sparse_liars=(),
              crafted_liars=()):
        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls += 1
            pos = int(endpoint.server_id.split("-")[1])
            try:
                if delays and delays[pos]:
                    await asyncio.sleep(delays[pos])
            except asyncio.CancelledError:
                self.cancelled.append(pos)
                raise
            if pos in down:
                raise PirRpcError("down")
            answer = self.reference.answer_gf256(query)
            if pos in crafted_liars:
                # Equal byte pairs: XOR fold of every deterministic
                # chunk cancels, defeating chunk-fold syndromes.
                mask = bytes(v for i in range(len(answer) // 2)
                             for v in (0xA5 ^ i, 0xA5 ^ i))
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            if pos in sparse_liars:
                answer = bytes([answer[0] ^ 0xFF]) + answer[1:]
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, SNAPSHOT
        return fake_query

    async def _retrieve(self, wait_for_all, min_duration_seconds=0.0,
                        release_bucket_seconds=0.0, fast_decode=False,
                        fast_decode_pad=False,
                        **fake_kw):
        self.cancelled = []
        self.calls = 0
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(**fake_kw)):
            return await retrieve_experimental_pir_threshold_authenticated_encrypted(
                self._endpoints(), N, 9, epoch=EPOCH,
                authority_key=self.authority_key, data_bytes=DATA_BYTES,
                expected_snapshot_sha256=SNAPSHOT, threshold=3,
                wait_for_all=wait_for_all, fast_decode=fast_decode,
                fast_decode_pad=fast_decode_pad,
                min_duration_seconds=min_duration_seconds,
                release_bucket_seconds=release_bucket_seconds)

    async def test_constant_shape_vs_early_exit_control(self):
        delays = [0, 0, 0, 0.3, 0.3]
        result = await self._retrieve(False, delays=delays)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.replicas_answered, 3)
        self.assertEqual(sorted(self.cancelled), [3, 4])
        result = await self._retrieve(True, delays=delays)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.replicas_answered, 5)
        self.assertEqual(self.cancelled, [])
        self.assertEqual(result.suspected_faulty_server_ids, ())

    async def test_suspected_exact(self):
        for liars in itertools.combinations(range(5), 1):
            result = await self._retrieve(True, liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        for liars in itertools.combinations(range(5), 2):
            result = await self._retrieve(True, liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))

    async def test_down_and_three_liars(self):
        result = await self._retrieve(True, down=(2,))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.replicas_answered, 4)
        self.assertEqual(result.suspected_faulty_server_ids, ())
        for liars in itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(True, liars=liars)

    async def test_unique_verification_cost_audit(self):
        result = await self._retrieve(True)
        self.assertEqual(result.trailer_verifications, 10)  # C(5,3)
        self.assertEqual(result.unique_trailer_verifications, 1)
        result = await self._retrieve(True, liars=(1, 3))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 10)
        self.assertGreaterEqual(result.unique_trailer_verifications, 5)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-1", "wait-3"))

    async def test_fast_decode_rs_one_verification_vs_control(self):
        # Control: default wait-all enumerates C(5,3)=10 subsets.
        result = await self._retrieve(True)
        self.assertEqual(result.trailer_verifications, 10)
        # Fast path: honest and 1 liar (e=floor((5-3)/2)=1) decode
        # from syndromes with exactly 1 trailer verification.
        result = await self._retrieve(True, fast_decode=True)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.unique_trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids, ())
        for liars in itertools.combinations(range(5), 1):
            result = await self._retrieve(
                True, fast_decode=True, liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.trailer_verifications, 1)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        # Sparse 1-byte liar: chunk folds still locate it.
        result = await self._retrieve(
            True, fast_decode=True, sparse_liars=(3,))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-3",))
        # Down 1: m=4, e=0, still 1 verification, unanswered exact.
        result = await self._retrieve(
            True, fast_decode=True, down=(2,))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.unanswered_server_ids, ("wait-2",))
        # Crafted fold-cancelling mask, 1 liar in radius: session-
        # randomized folds locate it, still 1 verification (the
        # deterministic-only path fell back to >=10).
        for liars in itertools.combinations(range(5), 1):
            result = await self._retrieve(
                True, fast_decode=True, crafted_liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.trailer_verifications, 1)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        # 2 liars = e+1 at m=k+2: no redundancy after a guess,
        # erasure stage gated off, fallback enumeration >=10.
        for liars in itertools.combinations(range(5), 2):
            result = await self._retrieve(
                True, fast_decode=True, liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertGreaterEqual(result.trailer_verifications, 10)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        # 3 liars: abort, no record, padded verification count.
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._retrieve(True, fast_decode=True,
                                 liars=(0, 1, 2))
        self.assertGreaterEqual(
            caught.exception.trailer_verifications, 10)
        # fast_decode_pad: one constant count C(5,3)+1=11 for
        # honest/liar/crafted/down/fallback/abort alike.
        for fake_kw in ({}, {"liars": (2,)}, {"crafted_liars": (2,)},
                        {"down": (2,)}, {"liars": (1, 3)}):
            result = await self._retrieve(
                True, fast_decode=True, fast_decode_pad=True, **fake_kw)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.trailer_verifications, 11)
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._retrieve(True, fast_decode=True,
                                 fast_decode_pad=True, liars=(0, 1, 2))
        self.assertEqual(caught.exception.trailer_verifications, 11)
        # Pad without fast_decode: rejected before any query.
        with self.assertRaises(ValueError):
            await self._retrieve(True, fast_decode_pad=True)
        self.assertEqual(self.calls, 0)
        # Fast decode without wait-all: rejected before any query.
        with self.assertRaises(ValueError):
            await self._retrieve(False, fast_decode=True)
        self.assertEqual(self.calls, 0)

    def test_partitioned_randomized_folds_cover_sparse_mask(self):
        # Record 2064B, 1 liar (x=3) with a 2-byte equal-pair
        # mask at the very end. Chunk folds cancel, but the
        # redundancy-2 exact vector check (cycles 60-62, after
        # this test) now locates it deterministically -- a
        # stronger property; the randomized partitioned
        # functionals must still locate it in every trial.
        answered = []
        for x in range(1, 6):
            answer = bytearray(b"\x07" * 2064)
            if x == 3:
                answer[2062] ^= 0xA5
                answer[2063] ^= 0xA5
            answered.append((x, bytes(answer)))
        deterministic = pir_rpc._rs_error_candidates(
            answered, 3, 2064)
        self.assertEqual(deterministic, [(3,)])
        # Syndrome coefficient/root caches are public-(xs,k)
        # only, bounded, and never change candidates.
        self.assertEqual(deterministic, pir_rpc._rs_error_candidates(
            answered, 3, 2064))
        self.assertLessEqual(len(pir_rpc._SYNDROME_COEFF_CACHE), 16384)
        self.assertLessEqual(len(pir_rpc._CONN_ROOTS_CACHE), 16384)
        for _ in range(50):
            randomized = pir_rpc._rs_error_candidates(
                answered, 3, 2064, randomized=True)
            self.assertIn((3,), randomized)
        # Adaptive partitions (P=8/16) keep full coverage to
        # 16384B: same end sparse mask, old 4-partition sample
        # located it only 28/50 (12304B) and 19/50 (16384B).
        for size in (12304, 16384):
            answered = []
            for x in range(1, 6):
                answer = bytearray(b"\x07" * size)
                if x == 3:
                    answer[-2] ^= 0xA5
                    answer[-1] ^= 0xA5
                answered.append((x, bytes(answer)))
            self.assertEqual(
                pir_rpc._rs_error_candidates(answered, 3, size),
                [(3,)])  # exact redundancy-2 check
            for _ in range(50):
                self.assertIn((3,), pir_rpc._rs_error_candidates(
                    answered, 3, size, randomized=True))

    async def test_fast_decode_scales_to_n12_gated(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        def endpoints(count):
            return tuple(PirRpcEndpoint(
                f"wait-{i}", "127.0.0.1", 22000 + i,
                secrets.token_bytes(32), ssl_context=ctx,
                server_hostname=f"wait-{i}.test")
                for i in range(count))

        def fake(liars=(), down=(), mode="1d", crafted_liars=(),
                     scaled_liars=()):
            async def fake_query(endpoint, query, item_count,
                                 record_bytes, timeout_seconds,
                                 session=None, threshold_share_x=None,
                                 threshold_mode=None):
                self.calls += 1
                pos = int(endpoint.server_id.split("-")[1])
                if pos in down:
                    raise PirRpcError("down")
                answer = (self.reference.answer_gf256_2d(query)
                          if mode == "2d" else
                          self.reference.answer_gf256(query))
                if pos in liars:
                    digest = hashlib.sha256(
                        f"liar-{pos}".encode()).digest()
                    mask = digest * (len(answer) // len(digest) + 1)
                    answer = bytes(a ^ b for a, b in zip(answer, mask))
                if pos in crafted_liars:
                    mask = bytes(v for i in range(len(answer) // 2)
                                 for v in (0xA5 ^ i, 0xA5 ^ i))
                    answer = bytes(a ^ b for a, b in zip(answer, mask))
                if pos in scaled_liars:
                    # Distinct fold-cancelling mask per liar:
                    # dispersion heuristic must not break this.
                    mask = bytes(
                        v for i in range(len(answer) // 2)
                        for v in (0xA5 ^ i ^ (pos * 37 % 256),) * 2)
                    answer = bytes(a ^ b for a, b in zip(answer, mask))
                return answer, SNAPSHOT
            return fake_query

        async def single(count=12, threshold=6, liars=(), down=(),
                         wait_for_all=True, fast_decode=True,
                         crafted_liars=(), fast_decode_pad=False,
                         scaled_liars=()):
            self.calls = 0
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   fake(liars, down,
                                        crafted_liars=crafted_liars,
                                        scaled_liars=scaled_liars)):
                return await \
                    retrieve_experimental_pir_threshold_authenticated_encrypted(
                        endpoints(count), N, 9, epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        threshold=threshold,
                        wait_for_all=wait_for_all,
                        fast_decode=fast_decode,
                        fast_decode_pad=fast_decode_pad)

        # N=12 k=6 e=3: honest and 3 liars, 1 verification
        # (enumeration would check C(12,6)=924 subsets).
        for liars in [(), (1, 5, 11)]:
            result = await single(liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.trailer_verifications, 1)
            self.assertEqual(result.replicas_answered, 12)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        # Crafted fold-cancelling masks, 3 liars in radius:
        # randomized folds decode with 1 verification, not 924.
        result = await single(crafted_liars=(1, 5, 11))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-1", "wait-5", "wait-11"))
        # 4 liars = e+1: erasure-guess, <=2 verifications vs 924.
        result = await single(liars=(0, 4, 7, 10))
        self.assertEqual(result.record, DATA[9])
        self.assertLessEqual(result.trailer_verifications, 2)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-0", "wait-4", "wait-7", "wait-10"))
        # 5 liars = e+2: double erasure-guess (4 erased),
        # <=4 verifications vs 924, suspected exact; pad still
        # lands on the constant 925.
        for liars in [(0, 3, 5, 8, 11), (1, 2, 6, 9, 10)]:
            result = await single(liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertLessEqual(result.trailer_verifications, 4)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        result = await single(liars=(0, 3, 5, 8, 11),
                              fast_decode_pad=True)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 925)
        # 6 liars = e+3: stages fail, enumeration fallback still
        # returns the unique tag-valid record (6 honest remain).
        result = await single(liars=(0, 2, 4, 6, 8, 10))
        self.assertEqual(result.record, DATA[9])
        self.assertGreaterEqual(result.trailer_verifications, 100)
        # Pad at N=12: constant C(12,6)+1=925, honest and liars.
        for liars in [(), (1, 5, 11)]:
            result = await single(liars=liars, fast_decode_pad=True)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.trailer_verifications, 925)
        # Down 2 + 2 liars: m=10, e=2.
        result = await single(liars=(3, 7), down=(0, 10))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-3", "wait-7"))
        self.assertEqual(result.unanswered_server_ids,
                         ("wait-0", "wait-10"))
        # 2D N=12 t=2 rec=5 e=3 with 3 liars.
        self.calls = 0
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               fake(liars=(2, 6, 9), mode="2d")):
            result = await \
                retrieve_experimental_pir_threshold_2d_authenticated_encrypted(
                    endpoints(12), N, 9, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT,
                    privacy_threshold=2, wait_for_all=True,
                    fast_decode=True)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-2", "wait-6", "wait-9"))
        # Batch B=2 N=12 k=6, 3 liars: 1 verification per slot.
        self.calls = 0
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               fake(liars=(0, 4, 8))):
            result = await \
                retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    endpoints(12), N, [9, 10], epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT, batch_size=2,
                    threshold=6, wait_for_all=True, fast_decode=True)
        self.assertEqual(result.records, (DATA[9], DATA[10]))
        self.assertEqual(result.trailer_verifications, 2)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-0", "wait-4", "wait-8"))
        # N=16 k=8 e=4: honest/4 liars 1 verification, 5 liars
        # erasure-2 <=2, 6 liars erasure-4 <=4 (enumeration
        # would check C(16,8)=12870 subsets); pad = 12871.
        for liars, bound in [((), 1), ((1, 5, 9, 14), 1),
                             ((0, 3, 6, 10, 15), 2),
                             ((0, 2, 5, 8, 11, 14), 4)]:
            result = await single(count=16, threshold=8,
                                  liars=liars)
            self.assertEqual(result.record, DATA[9])
            self.assertLessEqual(result.trailer_verifications, bound)
            self.assertEqual(result.replicas_answered, 16)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"wait-{p}" for p in liars))
        result = await single(count=16, threshold=8,
                              fast_decode_pad=True)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 12871)
        # Batch B=2 N=16 k=8, 4 liars: 1 verification per slot.
        self.calls = 0
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               fake(liars=(0, 4, 8, 12))):
            result = await \
                retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    endpoints(16), N, [9, 10], epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT, batch_size=2,
                    threshold=8, wait_for_all=True, fast_decode=True)
        self.assertEqual(result.records, (DATA[9], DATA[10]))
        self.assertEqual(result.trailer_verifications, 2)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-0", "wait-4", "wait-8", "wait-12"))
        # 7 liars = e+3: direct syndrome-recurrence solve
        # (cycle 60, f=r-1), 1 verification vs enumeration
        # 12870, suspected exact.
        result = await single(count=16, threshold=8,
                              liars=(0, 2, 4, 6, 8, 10, 12))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(
            result.suspected_faulty_server_ids,
            tuple(f"wait-{p}" for p in (0, 2, 4, 6, 8, 10, 12)))
        # 7 crafted same-mask liars: syndrome is rank-1, so
        # the direct solve cannot name them; the cycle-60
        # dispersion-1 probe over the exact redundancy-2
        # largest guess finds the true candidate with 1
        # verification (was 37 in cycle 56, 21.1s/run before
        # cycle 60; bench median 1.4s after).
        result = await single(count=16, threshold=8,
                              crafted_liars=(0, 2, 4, 6, 8, 10, 12))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 1)
        self.assertEqual(
            result.suspected_faulty_server_ids,
            tuple(f"wait-{p}" for p in (0, 2, 4, 6, 8, 10, 12)))
        # Control: 7 liars with distinct fold-cancelling masks
        # (true dispersion > 1): still correct, exact suspects,
        # bounded audits, no reliance on same-mask structure.
        result = await single(count=16, threshold=8,
                              scaled_liars=(0, 2, 4, 6, 8, 10, 12))
        self.assertEqual(result.record, DATA[9])
        self.assertLessEqual(result.trailer_verifications, 64)
        self.assertEqual(
            result.suspected_faulty_server_ids,
            tuple(f"wait-{p}" for p in (0, 2, 4, 6, 8, 10, 12)))
        # 8 liars = e+4: stages fail, enumeration fallback
        # still returns the unique tag-valid record.
        result = await single(count=16, threshold=8,
                              liars=(0, 2, 4, 6, 8, 10, 12, 14))
        self.assertEqual(result.record, DATA[9])
        self.assertGreaterEqual(result.trailer_verifications, 100)
        # Gates: N=16 without fast, N=16 fast early-exit, N=17
        # fast -- all rejected before any query.
        for kwargs in ({"count": 16, "threshold": 8,
                        "fast_decode": False},
                       {"count": 16, "threshold": 8,
                        "wait_for_all": False},
                       {"count": 17, "threshold": 8}):
            with self.assertRaises(ValueError):
                await single(**kwargs)
            self.assertEqual(self.calls, 0)

    async def test_single_release_floor_vs_control(self):
        async def timed(**kwargs):
            start = time.monotonic()
            result = await self._retrieve(True, **kwargs)
            return time.monotonic() - start, result

        delays = [0, 0, 0, 1.0, 1.0]
        fast, result = await timed()
        self.assertEqual(result.record, DATA[9])
        slow, result = await timed(delays=delays)
        self.assertEqual(result.record, DATA[9])
        self.assertGreaterEqual(slow - fast, 0.5)  # control leaks
        floored_fast, result = await timed(min_duration_seconds=1.6)
        self.assertEqual(result.record, DATA[9])
        floored_slow, result = await timed(
            delays=delays, min_duration_seconds=1.6)
        self.assertEqual(result.record, DATA[9])
        for elapsed in (floored_fast, floored_slow):
            self.assertGreaterEqual(elapsed, 1.6)
            self.assertLessEqual(elapsed, 2.6)
        self.assertLessEqual(abs(floored_slow - floored_fast), 0.25)
        for bad in (-1, float("nan"), float("inf"), "1", True, 61):
            with self.assertRaises(ValueError):
                await self._retrieve(True, min_duration_seconds=bad)
            self.assertEqual(self.calls, 0)
            # 2D entry: floor validated before any query too.
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   self._fake()):
                self.calls = 0
                with self.assertRaises(ValueError):
                    await retrieve_experimental_pir_threshold_2d_authenticated_encrypted(
                        self._endpoints(), N, 9, epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        min_duration_seconds=bad)
            self.assertEqual(self.calls, 0)
        # Caller cancellation is not held by the floor.
        task = asyncio.ensure_future(self._retrieve(
            True, min_duration_seconds=5, delays=delays))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - start, 1.0)

    async def test_wait_all_verification_padding_with_down(self):
        # C(5,3)=10 verifications regardless of down count (dummy
        # padding); unique stays the real distinct count.
        for down in [(), (2,), (0, 4)]:
            result = await self._retrieve(True, down=down)
            self.assertEqual(result.record, DATA[9])
            self.assertEqual(result.replicas_answered, 5 - len(down))
            self.assertEqual(result.trailer_verifications, 10)
            self.assertEqual(result.unique_trailer_verifications, 1)
            self.assertEqual(result.suspected_faulty_server_ids, ())
        result = await self._retrieve(True, down=(0,), liars=(3,))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 10)
        self.assertEqual(result.suspected_faulty_server_ids, ("wait-3",))
        # Abort path also pads: core-level counting verifier, only
        # 2 of 5 answer (k=3), dummy verifies reach C(5,3)=10.
        queries = pir_rpc.make_experimental_threshold_queries(
            N, 9, server_count=5, threshold=3)
        counted = []
        def counting_verify(data, trailer):
            counted.append(trailer)
            return False
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(down=(0, 1, 2))):
            with self.assertRaises(ExperimentalPirAbort):
                await pir_rpc._retrieve_threshold_core(
                    self._endpoints(), N, 9, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT, queries=queries,
                    mode="gf256-shamir-v1", reconstruction=3,
                    timeout_seconds=5.0, wait_for_all=True,
                    verify_trailer=counting_verify)
        self.assertEqual(len(counted), 10)
        self.assertTrue(all(t[0] == 0 for t in counted[1:]))
        # Control: early-exit is not padded.
        result = await self._retrieve(
            False, delays=[0, 0, 0, 0.3, 0.3])
        self.assertLess(result.trailer_verifications, 10)

    async def test_dummy_padding_simulates_reconstruction_xor(self):
        # Down 3 of 5 (k=3): zero real subsets, so all 10 padded
        # verifications are dummies; each must do k scaled XORs
        # (gf256_table calls), not just a trailer verify.
        queries = pir_rpc.make_experimental_threshold_queries(
            N, 9, server_count=5, threshold=3)
        counted = []
        table_calls = []
        real_table = pir_rpc.gf256_table
        def counting_verify(data, trailer):
            counted.append(trailer)
            return False
        def counting_table(coefficient):
            table_calls.append(coefficient)
            return real_table(coefficient)
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(down=(0, 1, 2))), \
                mock.patch.object(pir_rpc, "gf256_table",
                                  counting_table):
            with self.assertRaises(ExperimentalPirAbort):
                await pir_rpc._retrieve_threshold_core(
                    self._endpoints(), N, 9, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT, queries=queries,
                    mode="gf256-shamir-v1", reconstruction=3,
                    timeout_seconds=5.0, wait_for_all=True,
                    verify_trailer=counting_verify)
        self.assertEqual(len(counted), 10)  # C(5,3)
        self.assertGreaterEqual(len(table_calls), 30)  # 10 dummies x k
        self.assertTrue(all(t[0] == 0 for t in counted))
        # Success path unchanged with padding active.
        result = await self._retrieve(True, down=(0, 4))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 10)
        self.assertEqual(result.unique_trailer_verifications, 1)
        self.assertEqual(result.suspected_faulty_server_ids, ())
        # Control: early-exit is not padded.
        result = await self._retrieve(
            False, delays=[0, 0, 0, 0.3, 0.3])
        self.assertLess(result.trailer_verifications, 10)

    async def test_unanswered_named_known_failed(self):
        result = await self._retrieve(True)
        self.assertEqual(result.unanswered_server_ids, ())
        result = await self._retrieve(True, down=(2,))
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.unanswered_server_ids, ("wait-2",))
        self.assertEqual(result.suspected_faulty_server_ids, ())
        result = await self._retrieve(True, down=(0, 4))
        self.assertEqual(result.unanswered_server_ids,
                         ("wait-0", "wait-4"))
        # Down and lying are reported separately, not conflated.
        result = await self._retrieve(True, down=(0,), liars=(3,))
        self.assertEqual(result.unanswered_server_ids, ("wait-0",))
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("wait-3",))
        # Control: early-exit cancels slow replicas; cancelled is
        # not known-unanswered, so the field stays empty.
        result = await self._retrieve(
            False, delays=[0, 0, 0, 0.3, 0.3])
        self.assertEqual(sorted(self.cancelled), [3, 4])
        self.assertEqual(result.unanswered_server_ids, ())
        # Early-exit: a replica that already failed before
        # release is known-unanswered; the cancelled slow one
        # is not listed.
        result = await self._retrieve(
            False, down=(0,),
            delays=[0, 0.05, 0.05, 0.05, 0.3])
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.unanswered_server_ids, ("wait-0",))
        self.assertEqual(self.cancelled, [4])

    async def test_abort_carries_local_diagnostics(self):
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._retrieve(True, liars=(0, 1, 2))
        abort = caught.exception
        self.assertEqual(abort.replicas_answered, 5)
        self.assertEqual(abort.unanswered_server_ids, ())
        self.assertEqual(abort.trailer_verifications, 10)  # C(5,3)
        self.assertEqual(abort.aborted_slots, 1)
        self.assertEqual(abort.slots_settled, 1)
        self.assertGreaterEqual(abort.unique_trailer_verifications, 1)
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._retrieve(True, down=(0, 1, 2))
        abort = caught.exception
        self.assertEqual(abort.replicas_answered, 2)
        self.assertEqual(abort.unanswered_server_ids,
                         ("wait-0", "wait-1", "wait-2"))
        self.assertEqual(abort.trailer_verifications, 10)  # padded
        # Control: early-exit fail-fast abort (quorum impossible)
        # is unpadded; the 3 settled failures are named, the
        # cancelled slow replicas are not.
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._retrieve(False, down=(0, 1, 2),
                                 delays=[0, 0, 0, 0.3, 0.3])
        abort = caught.exception
        self.assertLess(abort.trailer_verifications, 10)
        self.assertLess(abort.replicas_answered, 5)
        self.assertEqual(abort.unanswered_server_ids,
                         ("wait-0", "wait-1", "wait-2"))

    async def test_quantized_release_bucket_vs_control(self):
        async def timed(**kwargs):
            start = time.monotonic()
            try:
                result = await self._retrieve(True, **kwargs)
                return time.monotonic() - start, result
            except ExperimentalPirAbort:
                return time.monotonic() - start, None

        delays = [0, 0, 0, 0.4, 0.4]
        fast, _ = await timed()
        slow, _ = await timed(delays=[0, 0, 0, 1.0, 1.0])
        self.assertGreaterEqual(slow - fast, 0.5)  # control leaks
        bucket_fast, result = await timed(release_bucket_seconds=0.8)
        self.assertEqual(result.record, DATA[9])
        bucket_slow, result = await timed(
            delays=delays, release_bucket_seconds=0.8)
        self.assertEqual(result.record, DATA[9])
        for elapsed in (bucket_fast, bucket_slow):
            self.assertGreaterEqual(elapsed, 0.8)
            self.assertLessEqual(elapsed, 1.3)
        self.assertLessEqual(abs(bucket_slow - bucket_fast), 0.25)
        # Work in the second bucket releases at its end: only the
        # coarse bucket index leaks, not the exact magnitude.
        second, result = await timed(
            delays=[0, 0, 0, 1.0, 1.0], release_bucket_seconds=0.8)
        self.assertEqual(result.record, DATA[9])
        self.assertGreaterEqual(second, 1.6)
        self.assertLessEqual(second, 2.1)
        abort_control, result = await timed(liars=(0, 1, 2))
        self.assertIsNone(result)
        self.assertLess(abort_control, 0.8)
        abort_bucket, result = await timed(
            liars=(0, 1, 2), release_bucket_seconds=0.8)
        self.assertIsNone(result)
        self.assertGreaterEqual(abort_bucket, 0.8)
        # Floor between buckets rounds up to the next multiple.
        floored, result = await timed(min_duration_seconds=1.2,
                                      release_bucket_seconds=0.8)
        self.assertEqual(result.record, DATA[9])
        self.assertGreaterEqual(floored, 1.6)
        self.assertLessEqual(floored, 2.1)
        for bad in (-1, float("nan"), float("inf"), "1", True, 61):
            with self.assertRaises(ValueError):
                await self._retrieve(True, release_bucket_seconds=bad)
            self.assertEqual(self.calls, 0)
        task = asyncio.ensure_future(self._retrieve(
            True, release_bucket_seconds=5, delays=delays))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
