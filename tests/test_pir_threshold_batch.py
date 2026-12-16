"""Padded batch threshold PIR: request count hides the real count.

Positive control: unpadded retrievals are distinguishable by
request count (1 vs 4 targets). Padded batches must not be.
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
    retrieve_experimental_pir_threshold_authenticated_encrypted,
    make_experimental_threshold_queries,
    retrieve_experimental_pir_threshold_batch_2d_authenticated_encrypted,
    retrieve_experimental_pir_threshold_batch_authenticated_encrypted,
)
from anonlab.pir_two_server import PirReferenceServer

N, EPOCH, DATA_BYTES = 64, 7, 48
DATA = tuple(hashlib.sha256(f"batch-rec-{i}".encode()).digest()
             + i.to_bytes(16, "big") for i in range(N))
SNAPSHOT = "b" * 64


class PaddedBatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.authority_key = secrets.token_bytes(32)
        augmented = augment_records_experimental(
            DATA, epoch=EPOCH, authority_key=self.authority_key)
        self.reference = PirReferenceServer(augmented)
        self.calls = []
        self.cancelled = []

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"bat-{i}", "127.0.0.1", 21000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"bat-{i}.test")
            for i in range(5))

    def _fake(self, liars=(), delays=None, down=()):
        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls.append((endpoint.server_id, len(query), session))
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
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, SNAPSHOT
        return fake_query

    async def _batch(self, targets, batch_size=4, liars=(),
                     wait_for_all=False, delays=None,
                     min_duration_seconds=0.0, down=(),
                     release_bucket_seconds=0.0, fast_decode=False,
                     fast_decode_pad=False):
        self.calls = []
        self.cancelled = []
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(liars, delays, down)):
            return await \
                retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    self._endpoints(), N, targets, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT,
                    batch_size=batch_size, threshold=3,
                    wait_for_all=wait_for_all, fast_decode=fast_decode,
                    fast_decode_pad=fast_decode_pad,
                    min_duration_seconds=min_duration_seconds,
                    release_bucket_seconds=release_bucket_seconds)

    async def test_request_count_constant_vs_unpadded_control(self):
        # Positive control: unpadded 1 vs 4 targets -> 5 vs 20 calls.
        counts = []
        for targets in ([9], [9, 10, 11, 12]):
            self.calls = []
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   self._fake()):
                for target in targets:
                    await retrieve_experimental_pir_threshold_authenticated_encrypted(
                        self._endpoints(), N, target, epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT, threshold=3)
            counts.append(len(self.calls))
        self.assertEqual(counts, [5, 20])
        # Padded B=4: identical count/shape for r=1..4.
        for targets in ([9], [9, 10], [9, 10, 11], [9, 10, 11, 12]):
            result = await self._batch(targets)
            self.assertEqual(len(self.calls), 20)
            self.assertTrue(all(size == N for _, size, _ in self.calls))
            sessions = {session for _, _, session in self.calls}
            self.assertEqual(len(sessions), 4)  # one fresh per slot
            per_replica = {sid: sum(1 for c in self.calls if c[0] == sid)
                           for sid in {c[0] for c in self.calls}}
            self.assertEqual(set(per_replica.values()), {4})
            self.assertEqual(result.records,
                             tuple(DATA[t] for t in targets))
            self.assertEqual(result.padded_batch_size, 4)
            self.assertEqual(result.real_count, len(targets))

    async def test_order_repeats_and_liars(self):
        result = await self._batch([63, 0, 63])
        self.assertEqual(result.records, (DATA[63], DATA[0], DATA[63]))
        for liars in itertools.combinations(range(5), 2):
            result = await self._batch([5, 60], liars=liars)
            self.assertEqual(result.records, (DATA[5], DATA[60]))
        for liars in itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._batch([5, 60], liars=liars)

    async def test_invalid_rejected_before_any_query(self):
        for bad_floor in (-1, float("nan"), float("inf"), "1", True, 61):
            self.calls = []
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   self._fake()):
                with self.assertRaises(ValueError):
                    await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                        self._endpoints(), N, [1], epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        batch_size=4, threshold=3,
                        min_duration_seconds=bad_floor)
            self.assertEqual(self.calls, [])
        for targets, batch_size in [([1, 2], 1), ([1], 0), ([1], 17),
                                    ([N], 4), ([], 4)]:
            self.calls = []
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   self._fake()):
                with self.assertRaises(ValueError):
                    await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                        self._endpoints(), N, targets, epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        batch_size=batch_size, threshold=3)
            self.assertEqual(self.calls, [])

    async def test_wait_all_constant_shape_vs_early_exit_control(self):
        delays = [0, 0, 0, 0.3, 0.3]
        control = await self._batch([9], delays=delays)
        self.assertLess(control.replicas_answered, 20)
        self.assertTrue(self.cancelled)
        for targets in ([9], [9, 10], [9, 10, 11], [9, 10, 11, 12]):
            result = await self._batch(targets, wait_for_all=True,
                                       delays=delays)
            self.assertEqual(result.replicas_answered, 20)
            self.assertEqual(self.cancelled, [])
            self.assertEqual(len(self.calls), 20)
            self.assertEqual(result.records,
                             tuple(DATA[t] for t in targets))
            self.assertEqual(result.suspected_faulty_server_ids, ())

    async def test_release_floor_timing_vs_control(self):
        delays = [0, 0, 0, 1.0, 1.0]

        async def timed(**kwargs):
            start = time.monotonic()
            result = await self._batch([9], wait_for_all=True, **kwargs)
            return time.monotonic() - start, result

        fast, result = await timed()
        self.assertEqual(result.records, (DATA[9],))
        slow, _ = await timed(delays=delays)
        self.assertGreaterEqual(slow - fast, 0.2)  # control leaks
        floored_fast, result = await timed(min_duration_seconds=1.6)
        self.assertEqual(len(self.calls), 20)
        self.assertEqual(result.records, (DATA[9],))
        floored_slow, _ = await timed(delays=delays,
                                      min_duration_seconds=1.6)
        for elapsed in (floored_fast, floored_slow):
            self.assertGreaterEqual(elapsed, 1.6)
            self.assertLessEqual(elapsed, 2.6)
        self.assertLessEqual(abs(floored_slow - floored_fast), 0.25)

    async def test_wait_all_suspected_union_exact(self):
        for size in (1, 2):
            for liars in itertools.combinations(range(5), size):
                result = await self._batch([5, 60], liars=liars,
                                           wait_for_all=True)
                self.assertEqual(result.records, (DATA[5], DATA[60]))
                self.assertEqual(
                    result.suspected_faulty_server_ids,
                    tuple(f"bat-{i}" for i in liars))
                self.assertEqual(result.replicas_answered, 20)
        for liars in itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._batch([5, 60], liars=liars,
                                  wait_for_all=True)
        self.calls = []
        with mock.patch.object(pir_rpc, "_query_endpoint", self._fake()):
            with self.assertRaises(ValueError):
                await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    self._endpoints(), N, [1], epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT, batch_size=4,
                    threshold=3, wait_for_all="yes")
        self.assertEqual(self.calls, [])

    async def test_wait_all_batch_verification_padding_with_down(self):
        # B=4 slots x C(5,3)=10, padded per slot with 1 replica down.
        result = await self._batch([9], wait_for_all=True, down=(2,))
        self.assertEqual(result.records, (DATA[9],))
        self.assertEqual(result.replicas_answered, 16)
        self.assertEqual(result.trailer_verifications, 40)
        self.assertEqual(result.unique_trailer_verifications, 4)
        self.assertEqual(result.suspected_faulty_server_ids, ())


    async def test_fast_decode_batch_one_verification_per_slot(self):
        # Control: default wait-all B=4 x C(5,3)=40 verifications.
        result = await self._batch([9], wait_for_all=True)
        self.assertEqual(result.trailer_verifications, 40)
        for liars in [(), (2,)]:
            result = await self._batch([9, 10], wait_for_all=True,
                                       fast_decode=True, liars=liars)
            self.assertEqual(result.records, (DATA[9], DATA[10]))
            self.assertEqual(result.trailer_verifications, 4)
            self.assertEqual(result.replicas_answered, 20)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"bat-{p}" for p in liars))
        result = await self._batch([9], wait_for_all=True,
                                   fast_decode=True, down=(2,))
        self.assertEqual(result.records, (DATA[9],))
        self.assertEqual(result.trailer_verifications, 4)
        self.assertEqual(result.replicas_answered, 16)
        self.assertEqual(result.unanswered_server_ids, ("bat-2",))
        # 2 liars = e+1 per slot at m=k+2: fallback enumeration.
        result = await self._batch([9, 10], wait_for_all=True,
                                   fast_decode=True, liars=(1, 3))
        self.assertEqual(result.records, (DATA[9], DATA[10]))
        self.assertGreaterEqual(result.trailer_verifications, 40)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("bat-1", "bat-3"))
        # 3 liars: aggregated abort over all settled slots.
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._batch([9], wait_for_all=True,
                              fast_decode=True, liars=(0, 1, 2))
        self.assertEqual(caught.exception.slots_settled, 4)
        self.assertEqual(caught.exception.aborted_slots, 4)
        self.assertGreaterEqual(
            caught.exception.trailer_verifications, 40)
        # Pad: B=2 slots x (C(5,3)+1) = 22 verifications.
        result = await self._batch([9, 10], batch_size=2,
                                   wait_for_all=True, fast_decode=True,
                                   fast_decode_pad=True, liars=(2,))
        self.assertEqual(result.records, (DATA[9], DATA[10]))
        self.assertEqual(result.trailer_verifications, 22)
        with self.assertRaises(ValueError):
            await self._batch([9], fast_decode=True)
        self.assertEqual(self.calls, [])

    async def test_wait_all_batch_unanswered_union(self):
        result = await self._batch([9], wait_for_all=True, down=(2,))
        self.assertEqual(result.records, (DATA[9],))
        self.assertEqual(result.replicas_answered, 16)
        self.assertEqual(result.unanswered_server_ids, ("bat-2",))
        self.assertEqual(result.suspected_faulty_server_ids, ())
        result = await self._batch([9], wait_for_all=True)
        self.assertEqual(result.unanswered_server_ids, ())
        # Control: early-exit with only cancelled slow replicas
        # leaves it empty (cancelled != down).
        result = await self._batch(
            [9], delays=[0, 0, 0, 0.3, 0.3])
        self.assertEqual(result.unanswered_server_ids, ())
        # Early-exit: settled failure named via slot union,
        # cancelled slow replica not listed.
        result = await self._batch(
            [9], down=(2,), delays=[0.05, 0.05, 0, 0.05, 0.3])
        self.assertEqual(result.records, (DATA[9],))
        self.assertEqual(result.unanswered_server_ids, ("bat-2",))

    async def test_wait_all_batch_abort_aggregate_diagnostics(self):
        # All 4 slots abort: diagnostics aggregate over settled
        # slots, not just the first abort (5/10 per slot).
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._batch([9], wait_for_all=True,
                              liars=(0, 1, 2))
        abort = caught.exception
        self.assertEqual(abort.replicas_answered, 20)
        self.assertEqual(abort.unanswered_server_ids, ())
        self.assertEqual(abort.trailer_verifications, 40)
        self.assertEqual(abort.aborted_slots, 4)
        self.assertEqual(abort.slots_settled, 4)
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._batch([9], wait_for_all=True,
                              down=(0, 1, 2))
        abort = caught.exception
        self.assertEqual(abort.replicas_answered, 8)
        self.assertEqual(abort.unanswered_server_ids,
                         ("bat-0", "bat-1", "bat-2"))
        self.assertEqual(abort.trailer_verifications, 40)
        self.assertEqual(abort.aborted_slots, 4)
        self.assertEqual(abort.slots_settled, 4)
        # Early-exit: aggregates whichever slots settled before
        # cancellation (count is timing-dependent here; exact
        # settled counts are pinned by the per-session fake in
        # test_early_exit_batch_aggregates_settled_slots).
        with self.assertRaises(ExperimentalPirAbort) as caught:
            await self._batch([9], liars=(0, 1, 2))
        abort = caught.exception
        self.assertGreaterEqual(abort.slots_settled, 1)
        self.assertEqual(abort.aborted_slots, abort.slots_settled)
        self.assertEqual(abort.replicas_answered,
                         5 * abort.slots_settled)
        self.assertEqual(abort.trailer_verifications,
                         10 * abort.slots_settled)

    async def test_wait_all_batch_one_abort_aggregates_successes(self):
        # First session: 3 liars -> aborts. Other sessions honest
        # slow -> succeed. Aggregate must count success slots too.
        sessions = []

        async def fake_query(endpoint, query, item_count,
                             record_bytes, timeout_seconds,
                             session=None, threshold_share_x=None,
                             threshold_mode=None):
            if session not in sessions:
                sessions.append(session)
            pos = int(endpoint.server_id.split("-")[1])
            first = session == sessions[0]
            if not first:
                await asyncio.sleep(0.2)
            answer = self.reference.answer_gf256(query)
            if first and pos in (0, 1, 2):
                digest = hashlib.sha256(
                    f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, SNAPSHOT

        with mock.patch.object(pir_rpc, "_query_endpoint",
                               fake_query):
            with self.assertRaises(ExperimentalPirAbort) as caught:
                await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    self._endpoints(), N, [9], epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT,
                    batch_size=4, threshold=3, wait_for_all=True)
        abort = caught.exception
        self.assertEqual(abort.replicas_answered, 20)
        self.assertEqual(abort.trailer_verifications, 40)
        self.assertEqual(abort.aborted_slots, 1)
        self.assertEqual(abort.slots_settled, 4)
        self.assertEqual(abort.unanswered_server_ids, ())

    async def test_early_exit_batch_aggregates_settled_slots(self):
        # Session 0: honest fast (succeeds). Session 1: 3 liars
        # after 0.1s (aborts). Sessions 2-3: honest slow 0.4s.
        async def run(wait_for_all):
            sessions = []

            async def fake_query(endpoint, query, item_count,
                                 record_bytes, timeout_seconds,
                                 session=None,
                                 threshold_share_x=None,
                                 threshold_mode=None):
                if session not in sessions:
                    sessions.append(session)
                slot = sessions.index(session)
                pos = int(endpoint.server_id.split("-")[1])
                if slot == 1:
                    await asyncio.sleep(0.1)
                elif slot > 1:
                    await asyncio.sleep(0.4)
                answer = self.reference.answer_gf256(query)
                if slot == 1 and pos in (0, 1, 2):
                    digest = hashlib.sha256(
                        f"liar-{pos}".encode()).digest()
                    mask = digest * (len(answer) // len(digest) + 1)
                    answer = bytes(a ^ b for a, b in
                                   zip(answer, mask))
                return answer, SNAPSHOT

            start = time.monotonic()
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   fake_query):
                with self.assertRaises(
                        ExperimentalPirAbort) as caught:
                    await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                        self._endpoints(), N, [9], epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        batch_size=4, threshold=3,
                        wait_for_all=wait_for_all)
            return time.monotonic() - start, caught.exception

        elapsed, abort = await run(False)
        self.assertLess(elapsed, 0.4)
        self.assertEqual(abort.aborted_slots, 1)
        self.assertEqual(abort.slots_settled, 2)
        self.assertGreaterEqual(abort.replicas_answered, 8)
        self.assertGreaterEqual(abort.trailer_verifications, 11)
        # Wait-all settles all 4 (unchanged from cycle 42).
        elapsed, abort = await run(True)
        self.assertGreaterEqual(elapsed, 0.4)
        self.assertEqual(abort.aborted_slots, 1)
        self.assertEqual(abort.slots_settled, 4)
        self.assertEqual(abort.replicas_answered, 20)
        self.assertEqual(abort.trailer_verifications, 40)
        # Caller cancellation early-exit: immediate, not an abort.
        # Only 2 fast replicas (< threshold 3), so the batch cannot
        # settle before the cancel; with 3 fast it races completion
        # on fast machines and cancel() lands on a done task.
        task = asyncio.ensure_future(self._batch(
            [9], delays=[0, 0, 2.0, 2.0, 2.0]))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - start, 1.0)

    async def test_batch_release_bucket_invalid_and_timing(self):
        for bad in (-1, float("nan"), float("inf"), "1", True, 61):
            with self.assertRaises(ValueError):
                await self._batch([9], release_bucket_seconds=bad)
            self.assertEqual(self.calls, [])
        start = time.monotonic()
        result = await self._batch([9], wait_for_all=True,
                                   release_bucket_seconds=0.8)
        elapsed = time.monotonic() - start
        self.assertEqual(result.records, (DATA[9],))
        self.assertGreaterEqual(elapsed, 0.8)
        self.assertLessEqual(elapsed, 1.3)


    async def test_wait_all_batch_settles_all_slots_on_abort(self):
        # First session seen: fast, 3 liars -> that slot aborts.
        # Other sessions: honest but slow (0.4s). Wait-all must not
        # cancel the slow siblings when the fast slot aborts.
        async def run(wait_for_all):
            sessions = []
            cancelled = []
            calls = []

            async def fake_query(endpoint, query, item_count,
                                 record_bytes, timeout_seconds,
                                 session=None, threshold_share_x=None,
                                 threshold_mode=None):
                if session not in sessions:
                    sessions.append(session)
                calls.append(session)
                pos = int(endpoint.server_id.split("-")[1])
                first = session == sessions[0]
                try:
                    if not first:
                        await asyncio.sleep(0.4)
                except asyncio.CancelledError:
                    cancelled.append(pos)
                    raise
                answer = self.reference.answer_gf256(query)
                if first and pos in (0, 1, 2):
                    digest = hashlib.sha256(
                        f"liar-{pos}".encode()).digest()
                    mask = digest * (len(answer) // len(digest) + 1)
                    answer = bytes(a ^ b for a, b in
                                   zip(answer, mask))
                return answer, SNAPSHOT

            endpoints = self._endpoints()
            start = time.monotonic()
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   fake_query):
                with self.assertRaises(
                        ExperimentalPirAbort) as caught:
                    await retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                        endpoints, N, [9], epoch=EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=DATA_BYTES,
                        expected_snapshot_sha256=SNAPSHOT,
                        batch_size=4, threshold=3,
                        wait_for_all=wait_for_all)
            return (time.monotonic() - start, cancelled, calls,
                    caught.exception)

        elapsed, cancelled, calls, abort = await run(True)
        self.assertGreaterEqual(elapsed, 0.4)
        self.assertEqual(cancelled, [])
        self.assertEqual(len(calls), 20)
        self.assertEqual(abort.slots_settled, 4)
        self.assertEqual(abort.aborted_slots, 1)
        # Control: early-exit abort cancels/distinguishes, and
        # only the settled abort slot is aggregated.
        elapsed, cancelled, calls, abort = await run(False)
        self.assertTrue(cancelled or elapsed < 0.4)
        self.assertEqual(abort.slots_settled, 1)
        self.assertEqual(abort.aborted_slots, 1)
        self.assertEqual(abort.replicas_answered, 5)
        self.assertEqual(abort.trailer_verifications, 10)
        # Caller cancellation still immediate under wait-all.
        task = asyncio.ensure_future(self._batch(
            [9], wait_for_all=True, delays=[0, 0, 0, 2.0, 2.0]))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - start, 1.0)


class PaddedBatch2dTests(unittest.IsolatedAsyncioTestCase):
    BN = 4096
    BDATA = tuple(hashlib.sha256(i.to_bytes(4, "big")).digest()
                  + i.to_bytes(16, "big") for i in range(BN))

    @classmethod
    def setUpClass(cls):
        cls.authority_key = secrets.token_bytes(32)
        cls.reference = PirReferenceServer(augment_records_experimental(
            cls.BDATA, epoch=EPOCH, authority_key=cls.authority_key))

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"bat2-{i}", "127.0.0.1", 24000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"bat2-{i}.test")
            for i in range(8))

    async def _batch2d(self, targets, liars=(), wait_for_all=False,
                       batch_size=4, privacy_threshold=2):
        self.calls = []

        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls.append((endpoint.server_id, len(query), session,
                               threshold_mode))
            answer = self.reference.answer_gf256_2d(query)
            pos = int(endpoint.server_id.split("-")[1])
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, SNAPSHOT

        with mock.patch.object(pir_rpc, "_query_endpoint", fake_query):
            return await \
                retrieve_experimental_pir_threshold_batch_2d_authenticated_encrypted(
                    self._endpoints(), self.BN, targets, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT,
                    batch_size=batch_size,
                    privacy_threshold=privacy_threshold,
                    wait_for_all=wait_for_all)

    async def test_query_32x_smaller_count_constant(self):
        # Positive control: 1D query for n=4096 is 4096 bytes.
        control = make_experimental_threshold_queries(
            self.BN, 9, server_count=5, threshold=3)
        self.assertEqual(len(control[0][1]), 4096)
        for targets in ([9], [9, 10], [9, 10, 11],
                        [4095, 0, 4095, 123]):
            result = await self._batch2d(targets)
            self.assertEqual(len(self.calls), 32)
            self.assertTrue(all(size == 128 for _, size, _, _ in self.calls))
            self.assertTrue(all(mode == "gf256-shamir-2d-v1"
                                for *_, mode in self.calls))
            self.assertEqual(len({c[2] for c in self.calls}), 4)
            self.assertEqual(result.records,
                             tuple(self.BDATA[t] for t in targets))
            self.assertEqual(result.query_bytes_per_server, 128)
            self.assertEqual(result.threshold, 5)
            self.assertEqual(result.privacy_threshold, 2)
            self.assertEqual(result.collusion_threshold, 2)

    async def test_wait_all_suspected_and_fault_tolerance(self):
        for size in (1, 2):
            for liars in itertools.combinations(range(8), size):
                result = await self._batch2d([5, 4000], liars=liars,
                                             wait_for_all=True)
                self.assertEqual(result.records,
                                 (self.BDATA[5], self.BDATA[4000]))
                self.assertEqual(result.replicas_answered, 32)
                self.assertEqual(
                    result.suspected_faulty_server_ids,
                    tuple(f"bat2-{i}" for i in liars))
        # 3 liars = N-(2t+1) tolerated; 4 abort, no partial records.
        for liars in [(0, 1, 2), (3, 5, 7), (0, 4, 7)]:
            result = await self._batch2d([5, 4000], liars=liars,
                                         wait_for_all=True)
            self.assertEqual(result.records,
                             (self.BDATA[5], self.BDATA[4000]))
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"bat2-{i}" for i in liars))
        for liars in [(0, 1, 2, 3), (4, 5, 6, 7), (0, 2, 5, 7)]:
            with self.assertRaises(ExperimentalPirAbort):
                await self._batch2d([5, 4000], liars=liars,
                                    wait_for_all=True)

    async def test_invalid_rejected_before_any_query(self):
        for kwargs, targets in [
                ({"privacy_threshold": 1}, [1]),
                ({"privacy_threshold": 4}, [1]),
                ({"batch_size": 1}, [1, 2]),
                ({"wait_for_all": "yes"}, [1])]:
            with self.assertRaises(ValueError):
                await self._batch2d(targets, **kwargs)
            self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
