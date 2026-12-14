"""Padded batch threshold PIR: request count hides the real count.

Positive control: unpadded retrievals are distinguishable by
request count (1 vs 4 targets). Padded batches must not be.
"""
import hashlib
import itertools
import secrets
import ssl
import unittest
from unittest import mock

from anonlab import pir_rpc
from anonlab.pir_rpc import (
    ExperimentalPirAbort,
    PirRpcEndpoint,
    augment_records_experimental,
    retrieve_experimental_pir_threshold_authenticated_encrypted,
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

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"bat-{i}", "127.0.0.1", 21000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"bat-{i}.test")
            for i in range(5))

    def _fake(self, liars=()):
        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls.append((endpoint.server_id, len(query), session))
            answer = self.reference.answer_gf256(query)
            pos = int(endpoint.server_id.split("-")[1])
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, SNAPSHOT
        return fake_query

    async def _batch(self, targets, batch_size=4, liars=()):
        self.calls = []
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(liars)):
            return await \
                retrieve_experimental_pir_threshold_batch_authenticated_encrypted(
                    self._endpoints(), N, targets, epoch=EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=SNAPSHOT,
                    batch_size=batch_size, threshold=3)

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


if __name__ == "__main__":
    unittest.main()
