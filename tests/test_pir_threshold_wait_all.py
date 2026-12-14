"""Wait-all threshold PIR: constant shape + suspected-faulty ids.

Positive control: default early-exit answers 3 and cancels the 2
slow replicas; wait_for_all must answer 5 with 0 cancellations.
"""
import asyncio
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
    PirRpcError,
    augment_records_experimental,
    retrieve_experimental_pir_threshold_authenticated_encrypted,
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

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"wait-{i}", "127.0.0.1", 22000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"wait-{i}.test")
            for i in range(5))

    def _fake(self, liars=(), down=(), delays=None):
        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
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

    async def _retrieve(self, wait_for_all, **fake_kw):
        self.cancelled = []
        with mock.patch.object(pir_rpc, "_query_endpoint",
                               self._fake(**fake_kw)):
            return await retrieve_experimental_pir_threshold_authenticated_encrypted(
                self._endpoints(), N, 9, epoch=EPOCH,
                authority_key=self.authority_key, data_bytes=DATA_BYTES,
                expected_snapshot_sha256=SNAPSHOT, threshold=3,
                wait_for_all=wait_for_all)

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


if __name__ == "__main__":
    unittest.main()
