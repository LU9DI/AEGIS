"""Integration tests for the EXPERIMENTAL integrated PIR component.

Real path: authority-augmented records served by two authenticated RPC
replicas, fresh uniform masks inside the RPC client, epoch+index tag
verified client-side, fail-closed abort returning no record. No privacy,
ZK, or maturity claim; intra-pair collusion still recovers the index.
"""
from __future__ import annotations

import asyncio
import inspect
import secrets
import unittest

from anonlab.pir_experimental import (
    TAG_BYTES,
    ExperimentalPirAbort,
    augment_records,
    retrieve_experimental_pir,
)
from anonlab.pir_rpc import AuthenticatedPirRpcServer, PirRpcEndpoint

N, EPOCH = 8, 7
DATA = tuple(bytes([i + 1, i ^ 0xA5, 255 - i, i ^ 0x3C]) for i in range(N))
OLD_DATA = tuple(bytes([200 - i, i ^ 0x5A, i, 0xF0 ^ i]) for i in range(N))


class ExperimentalPirIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            DATA, epoch=EPOCH, authority_key=self.authority_key)
        self.augmented_old = augment_records(
            OLD_DATA, epoch=EPOCH - 1, authority_key=self.authority_key)
        self.key_a, self.key_b = secrets.token_bytes(32), secrets.token_bytes(32)
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.server_a = await AuthenticatedPirRpcServer(
            self.augmented, server_id="replica-a",
            shared_key=self.key_a, **kw).start()
        self.server_b = await AuthenticatedPirRpcServer(
            self.augmented, server_id="replica-b",
            shared_key=self.key_b, **kw).start()
        self.endpoints = (
            PirRpcEndpoint("replica-a", "127.0.0.1",
                           self.server_a.port, self.key_a),
            PirRpcEndpoint("replica-b", "127.0.0.1",
                           self.server_b.port, self.key_b),
        )
        self.pinned = self.server_a.snapshot_sha256
        self._orig_answer = self.server_b._reference.answer

    async def asyncTearDown(self) -> None:
        await asyncio.gather(self.server_a.close(), self.server_b.close())

    async def _retrieve(self, target, **overrides):
        kw = dict(epoch=EPOCH, authority_key=self.authority_key,
                  data_bytes=len(DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(overrides)
        return await retrieve_experimental_pir(
            self.endpoints, N, target, **kw)

    def _tamper_b(self, delta: bytes | None) -> None:
        if delta is None:
            self.server_b._reference.answer = self._orig_answer
        else:
            orig = self._orig_answer
            self.server_b._reference.answer = lambda q, d=delta: bytes(
                x ^ y for x, y in zip(orig(q), d, strict=True))

    async def test_honest_retrieval_all_indices(self):
        for target in range(N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, DATA[target])
            self.assertEqual(result.epoch, EPOCH)
            self.assertEqual(result.response_bytes_per_server,
                             len(DATA[0]) + TAG_BYTES)
            self.assertTrue(result.experimental)
            self.assertFalse(result.is_production_secure)

    async def test_bit_flip_aborts_with_no_record(self):
        for pos in (0, 5, (len(DATA[0]) + TAG_BYTES) * 8 - 1):
            delta = (1 << pos).to_bytes(len(DATA[0]) + TAG_BYTES, "little")
            self._tamper_b(delta)
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(3)
        self._tamper_b(None)
        self.assertEqual((await self._retrieve(3)).record, DATA[3])

    async def test_guess_and_stale_transforms_abort(self):
        for target in range(N):
            guess = bytes(x ^ y for x, y in zip(
                self.augmented[target],
                self.augmented[(target + 1) % N], strict=True))
            stale = bytes(x ^ y for x, y in zip(
                self.augmented[target], self.augmented_old[target],
                strict=True))
            for delta in (guess, stale):
                self._tamper_b(delta)
                with self.assertRaises(ExperimentalPirAbort):
                    await self._retrieve(target)
        self._tamper_b(None)

    async def test_wrong_epoch_or_authority_key_aborts(self):
        with self.assertRaises(ExperimentalPirAbort):
            await self._retrieve(2, epoch=EPOCH - 1)
        with self.assertRaises(ExperimentalPirAbort):
            await self._retrieve(2, authority_key=secrets.token_bytes(32))

    async def test_misconfiguration_sends_no_query(self):
        before = (self.server_a.aggregate_stats["requests_accepted"],
                  self.server_b.aggregate_stats["requests_accepted"])
        # Authority key held by a replica, and unpinned snapshot: both must
        # fail locally, before either replica sees a mask.
        with self.assertRaises(ValueError):
            await self._retrieve(1, authority_key=self.key_b)
        with self.assertRaises(ValueError):
            await self._retrieve(1, expected_snapshot_sha256=None)
        with self.assertRaises(ValueError):
            await self._retrieve(1, epoch=True)
        after = (self.server_a.aggregate_stats["requests_accepted"],
                 self.server_b.aggregate_stats["requests_accepted"])
        self.assertEqual(before, after)

    def test_no_rng_parameter_and_augment_validation(self):
        # Fresh uniform masks only: no seeded RNG can be injected here.
        self.assertNotIn("rng", inspect.signature(
            retrieve_experimental_pir).parameters)
        with self.assertRaises(ValueError):
            augment_records(DATA, epoch=EPOCH, authority_key=b"short")
        with self.assertRaises(ValueError):
            augment_records(DATA, epoch=EPOCH, authority_key=b"\x01" * 32)
        with self.assertRaises(ValueError):
            augment_records((b"a", b"bb"), epoch=EPOCH,
                            authority_key=self.authority_key)
        with self.assertRaises(ValueError):
            augment_records(DATA, epoch=-1,
                            authority_key=self.authority_key)


if __name__ == "__main__":
    unittest.main()
