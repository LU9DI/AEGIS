"""RSA public-verifiable authority trailer: no secret on the client.

Positive control: an HMAC authority-key holder forges tag-valid
records at will. The RSA path must accept 0 public-only forgeries.
No privacy/ZK/proof-of-computation claim.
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
from anonlab.pir_authority_rsa import (
    augment_records_rsa_experimental,
    generate_experimental_rsa_authority_key,
    sign_experimental_record,
    verify_experimental_record_signature,
)
from anonlab.pir_rpc import (
    ExperimentalPirAbort,
    PirRpcEndpoint,
    augment_records_experimental,
    retrieve_experimental_pir_threshold_batch_rsa_authenticated_encrypted,
    retrieve_experimental_pir_threshold_rsa_authenticated_encrypted,
)
from anonlab.pir_two_server import PirReferenceServer

N, EPOCH, DATA_BYTES = 64, 7, 48
DATA = tuple(hashlib.sha256(f"rsa-rec-{i}".encode()).digest()
             + i.to_bytes(16, "big") for i in range(N))
_KEY = None


def _shared_key():
    global _KEY
    if _KEY is None:
        _KEY = generate_experimental_rsa_authority_key(2048)
    return _KEY


class RsaAuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        start = time.process_time()
        cls.private = _shared_key()
        cls.keygen_seconds = time.process_time() - start
        cls.public = cls.private.public_key
        cls.augmented = augment_records_rsa_experimental(
            DATA, epoch=EPOCH, private_key=cls.private)

    def test_keygen_and_augment_verify_64_of_64(self):
        self.assertEqual(self.private.modulus.bit_length(), 2048)
        self.assertLess(self.keygen_seconds, 60)
        self.assertEqual(self.public.signature_bytes, 256)
        ok = sum(verify_experimental_record_signature(
            self.public, epoch=EPOCH, index=i, data=DATA[i],
            signature=self.augmented[i][DATA_BYTES:]) for i in range(N))
        self.assertEqual(ok, 64)
        for epoch in (0, 2**64 - 1):
            sig = sign_experimental_record(
                self.private, epoch=epoch, index=3, data=DATA[3])
            self.assertTrue(verify_experimental_record_signature(
                self.public, epoch=epoch, index=3, data=DATA[3],
                signature=sig))

    def test_public_forgery_zero_vs_hmac_positive_control(self):
        # Positive control: HMAC key holder forges 100/100.
        authority_key = secrets.token_bytes(32)
        forged = augment_records_experimental(
            tuple(b"F" * DATA_BYTES for _ in range(100)),
            epoch=EPOCH, authority_key=authority_key)
        from anonlab.pir_rpc import _experimental_tag
        import hmac as _hmac
        control = sum(_hmac.compare_digest(
            rec[DATA_BYTES:],
            _experimental_tag(authority_key, EPOCH, i, rec[:DATA_BYTES]))
            for i, rec in enumerate(forged))
        self.assertEqual(control, 100)
        # Public-only RSA forgeries: 0 accepted.
        attempts = accepted = 0
        wrong = generate_experimental_rsa_authority_key(2048).public_key
        for i in range(N):
            sig = self.augmented[i][DATA_BYTES:]
            variants = [
                (EPOCH, i, b"X" * DATA_BYTES, sig),          # fake data
                (EPOCH, (i + 1) % N, DATA[i], sig),          # wrong index
                (EPOCH + 1, i, DATA[i], sig),                # wrong epoch
                (EPOCH, i, DATA[i],
                 bytes([sig[0] ^ 1]) + sig[1:]),             # flipped sig
                (EPOCH, i, DATA[i], sig[:-1]),               # truncated
                (EPOCH, i, DATA[i],
                 self.public.modulus.to_bytes(256, "big")),  # sig >= n
                (EPOCH, i, DATA[i], secrets.token_bytes(256)),
            ]
            for epoch, index, data, candidate in variants:
                attempts += 1
                accepted += verify_experimental_record_signature(
                    self.public, epoch=epoch, index=index, data=data,
                    signature=candidate)
            attempts += 1
            accepted += verify_experimental_record_signature(
                wrong, epoch=EPOCH, index=i, data=DATA[i], signature=sig)
        self.assertGreaterEqual(attempts, 512)
        self.assertEqual(accepted, 0)

    def test_verify_speed(self):
        sig = self.augmented[0][DATA_BYTES:]
        start = time.process_time()
        for _ in range(200):
            verify_experimental_record_signature(
                self.public, epoch=EPOCH, index=0, data=DATA[0],
                signature=sig)
        per_verify_ms = (time.process_time() - start) / 200 * 1000
        self.assertLess(per_verify_ms, 2.0)


class RsaThresholdRetrievalTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = _shared_key()
        cls.augmented = augment_records_rsa_experimental(
            DATA, epoch=EPOCH, private_key=cls.private)
        cls.snapshot = "a" * 64

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"rsa-{i}", "127.0.0.1", 20000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"rsa-{i}.test")
            for i in range(5))

    async def _retrieve(self, target, liars=()):
        reference = PirReferenceServer(self.augmented)

        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            answer = reference.answer_gf256(query)
            pos = int(endpoint.server_id.split("-")[1])
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = (digest * (len(answer) // len(digest) + 1))
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, self.snapshot

        with mock.patch.object(pir_rpc, "_query_endpoint", fake_query):
            return await \
                retrieve_experimental_pir_threshold_rsa_authenticated_encrypted(
                    self._endpoints(), N, target, epoch=EPOCH,
                    authority_public_key=self.private.public_key,
                    data_bytes=DATA_BYTES,
                    expected_snapshot_sha256=self.snapshot, threshold=3)

    async def test_honest_and_liars(self):
        for target in (0, 17, 63):
            result = await self._retrieve(target)
            self.assertEqual(result.record, DATA[target])
            self.assertEqual(result.response_bytes_per_server,
                             DATA_BYTES + 256)
            self.assertIn("public key only", result.authority)
        for liars in itertools.combinations(range(5), 1):
            result = await self._retrieve(9, liars)
            self.assertEqual(result.record, DATA[9])
        for liars in itertools.combinations(range(5), 2):
            result = await self._retrieve(9, liars)
            self.assertEqual(result.record, DATA[9])
        for liars in itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(9, liars)

class RsaBatchRetrievalTests(unittest.IsolatedAsyncioTestCase):
    # Smaller database: RSA trailer makes answers 272B; semantics
    # under test are count/shape/faults, not database size.
    BN, BDATA_BYTES = 16, 16
    BDATA = tuple(hashlib.sha256(f"rsa-batch-{i}".encode()).digest()[:16]
                  for i in range(16))

    @classmethod
    def setUpClass(cls):
        cls.private = _shared_key()
        cls.reference = PirReferenceServer(
            augment_records_rsa_experimental(
                cls.BDATA, epoch=EPOCH, private_key=cls.private))
        cls.snapshot = "d" * 64

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"rsab-{i}", "127.0.0.1", 23000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"rsab-{i}.test")
            for i in range(5))

    async def _batch(self, targets, liars=(), wait_for_all=False,
                     public_key=None, batch_size=4):
        self.calls = []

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
            return answer, self.snapshot

        with mock.patch.object(pir_rpc, "_query_endpoint", fake_query):
            return await \
                retrieve_experimental_pir_threshold_batch_rsa_authenticated_encrypted(
                    self._endpoints(), self.BN, targets, epoch=EPOCH,
                    authority_public_key=public_key
                    or self.private.public_key,
                    data_bytes=self.BDATA_BYTES,
                    expected_snapshot_sha256=self.snapshot,
                    batch_size=batch_size, threshold=3,
                    wait_for_all=wait_for_all)

    async def test_padded_count_constant_and_order(self):
        for targets in ([9], [9, 10], [9, 10, 11], [15, 0, 15, 3]):
            result = await self._batch(targets)
            self.assertEqual(len(self.calls), 20)
            self.assertTrue(all(size == self.BN
                                for _, size, _ in self.calls))
            self.assertEqual(len({c[2] for c in self.calls}), 4)
            self.assertEqual(result.records,
                             tuple(self.BDATA[t] for t in targets))
            self.assertEqual(result.response_bytes_per_server,
                             self.BDATA_BYTES + 256)
            self.assertIn("public key only", result.authority)

    async def test_wait_all_suspected_and_abort(self):
        for size in (1, 2):
            for liars in itertools.combinations(range(5), size):
                result = await self._batch([5, 12], liars=liars,
                                           wait_for_all=True)
                self.assertEqual(result.records,
                                 (self.BDATA[5], self.BDATA[12]))
                self.assertEqual(result.replicas_answered, 20)
                self.assertEqual(
                    result.suspected_faulty_server_ids,
                    tuple(f"rsab-{i}" for i in liars))
        for liars in itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._batch([5, 12], liars=liars,
                                  wait_for_all=True)
        wrong = generate_experimental_rsa_authority_key(2048).public_key
        with self.assertRaises(ExperimentalPirAbort):
            await self._batch([5], public_key=wrong)

    async def test_invalid_rejected_before_any_query(self):
        for kwargs in ({"batch_size": 1}, {"public_key": b"x" * 32},
                       {"wait_for_all": "yes"}):
            targets = [1, 2] if "batch_size" in kwargs else [1]
            with self.assertRaises(ValueError):
                await self._batch(targets, **kwargs)
            self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
