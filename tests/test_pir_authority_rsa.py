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
    PirRpcError,
    augment_records_experimental,
    make_experimental_threshold_queries,
    retrieve_experimental_pir_threshold_batch_rsa_2d_authenticated_encrypted,
    retrieve_experimental_pir_threshold_batch_rsa_authenticated_encrypted,
    retrieve_experimental_pir_threshold_rsa_2d_authenticated_encrypted,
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

    async def _retrieve(self, target, liars=(), wait_for_all=False,
                        min_duration_seconds=0.0):
        self.calls = 0
        reference = PirReferenceServer(self.augmented)

        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls += 1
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
                    expected_snapshot_sha256=self.snapshot, threshold=3,
                    wait_for_all=wait_for_all,
                    min_duration_seconds=min_duration_seconds)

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

    async def test_wait_all_verification_count_constant(self):
        result = await self._retrieve(9, wait_for_all=True)
        self.assertEqual(result.record, DATA[9])
        self.assertEqual(result.trailer_verifications, 10)  # C(5,3)
        result = await self._retrieve(9, liars=(1, 3), wait_for_all=True)
        self.assertEqual(result.trailer_verifications, 10)
        self.assertEqual(result.suspected_faulty_server_ids,
                         ("rsa-1", "rsa-3"))

    async def test_single_release_floor_success_abort_invalid(self):
        async def timed(**kwargs):
            start = time.monotonic()
            try:
                result = await self._retrieve(9, wait_for_all=True,
                                              **kwargs)
                return time.monotonic() - start, result
            except ExperimentalPirAbort:
                return time.monotonic() - start, None

        elapsed, result = await timed(min_duration_seconds=0.8)
        self.assertGreaterEqual(elapsed, 0.8)
        self.assertEqual(result.record, DATA[9])
        abort_control, result = await timed(liars=(0, 1, 2))
        self.assertIsNone(result)
        self.assertLess(abort_control, 0.8)
        abort_floored, result = await timed(
            liars=(0, 1, 2), min_duration_seconds=0.8)
        self.assertIsNone(result)
        self.assertGreaterEqual(abort_floored, 0.8)
        for bad in (-1, float("nan"), float("inf"), "1", True, 61):
            with self.assertRaises(ValueError):
                await self._retrieve(9, min_duration_seconds=bad)
            self.assertEqual(self.calls, 0)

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


class RsaBatch2dRetrievalTests(unittest.IsolatedAsyncioTestCase):
    # RSA trailer (256B) + 2D query: n=256 -> 32B/slot vs 256B 1D.
    BN, BDATA_BYTES = 256, 16
    BDATA = tuple(hashlib.sha256(f"rsa-batch2d-{i}".encode()).digest()[:16]
                  for i in range(BN))

    @classmethod
    def setUpClass(cls):
        cls.private = _shared_key()
        cls.reference = PirReferenceServer(
            augment_records_rsa_experimental(
                cls.BDATA, epoch=EPOCH, private_key=cls.private))
        cls.snapshot = "e" * 64

    def _endpoints(self):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return tuple(PirRpcEndpoint(
            f"rsab2-{i}", "127.0.0.1", 25000 + i, secrets.token_bytes(32),
            ssl_context=ctx, server_hostname=f"rsab2-{i}.test")
            for i in range(8))

    async def _batch(self, targets, liars=(), wait_for_all=False,
                     public_key=None, batch_size=4, privacy_threshold=2,
                     delays=None, min_duration_seconds=0.0,
                     fast_decode=False):
        self.calls = []

        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls.append((endpoint.server_id, len(query), session,
                               threshold_mode))
            pos = int(endpoint.server_id.split("-")[1])
            if delays and delays[pos]:
                await asyncio.sleep(delays[pos])
            answer = self.reference.answer_gf256_2d(query)
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, self.snapshot

        with mock.patch.object(pir_rpc, "_query_endpoint", fake_query):
            return await \
                retrieve_experimental_pir_threshold_batch_rsa_2d_authenticated_encrypted(
                    self._endpoints(), self.BN, targets, epoch=EPOCH,
                    authority_public_key=public_key
                    or self.private.public_key,
                    data_bytes=self.BDATA_BYTES,
                    expected_snapshot_sha256=self.snapshot,
                    batch_size=batch_size,
                    privacy_threshold=privacy_threshold,
                    wait_for_all=wait_for_all, fast_decode=fast_decode,
                    min_duration_seconds=min_duration_seconds)

    async def test_query_8x_smaller_count_constant_and_order(self):
        control = make_experimental_threshold_queries(
            self.BN, 9, server_count=5, threshold=3)
        self.assertEqual(len(control[0][1]), 256)
        for targets in ([9], [9, 10], [9, 10, 11],
                        [255, 0, 255, 123]):
            result = await self._batch(targets)
            self.assertEqual(len(self.calls), 32)
            self.assertTrue(all(size == 32 for _, size, _, _ in self.calls))
            self.assertTrue(all(mode == "gf256-shamir-2d-v1"
                                for *_, mode in self.calls))
            self.assertEqual(len({c[2] for c in self.calls}), 4)
            self.assertEqual(result.records,
                             tuple(self.BDATA[t] for t in targets))
            self.assertEqual(result.query_bytes_per_server, 32)
            self.assertEqual(result.response_bytes_per_server,
                             self.BDATA_BYTES + 256)
            self.assertEqual(result.threshold, 5)
            self.assertEqual(result.privacy_threshold, 2)
            self.assertIn("public key only", result.authority)

    async def test_wait_all_suspected_faults_and_wrong_key(self):
        for size in (1, 2):
            for liars in itertools.combinations(range(8), size):
                result = await self._batch([5, 200], liars=liars,
                                           wait_for_all=True)
                self.assertEqual(result.records,
                                 (self.BDATA[5], self.BDATA[200]))
                self.assertEqual(result.replicas_answered, 32)
                self.assertEqual(
                    result.suspected_faulty_server_ids,
                    tuple(f"rsab2-{i}" for i in liars))
        for liars in [(0, 1, 2), (3, 5, 7), (0, 4, 7)]:
            result = await self._batch([5, 200], liars=liars,
                                       wait_for_all=True)
            self.assertEqual(result.records,
                             (self.BDATA[5], self.BDATA[200]))
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"rsab2-{i}" for i in liars))
        for liars in [(0, 1, 2, 3), (4, 5, 6, 7), (0, 2, 5, 7)]:
            with self.assertRaises(ExperimentalPirAbort):
                await self._batch([5, 200], liars=liars,
                                  wait_for_all=True)
        wrong = generate_experimental_rsa_authority_key(2048).public_key
        with self.assertRaises(ExperimentalPirAbort):
            await self._batch([5], public_key=wrong)

    async def test_release_floor_timing_vs_control(self):
        # Floor above measured RSA+2D batch work (~0.77s profiled):
        # success and abort both released no earlier than 1.5s.
        async def timed(**kwargs):
            start = time.monotonic()
            try:
                result = await self._batch([5, 200], wait_for_all=True,
                                           **kwargs)
                return time.monotonic() - start, result
            except ExperimentalPirAbort:
                return time.monotonic() - start, None

        elapsed, result = await timed(min_duration_seconds=1.5)
        self.assertGreaterEqual(elapsed, 1.5)
        self.assertLessEqual(elapsed, 2.2)
        self.assertEqual(len(self.calls), 32)
        self.assertEqual(result.records,
                         (self.BDATA[5], self.BDATA[200]))
        abort_control, result = await timed(liars=(0, 1, 2, 3))
        self.assertIsNone(result)
        self.assertLess(abort_control, 1.5)
        abort_floored, result = await timed(
            liars=(0, 1, 2, 3), min_duration_seconds=1.5)
        self.assertIsNone(result)
        self.assertGreaterEqual(abort_floored, 1.5)
        for bad in (-1, float("nan"), float("inf"), "1", True, 61):
            with self.assertRaises(ValueError):
                await self._batch([1], min_duration_seconds=bad)
            self.assertEqual(self.calls, [])
        # Caller cancellation is not held by the floor.
        task = asyncio.ensure_future(self._batch(
            [5], wait_for_all=True,
            delays=[0, 0, 0, 0, 0, 0, 0.5, 0.5],
            min_duration_seconds=5))
        await asyncio.sleep(0.05)
        start = time.monotonic()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertLess(time.monotonic() - start, 1.0)

    async def test_fast_decode_rsa_2d_batch_4_vs_224(self):
        # Default wait-all: B=4 x C(8,5)=224 RSA verifications.
        # Fast decode (e=floor((8-5)/2)=1): 1 per slot.
        for liars in [(), (6,)]:
            result = await self._batch([5, 200], liars=liars,
                                       wait_for_all=True,
                                       fast_decode=True)
            self.assertEqual(result.records,
                             (self.BDATA[5], self.BDATA[200]))
            self.assertEqual(result.trailer_verifications, 4)
            self.assertEqual(result.unique_trailer_verifications, 4)
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"rsab2-{i}" for i in liars))

    async def test_wait_all_verification_count_constant_vs_control(self):
        for liars in [(), (0,), (1, 6), (0, 3, 7)]:
            result = await self._batch([5, 200], liars=liars,
                                       wait_for_all=True)
            self.assertEqual(result.records,
                             (self.BDATA[5], self.BDATA[200]))
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"rsab2-{i}" for i in liars))
            # C(8,5) subsets per slot x B=4, liar-independent.
            self.assertEqual(result.trailer_verifications, 224)
            if not liars:
                # Honest: every subset reconstructs the same blob.
                self.assertEqual(result.unique_trailer_verifications, 4)
            if len(liars) == 3:
                # Lying subsets reconstruct distinct garbage: dedup
                # would save ~nothing here and break constant work.
                self.assertGreater(
                    result.unique_trailer_verifications, 100)
        # Positive control: early-exit count leaks liar placement
        # under staggered arrivals (B=1, 0.05s spacing).
        delays = [0.05 * i for i in range(8)]
        honest = await self._batch([5], batch_size=1, delays=delays)
        self.assertEqual(honest.records, (self.BDATA[5],))
        self.assertLess(honest.trailer_verifications, 56)
        lying = await self._batch([5], batch_size=1, liars=(0, 1),
                                  delays=delays)
        self.assertEqual(lying.records, (self.BDATA[5],))
        self.assertGreater(lying.trailer_verifications,
                           honest.trailer_verifications)

    async def _single(self, target, liars=(), wait_for_all=False,
                      public_key=None, privacy_threshold=2,
                      min_duration_seconds=0.0, down=()):
        self.calls = []

        async def fake_query(endpoint, query, item_count, record_bytes,
                             timeout_seconds, session=None,
                             threshold_share_x=None, threshold_mode=None):
            self.calls.append((endpoint.server_id, len(query),
                               threshold_mode))
            pos = int(endpoint.server_id.split("-")[1])
            if pos in down:
                raise PirRpcError("down")
            answer = self.reference.answer_gf256_2d(query)
            if pos in liars:
                digest = hashlib.sha256(f"liar-{pos}".encode()).digest()
                mask = digest * (len(answer) // len(digest) + 1)
                answer = bytes(a ^ b for a, b in zip(answer, mask))
            return answer, self.snapshot

        with mock.patch.object(pir_rpc, "_query_endpoint", fake_query):
            return await \
                retrieve_experimental_pir_threshold_rsa_2d_authenticated_encrypted(
                    self._endpoints(), self.BN, target, epoch=EPOCH,
                    authority_public_key=public_key
                    or self.private.public_key,
                    data_bytes=self.BDATA_BYTES,
                    expected_snapshot_sha256=self.snapshot,
                    privacy_threshold=privacy_threshold,
                    wait_for_all=wait_for_all,
                    min_duration_seconds=min_duration_seconds)

    async def test_single_rsa_2d_floor_and_verifies(self):
        control = make_experimental_threshold_queries(
            self.BN, 9, server_count=5, threshold=3)
        self.assertEqual(len(control[0][1]), 256)
        for target in (0, 255):
            result = await self._single(target, wait_for_all=True)
            self.assertEqual(result.record, self.BDATA[target])
            self.assertEqual(result.query_bytes_per_server, 32)
            self.assertEqual(result.response_bytes_per_server,
                             self.BDATA_BYTES + 256)
            self.assertEqual(result.threshold, 5)
            self.assertEqual(result.trailer_verifications, 56)
            self.assertEqual(result.unique_trailer_verifications, 1)
            self.assertEqual(result.suspected_faulty_server_ids, ())
            self.assertTrue(all(size == 32
                                for _, size, _ in self.calls))
        for liars in [(0, 1, 2), (3, 5, 7), (0, 4, 7)]:
            result = await self._single(200, liars=liars,
                                        wait_for_all=True)
            self.assertEqual(result.record, self.BDATA[200])
            self.assertEqual(result.suspected_faulty_server_ids,
                             tuple(f"rsab2-{i}" for i in liars))
        for liars in [(0, 1, 2, 3), (4, 5, 6, 7)]:
            with self.assertRaises(ExperimentalPirAbort):
                await self._single(200, liars=liars, wait_for_all=True)
        wrong = generate_experimental_rsa_authority_key(2048).public_key
        with self.assertRaises(ExperimentalPirAbort):
            await self._single(5, public_key=wrong)

        async def timed(**kwargs):
            start = time.monotonic()
            try:
                result = await self._single(5, wait_for_all=True,
                                            **kwargs)
                return time.monotonic() - start, result
            except ExperimentalPirAbort:
                return time.monotonic() - start, None

        elapsed, result = await timed(min_duration_seconds=0.8)
        self.assertGreaterEqual(elapsed, 0.8)
        self.assertEqual(result.record, self.BDATA[5])
        abort_control, result = await timed(liars=(0, 1, 2, 3))
        self.assertIsNone(result)
        self.assertLess(abort_control, 0.8)
        abort_floored, result = await timed(
            liars=(0, 1, 2, 3), min_duration_seconds=0.8)
        self.assertIsNone(result)
        self.assertGreaterEqual(abort_floored, 0.8)
        for kwargs in ({"privacy_threshold": 1},
                       {"privacy_threshold": 4},
                       {"public_key": b"x" * 32},
                       {"wait_for_all": "yes"},
                       {"min_duration_seconds": -1},
                       {"min_duration_seconds": True}):
            with self.assertRaises(ValueError):
                await self._single(1, **kwargs)
            self.assertEqual(self.calls, [])

    async def test_invalid_rejected_before_any_query(self):
        for kwargs, targets in [
                ({"privacy_threshold": 1}, [1]),
                ({"privacy_threshold": 4}, [1]),
                ({"batch_size": 1}, [1, 2]),
                ({"public_key": b"x" * 32}, [1]),
                ({"wait_for_all": "yes"}, [1])]:
            with self.assertRaises(ValueError):
                await self._batch(targets, **kwargs)
            self.assertEqual(self.calls, [])

    async def test_single_rsa_2d_wait_all_padding_with_down(self):
        # C(8,5)=56 verifications even with 1..3 replicas down.
        for down in [(0,), (1, 6), (0, 4, 7)]:
            result = await self._single(200, down=down,
                                        wait_for_all=True)
            self.assertEqual(result.record, self.BDATA[200])
            self.assertEqual(result.replicas_answered, 8 - len(down))
            self.assertEqual(result.trailer_verifications, 56)
            self.assertEqual(result.unique_trailer_verifications, 1)
            self.assertEqual(result.suspected_faulty_server_ids, ())


if __name__ == "__main__":
    unittest.main()
