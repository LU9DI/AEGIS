from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
import unittest

from anonlab import pir_rpc
from anonlab.pir_rpc import (
    AuthenticatedPirRpcServer,
    HYBRID_KEM_ALG,
    generate_hybrid_kem_keypair,
    hybrid_kem_open,
    hybrid_kem_seal,
    PirRpcEndpoint,
    PirRpcError,
    PirRpcProtocolError,
    _REQUEST_DOMAIN,
    _RESPONSE_DOMAIN,
    _signed_envelope,
    _verify_envelope,
    recover_colluded_index,
    retrieve_two_server_pir_rpc,
    retrieve_four_server_pir_rpc_checked,
)
from anonlab.pir_two_server import make_query_pair


class AuthenticatedPirRpcTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.records = tuple(bytes([i, i ^ 0xA5, 255 - i, i ^ 0x3C]) for i in range(32))
        self.key_a = secrets.token_bytes(32)
        self.key_b = secrets.token_bytes(32)
        self.server_a = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-a", shared_key=self.key_a
        ).start()
        self.server_b = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-b", shared_key=self.key_b
        ).start()
        assert self.server_a.port is not None and self.server_b.port is not None
        self.endpoint_a = PirRpcEndpoint("replica-a", "127.0.0.1", self.server_a.port, self.key_a)
        self.endpoint_b = PirRpcEndpoint("replica-b", "127.0.0.1", self.server_b.port, self.key_b)

    async def asyncTearDown(self) -> None:
        await asyncio.gather(self.server_a.close(), self.server_b.close())

    async def test_two_distinct_authenticated_rpc_endpoints_retrieve_the_record(self):
        for index, expected in enumerate(self.records):
            with self.subTest(index=index):
                result = await retrieve_two_server_pir_rpc(
                    (self.endpoint_a, self.endpoint_b), len(self.records), index,
                    record_bytes=len(expected), timeout_seconds=2,
                )
                self.assertEqual(result.record, expected)
                self.assertEqual(result.server_ids, ("replica-a", "replica-b"))
                self.assertEqual(result.query_bytes_per_server, 4)
                self.assertEqual(result.response_bytes_per_server, len(expected))
                self.assertEqual(result.authenticated_messages, 4)
                self.assertFalse(result.is_production_secure)

    async def test_query_wire_schema_contains_mask_but_never_selected_index(self):
        query_a, query_b = make_query_pair(len(self.records), 19)
        payload = {
            "protocol": "AEGIS-PIR-RPC-v1",
            "server_id": "replica-a",
            "nonce": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "issued_at": int(time.time()),
            "query": base64.b64encode(query_a).decode("ascii"),
        }
        self.assertEqual(set(payload), {"protocol", "server_id", "nonce", "issued_at", "query"})
        self.assertNotIn("index", payload)
        self.assertNotIn("target_index", payload)
        self.assertEqual(recover_colluded_index(query_a, query_b, len(self.records)), 19)

    async def test_wrong_mac_is_rejected_and_connection_fails_closed(self):
        writer_payload = {
            "protocol": "AEGIS-PIR-RPC-v1",
            "server_id": "replica-a",
            "nonce": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
            "issued_at": int(time.time()),
            "query": base64.b64encode(b"\x00" * 4).decode("ascii"),
        }
        valid = _signed_envelope(writer_payload, self.key_a, _REQUEST_DOMAIN)
        raw = bytearray(valid[4:])
        envelope = json.loads(raw)
        envelope["mac"] = "0" * 64
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("ascii")
        writer = None
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", self.server_a.port)
            writer.write(len(encoded).to_bytes(4, "big") + encoded)
            await writer.drain()
            with self.assertRaises(asyncio.IncompleteReadError):
                await asyncio.wait_for(reader.readexactly(4), timeout=2)
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()

    async def test_stalled_client_is_closed_by_server_read_timeout(self):
        stalled = await AuthenticatedPirRpcServer(
            self.records, server_id="stall-guard", shared_key=secrets.token_bytes(32),
            request_timeout_seconds=0.05,
        ).start()
        writer = None
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", stalled.port)
            result = await asyncio.wait_for(reader.read(1), timeout=1.0)
            self.assertEqual(result, b"")
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            await stalled.close()

    async def test_replayed_authenticated_request_is_rejected(self):
        nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        payload = {
            "protocol": "AEGIS-PIR-RPC-v1",
            "server_id": "replica-a",
            "nonce": nonce,
            "issued_at": int(time.time()),
            "query": base64.b64encode(b"\x00" * 4).decode("ascii"),
        }
        frame = _signed_envelope(payload, self.key_a, _REQUEST_DOMAIN)

        async def submit():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.server_a.port)
            try:
                writer.write(frame)
                await writer.drain()
                return await asyncio.wait_for(reader.read(1024), timeout=2)
            finally:
                writer.close()
                await writer.wait_closed()

        first = await submit()
        second = await submit()
        self.assertTrue(first)  # accepted query receives an authenticated response
        self.assertEqual(second, b"")  # same nonce is rejected without protocol detail
        response = _verify_envelope(first[4:], self.key_a, _RESPONSE_DOMAIN)
        self.assertEqual(response["nonce"], nonce)

    async def test_response_mac_tampering_is_detected(self):
        payload = {"protocol": "AEGIS-PIR-RPC-v1", "server_id": "replica-a", "nonce": "n", "answer": "AA=="}
        frame = _signed_envelope(payload, self.key_a, _RESPONSE_DOMAIN)
        altered = json.loads(frame[4:])
        altered["payload"]["answer"] = "AQ=="
        raw = json.dumps(altered, sort_keys=True, separators=(",", ":")).encode("ascii")
        with self.assertRaises(PirRpcProtocolError):
            _verify_envelope(raw, self.key_a, _RESPONSE_DOMAIN)

    async def test_refuses_duplicate_identity_endpoint_or_key(self):
        same_identity = PirRpcEndpoint("replica-a", "127.0.0.1", self.server_b.port, self.key_b)
        with self.assertRaises(ValueError):
            await retrieve_two_server_pir_rpc((self.endpoint_a, same_identity), 32, 1, record_bytes=4)
        same_endpoint = PirRpcEndpoint("replica-b", "127.0.0.1", self.server_a.port, self.key_b)
        with self.assertRaises(ValueError):
            await retrieve_two_server_pir_rpc((self.endpoint_a, same_endpoint), 32, 1, record_bytes=4)
        same_key = PirRpcEndpoint("replica-b", "127.0.0.1", self.server_b.port, self.key_a)
        with self.assertRaises(ValueError):
            await retrieve_two_server_pir_rpc((self.endpoint_a, same_key), 32, 1, record_bytes=4)
        # An aliased spelling of the same loopback address is the same
        # endpoint: one listener would receive both query masks, whose XOR
        # reveals the selected index, despite distinct IDs and keys.
        alias_a = PirRpcEndpoint("replica-a", "::1", self.server_a.port, self.key_a)
        alias_b = PirRpcEndpoint("replica-b", "0:0:0:0:0:0:0:1", self.server_a.port, self.key_b)
        with self.assertRaisesRegex(ValueError, "distinct host/port"):
            await retrieve_two_server_pir_rpc((alias_a, alias_b), 32, 1, record_bytes=4)
        alias_c = PirRpcEndpoint("replica-c", "::1", self.server_b.port, secrets.token_bytes(32))
        alias_d = PirRpcEndpoint("replica-d", "0::1", self.server_b.port, secrets.token_bytes(32))
        with self.assertRaisesRegex(ValueError, "distinct host/port"):
            await retrieve_four_server_pir_rpc_checked(
                (self.endpoint_a, self.endpoint_b, alias_c, alias_d),
                32, 1, record_bytes=4,
            )

    async def test_tls_certificate_rotation_is_rejected_for_legacy_hmac_server(self):
        with self.assertRaises(RuntimeError):
            self.server_a.rotate_tls_certificate("not-used-cert.pem", "not-used-key.pem")

    async def test_non_loopback_bind_and_short_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            AuthenticatedPirRpcServer(self.records, server_id="remote", shared_key=secrets.token_bytes(32), host="0.0.0.0")
        with self.assertRaises(ValueError):
            AuthenticatedPirRpcServer(self.records, server_id="bad", shared_key=b"short")
        with self.assertRaises(ValueError):
            PirRpcEndpoint("remote", "192.0.2.1", 1234, secrets.token_bytes(32))
        # Degenerate keys are publicly guessable HMAC secrets: fail closed.
        for degenerate in (bytes(32), b"x" * 32, b"\x00\xff" * 16):
            with self.subTest(key=degenerate[:2]):
                with self.assertRaises(ValueError):
                    AuthenticatedPirRpcServer(self.records, server_id="deg", shared_key=degenerate)
                with self.assertRaises(ValueError):
                    PirRpcEndpoint("deg", "127.0.0.1", 1234, degenerate)

    async def test_mismatched_replica_shape_is_rejected(self):
        different_records = self.records[:-1]
        key_c = secrets.token_bytes(32)
        third = await AuthenticatedPirRpcServer(
            different_records, server_id="replica-c", shared_key=key_c
        ).start()
        try:
            assert third.port is not None
            endpoint_c = PirRpcEndpoint("replica-c", "127.0.0.1", third.port, key_c)
            # The RPC client cannot see remote DB shape before querying; fixed response-size
            # checking turns this mismatch into a protocol failure rather than bad output.
            with self.assertRaises(PirRpcError):
                await retrieve_two_server_pir_rpc(
                    (self.endpoint_a, endpoint_c), len(self.records), 3, record_bytes=4, timeout_seconds=2
                )
        finally:
            await third.close()


    async def test_caller_pinned_snapshot_fingerprint_is_enforced(self):
        # The fingerprint must come from a trusted channel; this only detects a
        # mismatch and does not prove a malicious replica computed its answer correctly.
        expected = self.server_a.snapshot_sha256
        result = await retrieve_two_server_pir_rpc(
            (self.endpoint_a, self.endpoint_b), len(self.records), 7,
            record_bytes=4, timeout_seconds=2, expected_snapshot_sha256=expected,
        )
        self.assertEqual(result.snapshot_sha256, expected)
        with self.assertRaises(PirRpcProtocolError):
            await retrieve_two_server_pir_rpc(
                (self.endpoint_a, self.endpoint_b), len(self.records), 7,
                record_bytes=4, timeout_seconds=2, expected_snapshot_sha256="0" * 64,
            )

    async def test_malicious_replica_can_corrupt_answer_while_claiming_pinned_snapshot(self):
        # Security characterization test: transport authentication and snapshot
        # pinning do not prove that a replica evaluated the PIR query correctly.
        # The malicious endpoint controls its valid HMAC key and lies only in the
        # answer while preserving the genuine snapshot fingerprint.
        original_answer = self.server_b._reference.answer

        def corrupted_answer(query):
            answer = bytearray(original_answer(query))
            answer[0] ^= 0x80
            return bytes(answer)

        self.server_b._reference.answer = corrupted_answer
        expected_record = self.records[7]
        result = await retrieve_two_server_pir_rpc(
            (self.endpoint_a, self.endpoint_b), len(self.records), 7,
            record_bytes=4, timeout_seconds=2,
            expected_snapshot_sha256=self.server_a.snapshot_sha256,
        )
        self.assertEqual(result.snapshot_sha256, self.server_a.snapshot_sha256)
        self.assertNotEqual(result.record, expected_record)

    async def test_four_server_independent_reconstruction_detects_one_corrupt_replica(self):
        key_c, key_d = secrets.token_bytes(32), secrets.token_bytes(32)
        server_c = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-c", shared_key=key_c
        ).start()
        server_d = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-d", shared_key=key_d
        ).start()
        try:
            assert server_c.port is not None and server_d.port is not None
            endpoint_c = PirRpcEndpoint("replica-c", "127.0.0.1", server_c.port, key_c)
            endpoint_d = PirRpcEndpoint("replica-d", "127.0.0.1", server_d.port, key_d)
            original_answer = self.server_b._reference.answer

            def corrupted_answer(query):
                answer = bytearray(original_answer(query))
                answer[0] ^= 0x01
                return bytes(answer)

            self.server_b._reference.answer = corrupted_answer
            with self.assertRaisesRegex(PirRpcProtocolError, "reconstructions disagree"):
                await retrieve_four_server_pir_rpc_checked(
                    (self.endpoint_a, self.endpoint_b, endpoint_c, endpoint_d),
                    len(self.records), 7, record_bytes=4, timeout_seconds=2,
                    expected_snapshot_sha256=self.server_a.snapshot_sha256,
                )
        finally:
            await asyncio.gather(server_c.close(), server_d.close())

    async def test_four_server_checked_retrieval_succeeds_when_all_replicas_agree(self):
        key_c, key_d = secrets.token_bytes(32), secrets.token_bytes(32)
        server_c = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-c", shared_key=key_c
        ).start()
        server_d = await AuthenticatedPirRpcServer(
            self.records, server_id="replica-d", shared_key=key_d
        ).start()
        try:
            assert server_c.port is not None and server_d.port is not None
            endpoints = (
                self.endpoint_a, self.endpoint_b,
                PirRpcEndpoint("replica-c", "127.0.0.1", server_c.port, key_c),
                PirRpcEndpoint("replica-d", "127.0.0.1", server_d.port, key_d),
            )
            result = await retrieve_four_server_pir_rpc_checked(
                endpoints, len(self.records), 13, record_bytes=4, timeout_seconds=2,
                expected_snapshot_sha256=self.server_a.snapshot_sha256,
            )
            self.assertEqual(result.record, self.records[13])
            self.assertEqual(result.server_ids, ("replica-a", "replica-b", "replica-c", "replica-d"))
            self.assertEqual(result.authenticated_messages, 8)
            self.assertFalse(result.is_production_secure)
        finally:
            await asyncio.gather(server_c.close(), server_d.close())

    async def test_caller_pinned_snapshot_fingerprint_format_is_validated(self):
        with self.assertRaises(ValueError):
            await retrieve_two_server_pir_rpc(
                (self.endpoint_a, self.endpoint_b), len(self.records), 7,
                record_bytes=4, expected_snapshot_sha256="not-a-digest",
            )

    async def test_same_shape_but_different_replica_snapshot_is_rejected(self):
        altered_records = tuple((bytes([row[0] ^ 0xFF]) + row[1:]) for row in self.records)
        key_c = secrets.token_bytes(32)
        third = await AuthenticatedPirRpcServer(
            altered_records, server_id="replica-c", shared_key=key_c
        ).start()
        try:
            assert third.port is not None
            endpoint_c = PirRpcEndpoint("replica-c", "127.0.0.1", third.port, key_c)
            with self.assertRaises(PirRpcProtocolError):
                await retrieve_two_server_pir_rpc(
                    (self.endpoint_a, endpoint_c), len(self.records), 3, record_bytes=4, timeout_seconds=2
                )
        finally:
            await third.close()


if __name__ == "__main__":
    unittest.main()


class ReplayHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def _submit(self, port, frame):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(frame)
            await writer.drain()
            return await asyncio.wait_for(reader.read(4096), timeout=2)
        finally:
            writer.close()
            await writer.wait_closed()

    def _frame(self, key, nonce_text, issued_at=None, query=b"\x00" * 4):
        payload = {
            "protocol": "AEGIS-PIR-RPC-v1", "server_id": "replica-a",
            "nonce": nonce_text,
            "issued_at": int(time.time()) if issued_at is None else issued_at,
            "query": base64.b64encode(query).decode("ascii"),
        }
        return _signed_envelope(payload, key, _REQUEST_DOMAIN)

    async def test_malformed_query_burns_neither_nonce_nor_rate_token(self):
        # Issue #18: query-mask shape (length AND unused trailing bits) must
        # be validated before admission. With burst=1, a malformed request
        # that consumed the only token -- or reserved the nonce in the
        # replay cache -- would make the valid retry below fail.
        # 10 records -> 2-byte mask; bits 10..15 of the last byte are unused.
        records = tuple(bytes([i]) * 4 for i in range(10))
        key = secrets.token_bytes(32)
        server = await AuthenticatedPirRpcServer(
            records, server_id="replica-a", shared_key=key,
            replay_cache_capacity=14, max_requests_per_second=0.1, request_burst=1,
        ).start()
        try:
            nonce = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            # Wrong mask length.
            self.assertEqual(
                await self._submit(server.port, self._frame(key, nonce, query=b"\x00")), b""
            )
            # Correct length, but sets a bit beyond the database size.
            self.assertEqual(
                await self._submit(
                    server.port, self._frame(key, nonce, query=b"\x00\x04")
                ),
                b"",
            )
            self.assertEqual(len(server._seen_nonces), 0)
            # Same nonce, now well-formed: admitted, proving neither the
            # replay cache nor the single burst token was burned above.
            self.assertTrue(
                await self._submit(
                    server.port, self._frame(key, nonce, query=b"\x00\x00")
                )
            )
            # And the accepted request is replay-protected as usual.
            self.assertEqual(
                await self._submit(
                    server.port, self._frame(key, nonce, query=b"\x00\x00")
                ),
                b"",
            )
        finally:
            await server.close()

    async def test_pad_bit_nonce_variant_is_not_a_replay_bypass(self):
        records = tuple(bytes([i]) * 4 for i in range(32))
        key = secrets.token_bytes(32)
        server = await AuthenticatedPirRpcServer(records, server_id="replica-a", shared_key=key).start()
        try:
            nonce = bytes(range(32))
            canonical = base64.b64encode(nonce).decode("ascii")
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            variant = next(
                canonical[:-2] + ch + "=" for ch in alphabet
                if canonical[:-2] + ch + "=" != canonical
                and base64.b64decode(canonical[:-2] + ch + "=") == nonce
            )
            self.assertTrue(await self._submit(server.port, self._frame(key, canonical)))
            # Same decoded nonce, non-canonical base64 text: must not replay.
            self.assertEqual(await self._submit(server.port, self._frame(key, variant)), b"")
        finally:
            await server.close()

    def test_replay_cache_flood_cannot_evict_unexpired_nonce(self):
        # Issue #21/#23: saturation is exercised at _accept_nonce level
        # because a valid rate/burst/capacity combination (issue #23) can
        # no longer fill the cache through admitted network load alone.
        # Smallest valid config: rate=0.1/s, burst=1 -> capacity 14.
        records = tuple(bytes([i]) * 4 for i in range(32))
        server = AuthenticatedPirRpcServer(
            records, server_id="replica-a", shared_key=secrets.token_bytes(32),
            replay_cache_capacity=14, max_requests_per_second=0.1, request_burst=1,
        )
        victim = secrets.token_bytes(32)
        self._accept_at(server, victim, 1_000, wall=1_000.0, monotonic=0.0)
        for _ in range(13):
            self._accept_at(
                server, secrets.token_bytes(32), 1_000, wall=1_000.0, monotonic=0.0
            )
        # Full of unexpired nonces: fresh nonce fails closed, victim stays.
        with self.assertRaisesRegex(PirRpcProtocolError, "replay cache is full"):
            self._accept_at(
                server, secrets.token_bytes(32), 1_000, wall=1_000.0, monotonic=0.0
            )
        with self.assertRaisesRegex(PirRpcProtocolError, "replay detected"):
            self._accept_at(server, victim, 1_000, wall=1_000.0, monotonic=0.0)
        # Recovery after every entry leaves the acceptance window.
        self._accept_at(
            server, secrets.token_bytes(32), 1_121, wall=1_121.0, monotonic=121.0
        )

    def test_replay_capacity_must_cover_rate_over_retention_window(self):
        # Issue #23: a nonce can be retained for up to two skew windows
        # (120 s), so capacity must cover burst + rate * 120 (+1 boundary
        # entry); otherwise sustained admitted load predictably fills the
        # cache and the endpoint fails closed for everyone.
        records = tuple(bytes([i]) * 4 for i in range(32))
        key = secrets.token_bytes(32)
        # Boundary: rate=1/s, burst=1 -> required 1 + 120 + 1 = 122.
        AuthenticatedPirRpcServer(
            records, server_id="replica-a", shared_key=key,
            replay_cache_capacity=122, max_requests_per_second=1.0, request_burst=1,
        )
        with self.assertRaisesRegex(ValueError, "replay_cache_capacity.*122"):
            AuthenticatedPirRpcServer(
                records, server_id="replica-a", shared_key=key,
                replay_cache_capacity=121, max_requests_per_second=1.0, request_burst=1,
            )
        # Fractional rate rounds up: 2.5/s, burst=10 -> 10 + 300 + 1 = 311.
        with self.assertRaisesRegex(ValueError, "replay_cache_capacity.*311"):
            AuthenticatedPirRpcServer(
                records, server_id="replica-a", shared_key=key,
                replay_cache_capacity=310, max_requests_per_second=2.5, request_burst=10,
            )
        # Maximum rate/burst can never fit the maximum cache.
        with self.assertRaisesRegex(ValueError, "replay_cache_capacity"):
            AuthenticatedPirRpcServer(
                records, server_id="replica-a", shared_key=key,
                max_requests_per_second=10_000.0, request_burst=10_000,
            )
        # Small custom capacity with the default rate/burst is unsafe.
        with self.assertRaisesRegex(ValueError, "replay_cache_capacity"):
            AuthenticatedPirRpcServer(
                records, server_id="replica-a", shared_key=key,
                replay_cache_capacity=1_000,
            )
        # Default configuration remains valid.
        AuthenticatedPirRpcServer(records, server_id="replica-a", shared_key=key)

    def test_duplicate_json_keys_in_envelope_are_rejected(self):
        key = secrets.token_bytes(32)
        payload = {"protocol": "AEGIS-PIR-RPC-v1", "server_id": "replica-a",
                   "nonce": "n", "issued_at": int(time.time()), "query": "AA=="}
        from anonlab.pir_rpc import _mac
        mac = _mac(payload, key, _REQUEST_DOMAIN)
        raw = ('{"payload":{"protocol":"EVIL","protocol":"AEGIS-PIR-RPC-v1",'
               '"server_id":"replica-a","nonce":"n","issued_at":%d,"query":"AA=="},'
               '"mac":"%s"}' % (payload["issued_at"], mac)).encode("ascii")
        with self.assertRaises(PirRpcProtocolError):
            _verify_envelope(raw, key, _REQUEST_DOMAIN)

    def test_signed_envelope_strict_template_no_predump(self):
        # Cycle 85: invalid MAC / non-template encodings
        # reject without a canonical re-dump of the payload;
        # honest frames verify identically and a
        # non-canonical inner payload still rejects after a
        # valid MAC over its raw substring.
        import hashlib
        import hmac as hmac_module
        from unittest import mock
        key = secrets.token_bytes(32)
        payload = {"q": "A" * 700000}
        raw = _signed_envelope(payload, key, _REQUEST_DOMAIN)[4:]
        self.assertEqual(
            _verify_envelope(raw, key, _REQUEST_DOMAIN), payload)
        small = _signed_envelope({"a": 1}, key, _REQUEST_DOMAIN)[4:]
        self.assertEqual(
            _verify_envelope(small, key, _REQUEST_DOMAIN),
            {"a": 1})
        envelope = json.loads(raw)
        reordered = json.dumps(
            {"payload": envelope["payload"],
             "mac": envelope["mac"]},
            separators=(",", ":")).encode()
        bad_mac = bytearray(raw)
        bad_mac[8] = ord("0") if bad_mac[8] != ord("0") else ord("1")
        variants = (
            bytes(bad_mac),
            reordered,
            raw.replace(b'"payload":', b'"payload": ', 1),
            raw.replace(b'"mac"', b'"\\u006dac"', 1),
            raw + b" ",
            b" " + raw,
        )
        calls = 0
        real_canonical = pir_rpc._canonical_json

        def counting_canonical(value):
            nonlocal calls
            calls += 1
            return real_canonical(value)

        with mock.patch.object(pir_rpc, "_canonical_json",
                               counting_canonical):
            for variant in variants:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    _verify_envelope(variant, key, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
        # Inner payload non-canonical, MAC over the raw
        # substring: only the key holder can craft this, and
        # the post-MAC canonical check still rejects it.
        inner = b'{ "a": 1 }'
        mac = hmac_module.new(
            key, _REQUEST_DOMAIN + inner,
            hashlib.sha256).hexdigest()
        crafted = (b'{"mac":"' + mac.encode()
                   + b'","payload":' + inner + b"}")
        with self.assertRaises(PirRpcProtocolError):
            _verify_envelope(crafted, key, _REQUEST_DOMAIN)
        # Duplicate inner keys and non-dict payload reject.
        for inner in (b'{"a":1,"a":2}', b'[1]', b'"x"'):
            mac = hmac_module.new(
                key, _REQUEST_DOMAIN + inner,
                hashlib.sha256).hexdigest()
            crafted = (b'{"mac":"' + mac.encode()
                       + b'","payload":' + inner + b"}")
            with self.assertRaises(PirRpcProtocolError):
                _verify_envelope(crafted, key, _REQUEST_DOMAIN)

    def test_signed_envelope_mac_before_payload_parse(self):
        # Cycle 87: an invalid MAC rejects without parsing
        # the payload at all; malformed payloads with a valid
        # MAC over their substring still reject post-MAC.
        import hashlib
        import hmac as hmac_module
        from unittest import mock
        key = secrets.token_bytes(32)
        payload = {"q": "A" * 700000}
        raw = _signed_envelope(payload, key, _REQUEST_DOMAIN)[4:]
        bad_mac = bytearray(raw)
        bad_mac[8] = ord("0") if bad_mac[8] != ord("0") else ord("1")
        inners = (b"{bad json}", b'{"a":1,"a":2}', b"[1]",
                  b'{"a":' + b"[" * 5000 + b"]" * 5000 + b"}")
        calls = []
        real_parse = pir_rpc._parse_envelope_json

        def counting_parse(value):
            calls.append(value)
            return real_parse(value)

        with mock.patch.object(pir_rpc, "_parse_envelope_json",
                               counting_parse):
            with self.assertRaises(PirRpcProtocolError):
                _verify_envelope(bytes(bad_mac), key,
                                 _REQUEST_DOMAIN)
            for inner in inners:
                crafted = (b'{"mac":"' + b"0" * 64
                           + b'","payload":' + inner + b"}")
                with self.assertRaises(PirRpcProtocolError) as ctx:
                    _verify_envelope(crafted, key,
                                     _REQUEST_DOMAIN)
                self.assertIn("authentication failed",
                              str(ctx.exception))
            self.assertEqual(calls, [])
            # Honest flat frames need no json parse at all
            # (cycle 103 flat canonical parse, post-MAC).
            self.assertEqual(
                _verify_envelope(raw, key, _REQUEST_DOMAIN),
                payload)
            self.assertEqual(len(calls), 0)
        # Same malformed inners, valid MAC: post-MAC parse /
        # canonical checks still reject every one (the 5000-
        # deep inner is valid canonical JSON, so the post-MAC
        # variant uses nesting beyond the parser limit).
        for inner in inners[:3] + (
                b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"}",):
            mac = hmac_module.new(
                key, _REQUEST_DOMAIN + inner,
                hashlib.sha256).hexdigest()
            crafted = (b'{"mac":"' + mac.encode()
                       + b'","payload":' + inner + b"}")
            with self.assertRaises(PirRpcProtocolError):
                _verify_envelope(crafted, key, _REQUEST_DOMAIN)
        small = _signed_envelope({"a": 1}, key,
                                 _REQUEST_DOMAIN)[4:]
        self.assertEqual(
            _verify_envelope(small, key, _REQUEST_DOMAIN),
            {"a": 1})

    async def test_rpc_field_encoded_shape_before_decode(self):
        # Cycle 86: giant session/nonce/query fields reject
        # from encoded length without decoding that field,
        # burn no nonce, and honest requests still succeed.
        from unittest import mock
        giant = "A" * 1_400_000
        nonce_text = base64.b64encode(
            secrets.token_bytes(32)).decode("ascii")
        base = {
            "protocol": "AEGIS-PIR-RPC-v1",
            "server_id": "replica-a",
            "nonce": nonce_text,
            "issued_at": int(time.time()),
            "query": base64.b64encode(b"\x00" * 4).decode("ascii"),
        }
        variants = []
        for field in ("session", "nonce", "query"):
            payload = dict(base)
            payload[field] = giant
            variants.append((field, payload))
        decoded_fields = []
        real_decode = pir_rpc._decode_b64

        def counting_decode(value, field):
            decoded_fields.append(field)
            return real_decode(value, field)

        key = secrets.token_bytes(32)
        records = tuple(bytes([i]) * 4 for i in range(32))
        server = await AuthenticatedPirRpcServer(
            records, server_id="replica-a",
            shared_key=key).start()

        async def submit(payload):
            frame = _signed_envelope(
                payload, key, _REQUEST_DOMAIN)
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.port)
            try:
                writer.write(frame)
                await writer.drain()
                return await asyncio.wait_for(
                    reader.read(1024), timeout=2)
            finally:
                writer.close()
                await writer.wait_closed()

        try:
            with mock.patch.object(pir_rpc, "_decode_b64",
                                   counting_decode):
                for field, payload in variants:
                    decoded_fields.clear()
                    self.assertEqual(await submit(payload), b"")
                    self.assertNotIn(field, decoded_fields)
            # The giant-query attempt burned no nonce: the
            # same nonce on an honest query is accepted.
            self.assertTrue(await submit(base))
        finally:
            await server.close()
        # Helper: exact encoded length, padding-short and
        # non-canonical forms still reject; answer/reply_pk
        # sizes are the same deterministic check.
        for expected in (4, 32, 1216):
            good = base64.b64encode(
                secrets.token_bytes(expected)).decode("ascii")
            self.assertEqual(
                len(pir_rpc._decode_b64_sized(
                    good, "field", expected, "bad size")),
                expected)
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._decode_b64_sized(
                    giant, "field", expected, "bad size")
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._decode_b64_sized(
                    good[:-4] + "AB==", "field", expected,
                    "bad size")
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._decode_b64_sized(
                None, "field", 32, "bad size")

    def test_deeply_nested_json_envelope_fails_closed_not_recursion_error(self):
        # The envelope is parsed before its MAC is checked, and the frame
        # limit (2 MB) admits ~100k nesting levels: far beyond the JSON
        # parser's recursion limit. That must surface as a protocol error
        # the handler already fails closed on, not an unhandled
        # RecursionError escaping the connection handler.
        from anonlab.pir_rpc import _verify_transport_envelope
        key = secrets.token_bytes(32)
        depth = 100_000
        nested = "[" * depth + "1" + "]" * depth
        for raw, verify in (
            (('{"payload":%s,"mac":"x"}' % nested).encode("ascii"),
             lambda raw: _verify_envelope(raw, key, _REQUEST_DOMAIN)),
            (('{"payload":%s}' % nested).encode("ascii"),
             lambda raw: _verify_transport_envelope(raw, None, _REQUEST_DOMAIN)),
        ):
            self.assertLess(len(raw), 2_000_000)
            with self.assertRaises(PirRpcProtocolError):
                verify(raw)

    def test_non_ascii_mac_fails_closed_not_type_error(self):
        # hmac.compare_digest rejects non-ASCII str with TypeError; the
        # client path only converts PirRpcError, so a hostile replica's
        # non-ASCII (or lone-surrogate) MAC escaped as a crash instead of
        # the fail-closed protocol error. A real MAC is hexdigest text.
        key = secrets.token_bytes(32)
        for mac in ("\u00e9" * 64, "\ud800" * 64, "A" * 64, "ab"):
            raw = json.dumps({"payload": {}, "mac": mac}).encode("ascii")
            with self.assertRaises(PirRpcProtocolError):
                _verify_envelope(raw, key, _REQUEST_DOMAIN)

    def test_huge_integer_issued_at_fails_closed_not_overflow_error(self):
        # issued_at is peer-supplied JSON: the frame limit admits integers
        # with thousands of digits. Subtracting one from the float wall
        # clock raises OverflowError, which the connection handler does
        # not convert to a protocol error. An out-of-window timestamp
        # must fail closed as PirRpcProtocolError and burn no nonce.
        server = self._server()
        for issued_at in (10**400, -(10**400)):
            with self.assertRaisesRegex(PirRpcProtocolError, "timestamp"):
                server._accept_nonce(secrets.token_bytes(32), issued_at)
        self.assertEqual(server._seen_nonces, {})

    def test_future_dated_nonce_stays_replay_protected_until_issued_window_ends(self):
        from unittest import mock
        import anonlab.pir_rpc as rpc
        records = tuple(bytes([i]) * 4 for i in range(32))
        server = AuthenticatedPirRpcServer(records, server_id="replica-a", shared_key=secrets.token_bytes(32))
        nonce = secrets.token_bytes(32)
        with mock.patch.object(rpc.time, "time", return_value=1_000_000.0):
            server._accept_nonce(nonce, 1_000_060)  # issued 60s in the future
        # 119s later the issued_at is still inside the acceptance window, so
        # the nonce must still be remembered.
        with mock.patch.object(rpc.time, "time", return_value=1_000_119.0):
            with self.assertRaises(PirRpcProtocolError):
                server._accept_nonce(nonce, 1_000_060)

    def _accept_at(self, server, nonce, issued_at, wall, monotonic):
        from unittest import mock
        import anonlab.pir_rpc as rpc
        with (
            mock.patch.object(rpc.time, "time", return_value=wall),
            mock.patch.object(rpc.time, "monotonic", return_value=monotonic),
        ):
            server._accept_nonce(nonce, issued_at)

    def _server(self, **kwargs):
        records = tuple(bytes([i]) * 4 for i in range(32))
        return AuthenticatedPirRpcServer(
            records, server_id="replica-a", shared_key=secrets.token_bytes(32), **kwargs
        )

    def test_wall_clock_forward_jump_then_rollback_cannot_replay(self):
        # Issue #26: accept at t=1000, clock steps forward past expiry so a
        # fresh request triggers cleanup, then steps back; the captured
        # request must not become acceptable again.
        server = self._server()
        nonce, fresh = secrets.token_bytes(32), secrets.token_bytes(32)
        self._accept_at(server, nonce, 1_000, wall=1_000.0, monotonic=0.0)
        self._accept_at(server, fresh, 1_200, wall=1_200.0, monotonic=10.0)
        with self.assertRaises(PirRpcProtocolError):
            self._accept_at(server, nonce, 1_000, wall=1_000.0, monotonic=20.0)

    def test_nonce_retained_until_both_monotonic_and_wall_windows_pass(self):
        # Wall clock advances 30s, then rolls back and stalls: even after the
        # monotonic retention deadline, the nonce must be kept while the
        # highest observed wall time is still inside its acceptance window.
        server = self._server()
        nonce, fresh = secrets.token_bytes(32), secrets.token_bytes(32)
        self._accept_at(server, nonce, 1_000, wall=1_000.0, monotonic=0.0)
        self._accept_at(server, fresh, 1_030, wall=1_030.0, monotonic=30.0)
        with self.assertRaises(PirRpcProtocolError):
            self._accept_at(server, nonce, 1_000, wall=990.0, monotonic=200.0)

    def test_rollback_fails_closed_until_wall_clock_catches_up(self):
        server = self._server()
        self._accept_at(server, secrets.token_bytes(32), 1_200, wall=1_200.0, monotonic=0.0)
        # A fresh, correctly timestamped request for the rolled-back clock is
        # refused rather than reopening the old acceptance window.
        with self.assertRaises(PirRpcProtocolError):
            self._accept_at(server, secrets.token_bytes(32), 1_000, wall=1_000.0, monotonic=10.0)
        # Once the wall clock catches up to the high-water mark, service resumes.
        self._accept_at(server, secrets.token_bytes(32), 1_200, wall=1_200.0, monotonic=20.0)

    def test_nonce_reusable_after_both_windows_expire(self):
        server = self._server()
        nonce = secrets.token_bytes(32)
        self._accept_at(server, nonce, 1_000, wall=1_000.0, monotonic=0.0)
        # Same nonce value with a new timestamp after wall expiry and the
        # monotonic retention deadline: the cache entry must not ban it forever.
        self._accept_at(server, nonce, 1_200, wall=1_200.0, monotonic=200.0)

    def test_durable_replay_survives_restart_and_overlap(self):
        # Issue #30: a captured request replayed after restart (or to an
        # overlapping second process sharing the state file) must fail.
        import os, tempfile
        from pathlib import Path
        records = tuple(bytes([i]) * 4 for i in range(32))
        key = secrets.token_bytes(32)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            def make():
                return AuthenticatedPirRpcServer(
                    records, server_id="replica-a", shared_key=key,
                    replay_cache_capacity=14, max_requests_per_second=0.1,
                    request_burst=1, replay_state_path=state)
            first, overlapping = make(), make()
            nonce = secrets.token_bytes(32)
            self._accept_at(first, nonce, 1_000, wall=1_000.0, monotonic=0.0)
            with self.assertRaisesRegex(PirRpcProtocolError, "replay detected"):
                self._accept_at(overlapping, nonce, 1_000, wall=1_000.0, monotonic=0.0)
            restarted = make()
            with self.assertRaisesRegex(PirRpcProtocolError, "replay detected"):
                self._accept_at(restarted, nonce, 1_000, wall=1_000.0, monotonic=0.0)
            self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
            # After the acceptance window the same nonce value is reusable.
            self._accept_at(restarted, nonce, 1_200, wall=1_200.0, monotonic=200.0)

    def test_durable_replay_corrupt_or_symlinked_state_fails_closed(self):
        import tempfile
        from pathlib import Path
        records = tuple(bytes([i]) * 4 for i in range(32))
        key = secrets.token_bytes(32)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            state.write_bytes(b"not-a-valid-entry\n")
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="replica-a", shared_key=key,
                    replay_cache_capacity=14, max_requests_per_second=0.1,
                    request_burst=1, replay_state_path=state)
            target = Path(tmp) / "target.state"; target.write_bytes(b"")
            link = Path(tmp) / "link.state"; link.symlink_to(target)
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="replica-a", shared_key=key,
                    replay_cache_capacity=14, max_requests_per_second=0.1,
                    request_burst=1, replay_state_path=link)


class ManifestBindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_signed_manifest_root_pins_replicas(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from anonlab.pir_commitment import AuthenticatedSnapshot
        from anonlab.pir_manifest import (
            ManifestError, SnapshotCheckpoint, sign_snapshot_manifest,
        )
        from anonlab.pir_rpc import pinned_merkle_root_from_manifest

        records = tuple(bytes([i, i ^ 0x5A]) for i in range(16))
        root = AuthenticatedSnapshot.build(records).root
        authority = Ed25519PrivateKey.generate()
        manifest = sign_snapshot_manifest(
            private_key=authority, snapshot_id="snap-1", sequence=1,
            created_at=int(time.time()), record_count=len(records),
            merkle_root=root)
        checkpoint = SnapshotCheckpoint()
        pinned = pinned_merkle_root_from_manifest(
            manifest, authority.public_key(), checkpoint=checkpoint,
            expected_record_count=len(records))
        self.assertEqual(pinned, root.hex())
        # Rollback to an older sequence is rejected by the checkpoint.
        older = sign_snapshot_manifest(
            private_key=authority, snapshot_id="snap-0", sequence=0,
            created_at=int(time.time()), record_count=len(records),
            merkle_root=root)
        with self.assertRaises(ManifestError):
            pinned_merkle_root_from_manifest(
                older, authority.public_key(), checkpoint=checkpoint)

        keys = [secrets.token_bytes(32), secrets.token_bytes(32)]
        servers = [
            await AuthenticatedPirRpcServer(
                records, server_id=f"bound-{i}", shared_key=keys[i],
                snapshot_merkle_root=root).start()
            for i in range(2)
        ]
        try:
            endpoints = tuple(
                PirRpcEndpoint(f"bound-{i}", "127.0.0.1", servers[i].port, keys[i])
                for i in range(2))
            result = await retrieve_two_server_pir_rpc(
                endpoints, len(records), 3, record_bytes=2,
                expected_merkle_root=pinned)
            self.assertEqual(result.record, records[3])
            with self.assertRaises(PirRpcProtocolError):
                await retrieve_two_server_pir_rpc(
                    endpoints, len(records), 3, record_bytes=2,
                    expected_merkle_root="0" * 64)
        finally:
            await asyncio.gather(*(s.close() for s in servers))


class DurableReplayWriteAllTests(unittest.TestCase):
    def test_partial_writes_are_looped_and_zero_progress_fails(self):
        from anonlab.pir_rpc import _write_all
        chunks = []
        def partial(fd, data):
            chunks.append(data[:3]); return min(3, len(data))
        _write_all(0, b"0123456789", write=partial)
        self.assertEqual(b"".join(chunks), b"0123456789")
        with self.assertRaises(OSError):
            _write_all(0, b"x", write=lambda fd, data: 0)


class DurableReplayCompactionWriteTests(unittest.TestCase):
    def test_compaction_single_write_many_live(self):
        # Cycle 109: compaction builds the image and writes
        # it once, however many live entries; content and
        # replay detection unchanged.
        import tempfile
        from pathlib import Path
        import anonlab.pir_rpc as rpc
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            capacity = 2000
            live = [(i + 1).to_bytes(32, "big")
                    for i in range(1500)]
            lines = [f"{n.hex()} 9999999999.123456\n"
                     for n in live]
            size = sum(len(line) for line in lines)
            dup = f"{(0).to_bytes(32, 'big').hex()} " \
                "999999999.123456\n"
            while size + len(dup) <= capacity * 96 - 10:
                lines.append(dup)
                size += len(dup)
            state.write_text("".join(lines))
            durable = _DurableReplayState(state, capacity)
            self.assertEqual(len(durable.load()), 1501)
            calls = []
            original = rpc._write_all
            rpc._write_all = lambda fd, data: (
                calls.append(len(data)), original(fd, data))[1]
            try:
                fresh = (999999).to_bytes(32, "big")
                durable.accept(fresh, 9999999999.0, 1_800_000_000.0)
            finally:
                rpc._write_all = original
            self.assertEqual(len(calls), 1)
            self.assertGreater(calls[0], 100_000)
            self.assertLessEqual(state.stat().st_size,
                                 capacity * 96)
            loaded = _DurableReplayState(
                state, capacity).load()
            self.assertEqual(len(loaded), 1501)
            self.assertIn(fresh, loaded)
            self.assertIn(live[0], loaded)
            self.assertNotIn((0).to_bytes(32, "big"), loaded)
            with self.assertRaises(PirRpcProtocolError):
                durable.accept(
                    live[0], 9999999999.0, 1_800_000_000.0)


class DurableReplayExpiryBoundTests(unittest.TestCase):
    def test_huge_expiry_rejected_before_writing(self):
        # 1e308 formatted to a ~380-byte line, exceeding the bounded
        # load budget and bricking the state file on next load.
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            durable = _DurableReplayState(state, 2)
            with self.assertRaises(ValueError):
                durable.accept(b"\x01" * 32, 1e308, 1_000.0)
            self.assertEqual(state.stat().st_size, 0)
            durable.accept(b"\x01" * 32, 1_060.0, 1_000.0)
            self.assertEqual(len(durable.load()), 1)


class DurableReplayExactExpiryTests(unittest.TestCase):
    def test_sub_millisecond_expiry_persisted_exactly(self):
        # .3f formatting rounded 1000.0004 down to 1000.000, so after
        # a restart the nonce expired earlier than admitted.
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            durable = _DurableReplayState(state, 2)
            durable.accept(b"\x02" * 32, 1000.0004, 1_000.0)
            self.assertEqual(
                list(durable.load().values()), [1000.0004])


class DurableReplayNonceValidationTests(unittest.TestCase):
    def test_bad_nonce_rejected_without_bricking_state(self):
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            durable = _DurableReplayState(state, 2)
            for bad in (b"\x01" * 31, b"\x01" * 33, "x" * 32, None):
                with self.assertRaises(ValueError):
                    durable.accept(bad, 2_000.0, 1_000.0)
            self.assertEqual(state.stat().st_size, 0)
            durable.accept(b"\x01" * 32, 2_000.0, 1_000.0)
            self.assertEqual(len(durable.load()), 1)


class DurableReplayParseOracleTests(unittest.TestCase):
    def test_parse_acceptance_oracle(self):
        # Cycle 110: unhexlify acceptance identical to the
        # fromhex+decode form, corrupt cases included.
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            durable = _DurableReplayState(state, 100)
            nonce = bytes(range(32))
            raw = (nonce.hex().upper() + " 2000.0\n"
                   + nonce.hex() + " 3000.0\n").encode()
            self.assertEqual(durable._parse_locked(raw),
                             {nonce: 3000.0})
            good = nonce.hex()
            for corrupt in (
                    "zz" + good[2:] + " 2000.0",
                    good[:-1] + " 2000.0",
                    good[:62] + " 2000.0",
                    good + " notafloat",
                    good + " 2000.0 extra",
                    good,
                    good + " -1.0",
                    good + " 1e999",
                    " " + good + " 2000.0"):
                with self.assertRaises(ValueError, msg=corrupt):
                    durable._parse_locked(
                        (corrupt + "\n").encode())
            with self.assertRaises(ValueError):
                durable._parse_locked(
                    b"\xff" + good[2:].encode() + b" 2000.0\n")
            # Shape deviations fall back, never widen:
            # no trailing newline still parses, tab/double
            # space/blank line stay corrupt.
            self.assertEqual(
                durable._parse_locked(
                    (good + " 2000.0").encode()),
                {nonce: 2000.0})
            for corrupt in (good + "\t2000.0",
                            good + "  2000.0",
                            good + " 2000.0\n\n"
                            + good + " 3000.0"):
                with self.assertRaises(ValueError, msg=corrupt):
                    durable._parse_locked(
                        (corrupt + "\n").encode())


class DurableReplayTailParseTests(unittest.TestCase):
    def test_external_append_tail_parse_and_tamper(self):
        # Cycle 104: external append parses only the tail
        # (prefix SHA-verified); divergent prefix re-parses
        # fully; corrupt tail fails closed, cache intact.
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            with open(state, "w") as handle:
                for i in range(2000):
                    handle.write(f"{i:064x} 9999999999.0\n")
            durable = _DurableReplayState(state, 65536)
            self.assertEqual(len(durable.load()), 2000)
            parses = []
            original = durable._parse_locked
            durable._parse_locked = lambda raw: (
                parses.append(len(raw)), original(raw))[1]
            # External append of a fresh nonce.
            fresh = (999999).to_bytes(32, "big")
            with open(state, "a") as handle:
                handle.write(f"{fresh.hex()} 9999999999.0\n")
            loaded = durable.load()
            self.assertEqual(len(loaded), 2001)
            self.assertIn(fresh, loaded)
            # Only the 78B tail was parsed, not the log.
            self.assertEqual(parses, [78])
            with self.assertRaises(PirRpcProtocolError):
                durable.accept(fresh, 9999999999.0, 1000.0)
            # Corrupt tail: fail closed, cache untouched;
            # after external correction the load works.
            size_before = state.stat().st_size
            with open(state, "a") as handle:
                handle.write("garbage\n")
            with self.assertRaises(ValueError):
                durable.load()
            with open(state, "r+") as handle:
                handle.truncate(size_before)
            self.assertEqual(len(durable.load()), 2001)
            # Tampered prefix with growth: full re-parse
            # sees the tampered entry.
            raw = bytearray(state.read_bytes())
            raw[0:64] = f"{424242:064x}".encode()
            with open(state, "wb") as handle:
                handle.write(raw)
                handle.write(
                    f"{(888888).to_bytes(32, 'big').hex()} "
                    "9999999999.0\n".encode())
            parses.clear()
            loaded = durable.load()
            self.assertIn((424242).to_bytes(32, "big"), loaded)
            self.assertNotIn((0).to_bytes(32, "big"), loaded)
            self.assertEqual(len(loaded), 2002)
            self.assertGreater(parses[0], 100000)


    def test_durable_verify_memcmp_without_sha256(self):
        # Cycle 105: exact byte-compare against retained
        # cache, zero SHA-256 on same-size/append/compact;
        # same-size tamper re-parses and is seen.
        import hashlib
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            with open(state, "w") as handle:
                for i in range(2000):
                    handle.write(f"{i:064x} 9999999999.0\n")
            durable = _DurableReplayState(state, 65536)
            calls = []
            original = hashlib.sha256
            hashlib.sha256 = lambda *a, **k: (
                calls.append(1), original(*a, **k))[1]
            try:
                self.assertEqual(len(durable.load()), 2000)
                fresh = secrets.token_bytes(32)
                durable.accept(fresh, 9999999999.0, 1000.0)
                with self.assertRaises(PirRpcProtocolError):
                    durable.accept(fresh, 9999999999.0, 1000.0)
                external = (777777).to_bytes(32, "big")
                with open(state, "a") as handle:
                    handle.write(
                        f"{external.hex()} 9999999999.0\n")
                self.assertIn(external, durable.load())
                # Same-size tamper: memcmp misses, re-parse
                # sees the tampered entry, old one gone.
                raw = bytearray(state.read_bytes())
                raw[0:64] = f"{424243:064x}".encode()
                state.write_bytes(bytes(raw))
                loaded = durable.load()
                self.assertIn(
                    (424243).to_bytes(32, "big"), loaded)
                self.assertNotIn((0).to_bytes(32, "big"), loaded)
                # Compaction at small capacity, still no hash.
                small = _DurableReplayState(
                    Path(tmp) / "small.state", 14)
                now = 1_800_000_000.0
                for step in range(60):
                    small.accept(
                        secrets.token_bytes(32),
                        now + 60 + step * 61, now + step * 61)
                self.assertLessEqual(
                    (Path(tmp) / "small.state").stat().st_size,
                    14 * 96)
            finally:
                hashlib.sha256 = original
            self.assertEqual(calls, [])


def test_answer_integrity_probe_positive_control():
    # Pre-registered: augmented epoch+index-bound tag must detect 100% of
    # tampering (160/160 bit flips, 64/64 guess, 64/64 stale) with 0/8
    # false rejections on the real RPC path; baseline accepts corruption.
    import importlib.util
    from pathlib import Path
    p = Path(__file__).parent.parent / "experiments/pir_answer_integrity_probe.py"
    spec = importlib.util.spec_from_file_location("pir_answer_integrity_probe", p)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    r = m.probe()
    assert r["control_detected"] is True
    assert r["baseline_accepted_corrupt"] == "8/8"
    assert r["verdict"] == "PASSOU", r


# --- EXPERIMENTAL integrated PIR component: integration tests -----------
# Real path: authority-augmented records on two authenticated RPC
# replicas, fresh uniform masks, epoch+index tag, fail-closed abort.
# No privacy/ZK/maturity claim; intra-pair collusion recovers the index.
import inspect as _inspect

from anonlab.pir_rpc import (
    EXPERIMENTAL_TAG_BYTES as TAG_BYTES,
    ExperimentalPirAbort,
    augment_records_experimental as augment_records,
    retrieve_experimental_pir,
)

EXP_N, EXP_EPOCH = 8, 7
EXP_DATA = tuple(bytes([i + 1, i ^ 0xA5, 255 - i, i ^ 0x3C]) for i in range(EXP_N))
OLD_EXP_DATA = tuple(bytes([200 - i, i ^ 0x5A, i, 0xF0 ^ i]) for i in range(EXP_N))


class ExperimentalPirIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            EXP_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.augmented_old = augment_records(
            OLD_EXP_DATA, epoch=EXP_EPOCH - 1, authority_key=self.authority_key)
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
        kw = dict(epoch=EXP_EPOCH, authority_key=self.authority_key,
                  data_bytes=len(EXP_DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(overrides)
        return await retrieve_experimental_pir(
            self.endpoints, EXP_N, target, **kw)

    def _tamper_b(self, delta: bytes | None) -> None:
        if delta is None:
            self.server_b._reference.answer = self._orig_answer
        else:
            orig = self._orig_answer
            self.server_b._reference.answer = lambda q, d=delta: bytes(
                x ^ y for x, y in zip(orig(q), d, strict=True))

    async def test_honest_retrieval_all_indices(self):
        for target in range(EXP_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, EXP_DATA[target])
            self.assertEqual(result.epoch, EXP_EPOCH)
            self.assertEqual(result.response_bytes_per_server,
                             len(EXP_DATA[0]) + TAG_BYTES)
            self.assertEqual(result.query_bytes_per_server, 1)  # ceil(8/8)
            self.assertTrue(result.experimental)
            self.assertFalse(result.is_production_secure)

    async def test_bit_flip_aborts_with_no_record(self):
        for pos in (0, 5, (len(EXP_DATA[0]) + TAG_BYTES) * 8 - 1):
            delta = (1 << pos).to_bytes(len(EXP_DATA[0]) + TAG_BYTES, "little")
            self._tamper_b(delta)
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(3)
        self._tamper_b(None)
        self.assertEqual((await self._retrieve(3)).record, EXP_DATA[3])

    async def test_guess_and_stale_transforms_abort(self):
        for target in range(EXP_N):
            guess = bytes(x ^ y for x, y in zip(
                self.augmented[target],
                self.augmented[(target + 1) % EXP_N], strict=True))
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
            await self._retrieve(2, epoch=EXP_EPOCH - 1)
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
        self.assertNotIn("rng", _inspect.signature(
            retrieve_experimental_pir).parameters)
        with self.assertRaises(ValueError):
            augment_records(EXP_DATA, epoch=EXP_EPOCH, authority_key=b"short")
        with self.assertRaises(ValueError):
            augment_records(EXP_DATA, epoch=EXP_EPOCH, authority_key=b"\x01" * 32)
        with self.assertRaises(ValueError):
            augment_records((b"a", b"bb"), epoch=EXP_EPOCH,
                            authority_key=self.authority_key)
        with self.assertRaises(ValueError):
            augment_records(EXP_DATA, epoch=-1,
                            authority_key=self.authority_key)




# --- EXPERIMENTAL redundant PIR: threshold pre-registered in
# experiments/IDEAS-INVENTORY-2026-12-11.md before implementation.
from anonlab.pir_rpc import retrieve_experimental_pir_redundant


class ExperimentalRedundantPirTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            EXP_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.augmented_old = augment_records(
            OLD_EXP_DATA, epoch=EXP_EPOCH - 1, authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(4)]
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.servers = [
            await AuthenticatedPirRpcServer(
                self.augmented, server_id=f"replica-{i}",
                shared_key=self.keys[i], **kw).start()
            for i in range(4)
        ]
        self.endpoints = tuple(
            PirRpcEndpoint(f"replica-{i}", "127.0.0.1",
                           self.servers[i].port, self.keys[i])
            for i in range(4))
        self.pinned = self.servers[0].snapshot_sha256
        self._orig = [s._reference.answer for s in self.servers]

    async def asyncTearDown(self) -> None:
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None, **overrides):
        kw = dict(epoch=EXP_EPOCH, authority_key=self.authority_key,
                  data_bytes=len(EXP_DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(overrides)
        return await retrieve_experimental_pir_redundant(
            endpoints or self.endpoints, EXP_N, target, **kw)

    def _tamper(self, pos, delta):
        if delta is None:
            self.servers[pos]._reference.answer = self._orig[pos]
        else:
            orig = self._orig[pos]
            self.servers[pos]._reference.answer = lambda q, d=delta, o=orig: bytes(
                x ^ y for x, y in zip(o(q), d, strict=True))

    def _deltas(self, target):
        size = len(EXP_DATA[0]) + TAG_BYTES
        return (
            (1).to_bytes(size, "little"),                      # flip in data
            (1 << (size * 8 - 1)).to_bytes(size, "little"),    # flip in tag
            bytes(x ^ y for x, y in zip(self.augmented[target],
                  self.augmented[(target + 1) % EXP_N], strict=True)),
            bytes(x ^ y for x, y in zip(self.augmented[target],
                  self.augmented_old[target], strict=True)),  # stale epoch
        )

    async def test_honest_all_indices_both_pairs(self):
        for target in range(EXP_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, EXP_DATA[target])
            self.assertEqual(result.pairs_succeeded, 2)
            self.assertFalse(result.degraded)
            self.assertEqual(result.response_bytes_per_server,
                             len(EXP_DATA[0]) + TAG_BYTES)
            self.assertEqual(result.query_bytes_per_server, 1)  # ceil(8/8)
            self.assertTrue(result.experimental)
            self.assertFalse(result.is_production_secure)

    async def test_one_faulty_replica_recovers_128_of_128(self):
        recovered = 0
        for pos in range(4):
            for target in range(EXP_N):
                for delta in self._deltas(target):
                    self._tamper(pos, delta)
                    result = await self._retrieve(target)
                    self.assertEqual(result.record, EXP_DATA[target])
                    self.assertEqual(result.pairs_succeeded, 1)
                    self.assertTrue(result.degraded)
                    recovered += 1
            self._tamper(pos, None)
        self.assertEqual(recovered, 128)

    async def test_two_faulty_one_per_pair_aborts_16_of_16(self):
        aborted = 0
        for pos_a, pos_b in ((0, 2), (1, 3)):
            for target in range(EXP_N):
                guess = self._deltas(target)[2]
                self._tamper(pos_a, guess)
                self._tamper(pos_b, guess)
                with self.assertRaises(ExperimentalPirAbort):
                    await self._retrieve(target)
                aborted += 1
            self._tamper(pos_a, None)
            self._tamper(pos_b, None)
        self.assertEqual(aborted, 16)

    async def test_misconfiguration_sends_no_query(self):
        before = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        dup = (self.endpoints[0], self.endpoints[1], self.endpoints[2],
               PirRpcEndpoint("replica-0", "127.0.0.1",
                              self.servers[3].port, self.keys[3]))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=dup)
        with self.assertRaises(ValueError):
            await self._retrieve(1, authority_key=self.keys[3])
        with self.assertRaises(ValueError):
            await self._retrieve(1, expected_snapshot_sha256=None)
        after = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        self.assertEqual(before, after)

    def test_no_rng_parameter(self):
        self.assertNotIn("rng", _inspect.signature(
            retrieve_experimental_pir_redundant).parameters)



# --- EXPERIMENTAL shared-mask PIR: fixes intra-pair leak (#151).
# Threshold pre-registered in experiments/IDEAS-INVENTORY-2026-12-11.md.
from itertools import combinations as _combinations

from anonlab.pir_rpc import (
    make_experimental_shared_masks,
    retrieve_experimental_pir_shared,
)

SHARED_N = 64
SHARED_DATA = tuple(bytes([i, i ^ 0xA5, 255 - i, i ^ 0x3C])
                    for i in range(SHARED_N))
SHARED_OLD = tuple(bytes([200 - i, i ^ 0x5A, i, 0xF0 ^ i])
                   for i in range(SHARED_N))


class ExperimentalSharedMaskProbeTests(unittest.TestCase):
    def test_subset_xor_recovers_no_index_positive_control_old_pair(self):
        # n=16, 2000 samples/subset; pre-registered bound <=3 recoveries
        # per subset (uniform subset XOR: expected 2000/65536 ~= 0.03).
        target, trials = 5, 2000
        one_hot = (1 << target).to_bytes(2, "little")
        subsets = [s for r in (2, 3) for s in _combinations(range(4), r)]
        recovered = {s: 0 for s in subsets}
        for _ in range(trials):
            masks = make_experimental_shared_masks(16, target)
            full = bytes(a ^ b ^ c ^ d for a, b, c, d in zip(*masks))
            self.assertEqual(full, one_hot)
            for subset in subsets:
                combined = bytearray(2)
                for pos in subset:
                    for i, value in enumerate(masks[pos]):
                        combined[i] ^= value
                if bytes(combined) == one_hot:
                    recovered[subset] += 1
        for subset, count in recovered.items():
            self.assertLessEqual(count, 3, (subset, count))
        # Positive control: the old 2-server pair XOR is the one-hot.
        control = 0
        for _ in range(trials):
            query_a, query_b = make_query_pair(16, target)
            if bytes(a ^ b for a, b in zip(query_a, query_b)) == one_hot:
                control += 1
        self.assertEqual(control, trials)

    def test_no_rng_and_no_degenerate_pair(self):
        self.assertNotIn("rng", _inspect.signature(
            make_experimental_shared_masks).parameters)
        self.assertNotIn("rng", _inspect.signature(
            retrieve_experimental_pir_shared).parameters)
        with self.assertRaises(ValueError):
            make_experimental_shared_masks(16, 5, server_count=2)


class ExperimentalSharedPirTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            SHARED_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.augmented_old = augment_records(
            SHARED_OLD, epoch=EXP_EPOCH - 1, authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(4)]
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.servers = [
            await AuthenticatedPirRpcServer(
                self.augmented, server_id=f"shared-{i}",
                shared_key=self.keys[i], **kw).start()
            for i in range(4)
        ]
        self.endpoints = tuple(
            PirRpcEndpoint(f"shared-{i}", "127.0.0.1",
                           self.servers[i].port, self.keys[i])
            for i in range(4))
        self.pinned = self.servers[0].snapshot_sha256
        self._orig = [s._reference.answer for s in self.servers]

    async def asyncTearDown(self) -> None:
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None, **overrides):
        kw = dict(epoch=EXP_EPOCH, authority_key=self.authority_key,
                  data_bytes=len(SHARED_DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(overrides)
        return await retrieve_experimental_pir_shared(
            endpoints or self.endpoints, SHARED_N, target, **kw)

    def _tamper(self, pos, delta):
        if delta is None:
            self.servers[pos]._reference.answer = self._orig[pos]
        else:
            orig = self._orig[pos]
            self.servers[pos]._reference.answer = lambda q, d=delta, o=orig: bytes(
                x ^ y for x, y in zip(o(q), d, strict=True))

    async def test_honest_all_64_indices(self):
        for target in range(SHARED_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, SHARED_DATA[target])
            self.assertEqual(result.query_bytes_per_server, 8)  # ceil(64/8)
            self.assertEqual(result.response_bytes_per_server,
                             len(SHARED_DATA[0]) + TAG_BYTES)
            self.assertEqual(result.collusion_threshold, 3)
            self.assertTrue(result.experimental)
            self.assertFalse(result.is_production_secure)

    async def test_one_faulty_replica_aborts_64_of_64(self):
        size = len(SHARED_DATA[0]) + TAG_BYTES
        aborted = 0
        for pos in range(4):
            for target in (0, 1, 32, 63):
                deltas = (
                    (1).to_bytes(size, "little"),
                    (1 << (size * 8 - 1)).to_bytes(size, "little"),
                    bytes(x ^ y for x, y in zip(
                        self.augmented[target],
                        self.augmented[(target + 1) % SHARED_N], strict=True)),
                    bytes(x ^ y for x, y in zip(
                        self.augmented[target], self.augmented_old[target],
                        strict=True)),
                )
                for delta in deltas:
                    self._tamper(pos, delta)
                    with self.assertRaises(ExperimentalPirAbort):
                        await self._retrieve(target)
                    aborted += 1
            self._tamper(pos, None)
        self.assertEqual(aborted, 64)

    async def test_misconfiguration_sends_no_query(self):
        before = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        dup = (self.endpoints[0], self.endpoints[1], self.endpoints[2],
               PirRpcEndpoint("shared-0", "127.0.0.1",
                              self.servers[3].port, self.keys[3]))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=dup)
        with self.assertRaises(ValueError):
            await self._retrieve(1, authority_key=self.keys[3])
        with self.assertRaises(ValueError):
            await self._retrieve(1, expected_snapshot_sha256=None)
        after = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        self.assertEqual(before, after)


# --- EXPERIMENTAL reusable N-server shared-mask PIR (cycle 1).
# Threshold pre-registered in experiments/IDEAS-INVENTORY-2026-12-11.md.
from anonlab.pir_rpc import retrieve_experimental_pir_shared_mask

GENERIC_N = 32
GENERIC_DATA = tuple(bytes([i, i ^ 0xA5, 255 - i, i ^ 0x3C])
                     for i in range(GENERIC_N))


class ExperimentalSharedMaskDistinguisherTests(unittest.TestCase):
    def test_n5_subset_xor_recovers_no_index_positive_control(self):
        target, trials = 5, 2000
        one_hot = (1 << target).to_bytes(2, "little")
        subsets = [s for r in (2, 3, 4) for s in _combinations(range(5), r)]
        self.assertEqual(len(subsets), 25)
        recovered = {s: 0 for s in subsets}
        full_ok = 0
        for _ in range(trials):
            masks = make_experimental_shared_masks(16, target, server_count=5)
            combined_all = bytearray(2)
            for mask in masks:
                for i, value in enumerate(mask):
                    combined_all[i] ^= value
            full_ok += bytes(combined_all) == one_hot
            for subset in subsets:
                combined = bytearray(2)
                for pos in subset:
                    for i, value in enumerate(masks[pos]):
                        combined[i] ^= value
                recovered[subset] += bytes(combined) == one_hot
        self.assertEqual(full_ok, trials)
        for subset, count in recovered.items():
            self.assertLessEqual(count, 3, (subset, count))
        control = sum(
            bytes(a ^ b for a, b in zip(*make_query_pair(16, target))) == one_hot
            for _ in range(trials))
        self.assertEqual(control, trials)  # positive control: old pair leaks

    def test_no_rng_parameter(self):
        self.assertNotIn("rng", _inspect.signature(
            retrieve_experimental_pir_shared_mask).parameters)


class ExperimentalSharedMaskGenericTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            GENERIC_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(8)]
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.servers = [
            await AuthenticatedPirRpcServer(
                self.augmented, server_id=f"generic-{i}",
                shared_key=self.keys[i], **kw).start()
            for i in range(8)
        ]
        self.endpoints = tuple(
            PirRpcEndpoint(f"generic-{i}", "127.0.0.1",
                           self.servers[i].port, self.keys[i])
            for i in range(8))
        self.pinned = self.servers[0].snapshot_sha256
        self._orig = [s._reference.answer for s in self.servers]

    async def asyncTearDown(self) -> None:
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, count, target, endpoints=None, **overrides):
        kw = dict(epoch=EXP_EPOCH, authority_key=self.authority_key,
                  data_bytes=len(GENERIC_DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(overrides)
        return await retrieve_experimental_pir_shared_mask(
            endpoints or self.endpoints[:count], GENERIC_N, target, **kw)

    async def test_honest_n3_n5_n8(self):
        ok = 0
        for count in (3, 5, 8):
            for target in range(0, GENERIC_N, 2):  # 16 indices each
                result = await self._retrieve(count, target)
                self.assertEqual(result.record, GENERIC_DATA[target])
                self.assertEqual(result.collusion_threshold, count - 1)
                self.assertEqual(len(result.server_ids), count)
                self.assertEqual(result.query_bytes_per_server, 4)
                self.assertEqual(result.response_bytes_per_server,
                                 len(GENERIC_DATA[0]) + TAG_BYTES)
                self.assertTrue(result.experimental)
                self.assertFalse(result.is_production_secure)
                ok += 1
        self.assertEqual(ok, 48)

    async def test_one_faulty_in_n5_aborts_20_of_20(self):
        size = len(GENERIC_DATA[0]) + TAG_BYTES
        deltas = ((1).to_bytes(size, "little"),
                  (1 << (size * 8 - 1)).to_bytes(size, "little"))
        aborted = 0
        for pos in range(5):
            orig = self._orig[pos]
            for target in (0, 31):
                for delta in deltas:
                    self.servers[pos]._reference.answer = (
                        lambda q, d=delta, o=orig: bytes(
                            x ^ y for x, y in zip(o(q), d, strict=True)))
                    with self.assertRaises(ExperimentalPirAbort):
                        await self._retrieve(5, target)
                    aborted += 1
            self.servers[pos]._reference.answer = orig
        self.assertEqual(aborted, 20)

    async def test_misconfiguration_sends_no_query(self):
        before = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        with self.assertRaises(ValueError):  # N=2 would degenerate to leak
            await self._retrieve(2, 1)
        dup = self.endpoints[:4] + (PirRpcEndpoint(
            "generic-0", "127.0.0.1", self.servers[4].port, self.keys[4]),)
        with self.assertRaises(ValueError):
            await self._retrieve(5, 1, endpoints=dup)
        with self.assertRaises(ValueError):
            await self._retrieve(5, 1, authority_key=self.keys[4])
        after = [s.aggregate_stats["requests_accepted"] for s in self.servers]
        self.assertEqual(before, after)


# --- EXPERIMENTAL authenticated transport on shared-mask: MITM tests ----
# Real loopback proxy between client and each replica; tamper/replay/
# swap/reflect on the wire. No privacy/ZK claim; HMAC does not encrypt.
from anonlab.pir_rpc import retrieve_experimental_pir_shared_mask_authenticated
import ssl as _ssl


class _MitmProxy:
    """One-frame-each-way proxy; mode decides the wire attack."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.mode = "honest"
        self.captured_req = self.captured_resp = None
        self.substitute_resp = None  # frame to inject instead of real resp
        self.altered = 0  # positive control: bytes actually changed
        self._server = None
        self.port = None

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def close(self):
        self._server.close()
        await self._server.wait_closed()

    @staticmethod
    async def _frame(reader):
        header = await reader.readexactly(4)
        return header + await reader.readexactly(int.from_bytes(header, "big"))

    def _flip(self, frame):
        mutated = frame[:-1] + bytes([frame[-1] ^ 1])
        assert mutated != frame
        self.altered += 1
        return mutated

    async def _handle(self, reader, writer):
        try:
            req = await asyncio.wait_for(self._frame(reader), 2)
            self.captured_req = req
            if self.mode == "reflect":
                writer.write(req)
                await writer.drain()
                return
            if self.mode in ("replay_resp", "swap"):
                writer.write(self.substitute_resp)
                await writer.drain()
                return
            sreader, swriter = await asyncio.open_connection(
                "127.0.0.1", self.target_port)
            try:
                swriter.write(self._flip(req) if self.mode == "tamper_req" else req)
                await swriter.drain()
                resp = await asyncio.wait_for(self._frame(sreader), 2)
            finally:
                swriter.close()
            self.captured_resp = resp
            writer.write(self._flip(resp) if self.mode == "tamper_resp" else resp)
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            pass
        finally:
            writer.close()


class ExperimentalAuthenticatedTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.authority_key = secrets.token_bytes(32)
        augmented = augment_records(SHARED_DATA, epoch=EXP_EPOCH,
                                    authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(4)]
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.servers = [await AuthenticatedPirRpcServer(
            augmented, server_id=f"auth-{i}", shared_key=self.keys[i],
            **kw).start() for i in range(4)]
        self.proxies = [await _MitmProxy(s.port).start() for s in self.servers]
        self.endpoints = tuple(PirRpcEndpoint(
            f"auth-{i}", "127.0.0.1", self.proxies[i].port, self.keys[i])
            for i in range(4))
        self.pinned = self.servers[0].snapshot_sha256

    async def asyncTearDown(self):
        await asyncio.gather(*(p.close() for p in self.proxies))
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None, **over):
        kw = dict(epoch=EXP_EPOCH, authority_key=self.authority_key,
                  data_bytes=len(SHARED_DATA[0]),
                  expected_snapshot_sha256=self.pinned, timeout_seconds=2)
        kw.update(over)
        return await retrieve_experimental_pir_shared_mask_authenticated(
            endpoints or self.endpoints, SHARED_N, target, **kw)

    def _accepted(self):
        return [s.aggregate_stats["requests_accepted"] for s in self.servers]

    async def test_honest_64_of_64_via_proxy(self):
        for target in range(SHARED_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, SHARED_DATA[target])
            self.assertEqual(result.authenticated_messages, 8)
            self.assertIn("not encrypted", result.transport)

    async def _attack_16(self, mode, setup=None):
        aborted = 0
        for pos in range(4):
            for target in (0, 17, 42, 63):
                if setup:
                    setup(pos)
                self.proxies[pos].mode = mode
                try:
                    with self.assertRaises(ExperimentalPirAbort):
                        await self._retrieve(target)
                    aborted += 1
                finally:
                    self.proxies[pos].mode = "honest"
        self.assertEqual(aborted, 16)
        return aborted

    async def test_tamper_response_16_of_16(self):
        await self._attack_16("tamper_resp")
        self.assertEqual(sum(p.altered for p in self.proxies), 16)

    async def test_tamper_request_16_of_16_no_accept(self):
        before = self._accepted()
        await self._attack_16("tamper_req")
        after = self._accepted()
        # Only the 3 untampered replicas per attempt may accept: +12 each.
        self.assertEqual([a - b for a, b in zip(after, before)], [12] * 4)
        self.assertEqual(sum(p.altered for p in self.proxies), 16)

    async def test_replay_and_swap_and_reflect_16_each(self):
        await self._retrieve(3)  # capture honest frames (positive control)
        captured = [p.captured_resp for p in self.proxies]
        assert all(captured)
        await self._attack_16(
            "replay_resp",
            setup=lambda pos: setattr(self.proxies[pos], "substitute_resp",
                                      captured[pos]))
        await self._attack_16(
            "swap",
            setup=lambda pos: setattr(self.proxies[pos], "substitute_resp",
                                      captured[(pos + 1) % 4]))
        await self._attack_16("reflect")

    async def test_replay_request_same_and_cross_16_of_16(self):
        rejected = 0
        for _round in range(2):
            await self._retrieve(5)
            before = self._accepted()
            for pos in range(4):
                frame = self.proxies[pos].captured_req
                for dest in (pos, (pos + 1) % 4):  # same + cross replica
                    reader, writer = await asyncio.open_connection(
                        "127.0.0.1", self.servers[dest].port)
                    writer.write(frame)
                    await writer.drain()
                    try:
                        data = await asyncio.wait_for(reader.read(4096), 2)
                    except asyncio.TimeoutError:
                        data = b""
                    writer.close()
                    self.assertEqual(data, b"")  # fail closed, no response
                    rejected += 1
            self.assertEqual(self._accepted(), before)
        self.assertEqual(rejected, 16)

    async def test_config_rejected_3_of_3_no_requests(self):
        before = self._accepted()
        ctx = _ssl.create_default_context()
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        tls_only = tuple(PirRpcEndpoint(f"auth-{i}", "127.0.0.1",
                                        self.proxies[i].port,
                                        ssl_context=ctx) for i in range(4))
        with self.assertRaises(ValueError):  # anonymous TLS: no PSK
            await self._retrieve(1, endpoints=tls_only)
        repeated = self.endpoints[:3] + (PirRpcEndpoint(
            "auth-3", "127.0.0.1", self.proxies[3].port, self.keys[0]),)
        with self.assertRaises(ValueError):  # repeated transport key
            await self._retrieve(1, endpoints=repeated)
        with self.assertRaises(ValueError):  # authority == transport key
            await self._retrieve(1, authority_key=self.keys[0])
        self.assertEqual(self._accepted(), before)


# --- EXPERIMENTAL authenticated+encrypted transport: passive observer ---
# Raw capture proxy on all 4 flows; observer XORs masks if readable.
# No privacy/ZK claim; metadata/replica collusion out of scope.
import os as _os
import shutil as _shutil
import subprocess as _subprocess
import tempfile as _tempfile
from pathlib import Path as _Path
from anonlab.pir_rpc import (
    retrieve_experimental_pir_shared_mask_authenticated_encrypted)


class _CaptureProxy:
    """Bidirectional raw relay recording both directions per connection."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.mode = "honest"  # or "tamper_resp"
        self.captures = []  # list of [client_bytes, server_bytes]
        self.altered = 0
        self.completed = 0
        self._server = None
        self.port = None

    async def start(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self

    async def close(self):
        self._server.close()
        await self._server.wait_closed()

    @staticmethod
    def _has_app_record(buf):
        off = 0
        while off + 5 <= len(buf):
            rlen = int.from_bytes(buf[off + 3:off + 5], "big")
            if off + 5 + rlen > len(buf):
                return False
            if buf[off] == 23:
                return True
            off += 5 + rlen
        return False

    async def _pump(self, reader, writer, capture, idx, tamper=False):
        buf = bytearray()
        try:
            while True:
                # Tamper mode: server TLS close may wait on the client,
                # so stop after a complete app-data record + idle gap.
                idle = 0.3 if tamper and self._has_app_record(buf) else 5
                chunk = await asyncio.wait_for(reader.read(65536), idle)
                if not chunk:
                    break
                buf += chunk
                if not tamper:
                    writer.write(chunk)
                    await writer.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass
        capture[idx] = bytes(buf)
        if tamper and buf:
            data = bytearray(buf)
            # Flip last byte of the last TLS application-data record.
            off, last = 0, None
            while off + 5 <= len(data):
                rlen = int.from_bytes(data[off + 3:off + 5], "big")
                if data[off] == 23:
                    last = off + 5 + rlen - 1
                off += 5 + rlen
            assert last is not None and last < len(data)
            data[last] ^= 1
            assert bytes(data) != bytes(buf)
            self.altered += 1
            try:
                writer.write(bytes(data))
                await writer.drain()
            except (ConnectionError, OSError):
                pass
        if not tamper:
            try:
                writer.write_eof()
            except (ConnectionError, OSError, RuntimeError):
                pass

    async def _handle(self, reader, writer):
        capture = [b"", b""]
        self.captures.append(capture)
        try:
            sreader, swriter = await asyncio.open_connection(
                "127.0.0.1", self.target_port)
        except OSError:
            writer.close()
            return
        try:
            await asyncio.gather(
                self._pump(reader, swriter, capture, 0),
                self._pump(sreader, writer, capture, 1,
                           tamper=self.mode == "tamper_resp"))
        finally:
            self.completed += 1
            for w in (writer, swriter):
                w.close()


def _observer_recover(captures):
    """Passive observer: parse plaintext frames, XOR masks -> index."""
    combined = None
    for client_bytes in captures:
        frame = client_bytes[4:4 + int.from_bytes(client_bytes[:4], "big")]
        payload = json.loads(frame)["payload"]
        mask = base64.b64decode(payload["query"])
        combined = mask if combined is None else bytes(
            a ^ b for a, b in zip(combined, mask))
    bits = [i for i in range(SHARED_N)
            if combined[i // 8] >> (i % 8) & 1]
    return bits[0] if len(bits) == 1 else None


@unittest.skipUnless(_shutil.which("openssl"), "openssl CLI required")
class ExperimentalAuthenticatedEncryptedTransportTests(
        unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = _tempfile.TemporaryDirectory(prefix="aegis-pir-tls-enc-")
        d = _Path(cls.tmp.name)
        openssl = _shutil.which("openssl")

        def run(*args):
            _subprocess.run([openssl, *args], check=True,
                            capture_output=True, text=True)

        def make_ca(label):
            run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(d / f"{label}-key.pem"),
                "-out", str(d / f"{label}.pem"), "-days", "1",
                "-subj", f"/CN=AEGIS test {label}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            return d / f"{label}.pem", d / f"{label}-key.pem"

        cls.ca_cert, ca_key = make_ca("ca")
        cls.wrong_ca_cert, _ = make_ca("wrong-ca")
        cls.cert_paths = []
        for i in range(4):
            name = f"replica-{i}.test"
            key, csr, cert = (d / f"r{i}-key.pem", d / f"r{i}.csr",
                              d / f"r{i}-cert.pem")
            ext = d / f"r{i}.cnf"
            run("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}")
            ext.write_text(
                f"subjectAltName=DNS:{name}\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n", encoding="ascii")
            run("x509", "-req", "-in", str(csr), "-CA", str(cls.ca_cert),
                "-CAkey", str(ca_key), "-CAcreateserial",
                "-out", str(cert), "-days", "1", "-extfile", str(ext))
            _os.chmod(key, 0o600)
            cls.cert_paths.append((cert, key))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _client_ctx(self, ca=None):
        ctx = _ssl.create_default_context(cafile=str(ca or self.ca_cert))
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        return ctx

    async def asyncSetUp(self):
        self.authority_key = secrets.token_bytes(32)
        augmented = augment_records(SHARED_DATA, epoch=EXP_EPOCH,
                                    authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(4)]
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        self.servers = []
        for i in range(4):
            sctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
            sctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            sctx.options |= _ssl.OP_NO_TICKET
            sctx.load_cert_chain(*(str(p) for p in self.cert_paths[i]))
            self.servers.append(await AuthenticatedPirRpcServer(
                augmented, server_id=f"enc-{i}", shared_key=self.keys[i],
                ssl_context=sctx, **kw).start())
        self.proxies = [await _CaptureProxy(s.port).start()
                        for s in self.servers]
        self.client_ctx = self._client_ctx()
        self.endpoints = tuple(PirRpcEndpoint(
            f"enc-{i}", "127.0.0.1", self.proxies[i].port, self.keys[i],
            ssl_context=self.client_ctx,
            server_hostname=f"replica-{i}.test") for i in range(4))
        self.pinned = self.servers[0].snapshot_sha256

    async def asyncTearDown(self):
        await asyncio.gather(*(p.close() for p in self.proxies))
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None):
        return await retrieve_experimental_pir_shared_mask_authenticated_encrypted(
            endpoints or self.endpoints, SHARED_N, target, epoch=EXP_EPOCH,
            authority_key=self.authority_key,
            data_bytes=len(SHARED_DATA[0]),
            expected_snapshot_sha256=self.pinned, timeout_seconds=5)

    def _accepted(self):
        return [s.aggregate_stats["requests_accepted"] for s in self.servers]

    async def _wait_completed(self, proxies, n):
        for _ in range(500):
            if all(p.completed >= n for p in proxies):
                return
            await asyncio.sleep(0.01)
        raise AssertionError("capture proxies did not finish")

    async def test_honest_64_observer_0_of_64_lengths_fixed(self):
        recovered = 0
        for target in range(SHARED_N):
            result = await self._retrieve(target)
            await self._wait_completed(self.proxies, target + 1)
            self.assertEqual(result.record, SHARED_DATA[target])
            self.assertEqual(result.authenticated_messages, 8)
            self.assertIn("authenticated and encrypted", result.transport)
            caps = [p.captures[-1] for p in self.proxies]
            try:
                if _observer_recover([c[0] for c in caps]) == target:
                    recovered += 1
            except Exception:
                pass  # undecodable capture: observer fails
            for client_bytes, server_bytes in caps:
                self.assertNotIn(b'"query"', client_bytes)
                self.assertNotIn(SHARED_DATA[target], server_bytes)
        self.assertEqual(recovered, 0)
        for p in self.proxies:  # no per-target length leak
            self.assertEqual(len({len(c[0]) for c in p.captures}), 1)
            self.assertEqual(len({len(c[1]) for c in p.captures}), 1)

    async def test_observer_positive_control_plaintext_16_of_16(self):
        augmented = augment_records(SHARED_DATA, epoch=EXP_EPOCH,
                                    authority_key=self.authority_key)
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        servers = [await AuthenticatedPirRpcServer(
            augmented, server_id=f"plain-{i}", shared_key=self.keys[i],
            **kw).start() for i in range(4)]
        proxies = [await _CaptureProxy(s.port).start() for s in servers]
        try:
            endpoints = tuple(PirRpcEndpoint(
                f"plain-{i}", "127.0.0.1", proxies[i].port, self.keys[i])
                for i in range(4))
            recovered = 0
            for target in range(16):
                await retrieve_experimental_pir_shared_mask_authenticated(
                    endpoints, SHARED_N, target, epoch=EXP_EPOCH,
                    authority_key=self.authority_key,
                    data_bytes=len(SHARED_DATA[0]),
                    expected_snapshot_sha256=servers[0].snapshot_sha256,
                    timeout_seconds=5)
                await self._wait_completed(proxies, target + 1)
                caps = [p.captures[-1][0] for p in proxies]
                if _observer_recover(caps) == target:
                    recovered += 1
            self.assertEqual(recovered, 16)
        finally:
            await asyncio.gather(*(p.close() for p in proxies))
            await asyncio.gather(*(s.close() for s in servers))

    async def test_tamper_encrypted_response_16_of_16(self):
        aborted = 0
        for pos in range(4):
            for target in (0, 17, 42, 63):
                self.proxies[pos].mode = "tamper_resp"
                try:
                    with self.assertRaises(ExperimentalPirAbort):
                        await self._retrieve(target)
                    aborted += 1
                finally:
                    self.proxies[pos].mode = "honest"
        self.assertEqual(aborted, 16)
        self.assertEqual(sum(p.altered for p in self.proxies), 16)

    async def test_cert_swap_and_wrong_ca_4_of_4_each(self):
        for pos in range(4):  # pairwise hostname swap: wrong cert each way
            other = (pos + 1) % 4
            eps = list(self.endpoints)
            for i, host in ((pos, other), (other, pos)):
                e = eps[i]
                eps[i] = PirRpcEndpoint(
                    e.server_id, e.host, e.port, e.shared_key,
                    ssl_context=self.client_ctx,
                    server_hostname=f"replica-{host}.test")
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(1, endpoints=tuple(eps))
        wrong = self._client_ctx(self.wrong_ca_cert)
        for pos in range(4):
            eps = list(self.endpoints)
            e = eps[pos]
            eps[pos] = PirRpcEndpoint(
                e.server_id, e.host, e.port, e.shared_key,
                ssl_context=wrong, server_hostname=e.server_hostname)
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(1, endpoints=tuple(eps))

    async def test_config_rejected_3_of_3_no_requests(self):
        before = self._accepted()
        psk_only = tuple(PirRpcEndpoint(
            f"enc-{i}", "127.0.0.1", self.proxies[i].port, self.keys[i])
            for i in range(4))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=psk_only)
        tls_only = tuple(PirRpcEndpoint(
            f"enc-{i}", "127.0.0.1", self.proxies[i].port,
            ssl_context=self.client_ctx,
            server_hostname=f"replica-{i}.test") for i in range(4))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=tls_only)
        repeated_host = tuple(PirRpcEndpoint(
            f"enc-{i}", "127.0.0.1", self.proxies[i].port, self.keys[i],
            ssl_context=self.client_ctx,
            server_hostname="replica-0.test") for i in range(4))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=repeated_host)
        self.assertEqual(self._accepted(), before)


# --- EXPERIMENTAL k-of-N Shamir threshold PIR: fault tolerance ---
# One lying/down replica aborts shared-mask XOR; threshold must not.
# No privacy/ZK claim; >=k collusion and metadata out of scope.
import itertools as _itertools
import socket as _socket
from anonlab.pir_rpc import (
    make_experimental_threshold_queries,
    retrieve_experimental_pir_threshold_authenticated_encrypted)
from anonlab.pir_two_server import gf256_div as _gf_div, gf256_mul as _gf_mul


def _gf_interpolate(points, at):
    total = 0
    for x, y in points:
        lag = 1
        for ox, _ in points:
            if ox != x:
                lag = _gf_mul(lag, _gf_div(at ^ ox, x ^ ox))
        total ^= _gf_mul(lag, y)
    return total


class ThresholdShareUnitTests(unittest.TestCase):
    def test_k_minus_1_shares_consistent_with_every_candidate_64_of_64(self):
        shares = make_experimental_threshold_queries(
            SHARED_N, 41, server_count=5, threshold=3)
        self.assertEqual([x for x, _ in shares], [1, 2, 3, 4, 5])
        self.assertTrue(all(len(q) == SHARED_N for _, q in shares))
        (x1, s1), (x2, s2) = shares[0], shares[1]
        consistent = 0
        for candidate in range(SHARED_N):
            ok = True
            for i in range(SHARED_N):
                secret = 1 if i == candidate else 0
                pts = [(0, secret), (x1, s1[i]), (x2, s2[i])]
                if _gf_interpolate(pts, x1) != s1[i] or \
                        _gf_interpolate(pts, x2) != s2[i]:
                    ok = False
                    break
            consistent += ok
        self.assertEqual(consistent, 64)
        with self.assertRaises(ValueError):
            make_experimental_threshold_queries(
                SHARED_N, 1, server_count=5, threshold=5)
        with self.assertRaises(ValueError):
            make_experimental_threshold_queries(
                SHARED_N, 1, server_count=5, threshold=2)


    def test_every_k_subset_interpolates_to_one_hot(self):
        # Int-XOR share generation must keep exact Shamir semantics.
        from anonlab.pir_two_server import gf256_table
        for n, target, k in [(1, 0, 3), (7, 6, 3), (64, 41, 3),
                             (257, 256, 3), (64, 0, 7)]:
            shares = make_experimental_threshold_queries(
                n, target, server_count=8, threshold=k)
            one_hot = bytearray(n); one_hot[target] = 1
            for subset in _itertools.combinations(shares, k):
                acc = 0
                for x, share in subset:
                    lag = 1
                    for ox, _ in subset:
                        if ox != x:
                            lag = _gf_mul(lag, _gf_div(ox, ox ^ x))
                    scaled = share if lag == 1 else share.translate(
                        gf256_table(lag))
                    acc ^= int.from_bytes(scaled, "little")
                self.assertEqual(acc.to_bytes(n, "little"), bytes(one_hot))


@unittest.skipUnless(_shutil.which("openssl"), "openssl CLI required")
class ExperimentalThresholdPirTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = _tempfile.TemporaryDirectory(prefix="aegis-pir-thr-")
        d = _Path(cls.tmp.name)
        openssl = _shutil.which("openssl")

        def run(*args):
            _subprocess.run([openssl, *args], check=True,
                            capture_output=True, text=True)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(d / "ca-key.pem"), "-out", str(d / "ca.pem"),
            "-days", "1", "-subj", "/CN=AEGIS threshold test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        cls.ca_cert = d / "ca.pem"
        cls.cert_paths = []
        for i in range(5):
            name = f"thr-{i}.test"
            key, csr, cert = (d / f"r{i}-key.pem", d / f"r{i}.csr",
                              d / f"r{i}-cert.pem")
            ext = d / f"r{i}.cnf"
            run("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}")
            ext.write_text(
                f"subjectAltName=DNS:{name}\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n", encoding="ascii")
            run("x509", "-req", "-in", str(csr), "-CA", str(cls.ca_cert),
                "-CAkey", str(d / "ca-key.pem"), "-CAcreateserial",
                "-out", str(cert), "-days", "1", "-extfile", str(ext))
            _os.chmod(key, 0o600)
            cls.cert_paths.append((cert, key))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _server_ctx(self, i):
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        ctx.options |= _ssl.OP_NO_TICKET
        ctx.load_cert_chain(*(str(p) for p in self.cert_paths[i]))
        return ctx

    async def asyncSetUp(self):
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            SHARED_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(5)]
        kw = dict(max_requests_per_second=500.0, request_burst=500,
                  allow_threshold_queries=True)
        self.servers = [await AuthenticatedPirRpcServer(
            self.augmented, server_id=f"thr-{i}", shared_key=self.keys[i],
            ssl_context=self._server_ctx(i), **kw).start()
            for i in range(5)]
        ctx = _ssl.create_default_context(cafile=str(self.ca_cert))
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        self.client_ctx = ctx
        self.endpoints = tuple(PirRpcEndpoint(
            f"thr-{i}", "127.0.0.1", self.servers[i].port, self.keys[i],
            ssl_context=ctx, server_hostname=f"thr-{i}.test")
            for i in range(5))
        self.pinned = self.servers[0].snapshot_sha256

    async def asyncTearDown(self):
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None, **kw):
        return await retrieve_experimental_pir_threshold_authenticated_encrypted(
            endpoints or self.endpoints, SHARED_N, target, epoch=EXP_EPOCH,
            authority_key=self.authority_key,
            data_bytes=len(SHARED_DATA[0]),
            expected_snapshot_sha256=self.pinned, threshold=3,
            timeout_seconds=5, **kw)

    def _lie(self, positions):
        saved = []
        for pos in positions:
            ref = self.servers[pos]._reference
            orig = ref.answer_gf256
            saved.append((ref, orig))
            # Distinct deterministic garbage per liar: identical flips
            # can cancel under Lagrange interpolation (yielding the
            # correct, tag-valid record); these masks cancel in no
            # k-subset (checked exhaustively for N=5, k=3).
            import hashlib as _hashlib
            digest = _hashlib.sha256(f"liar-{pos}".encode()).digest()
            def lying(query, orig=orig, digest=digest):
                answer = orig(query)
                mask = (digest * (len(answer) // len(digest) + 1))
                return bytes(a ^ b for a, b in zip(answer, mask))
            ref.answer_gf256 = lying
        return saved

    @staticmethod
    def _restore(saved):
        for ref, orig in saved:
            ref.answer_gf256 = orig

    def _down_endpoints(self, positions):
        eps = list(self.endpoints)
        for pos in positions:
            sock = _socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()
            e = eps[pos]
            eps[pos] = PirRpcEndpoint(
                e.server_id, e.host, port, e.shared_key,
                ssl_context=self.client_ctx, server_hostname=e.server_hostname)
        return tuple(eps)

    async def test_honest_64_of_64(self):
        for target in range(SHARED_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, SHARED_DATA[target])
            self.assertEqual(result.threshold, 3)
            self.assertEqual(result.collusion_threshold, 2)
            self.assertTrue(3 <= result.replicas_answered <= 5)
            self.assertEqual(result.query_bytes_per_server, SHARED_N)
            self.assertFalse(result.is_production_secure)

    async def test_one_and_two_liars_tolerated_20_of_20_each(self):
        ok = 0
        for pos in range(5):
            saved = self._lie([pos])
            try:
                for target in (0, 17, 42, 63):
                    result = await self._retrieve(target)
                    self.assertEqual(result.record, SHARED_DATA[target])
                    ok += 1
            finally:
                self._restore(saved)
        self.assertEqual(ok, 20)
        ok = 0
        for pair in _itertools.combinations(range(5), 2):
            saved = self._lie(pair)
            try:
                for target in (5, 60):
                    result = await self._retrieve(target)
                    self.assertEqual(result.record, SHARED_DATA[target])
                    ok += 1
            finally:
                self._restore(saved)
        self.assertEqual(ok, 20)

    async def test_three_liars_abort_10_of_10(self):
        aborted = 0
        for trio in _itertools.combinations(range(5), 3):
            saved = self._lie(trio)
            try:
                with self.assertRaises(ExperimentalPirAbort):
                    await self._retrieve(9)
                aborted += 1
            finally:
                self._restore(saved)
        self.assertEqual(aborted, 10)

    async def test_two_down_succeeds_three_down_aborts_10_of_10_each(self):
        ok = 0
        for pair in _itertools.combinations(range(5), 2):
            result = await self._retrieve(
                33, endpoints=self._down_endpoints(pair))
            self.assertEqual(result.record, SHARED_DATA[33])
            self.assertEqual(result.replicas_answered, 3)
            ok += 1
        self.assertEqual(ok, 10)
        aborted = 0
        for trio in _itertools.combinations(range(5), 3):
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(
                    33, endpoints=self._down_endpoints(trio))
            aborted += 1
        self.assertEqual(aborted, 10)

    async def test_no_opt_in_and_config_rejected(self):
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        plain = [await AuthenticatedPirRpcServer(
            self.augmented, server_id=f"thr-{i}", shared_key=self.keys[i],
            ssl_context=self._server_ctx(i), **kw).start()
            for i in range(5)]  # allow_threshold_queries defaults False
        try:
            eps = tuple(PirRpcEndpoint(
                f"thr-{i}", "127.0.0.1", plain[i].port, self.keys[i],
                ssl_context=self.client_ctx,
                server_hostname=f"thr-{i}.test") for i in range(5))
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(1, endpoints=eps)
            self.assertEqual(
                [s.aggregate_stats["requests_accepted"] for s in plain],
                [0] * 5)
        finally:
            await asyncio.gather(*(s.close() for s in plain))
        before = [s.aggregate_stats["requests_accepted"]
                  for s in self.servers]
        with self.assertRaises(ValueError):  # threshold < 3
            await retrieve_experimental_pir_threshold_authenticated_encrypted(
                self.endpoints, SHARED_N, 1, epoch=EXP_EPOCH,
                authority_key=self.authority_key,
                data_bytes=len(SHARED_DATA[0]),
                expected_snapshot_sha256=self.pinned, threshold=2)
        with self.assertRaises(ValueError):  # threshold >= N
            await retrieve_experimental_pir_threshold_authenticated_encrypted(
                self.endpoints, SHARED_N, 1, epoch=EXP_EPOCH,
                authority_key=self.authority_key,
                data_bytes=len(SHARED_DATA[0]),
                expected_snapshot_sha256=self.pinned, threshold=5)
        psk_only = tuple(PirRpcEndpoint(
            f"thr-{i}", "127.0.0.1", self.servers[i].port, self.keys[i])
            for i in range(5))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=psk_only)
        tls_only = tuple(PirRpcEndpoint(
            f"thr-{i}", "127.0.0.1", self.servers[i].port,
            ssl_context=self.client_ctx,
            server_hostname=f"thr-{i}.test") for i in range(5))
        with self.assertRaises(ValueError):
            await self._retrieve(1, endpoints=tls_only)
        self.assertEqual(
            [s.aggregate_stats["requests_accepted"] for s in self.servers],
            before)

    async def _blackhole_endpoints(self, positions):
        # Listening sockets never accepted: kernel completes TCP, TLS
        # handshake stalls until client timeout unless quorum exits early.
        eps, socks = list(self.endpoints), []
        for pos in positions:
            sock = _socket.socket()
            sock.bind(("127.0.0.1", 0)); sock.listen(5); socks.append(sock)
            e = eps[pos]
            eps[pos] = PirRpcEndpoint(
                e.server_id, e.host, sock.getsockname()[1], e.shared_key,
                ssl_context=self.client_ctx, server_hostname=e.server_hostname)
        return tuple(eps), socks, []

    @staticmethod
    async def _close_blackholes(socks, held):
        for sock in socks:
            sock.close()

    async def test_two_blackholes_quorum_exits_early_10_of_10(self):
        for pair in _itertools.combinations(range(5), 2):
            eps, srvs, held = await self._blackhole_endpoints(pair)
            try:
                start = time.monotonic()
                result = await self._retrieve(21, endpoints=eps)
                elapsed = time.monotonic() - start
            finally:
                await self._close_blackholes(srvs, held)
            self.assertEqual(result.record, SHARED_DATA[21])
            self.assertEqual(result.replicas_answered, 3)
            self.assertLess(elapsed, 1.0)  # timeout is 5s
        # No leaked task/connection breaks the next honest retrieval.
        result = await self._retrieve(21)
        self.assertEqual(result.record, SHARED_DATA[21])

    async def test_liar_plus_blackhole_exits_early_20_of_20(self):
        ok = 0
        for liar in range(5):
            for hole in range(5):
                if hole == liar:
                    continue
                saved = self._lie([liar])
                eps, srvs, held = await self._blackhole_endpoints([hole])
                try:
                    start = time.monotonic()
                    result = await self._retrieve(37, endpoints=eps)
                    elapsed = time.monotonic() - start
                finally:
                    await self._close_blackholes(srvs, held)
                    self._restore(saved)
                self.assertEqual(result.record, SHARED_DATA[37])
                self.assertLess(elapsed, 1.0)
                ok += 1
        self.assertEqual(ok, 20)

    async def test_three_blackholes_abort_5_of_5(self):
        aborted = 0
        for trio in _itertools.combinations(range(5), 3):
            if aborted >= 5:
                break
            eps, srvs, held = await self._blackhole_endpoints(trio)
            try:
                with self.assertRaises(ExperimentalPirAbort):
                    await retrieve_experimental_pir_threshold_authenticated_encrypted(
                        eps, SHARED_N, 3, epoch=EXP_EPOCH,
                        authority_key=self.authority_key,
                        data_bytes=len(SHARED_DATA[0]),
                        expected_snapshot_sha256=self.pinned, threshold=3,
                        timeout_seconds=1)
                aborted += 1
            finally:
                await self._close_blackholes(srvs, held)
        self.assertEqual(aborted, 5)


# --- EXPERIMENTAL 2D threshold PIR: O(sqrt(n)) query, pre-registered in
# experiments/IDEAS-INVENTORY-2026-12-11.md. No privacy/ZK claim;
# collusion >=t+1=3 and metadata out of scope.
from anonlab.pir_rpc import (
    make_experimental_threshold_2d_queries,
    retrieve_experimental_pir_threshold_2d_authenticated_encrypted)
from anonlab.pir_two_server import PirReferenceServer as _RefServer


class Threshold2dUnitTests(unittest.TestCase):
    def test_query_bytes_and_direct_reconstruction(self):
        for n, want in ((64, 16), (65, 17), (4096, 128)):
            shares = make_experimental_threshold_2d_queries(
                n, n - 1, server_count=8)
            self.assertEqual([x for x, _ in shares], list(range(1, 9)))
            self.assertTrue(all(len(q) == want for _, q in shares))
        for n in (65, 100):  # non-square grid, every target
            records = [bytes([i]) * 20 for i in range(n)]
            server = _RefServer(records)
            for target in range(n):
                shares = make_experimental_threshold_2d_queries(
                    n, target, server_count=8)
                answers = [(x, server.answer_gf256_2d(q))
                           for x, q in shares[:5]]
                acc = 0
                for x, answer in answers:
                    lag = 1
                    for ox, _ in answers:
                        if ox != x:
                            lag = _gf_mul(lag, _gf_div(ox, ox ^ x))
                    from anonlab.pir_two_server import gf256_table
                    acc ^= int.from_bytes(
                        answer.translate(gf256_table(lag)), "big")
                self.assertEqual(acc.to_bytes(20, "big"), records[target])
            with self.assertRaises(ValueError):  # wrong query length
                server.answer_gf256_2d(b"\x00" * 3)

    def test_two_shares_consistent_with_every_candidate_64_of_64(self):
        shares = make_experimental_threshold_2d_queries(
            SHARED_N, 41, server_count=8)  # target row 5, col 1 (8x8)
        (x1, s1), (x2, s2) = shares[0], shares[1]
        consistent = 0
        for candidate in range(SHARED_N):
            crow, ccol = divmod(candidate, 8)
            ok = True
            for i in range(16):
                secret = 1 if i in (crow, 8 + ccol) else 0
                pts = [(0, secret), (x1, s1[i]), (x2, s2[i])]
                if _gf_interpolate(pts, x1) != s1[i] or \
                        _gf_interpolate(pts, x2) != s2[i]:
                    ok = False
                    break
            consistent += ok
        self.assertEqual(consistent, 64)
        with self.assertRaises(ValueError):  # t < 2
            make_experimental_threshold_2d_queries(
                SHARED_N, 1, server_count=8, privacy_threshold=1)
        with self.assertRaises(ValueError):  # 2t+1 >= N
            make_experimental_threshold_2d_queries(
                SHARED_N, 1, server_count=6, privacy_threshold=3)


@unittest.skipUnless(_shutil.which("openssl"), "openssl CLI required")
class ExperimentalThreshold2dPirTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = _tempfile.TemporaryDirectory(prefix="aegis-pir-2d-")
        d = _Path(cls.tmp.name)
        openssl = _shutil.which("openssl")

        def run(*args):
            _subprocess.run([openssl, *args], check=True,
                            capture_output=True, text=True)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(d / "ca-key.pem"), "-out", str(d / "ca.pem"),
            "-days", "1", "-subj", "/CN=AEGIS threshold 2d test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        cls.ca_cert = d / "ca.pem"
        cls.cert_paths = []
        for i in range(8):
            name = f"thr2d-{i}.test"
            key, csr, cert = (d / f"r{i}-key.pem", d / f"r{i}.csr",
                              d / f"r{i}-cert.pem")
            ext = d / f"r{i}.cnf"
            run("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={name}")
            ext.write_text(
                f"subjectAltName=DNS:{name}\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n", encoding="ascii")
            run("x509", "-req", "-in", str(csr), "-CA", str(cls.ca_cert),
                "-CAkey", str(d / "ca-key.pem"), "-CAcreateserial",
                "-out", str(cert), "-days", "1", "-extfile", str(ext))
            _os.chmod(key, 0o600)
            cls.cert_paths.append((cert, key))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _server_ctx(self, i):
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        ctx.options |= _ssl.OP_NO_TICKET
        ctx.load_cert_chain(*(str(p) for p in self.cert_paths[i]))
        return ctx

    async def asyncSetUp(self):
        self.authority_key = secrets.token_bytes(32)
        self.augmented = augment_records(
            SHARED_DATA, epoch=EXP_EPOCH, authority_key=self.authority_key)
        self.keys = [secrets.token_bytes(32) for _ in range(8)]
        kw = dict(max_requests_per_second=500.0, request_burst=500,
                  allow_threshold_queries=True)
        self.servers = [await AuthenticatedPirRpcServer(
            self.augmented, server_id=f"thr2d-{i}",
            shared_key=self.keys[i], ssl_context=self._server_ctx(i),
            **kw).start() for i in range(8)]
        ctx = _ssl.create_default_context(cafile=str(self.ca_cert))
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        self.client_ctx = ctx
        self.endpoints = tuple(PirRpcEndpoint(
            f"thr2d-{i}", "127.0.0.1", self.servers[i].port, self.keys[i],
            ssl_context=ctx, server_hostname=f"thr2d-{i}.test")
            for i in range(8))
        self.pinned = self.servers[0].snapshot_sha256

    async def asyncTearDown(self):
        await asyncio.gather(*(s.close() for s in self.servers))

    async def _retrieve(self, target, endpoints=None, **kw):
        return await retrieve_experimental_pir_threshold_2d_authenticated_encrypted(
            endpoints or self.endpoints, SHARED_N, target, epoch=EXP_EPOCH,
            authority_key=self.authority_key,
            data_bytes=len(SHARED_DATA[0]),
            expected_snapshot_sha256=self.pinned, timeout_seconds=5, **kw)

    def _lie(self, positions):
        saved = []
        for pos in positions:
            ref = self.servers[pos]._reference
            orig = ref.answer_gf256_2d
            saved.append((ref, orig))
            import hashlib as _hashlib
            digest = _hashlib.sha256(f"liar2d-{pos}".encode()).digest()

            def lying(query, orig=orig, digest=digest):
                answer = orig(query)
                mask = digest * (len(answer) // len(digest) + 1)
                return bytes(a ^ b for a, b in zip(answer, mask))
            ref.answer_gf256_2d = lying
        return saved

    @staticmethod
    def _restore(saved):
        for ref, orig in saved:
            ref.answer_gf256_2d = orig

    async def test_honest_64_of_64_query_16_bytes(self):
        for target in range(SHARED_N):
            result = await self._retrieve(target)
            self.assertEqual(result.record, SHARED_DATA[target])
            self.assertEqual(result.query_bytes_per_server, 16)
            self.assertEqual(result.threshold, 5)
            self.assertEqual(result.privacy_threshold, 2)
            self.assertEqual(result.collusion_threshold, 2)
            self.assertTrue(5 <= result.replicas_answered <= 8)
            self.assertFalse(result.is_production_secure)

    async def test_three_liars_20_of_20_four_liars_abort_10_of_10(self):
        ok = 0
        for trio in list(_itertools.combinations(range(8), 3))[:20]:
            saved = self._lie(trio)
            try:
                result = await self._retrieve(42)
                self.assertEqual(result.record, SHARED_DATA[42])
                ok += 1
            finally:
                self._restore(saved)
        self.assertEqual(ok, 20)
        aborted = 0
        for quartet in list(_itertools.combinations(range(8), 4))[:10]:
            saved = self._lie(quartet)
            try:
                with self.assertRaises(ExperimentalPirAbort):
                    await self._retrieve(42)
                aborted += 1
            finally:
                self._restore(saved)
        self.assertEqual(aborted, 10)

    async def test_three_blackholes_early_exit_four_down_abort(self):
        for trio in list(_itertools.combinations(range(8), 3))[:5]:
            eps, socks = list(self.endpoints), []
            for pos in trio:
                sock = _socket.socket()
                sock.bind(("127.0.0.1", 0)); sock.listen(5); socks.append(sock)
                e = eps[pos]
                eps[pos] = PirRpcEndpoint(
                    e.server_id, e.host, sock.getsockname()[1],
                    e.shared_key, ssl_context=self.client_ctx,
                    server_hostname=e.server_hostname)
            try:
                started = time.monotonic()
                result = await self._retrieve(7, endpoints=tuple(eps))
                self.assertLess(time.monotonic() - started, 1.0)
                self.assertEqual(result.record, SHARED_DATA[7])
            finally:
                for sock in socks:
                    sock.close()
        for quartet in list(_itertools.combinations(range(8), 4))[:5]:
            eps = list(self.endpoints)
            for pos in quartet:
                sock = _socket.socket()
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                sock.close()
                e = eps[pos]
                eps[pos] = PirRpcEndpoint(
                    e.server_id, e.host, port, e.shared_key,
                    ssl_context=self.client_ctx,
                    server_hostname=e.server_hostname)
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(7, endpoints=tuple(eps))

    async def test_no_opt_in_and_config_rejected(self):
        kw = dict(max_requests_per_second=500.0, request_burst=500)
        plain = [await AuthenticatedPirRpcServer(
            self.augmented, server_id=f"thr2d-{i}",
            shared_key=self.keys[i], ssl_context=self._server_ctx(i),
            **kw).start() for i in range(8)]  # opt-in defaults False
        try:
            eps = tuple(PirRpcEndpoint(
                f"thr2d-{i}", "127.0.0.1", plain[i].port, self.keys[i],
                ssl_context=self.client_ctx,
                server_hostname=f"thr2d-{i}.test") for i in range(8))
            with self.assertRaises(ExperimentalPirAbort):
                await self._retrieve(1, endpoints=eps)
            self.assertEqual(
                [s.aggregate_stats["requests_accepted"] for s in plain],
                [0] * 8)
        finally:
            await asyncio.gather(*(s.close() for s in plain))
        before = [s.aggregate_stats["requests_accepted"]
                  for s in self.servers]
        with self.assertRaises(ValueError):  # t < 2
            await self._retrieve(1, privacy_threshold=1)
        with self.assertRaises(ValueError):  # 2t+1 >= N (t=4, N=8)
            await self._retrieve(1, privacy_threshold=4)
        self.assertEqual(
            [s.aggregate_stats["requests_accepted"] for s in self.servers],
            before)


def _hybrid_available():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        return hasattr(mlkem, "MLKEM768PrivateKey")
    except Exception:
        return False


@unittest.skipUnless(_hybrid_available(),
                     "cryptography with ML-KEM unavailable")
class HybridKemEnvelopeTests(unittest.IsolatedAsyncioTestCase):
    """Opt-in ML-KEM-768+X25519 envelope: roundtrip, tamper,
    downgrade, wrong key, traffic shape, loopback integration.
    Classic HMAC default is covered by the classes above."""

    def test_roundtrip_100_and_shape_buckets(self):
        pk, sk = generate_hybrid_kem_keypair()
        self.assertEqual((len(pk), len(sk)), (1216, 96))
        payload = {"protocol": "x", "query": "A" * 200}
        sizes = set()
        for _ in range(100):
            frame = hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
            sizes.add(len(frame))
            self.assertEqual(
                hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
                payload)
        # Constant size for a fixed payload, and constant
        # within each 1024B plaintext bucket (shape hygiene):
        # payloads 0..1000B share one frame size.
        self.assertEqual(len(sizes), 1)
        bucket_sizes = {
            len(hybrid_kem_seal(pk, {"q": "A" * n},
                                _REQUEST_DOMAIN))
            for n in (0, 100, 500, 900, 1000)}
        self.assertEqual(len(bucket_sizes), 1)
        bigger = len(hybrid_kem_seal(pk, {"q": "A" * 1500},
                                     _REQUEST_DOMAIN))
        self.assertGreater(bigger, bucket_sizes.pop())

    def test_tamper_downgrade_and_wrong_key_rejected(self):
        pk, sk = generate_hybrid_kem_keypair()
        _, wrong_sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        self.assertEqual(envelope["alg"], HYBRID_KEM_ALG)
        with self.assertRaises(PirRpcProtocolError):
            hybrid_kem_open(wrong_sk, frame[4:], _REQUEST_DOMAIN)
        with self.assertRaises(PirRpcProtocolError):
            hybrid_kem_open(sk, frame[4:], _RESPONSE_DOMAIN)

        def mutated(**changes):
            env = dict(envelope)
            for field, value in changes.items():
                if value is None:
                    env.pop(field)
                else:
                    env[field] = value
            return pir_rpc._canonical_json(env)

        def flip(field):
            raw = bytearray(base64.b64decode(envelope[field]))
            raw[0] ^= 1
            return base64.b64encode(bytes(raw)).decode()

        for raw in (
                mutated(kem_ct=flip("kem_ct")),
                mutated(ct=flip("ct")),
                mutated(eph_pk=flip("eph_pk")),
                mutated(nonce=flip("nonce")),
                mutated(alg="X25519-only"),       # downgrade
                mutated(v=2),
                mutated(kem_ct=None),             # PQ removed
                mutated(eph_pk=None),
                mutated(extra="field"),
        ):
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(sk, raw, _REQUEST_DOMAIN)

    def test_opt_in_without_library_fails_closed(self):
        pk, _ = generate_hybrid_kem_keypair()
        pir_rpc._HYBRID_CRYPTO = False
        try:
            with self.assertRaises(PirRpcError):
                hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
            with self.assertRaises(PirRpcError):
                generate_hybrid_kem_keypair()
            # Classic envelope is unaffected.
            key = secrets.token_bytes(32)
            frame = _signed_envelope({"a": 1}, key,
                                     _REQUEST_DOMAIN)
            self.assertEqual(
                _verify_envelope(frame[4:], key, _REQUEST_DOMAIN),
                {"a": 1})
        finally:
            pir_rpc._HYBRID_CRYPTO = None

    async def test_hybrid_loopback_retrieval_and_no_downgrade(self):
        records = tuple(bytes([i, i ^ 0xA5, 255 - i, i ^ 0x3C])
                        for i in range(32))
        pk_a, sk_a = generate_hybrid_kem_keypair()
        pk_b, sk_b = generate_hybrid_kem_keypair()
        server_a = await AuthenticatedPirRpcServer(
            records, server_id="replica-a",
            hybrid_private_key=sk_a).start()
        server_b = await AuthenticatedPirRpcServer(
            records, server_id="replica-b",
            hybrid_private_key=sk_b).start()
        try:
            endpoints = (
                PirRpcEndpoint("replica-a", "127.0.0.1",
                               server_a.port,
                               hybrid_public_key=pk_a),
                PirRpcEndpoint("replica-b", "127.0.0.1",
                               server_b.port,
                               hybrid_public_key=pk_b),
            )
            result = await retrieve_two_server_pir_rpc(
                endpoints, len(records), 19,
                record_bytes=4, timeout_seconds=5)
            self.assertEqual(result.record, records[19])
            # Classic HMAC endpoint against a hybrid server:
            # downgrade rejected, no usable response.
            classic = (
                PirRpcEndpoint("replica-a", "127.0.0.1",
                               server_a.port,
                               secrets.token_bytes(32)),
                PirRpcEndpoint("replica-b", "127.0.0.1",
                               server_b.port,
                               secrets.token_bytes(32)),
            )
            with self.assertRaises(PirRpcError):
                await retrieve_two_server_pir_rpc(
                    classic, len(records), 19,
                    record_bytes=4, timeout_seconds=2)
        finally:
            await asyncio.gather(server_a.close(),
                                 server_b.close())

    async def test_hybrid_dual_key_rotation_window(self):
        # Cycle 61: server accepts primary or next pinned pk
        # during rotation; mixed generations retrieve, wrong
        # pk rejected, both keys always attempted.
        from unittest import mock
        records = tuple(bytes([i, i ^ 0xA5, 255 - i, i ^ 0x3C])
                        for i in range(32))
        pairs = [generate_hybrid_kem_keypair() for _ in range(4)]
        (pk_a, sk_a), (pk_a2, sk_a2), (pk_b, sk_b), \
            (pk_b2, sk_b2) = pairs
        # Helper: 2/2 attempts even when the first succeeds.
        frame = hybrid_kem_seal(pk_a, {"a": 1}, _REQUEST_DOMAIN)
        calls = 0
        real_open = pir_rpc._hybrid_kem_open_parsed
        def counting_open(*args):
            nonlocal calls
            calls += 1
            return real_open(*args)
        prepared = tuple(
            pir_rpc._prepare_hybrid_private_key(sk)
            for sk in (sk_a, sk_a2))
        with mock.patch.object(
                pir_rpc, "_hybrid_kem_open_parsed",
                counting_open):
            self.assertEqual(
                pir_rpc._hybrid_kem_open_any(
                    prepared, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})
            self.assertEqual(calls, 2)
            frame2 = hybrid_kem_seal(
                pk_a2, {"a": 2}, _REQUEST_DOMAIN)
            self.assertEqual(
                pir_rpc._hybrid_kem_open_any(
                    prepared, frame2[4:], _REQUEST_DOMAIN),
                {"a": 2})
            self.assertEqual(calls, 4)
        # Configuration errors.
        for kwargs in (
                {"hybrid_next_private_key": sk_a2},
                {"hybrid_private_key": sk_a,
                 "hybrid_next_private_key": sk_a},
                {"shared_key": secrets.token_bytes(32),
                 "hybrid_next_private_key": sk_a2}):
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="rot-x", **kwargs)
        server_a = await AuthenticatedPirRpcServer(
            records, server_id="replica-a",
            hybrid_private_key=sk_a,
            hybrid_next_private_key=sk_a2).start()
        server_b = await AuthenticatedPirRpcServer(
            records, server_id="replica-b",
            hybrid_private_key=sk_b,
            hybrid_next_private_key=sk_b2).start()
        try:
            for pk1, pk2 in ((pk_a, pk_b2), (pk_a2, pk_b),
                             (pk_a2, pk_b2), (pk_a, pk_b)):
                endpoints = (
                    PirRpcEndpoint("replica-a", "127.0.0.1",
                                   server_a.port,
                                   hybrid_public_key=pk1),
                    PirRpcEndpoint("replica-b", "127.0.0.1",
                                   server_b.port,
                                   hybrid_public_key=pk2))
                result = await retrieve_two_server_pir_rpc(
                    endpoints, len(records), 19,
                    record_bytes=4, timeout_seconds=5)
                self.assertEqual(result.record, records[19])
            wrong_pk, _ = generate_hybrid_kem_keypair()
            endpoints = (
                PirRpcEndpoint("replica-a", "127.0.0.1",
                               server_a.port,
                               hybrid_public_key=wrong_pk),
                PirRpcEndpoint("replica-b", "127.0.0.1",
                               server_b.port,
                               hybrid_public_key=pk_b))
            with self.assertRaises(PirRpcError):
                await retrieve_two_server_pir_rpc(
                    endpoints, len(records), 19,
                    record_bytes=4, timeout_seconds=2)
        finally:
            await asyncio.gather(server_a.close(),
                                 server_b.close())

    async def test_hybrid_threshold_and_shared_mask_loopback(self):
        # Cycle 57: hybrid-only transport accepted by the
        # authenticated+encrypted threshold and shared-mask entry
        # points (real loopback servers, distinct pinned pk each);
        # mixed/duplicate/layered rejected before any query.
        import ssl as _ssl
        from unittest import mock
        from anonlab.pir_rpc import (
            augment_records_experimental,
            retrieve_experimental_pir_shared_mask_authenticated_encrypted,
            retrieve_experimental_pir_threshold_authenticated_encrypted,
        )
        data = tuple(bytes([i]) * 32 for i in range(32))
        authority = secrets.token_bytes(32)
        records = augment_records_experimental(
            data, epoch=3, authority_key=authority)
        pairs = [generate_hybrid_kem_keypair() for _ in range(5)]
        servers = [await AuthenticatedPirRpcServer(
            records, server_id=f"hyb-{i}",
            hybrid_private_key=sk,
            allow_threshold_queries=True).start()
            for i, (_, sk) in enumerate(pairs)]
        try:
            endpoints = tuple(PirRpcEndpoint(
                f"hyb-{i}", "127.0.0.1", servers[i].port,
                hybrid_public_key=pairs[i][0]) for i in range(5))
            snapshot = servers[0].snapshot_sha256
            result = await \
                retrieve_experimental_pir_threshold_authenticated_encrypted(
                    endpoints, 32, 19, epoch=3,
                    authority_key=authority, data_bytes=32,
                    expected_snapshot_sha256=snapshot, threshold=3,
                    wait_for_all=True, fast_decode=True)
            self.assertEqual(result.record, data[19])
            self.assertEqual(result.replicas_answered, 5)
            self.assertIn("ML-KEM-768", result.transport)
            self.assertNotIn("TLS", result.transport)
            shared = await \
                retrieve_experimental_pir_shared_mask_authenticated_encrypted(
                    endpoints[:4], 32, 19, epoch=3,
                    authority_key=authority, data_bytes=32,
                    expected_snapshot_sha256=snapshot)
            self.assertEqual(shared.record, data[19])
            self.assertIn("ML-KEM-768", shared.transport)
            self.assertEqual(shared.authenticated_messages, 8)
            # Rejections before any query: count _query_endpoint.
            calls = 0
            async def counting(*a, **kw):
                nonlocal calls
                calls += 1
                raise AssertionError("query sent")
            ctx = _ssl.create_default_context()
            ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
            classic = PirRpcEndpoint(
                "hyb-4", "127.0.0.1", servers[4].port,
                secrets.token_bytes(32), ssl_context=ctx,
                server_hostname="hyb-4.test")
            duplicate = PirRpcEndpoint(
                "hyb-4", "127.0.0.1", servers[4].port,
                hybrid_public_key=pairs[0][0])
            layered = tuple(PirRpcEndpoint(
                f"hyb-{i}", "127.0.0.1", servers[i].port,
                ssl_context=ctx, server_hostname=f"hyb-{i}.test",
                hybrid_public_key=pairs[i][0]) for i in range(5))
            bad_threshold = (endpoints[:4] + (classic,),
                             endpoints[:4] + (duplicate,), layered)
            bad_shared = (endpoints[:3] + (classic,),
                          endpoints[:3] + (duplicate,), layered[:4])
            with mock.patch.object(pir_rpc, "_query_endpoint",
                                   counting):
                for bad in bad_threshold:
                    with self.assertRaises(ValueError):
                        await retrieve_experimental_pir_threshold_authenticated_encrypted(
                            bad, 32, 19, epoch=3,
                            authority_key=authority, data_bytes=32,
                            expected_snapshot_sha256=snapshot,
                            threshold=3)
                for bad in bad_shared:
                    with self.assertRaises(ValueError):
                        await retrieve_experimental_pir_shared_mask_authenticated_encrypted(
                            bad, 32, 19, epoch=3,
                            authority_key=authority, data_bytes=32,
                            expected_snapshot_sha256=snapshot)
            self.assertEqual(calls, 0)
        finally:
            await asyncio.gather(*(s.close() for s in servers))

    async def test_hybrid_constant_size_padding_opt_in(self):
        # Cycle 59: pad=8192 makes frame size exactly constant
        # up to the ceiling; default bucket shape unchanged.
        pk, sk = generate_hybrid_kem_keypair()
        sizes = {len(hybrid_kem_seal(
            pk, {"q": "A" * n}, _REQUEST_DOMAIN, pad_bytes=8192))
            for n in (0, 100, 1000, 3000, 7000)}
        self.assertEqual(len(sizes), 1)
        padded = sizes.pop()
        default = len(hybrid_kem_seal(
            pk, {"q": ""}, _REQUEST_DOMAIN))
        self.assertEqual(default, 3007)
        self.assertGreater(padded, default)
        # Cycle 62: opt-in pad is exact -- above the ceiling
        # fails closed instead of a larger bucket frame
        # (was 13931B in cycle 59); default stays bucketed.
        with self.assertRaises(PirRpcProtocolError):
            hybrid_kem_seal(pk, {"q": "A" * 9000},
                            _REQUEST_DOMAIN, pad_bytes=8192)
        self.assertGreater(len(hybrid_kem_seal(
            pk, {"q": "A" * 9000}, _REQUEST_DOMAIN)), default)
        # Roundtrip at the constant size, both domains.
        for domain in (_REQUEST_DOMAIN, _RESPONSE_DOMAIN):
            frame = hybrid_kem_seal(
                pk, {"q": "B" * 500}, domain, pad_bytes=8192)
            self.assertEqual(len(frame), padded)
            self.assertEqual(
                hybrid_kem_open(sk, frame[4:], domain),
                {"q": "B" * 500})
        for bad in (0, 512, 1500, 65537, True, "8192"):
            with self.assertRaises(ValueError):
                hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN,
                                pad_bytes=bad)
            with self.assertRaises(ValueError):
                PirRpcEndpoint("x", "127.0.0.1", 22000,
                               hybrid_public_key=pk,
                               hybrid_pad_bytes=bad)
        # Pad without hybrid is a configuration error.
        with self.assertRaises(ValueError):
            PirRpcEndpoint("x", "127.0.0.1", 22000,
                           secrets.token_bytes(32),
                           hybrid_pad_bytes=8192)
        with self.assertRaises(ValueError):
            AuthenticatedPirRpcServer(
                (b"abcd",), server_id="x",
                shared_key=secrets.token_bytes(32),
                hybrid_pad_bytes=8192)
        # Loopback threshold hybrid with pad on both sides.
        from anonlab.pir_rpc import (
            augment_records_experimental,
            retrieve_experimental_pir_threshold_authenticated_encrypted,
        )
        data = tuple(bytes([i]) * 32 for i in range(32))
        authority = secrets.token_bytes(32)
        records = augment_records_experimental(
            data, epoch=3, authority_key=authority)
        pairs = [generate_hybrid_kem_keypair() for _ in range(5)]
        servers = [await AuthenticatedPirRpcServer(
            records, server_id=f"pad-{i}",
            hybrid_private_key=sk_i, hybrid_pad_bytes=8192,
            allow_threshold_queries=True).start()
            for i, (_, sk_i) in enumerate(pairs)]
        try:
            endpoints = tuple(PirRpcEndpoint(
                f"pad-{i}", "127.0.0.1", servers[i].port,
                hybrid_public_key=pairs[i][0],
                hybrid_pad_bytes=8192) for i in range(5))
            result = await \
                retrieve_experimental_pir_threshold_authenticated_encrypted(
                    endpoints, 32, 19, epoch=3,
                    authority_key=authority, data_bytes=32,
                    expected_snapshot_sha256=(
                        servers[0].snapshot_sha256),
                    threshold=3, wait_for_all=True)
            self.assertEqual(result.record, data[19])
            self.assertEqual(result.replicas_answered, 5)
            # Request above the exact pad: fails in the
            # client seal before connecting; server sees no
            # frame and accepts nothing.
            accepted_before = servers[0].aggregate_stats[
                "requests_accepted"]
            small_pad = PirRpcEndpoint(
                "pad-0", "127.0.0.1", servers[0].port,
                hybrid_public_key=pairs[0][0],
                hybrid_pad_bytes=2048)
            with self.assertRaises(PirRpcProtocolError):
                await pir_rpc._query_endpoint(
                    small_pad, bytes(3000), 32, 48,
                    timeout_seconds=2)
            self.assertEqual(
                servers[0].aggregate_stats["requests_accepted"],
                accepted_before)
        finally:
            await asyncio.gather(*(s.close() for s in servers))
        # Response above the server exact pad: no response
        # frame, client error, no record.
        big_records = tuple(bytes([i]) * 2000 for i in range(4))
        pk_big, sk_big = generate_hybrid_kem_keypair()
        pk_big2, sk_big2 = generate_hybrid_kem_keypair()
        big_a = await AuthenticatedPirRpcServer(
            big_records, server_id="big-a",
            hybrid_private_key=sk_big,
            hybrid_pad_bytes=2048).start()
        big_b = await AuthenticatedPirRpcServer(
            big_records, server_id="big-b",
            hybrid_private_key=sk_big2,
            hybrid_pad_bytes=2048).start()
        try:
            endpoints = (
                PirRpcEndpoint("big-a", "127.0.0.1", big_a.port,
                               hybrid_public_key=pk_big),
                PirRpcEndpoint("big-b", "127.0.0.1", big_b.port,
                               hybrid_public_key=pk_big2))
            with self.assertRaises(PirRpcError):
                await retrieve_two_server_pir_rpc(
                    endpoints, 4, 1, record_bytes=2000,
                    timeout_seconds=2)
            self.assertEqual(
                big_a.aggregate_stats["requests_accepted"], 0)
        finally:
            await asyncio.gather(big_a.close(), big_b.close())

    async def test_hybrid_rate_limit_before_decapsulation(self):
        # Cycle 63: pre-auth decapsulation is token-gated.
        from unittest import mock
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        server = await AuthenticatedPirRpcServer(
            records, server_id="rl-0", hybrid_private_key=sk,
            max_requests_per_second=0.1, request_burst=3,
            replay_cache_capacity=64).start()
        try:
            calls = 0
            real_open = pir_rpc._hybrid_kem_open_parsed

            def counting_open(*args):
                nonlocal calls
                calls += 1
                return real_open(*args)

            frame = hybrid_kem_seal(pk, {"x": 1},
                                    _REQUEST_DOMAIN)
            with mock.patch.object(
                    pir_rpc, "_hybrid_kem_open_prepared",
                    counting_open):
                for _ in range(20):
                    reader, writer = await asyncio.open_connection(
                        "127.0.0.1", server.port)
                    writer.write(frame)
                    await writer.drain()
                    await reader.read()
                    writer.close()
                    await writer.wait_closed()
            # Was 20 opens / 0 rate-limited before cycle 63.
            self.assertLessEqual(calls, 3)
            stats = server.aggregate_stats
            self.assertGreaterEqual(
                stats["requests_rate_limited"], 17)
            self.assertEqual(stats["requests_accepted"], 0)
        finally:
            await server.close()
        # No double counting: burst=1 admits exactly one
        # honest request; the second is rate-limited.
        pk_b, sk_b = generate_hybrid_kem_keypair()
        tight = await AuthenticatedPirRpcServer(
            records, server_id="rl-1", hybrid_private_key=sk_b,
            max_requests_per_second=0.1, request_burst=1,
            replay_cache_capacity=64).start()
        other_pk, other_sk = generate_hybrid_kem_keypair()
        loose = await AuthenticatedPirRpcServer(
            records, server_id="rl-2",
            hybrid_private_key=other_sk).start()
        try:
            endpoints = (
                PirRpcEndpoint("rl-1", "127.0.0.1", tight.port,
                               hybrid_public_key=pk_b),
                PirRpcEndpoint("rl-2", "127.0.0.1", loose.port,
                               hybrid_public_key=other_pk))
            result = await retrieve_two_server_pir_rpc(
                endpoints, 32, 7, record_bytes=4,
                timeout_seconds=5)
            self.assertEqual(result.record, records[7])
            self.assertEqual(
                tight.aggregate_stats["requests_accepted"], 1)
            with self.assertRaises(PirRpcError):
                await retrieve_two_server_pir_rpc(
                    endpoints, 32, 7, record_bytes=4,
                    timeout_seconds=2)
            self.assertEqual(
                tight.aggregate_stats["requests_accepted"], 1)
            self.assertGreaterEqual(
                tight.aggregate_stats["requests_rate_limited"], 1)
        finally:
            await asyncio.gather(tight.close(), loose.close())

    def test_hybrid_ct_shape_rejected_before_decapsulation(self):
        # Cycle 64: impossible ct shapes cost no decapsulation
        # (derive_calls is the counted proxy: it runs only
        # after both decapsulations succeed).
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        def with_ct(raw_ct):
            env = dict(envelope)
            env["ct"] = base64.b64encode(raw_ct).decode()
            return pir_rpc._canonical_json(env)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for bad_len in (100, 1039, 1041, 1500, 65559):
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(
                        sk, with_ct(bytes(bad_len)),
                        _REQUEST_DOMAIN)
                self.assertEqual(calls, 0, bad_len)
            # Positive control: well-shaped forgery reaches
            # decapsulation/derive and still rejects.
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(sk, with_ct(bytes(1040)),
                                _REQUEST_DOMAIN)
            self.assertEqual(calls, 1)
            # Honest roundtrips unchanged, default and exact pad.
            self.assertEqual(
                hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})
            padded = hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN, pad_bytes=8192)
            self.assertEqual(
                hybrid_kem_open(sk, padded[4:], _REQUEST_DOMAIN),
                {"a": 1})

    async def test_hybrid_public_key_validation(self):
        # Cycle 65: invalid pinned/reply pks fail early.
        pk, sk = generate_hybrid_kem_keypair()
        bad_keys = (
            pk[:1184] + bytes(32),               # zero X25519
            bytes(1184) + pk[1184:],             # zero ML-KEM
            b"\xff" * 1184 + pk[1184:],          # coeffs >= q
            bytes([1, 13, 0]) + pk[3:],          # coeff == 3329
        )
        for bad in bad_keys:
            with self.assertRaises(ValueError):
                PirRpcEndpoint("x", "127.0.0.1", 22000,
                               hybrid_public_key=bad)
            # Seal raises the protocol error, never a raw
            # library ValueError.
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_seal(bad, {"a": 1}, _REQUEST_DOMAIN)
        # reply_pk invalid: rejected before the nonce is
        # burned, so the same nonce then succeeds honestly.
        records = tuple(bytes([i]) * 4 for i in range(32))
        server = await AuthenticatedPirRpcServer(
            records, server_id="pkv-0",
            hybrid_private_key=sk).start()
        try:
            reply_pk, reply_sk = generate_hybrid_kem_keypair()
            nonce = base64.b64encode(
                secrets.token_bytes(32)).decode()
            query_a, _ = make_query_pair(32, 7)

            def request_frame(reply):
                return hybrid_kem_seal(pk, {
                    "protocol": pir_rpc.PROTOCOL,
                    "server_id": "pkv-0",
                    "nonce": nonce,
                    "issued_at": int(time.time()),
                    "query": base64.b64encode(
                        query_a).decode(),
                    "reply_pk": base64.b64encode(
                        reply).decode(),
                }, _REQUEST_DOMAIN)

            async def send(frame):
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", server.port)
                writer.write(frame)
                await writer.drain()
                raw = await reader.read()
                writer.close()
                await writer.wait_closed()
                return raw

            self.assertEqual(
                await send(request_frame(pk[:1184] + bytes(32))),
                b"")
            self.assertEqual(
                server.aggregate_stats["requests_accepted"], 0)
            raw = await send(request_frame(reply_pk))
            self.assertTrue(raw)
            response = hybrid_kem_open(
                reply_sk, raw[4:], _RESPONSE_DOMAIN)
            self.assertEqual(response["nonce"], nonce)
            self.assertEqual(
                server.aggregate_stats["requests_accepted"], 1)
        finally:
            await server.close()

    async def test_hybrid_private_key_validation(self):
        # Cycle 66: degenerate sks and partial-component
        # rotation fail at construction/open, honest keys pass.
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        pk2, sk2 = generate_hybrid_kem_keypair()
        bad_keys = (
            bytes(96), b"\xff" * 96, b"\x01" * 96,
            b"\xab" * 48,                       # short pattern
            bytes(64) + sk[64:],                # degenerate seed
            sk[:64] + bytes(32),                # degenerate X25519
        )
        for bad in bad_keys:
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="skv-0",
                    hybrid_private_key=bad)
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="skv-0",
                    hybrid_private_key=sk,
                    hybrid_next_private_key=bad)
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        with self.assertRaises(ValueError):
            hybrid_kem_open(bytes(96), frame[4:],
                            _REQUEST_DOMAIN)
        # Rotation sharing either component is rejected.
        for next_sk in (sk[:64] + sk2[64:], sk2[:64] + sk[64:]):
            with self.assertRaises(ValueError):
                AuthenticatedPirRpcServer(
                    records, server_id="skv-0",
                    hybrid_private_key=sk,
                    hybrid_next_private_key=next_sk)
        # No sampled false positives; honest loopback intact.
        for _ in range(20):
            _, honest_sk = generate_hybrid_kem_keypair()
            AuthenticatedPirRpcServer(
                records, server_id="skv-0",
                hybrid_private_key=honest_sk)
        server_a = await AuthenticatedPirRpcServer(
            records, server_id="skv-a",
            hybrid_private_key=sk,
            hybrid_next_private_key=sk2).start()
        pk3, sk3 = generate_hybrid_kem_keypair()
        server_b = await AuthenticatedPirRpcServer(
            records, server_id="skv-b",
            hybrid_private_key=sk3).start()
        try:
            result = await retrieve_two_server_pir_rpc(
                (PirRpcEndpoint("skv-a", "127.0.0.1",
                                server_a.port,
                                hybrid_public_key=pk2),
                 PirRpcEndpoint("skv-b", "127.0.0.1",
                                server_b.port,
                                hybrid_public_key=pk3)),
                32, 7, record_bytes=4, timeout_seconds=5)
            self.assertEqual(result.record, records[7])
        finally:
            await asyncio.gather(server_a.close(),
                                 server_b.close())

    async def test_hybrid_prepared_server_keys(self):
        # Cycle 67: server expands its hybrid key once at
        # construction (twice with rotation), never per
        # request; prepared open is materially cheaper.
        from unittest import mock
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        pk2, sk2 = generate_hybrid_kem_keypair()
        pk_b, sk_b = generate_hybrid_kem_keypair()
        prepares = 0
        real_prepare = pir_rpc._prepare_hybrid_private_key

        def counting_prepare(*args):
            nonlocal prepares
            prepares += 1
            return real_prepare(*args)

        with mock.patch.object(
                pir_rpc, "_prepare_hybrid_private_key",
                counting_prepare):
            server_a = await AuthenticatedPirRpcServer(
                records, server_id="prep-a",
                hybrid_private_key=sk,
                hybrid_next_private_key=sk2).start()
            self.assertEqual(prepares, 2)
            server_b = await AuthenticatedPirRpcServer(
                records, server_id="prep-b",
                hybrid_private_key=sk_b).start()
            self.assertEqual(prepares, 3)
            try:
                result = await retrieve_two_server_pir_rpc(
                    (PirRpcEndpoint("prep-a", "127.0.0.1",
                                    server_a.port,
                                    hybrid_public_key=pk2),
                     PirRpcEndpoint("prep-b", "127.0.0.1",
                                    server_b.port,
                                    hybrid_public_key=pk_b)),
                    32, 7, record_bytes=4, timeout_seconds=5)
                self.assertEqual(result.record, records[7])
                # Client reply opens prepare per call (one-shot
                # secret, uncached); servers added none beyond
                # the 2 client-side reply preparations.
                self.assertLessEqual(prepares, 5)
            finally:
                await asyncio.gather(server_a.close(),
                                     server_b.close())
        # Prepared pk is exactly the pinned pk.
        prepared = pir_rpc._prepare_hybrid_private_key(sk)
        self.assertEqual(prepared[2], pk)
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)

        def median_ms(fn, runs=50):
            samples = []
            for _ in range(runs):
                start = time.perf_counter()
                fn()
                samples.append(
                    (time.perf_counter() - start) * 1000)
            samples.sort()
            return samples[len(samples) // 2]

        unprepared = median_ms(lambda: hybrid_kem_open(
            sk, frame[4:], _REQUEST_DOMAIN))
        prepared_ms = median_ms(
            lambda: pir_rpc._hybrid_kem_open_prepared(
                prepared, frame[4:], _REQUEST_DOMAIN))
        self.assertLessEqual(prepared_ms, 0.65 * unprepared)

    def test_hybrid_envelope_canonical_strict(self):
        # Cycle 68: non-canonical encodings of an honest
        # envelope reject before decapsulation.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        canonical = pir_rpc._canonical_json(envelope)
        self.assertEqual(frame[4:], canonical)
        variants = (
            json.dumps(envelope, indent=2).encode(),
            json.dumps(dict(reversed(list(envelope.items()))),
                       separators=(",", ":")).encode(),
            canonical.replace(b'"v":1', b'"v":true'),
            canonical.replace(b'"v":1', b'"v":1.0'),
            canonical.replace(b"MLKEM", rb"\u004dLKEM"),
        )
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for raw in variants:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(sk, raw, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
            # Positive control: canonical tamper reaches
            # decapsulation/derive and still rejects.
            env = dict(envelope)
            ct = bytearray(base64.b64decode(env["ct"]))
            ct[0] ^= 1
            env["ct"] = base64.b64encode(bytes(ct)).decode()
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(
                    sk, pir_rpc._canonical_json(env),
                    _REQUEST_DOMAIN)
            self.assertEqual(calls, 1)
            self.assertEqual(
                hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})
            padded = hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN, pad_bytes=8192)
            self.assertEqual(
                hybrid_kem_open(sk, padded[4:], _REQUEST_DOMAIN),
                {"a": 1})

    def test_hybrid_inner_payload_canonical_strict(self):
        # Cycle 69: non-canonical inner payloads and non-JSON
        # constants reject; honest frames unchanged.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        variants = (
            ({"a": 1}, b'{ "a" : 1 }'),
            ({"a": 1, "b": 2}, b'{"b":2,"a":1}'),
            ({"a": 1.0}, b'{"a":1.00}'),
            ({"a": 1}, b'{"\\u0061":1}'),
            ({"a": float("nan")}, b'{"a":NaN}'),
            ({"a": float("inf")}, b'{"a":Infinity}'),
        )
        for payload, body in variants:
            # Seal validation (cycles 71/92) would reject
            # the NaN/Infinity payloads before sealing;
            # bypass it so this test still exercises the
            # opener against the crafted inner body.
            with mock.patch.object(
                    pir_rpc, "_canonical_hybrid_payload",
                    lambda value, _body=body: _body):
                frame = hybrid_kem_seal(
                    pk, payload, _REQUEST_DOMAIN)
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN)
        # Classic signed envelope: NaN is not JSON either,
        # even with a valid MAC over the canonical form.
        key = secrets.token_bytes(32)
        frame = _signed_envelope(
            {"a": float("nan")}, key, _REQUEST_DOMAIN)
        with self.assertRaises(PirRpcProtocolError):
            _verify_envelope(frame[4:], key, _REQUEST_DOMAIN)
        # Honest roundtrips unchanged, default and exact pad.
        for pad in (1024, 8192):
            frame = hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN, pad_bytes=pad)
            self.assertEqual(
                hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})

    def test_hybrid_low_order_ephemeral_skips_decapsulation(self):
        # Cycle 70: low-order eph_pk rejects in the X25519
        # exchange before ML-KEM decapsulation is paid.
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        prepared = list(pir_rpc._prepare_hybrid_private_key(sk))
        calls = 0
        real_mlkem_sk = prepared[0]

        class CountingMlkemSk:
            def decapsulate(self, kem_ct):
                nonlocal calls
                calls += 1
                return real_mlkem_sk.decapsulate(kem_ct)

        prepared[0] = CountingMlkemSk()
        prepared = tuple(prepared)
        for eph in (bytes(32), b"\x01" + bytes(31),
                    bytes(31) + b"\x80"):
            env = dict(envelope)
            env["eph_pk"] = base64.b64encode(eph).decode()
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._hybrid_kem_open_prepared(
                    prepared, pir_rpc._canonical_json(env),
                    _REQUEST_DOMAIN)
            self.assertEqual(calls, 0)
        # Positive controls: honest opens and a tampered
        # well-shaped ct still pay exactly one decapsulation.
        calls = 0
        self.assertEqual(
            pir_rpc._hybrid_kem_open_prepared(
                prepared, frame[4:], _REQUEST_DOMAIN), {"a": 1})
        self.assertEqual(calls, 1)
        env = dict(envelope)
        ct = bytearray(base64.b64decode(env["ct"]))
        ct[0] ^= 1
        env["ct"] = base64.b64encode(bytes(ct)).decode()
        calls = 0
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._hybrid_kem_open_prepared(
                prepared, pir_rpc._canonical_json(env),
                _REQUEST_DOMAIN)
        self.assertEqual(calls, 1)
        # Seal to a low-order recipient X25519 part rejects.
        with self.assertRaises(PirRpcProtocolError):
            hybrid_kem_seal(pk[:1184] + bytes(32), {"a": 1},
                            _REQUEST_DOMAIN)

    def test_hybrid_seal_payload_strict_before_kem_work(self):
        # Cycle 71: unsealable payloads and exact-pad
        # overflow reject before derive/KEM work.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        invalid = (
            [1, 2], {1: "a"}, {True: 1}, {"a": (1, 2)},
            {"a": float("nan")}, {"a": float("inf")},
            {"a": b"x"},
        )
        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for payload in invalid:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_seal(pk, {"q": "A" * 9000},
                                _REQUEST_DOMAIN, pad_bytes=8192)
            self.assertEqual(calls, 0)
        # Honest nested payload round-trips identically.
        payload = {"a": [1, 2.5, True, None, {"b": "c"}],
                   "n": 7}
        frame = hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            payload)

    def test_hybrid_seal_frame_limit_before_kem_work(self):
        # Cycle 72: over-limit payload rejects before derive;
        # predicted frame length is exact across buckets.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        for n in (0, 1000, 1500, 100_000):
            payload = {"q": "A" * n}
            body = pir_rpc._canonical_json(payload)
            padded = max(1024, -(-(len(body) + 4) // 1024)
                         * 1024)
            frame = hybrid_kem_seal(pk, payload,
                                    _REQUEST_DOMAIN)
            self.assertEqual(pir_rpc._hybrid_frame_len(padded),
                             len(frame) - 4)
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_seal(pk, {"q": "A" * 1_600_000},
                                _REQUEST_DOMAIN)
            self.assertEqual(calls, 0)
        # Boundary: largest fitting bucket seals/opens; the
        # next bucket up rejects before derive.
        padded = 1024
        while pir_rpc._hybrid_frame_len(padded + 1024) \
                <= pir_rpc.MAX_FRAME_BYTES:
            padded += 1024
        payload = {"q": "A" * (padded - 4
                               - len('{"q":""}'))}
        frame = hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
        self.assertEqual(len(frame) - 4,
                         pir_rpc._hybrid_frame_len(padded))
        self.assertLessEqual(len(frame) - 4,
                             pir_rpc.MAX_FRAME_BYTES)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            payload)
        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_seal(
                    pk, {"q": "A" * (len(payload["q"]) + 1)},
                    _REQUEST_DOMAIN)
            self.assertEqual(calls, 0)

    def test_hybrid_domain_strict_before_kem_work(self):
        # Cycle 73: invalid domain rejects with protocol error
        # before derive on both sides; valid wrong domain
        # still reaches derive and rejects.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for domain in ("x", None, bytearray(b"x"), 123,
                           b""):
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_seal(pk, {"a": 1}, domain)
                self.assertEqual(calls, 0)
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(sk, frame[4:], domain)
                self.assertEqual(calls, 0)
            calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(sk, frame[4:],
                                _RESPONSE_DOMAIN)
            self.assertEqual(calls, 1)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})
        reply = hybrid_kem_seal(pk, {"b": 2},
                                _RESPONSE_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, reply[4:], _RESPONSE_DOMAIN),
            {"b": 2})

    def test_hybrid_rotation_parses_envelope_once(self):
        # Cycle 74: parse/validate once per envelope in the
        # rotation window; every key still attempted, parse
        # error stays generic, ambiguous still rejects.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        _, sk2 = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        prepared = [list(pir_rpc._prepare_hybrid_private_key(s))
                    for s in (sk, sk2)]
        decaps = 0
        for entry in prepared:
            real_sk = entry[0]

            class CountingMlkemSk:
                def __init__(self, inner):
                    self.inner = inner

                def decapsulate(self, kem_ct):
                    nonlocal decaps
                    decaps += 1
                    return self.inner.decapsulate(kem_ct)

            entry[0] = CountingMlkemSk(real_sk)
        prepared = tuple(tuple(e) for e in prepared)
        parses = 0
        real_parse = pir_rpc._parse_envelope_json

        def counting_parse(raw):
            nonlocal parses
            parses += 1
            return real_parse(raw)

        with mock.patch.object(pir_rpc, "_parse_envelope_json",
                               counting_parse):
            parses = decaps = 0
            self.assertEqual(
                pir_rpc._hybrid_kem_open_any(
                    prepared, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})
            # 0 outer (cycle 88: template on raw, no JSON)
            # + 0 inner (cycle 103: flat canonical parse);
            # both keys still decapsulate.
            self.assertEqual((parses, decaps), (0, 2))
            for raw in (b'{"x":1}',
                        frame[4:].replace(b'"v":1', b'"v":1 ')):
                parses = decaps = 0
                with self.assertRaises(PirRpcProtocolError) as cm:
                    pir_rpc._hybrid_kem_open_any(
                        prepared, raw, _REQUEST_DOMAIN)
                self.assertEqual(
                    str(cm.exception),
                    "hybrid envelope opening failed")
                self.assertEqual((parses, decaps), (0, 0))
        # Ambiguous: same prepared key twice still rejects.
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._hybrid_kem_open_any(
                (prepared[0], prepared[0]), frame[4:],
                _REQUEST_DOMAIN)

    def test_hybrid_domain_size_cap_before_kem_work(self):
        # Cycle 75: domain over 256B rejects before derive on
        # both sides; the 256B boundary still round-trips.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for domain in (b"x" * 257, b"x" * 1_000_000):
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_seal(pk, {"a": 1}, domain)
                self.assertEqual(calls, 0)
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(sk, frame[4:], domain)
                self.assertEqual(calls, 0)
        boundary = b"x" * 256
        sealed = hybrid_kem_seal(pk, {"a": 1}, boundary)
        self.assertEqual(
            hybrid_kem_open(sk, sealed[4:], boundary),
            {"a": 1})
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})

    def test_envelope_raw_must_be_bytes_strict(self):
        # Cycle 76: non-bytes raw rejects with protocol error
        # on hybrid, HMAC and TLS-unsigned paths (was: raw
        # TypeError, or str/bytearray opening); honest bytes
        # unchanged on all three.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        bad_raws = (None, 123, [], {}, frame[4:].decode(),
                    bytearray(frame[4:]),
                    memoryview(frame[4:]))
        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for raw in bad_raws:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(sk, raw, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
        key = secrets.token_bytes(32)
        signed = _signed_envelope({"a": 1}, key,
                                  _REQUEST_DOMAIN)
        unsigned = pir_rpc._pack_transport_envelope(
            {"a": 1}, None, _REQUEST_DOMAIN)
        for raw in (None, signed[4:].decode(),
                    bytearray(signed[4:])):
            with self.assertRaises(PirRpcProtocolError):
                _verify_envelope(raw, key, _REQUEST_DOMAIN)
        for raw in (None, unsigned[4:].decode(),
                    bytearray(unsigned[4:])):
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._verify_transport_envelope(
                    raw, None, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})
        self.assertEqual(
            _verify_envelope(signed[4:], key, _REQUEST_DOMAIN),
            {"a": 1})
        self.assertEqual(
            pir_rpc._verify_transport_envelope(
                unsigned[4:], None, _REQUEST_DOMAIN),
            {"a": 1})

    def test_mlkem_coefficient_scan_equivalent_and_fast_path(self):
        # Cycle 77: stride/translate scan must accept/reject
        # exactly what the old per-pair loop did (oracle
        # below), at the boundary and on seeded random parts.
        import random
        pk, sk = generate_hybrid_kem_keypair()

        def oracle(part):
            for offset in range(0, 1152, 3):
                pair = int.from_bytes(
                    part[offset:offset + 3], "little")
                if (pair & 0xFFF) >= 3329 \
                        or (pair >> 12) >= 3329:
                    return False
            return True

        def with_coefficient(part, index, value):
            data = bytearray(part)
            offset = (index // 2) * 3
            pair = int.from_bytes(
                data[offset:offset + 3], "little")
            if index % 2 == 0:
                pair = (pair & ~0xFFF) | value
            else:
                pair = (pair & 0xFFF) | (value << 12)
            data[offset:offset + 3] = pair.to_bytes(
                3, "little")
            return bytes(data)

        base = pk[:1184]
        for index in (0, 1, 766, 767):
            for value in (0, 3328, 3329, 4095):
                part = with_coefficient(base, index, value)
                self.assertEqual(
                    pir_rpc._mlkem_coefficients_in_range(part),
                    oracle(part), (index, value))
                key = part + pk[1184:]
                if value >= 3329:
                    with self.assertRaises(ValueError):
                        pir_rpc._validate_hybrid_public_key(
                            key, probe_x25519=False)
                else:
                    pir_rpc._validate_hybrid_public_key(
                        key, probe_x25519=False)
        rng = random.Random(77)
        for _ in range(200):
            part = rng.randbytes(1184)
            self.assertEqual(
                pir_rpc._mlkem_coefficients_in_range(part),
                oracle(part))
        pir_rpc._validate_hybrid_public_key(pk)
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})

    def test_decode_b64_canonical_without_reencode(self):
        # Cycle 78: pad-bit check must accept/reject exactly
        # what the old decode+re-encode comparison did
        # (oracle below), including malformed padding.
        import random

        def oracle(value):
            try:
                decoded = base64.b64decode(
                    value.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                return None
            if base64.b64encode(decoded).decode(
                    "ascii") != value:
                return None
            return decoded

        cases = ["", "AAA=", "AAE=", "AQ==", "AAAA", "AB==",
                 "AR==", "AAB=", "AAC=", "AAA", "AA=A", "====",
                 "A===", "AA==AA==", "QUJD", "QUJD\n", "QUJé",
                 "QUJDRA==", "QUJDREY=", "QUJDREVG"]
        rng = random.Random(78)
        alphabet = pir_rpc._B64_ALPHABET + "="
        for _ in range(500):
            cases.append("".join(
                rng.choice(alphabet)
                for _ in range(rng.choice((4, 8, 12)))))
        for _ in range(100):
            cases.append(base64.b64encode(
                rng.randbytes(rng.randrange(0, 64))).decode())
        for value in cases:
            expected = oracle(value)
            if expected is None:
                with self.assertRaises(PirRpcProtocolError):
                    pir_rpc._decode_b64(value, "field")
            else:
                self.assertEqual(
                    pir_rpc._decode_b64(value, "field"),
                    expected, value)
        for value in (None, 123, b"QUJD"):
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._decode_b64(value, "field")
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})

    def test_decode_b64_strict_a2b_equivalence(self):
        # Cycle 106: a2b_base64(strict_mode=True) must
        # accept/reject exactly the cycle-78 oracle
        # (validate + re-encode) for str/bytes/memoryview,
        # including padding/whitespace/garbage mutations.
        import random
        rng = random.Random(106)
        alphabet = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    b"abcdefghijklmnopqrstuvwxyz0123456789"
                    b"+/= \n-_!\x00\xff")
        for _ in range(3000):
            raw = bytes(rng.choice(alphabet)
                        for _ in range(rng.randrange(0, 17)))
            try:
                expected = base64.b64decode(raw, validate=True)
            except ValueError:
                expected = None
            if expected is not None and \
                    base64.b64encode(expected) != raw:
                expected = None
            for value in (raw, memoryview(raw)):
                if expected is None:
                    with self.assertRaises(PirRpcProtocolError):
                        pir_rpc._decode_b64_bytes(value, "field")
                else:
                    self.assertEqual(
                        pir_rpc._decode_b64_bytes(value, "field"),
                        expected, raw)

    def test_hybrid_nonzero_padding_rejected(self):
        # Cycle 79: AEAD-valid envelope whose padding carries
        # a non-zero byte (first/middle/last) still rejects;
        # the zero-padded control opens identically. Anyone
        # can seal to a public key, so this is sender-crafted.
        pk, sk = generate_hybrid_kem_keypair()
        _, serialization, mlkem, X25519PrivateKey, \
            X25519PublicKey, ChaCha20Poly1305, _ = \
            pir_rpc._hybrid_crypto()
        body = pir_rpc._canonical_json({"a": 1})
        padded_len = 65536

        def craft(pad_offset):
            ephemeral = X25519PrivateKey.generate()
            ephemeral_pk = ephemeral.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw)
            ss_x25519 = ephemeral.exchange(
                X25519PublicKey.from_public_bytes(pk[1184:]))
            ss_mlkem, kem_ct = mlkem.MLKEM768PublicKey \
                .from_public_bytes(pk[:1184]).encapsulate()
            transcript = pir_rpc._hybrid_transcript(
                pk, kem_ct, ephemeral_pk)
            key = pir_rpc._hybrid_derive(
                ss_mlkem + ss_x25519, transcript,
                _REQUEST_DOMAIN)
            plaintext = bytearray(
                len(body).to_bytes(4, "big") + body
                + bytes(padded_len - len(body) - 4))
            if pad_offset is not None:
                plaintext[4 + len(body) + pad_offset] = 1
            nonce = secrets.token_bytes(12)
            ciphertext = ChaCha20Poly1305(key).encrypt(
                nonce, bytes(plaintext),
                transcript + _REQUEST_DOMAIN)
            envelope = {
                "v": 1, "alg": HYBRID_KEM_ALG,
                "kem_ct": base64.b64encode(kem_ct).decode(),
                "eph_pk": base64.b64encode(
                    ephemeral_pk).decode(),
                "nonce": base64.b64encode(nonce).decode(),
                "ct": base64.b64encode(ciphertext).decode(),
            }
            return pir_rpc._canonical_json(envelope)

        self.assertEqual(
            hybrid_kem_open(sk, craft(None), _REQUEST_DOMAIN),
            {"a": 1})
        pad_len = padded_len - len(body) - 4
        for offset in (0, pad_len // 2, pad_len - 1):
            with self.assertRaises(PirRpcProtocolError) as cm:
                hybrid_kem_open(
                    sk, craft(offset), _REQUEST_DOMAIN)
            self.assertEqual(
                str(cm.exception), "invalid hybrid padding")
        for pad in (1024, 65536):
            frame = hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN, pad_bytes=pad)
            self.assertEqual(
                hybrid_kem_open(
                    sk, frame[4:], _REQUEST_DOMAIN),
                {"a": 1})

    def test_hybrid_envelope_canonical_template_no_redump(self):
        # Cycle 80: canonical form checked against a fixed
        # template (no _canonical_json redump of the whole
        # pre-auth envelope); every non-canonical encoding
        # of the same envelope still rejects before derive.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        while b"/" not in json.loads(frame[4:])["ct"].encode():
            frame = hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN)
        raw = frame[4:]
        envelope = json.loads(raw)
        reordered = json.dumps(
            {"v": 1, "alg": envelope["alg"],
             "kem_ct": envelope["kem_ct"],
             "eph_pk": envelope["eph_pk"],
             "nonce": envelope["nonce"],
             "ct": envelope["ct"]},
            separators=(",", ":")).encode()
        variants = (
            raw.replace(b'"v":1', b'"v": 1'),
            reordered,
            raw.replace(b"MLKEM768", b"\\u004dLKEM768"),
            raw.replace(b"/", b"\\/", 1),
            raw.replace(b'"v":1', b'"v":1.0'),
            raw.replace(b'"v":1', b'"v":true'),
        )
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            for variant in variants:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(
                        sk, variant, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
        canonical_calls = 0
        real_canonical = pir_rpc._canonical_json

        def counting_canonical(value):
            nonlocal canonical_calls
            canonical_calls += 1
            return real_canonical(value)

        with mock.patch.object(pir_rpc, "_canonical_json",
                               counting_canonical):
            parsed = pir_rpc._parse_hybrid_envelope(raw)
        self.assertEqual(canonical_calls, 0)
        # Cycle 91: ct stays an encoded slice (slot 3)
        # with an empty decode memo (slot 4) until opening.
        self.assertEqual(
            [len(part) for part in parsed[:4]],
            [1088, 32, 12, 1388])
        self.assertIsNone(parsed[4])
        self.assertEqual(
            hybrid_kem_open(sk, raw, _REQUEST_DOMAIN),
            {"a": 1})
        prepared = (pir_rpc._prepare_hybrid_private_key(sk),)
        self.assertEqual(
            pir_rpc._hybrid_kem_open_any(
                prepared, raw, _REQUEST_DOMAIN), {"a": 1})

    def test_envelope_frame_cap_before_parse(self):
        # Cycle 81: over-limit raw rejects before parse/derive
        # on hybrid, HMAC and TLS-unsigned paths; the crafted
        # AEAD-valid 2MiB-plaintext envelope that used to open
        # now rejects, honest frames are unchanged.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        _, serialization, mlkem, X25519PrivateKey, \
            X25519PublicKey, ChaCha20Poly1305, _ = \
            pir_rpc._hybrid_crypto()
        body = pir_rpc._canonical_json({"a": 1})
        ephemeral = X25519PrivateKey.generate()
        ephemeral_pk = ephemeral.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw)
        ss_x25519 = ephemeral.exchange(
            X25519PublicKey.from_public_bytes(pk[1184:]))
        ss_mlkem, kem_ct = mlkem.MLKEM768PublicKey \
            .from_public_bytes(pk[:1184]).encapsulate()
        transcript = pir_rpc._hybrid_transcript(
            pk, kem_ct, ephemeral_pk)
        key = pir_rpc._hybrid_derive(
            ss_mlkem + ss_x25519, transcript, _REQUEST_DOMAIN)
        padded_len = 2 * 1024 * 1024
        plaintext = (len(body).to_bytes(4, "big") + body
                     + bytes(padded_len - len(body) - 4))
        nonce = secrets.token_bytes(12)
        ciphertext = ChaCha20Poly1305(key).encrypt(
            nonce, plaintext, transcript + _REQUEST_DOMAIN)
        oversized = pir_rpc._canonical_json({
            "v": 1, "alg": HYBRID_KEM_ALG,
            "kem_ct": base64.b64encode(kem_ct).decode(),
            "eph_pk": base64.b64encode(ephemeral_pk).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ciphertext).decode(),
        })
        self.assertGreater(len(oversized),
                           pir_rpc.MAX_FRAME_BYTES)
        calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal calls
            calls += 1
            return real_derive(*args)

        hmac_key = secrets.token_bytes(32)
        over = b" " * (pir_rpc.MAX_FRAME_BYTES + 1)
        with mock.patch.object(pir_rpc, "_hybrid_derive",
                               counting_derive):
            with self.assertRaises(PirRpcProtocolError) as cm:
                hybrid_kem_open(sk, oversized, _REQUEST_DOMAIN)
            self.assertEqual(str(cm.exception),
                             "message exceeds frame limit")
            self.assertEqual(calls, 0)
            for verify in (
                    lambda: hybrid_kem_open(
                        sk, over, _REQUEST_DOMAIN),
                    lambda: _verify_envelope(
                        over, hmac_key, _REQUEST_DOMAIN),
                    lambda: pir_rpc._verify_transport_envelope(
                        over, None, _REQUEST_DOMAIN)):
                with self.assertRaises(PirRpcProtocolError) as cm:
                    verify()
                self.assertEqual(str(cm.exception),
                                 "message exceeds frame limit")
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})
        signed = _signed_envelope({"a": 1}, hmac_key,
                                  _REQUEST_DOMAIN)
        self.assertEqual(
            _verify_envelope(signed[4:], hmac_key,
                             _REQUEST_DOMAIN), {"a": 1})
        unsigned = pir_rpc._pack_transport_envelope(
            {"a": 1}, None, _REQUEST_DOMAIN)
        self.assertEqual(
            pir_rpc._verify_transport_envelope(
                unsigned[4:], None, _REQUEST_DOMAIN), {"a": 1})

    def test_hybrid_encoded_shape_before_b64_decode(self):
        # Cycle 82: impossible encoded lengths reject from
        # the string lengths alone, with no base64 decode of
        # a frame-sized field pre-authentication.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(pk, {"a": 1}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        self.assertEqual(
            [len(envelope[field]) for field in
             ("kem_ct", "eph_pk", "nonce", "ct")],
            [1452, 44, 16, 1388])
        variants = []
        for field in ("kem_ct", "eph_pk", "nonce"):
            variant = dict(envelope)
            variant[field] = "A" * 1_400_000
            variants.append(variant)
        variant = dict(envelope)
        variant["ct"] = "A" * 1_400_004  # impossible shape
        variants.append(variant)
        for ct in ("", "AAAA", "AAA", envelope["ct"][:-4],
                   envelope["ct"] + "AAAA"):
            variant = dict(envelope)
            variant["ct"] = ct
            variants.append(variant)
        decode_calls = 0
        real_decode = pir_rpc._decode_b64_bytes

        def counting_decode(*args):
            nonlocal decode_calls
            decode_calls += 1
            return real_decode(*args)

        derive_calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal derive_calls
            derive_calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_decode_b64_bytes",
                               counting_decode), \
                mock.patch.object(pir_rpc, "_hybrid_derive",
                                  counting_derive):
            for variant in variants:
                decode_calls = derive_calls = 0
                raw = pir_rpc._canonical_json(variant)
                with self.assertRaises(PirRpcProtocolError) as cm:
                    hybrid_kem_open(sk, raw, _REQUEST_DOMAIN)
                self.assertEqual(
                    str(cm.exception),
                    "invalid hybrid envelope fields")
                self.assertEqual(decode_calls, 0)
                self.assertEqual(derive_calls, 0)
            # Right shape, non-canonical pad bits: still
            # rejected, now inside the decode.
            variant = dict(envelope)
            ct = envelope["ct"]
            self.assertTrue(ct.endswith("="))
            variant["ct"] = ct[:-2] + "B="
            decode_calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(
                    sk, pir_rpc._canonical_json(variant),
                    _REQUEST_DOMAIN)
            self.assertGreater(decode_calls, 0)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})
        padded = hybrid_kem_seal(
            pk, {"a": 1}, _REQUEST_DOMAIN, pad_bytes=65536)
        self.assertEqual(
            hybrid_kem_open(sk, padded[4:], _REQUEST_DOMAIN),
            {"a": 1})

    def test_hybrid_seal_template_byte_identical(self):
        # Cycle 83: seal assembles the canonical envelope
        # from the fixed template; bytes are identical to
        # the old dict + _canonical_json form, and only the
        # payload still goes through _canonical_json.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        for payload in ({"a": 1}, {"q": "A" * 262144}):
            frame = hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
            raw = frame[4:]
            self.assertEqual(
                raw, pir_rpc._canonical_json(json.loads(raw)))
            self.assertEqual(
                len(raw),
                pir_rpc._hybrid_frame_len(
                    len(base64.b64decode(
                        json.loads(raw)["ct"])) - 16))
            self.assertEqual(
                hybrid_kem_open(sk, raw, _REQUEST_DOMAIN),
                payload)
        calls = 0
        real_canonical = pir_rpc._canonical_json

        def counting_canonical(value):
            nonlocal calls
            calls += 1
            return real_canonical(value)

        with mock.patch.object(pir_rpc, "_canonical_json",
                               counting_canonical):
            frame = hybrid_kem_seal(pk, {"a": 1},
                                    _REQUEST_DOMAIN)
            self.assertEqual(calls, 1)
            calls = 0
            pir_rpc._parse_hybrid_envelope(frame[4:])
            self.assertEqual(calls, 0)

    def test_hybrid_template_offsets_before_decode(self):
        # Cycle 84: non-canonical encodings reject by raw
        # template offsets before any base64 decode; honest
        # parse/open/rotation are identical, and a
        # shape-correct non-base64 field still rejects in
        # the decode.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(
            pk, {"q": "A" * 262144}, _REQUEST_DOMAIN)
        raw = frame[4:]
        envelope = json.loads(raw)
        reordered = json.dumps(
            {"v": 1, "alg": envelope["alg"],
             "kem_ct": envelope["kem_ct"],
             "eph_pk": envelope["eph_pk"],
             "nonce": envelope["nonce"],
             "ct": envelope["ct"]},
            separators=(",", ":")).encode()
        variants = (
            raw.replace(b'"v":1', b'"v": 1'),
            reordered,
            raw.replace(b"MLKEM768", b"\\u004dLKEM768"),
            raw.replace(b'"v":1', b'"v":1.0'),
            raw.replace(b'"v":1', b'"v":true'),
            b" " + raw,
            raw + b" ",
        )
        decode_calls = 0
        derive_calls = 0
        real_decode = pir_rpc._decode_b64_bytes
        real_derive = pir_rpc._hybrid_derive

        def counting_decode(value, field):
            nonlocal decode_calls
            decode_calls += 1
            return real_decode(value, field)

        def counting_derive(*args):
            nonlocal derive_calls
            derive_calls += 1
            return real_derive(*args)

        with mock.patch.object(pir_rpc, "_decode_b64_bytes",
                               counting_decode), \
                mock.patch.object(pir_rpc, "_hybrid_derive",
                                  counting_derive):
            for variant in variants:
                decode_calls = derive_calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_open(
                        sk, variant, _REQUEST_DOMAIN)
                self.assertEqual(decode_calls, 0)
                self.assertEqual(derive_calls, 0)
            # Shape-correct but not base64: reaches decode
            # (cycle 91: at opening, after the exchange,
            # not in the parse).
            bad = bytearray(raw)
            ct_start = raw.index(b'"ct":"') + 6
            bad[ct_start] = ord("!")
            decode_calls = 0
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_open(
                    sk, bytes(bad), _REQUEST_DOMAIN)
            self.assertGreaterEqual(decode_calls, 1)
        parsed = pir_rpc._parse_hybrid_envelope(raw)
        self.assertEqual(
            [len(part) for part in parsed[:4]],
            [1088, 32, 12, 350912])
        self.assertIsNone(parsed[4])
        self.assertEqual(
            hybrid_kem_open(sk, raw, _REQUEST_DOMAIN),
            {"q": "A" * 262144})
        prepared = (pir_rpc._prepare_hybrid_private_key(sk),)
        self.assertEqual(
            pir_rpc._hybrid_kem_open_any(
                prepared, raw, _REQUEST_DOMAIN),
            {"q": "A" * 262144})

    def test_hybrid_parse_without_json(self):
        # Cycle 88: the envelope template is checked on the
        # raw bytes; no JSON parse runs for honest or
        # non-canonical frames, wrong shapes keep the fields
        # error, and open/rotation are identical.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(
            pk, {"q": "A" * 262144}, _REQUEST_DOMAIN)
        raw = frame[4:]
        envelope = json.loads(raw)
        variants = (
            raw.replace(b'","eph_pk"', b'", "eph_pk"', 1),
            raw.replace(b'"ct"', b'"\\u0063t"', 1),
            raw.replace(b'"v":1}', b'"v":1.0}'),
            raw.replace(b'"v":1}', b'"v":true}'),
            json.dumps(
                dict(reversed(list(envelope.items()))),
                separators=(",", ":")).encode(),
            raw[:-1] + b',"x":1}',
            b'{"alg":"' + envelope["alg"].encode()
            + b'","ct":123}',
            raw.replace(b"MLKEM768", b"MLKEM1024"),
        )
        parse_calls = 0
        decode_calls = 0
        real_parse = pir_rpc._parse_envelope_json
        real_decode = pir_rpc._decode_b64_bytes

        def counting_parse(value):
            nonlocal parse_calls
            parse_calls += 1
            return real_parse(value)

        def counting_decode(value, field):
            nonlocal decode_calls
            decode_calls += 1
            return real_decode(value, field)

        with mock.patch.object(pir_rpc, "_parse_envelope_json",
                               counting_parse), \
                mock.patch.object(pir_rpc, "_decode_b64_bytes",
                                  counting_decode):
            for variant in variants:
                parse_calls = decode_calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    pir_rpc._parse_hybrid_envelope(variant)
                self.assertEqual((parse_calls, decode_calls),
                                 (0, 0))
            # Wrong shape, canonical template: fields error,
            # still no decode.
            for field in ("kem_ct", "eph_pk", "nonce", "ct"):
                variant = dict(envelope)
                variant[field] = "A" * 4000
                parse_calls = decode_calls = 0
                with self.assertRaises(PirRpcProtocolError) as cm:
                    pir_rpc._parse_hybrid_envelope(
                        pir_rpc._canonical_json(variant))
                self.assertEqual(
                    str(cm.exception),
                    "invalid hybrid envelope fields")
                self.assertEqual((parse_calls, decode_calls),
                                 (0, 0))
            # Honest parse: no JSON, three small decodes
            # (cycle 91: ct decode deferred to opening).
            parse_calls = decode_calls = 0
            parsed = pir_rpc._parse_hybrid_envelope(raw)
            self.assertEqual((parse_calls, decode_calls), (0, 3))
            self.assertEqual(
                [len(part) for part in parsed[:4]],
                [1088, 32, 12, 350912])
            self.assertIsNone(parsed[4])
        self.assertEqual(
            hybrid_kem_open(sk, raw, _REQUEST_DOMAIN),
            {"q": "A" * 262144})

    def test_tls_unsigned_envelope_canonical_strict(self):
        # Cycle 89: the TLS-unsigned envelope is one wire
        # encoding too -- outer template rejects before any
        # parse, inner non-canonical payloads reject after
        # it, honest frames verify identically.
        from unittest import mock
        payload = {"q": "A" * 700000}
        raw = pir_rpc._pack_transport_envelope(
            payload, None, _REQUEST_DOMAIN)[4:]
        outer = (
            raw.replace(b'{"payload":', b'{ "payload": ', 1),
            raw.replace(b'"payload"', b'"\\u0070ayload"', 1),
            b'{"x":1,"payload":{"a":1}}',
            b'{"payload":{"a":1},"x":1}',
            b" " + raw,
            raw + b" ",
            b'{"payload":[1]}',
        )
        inner = (
            b'{"payload":{ "a": 1 }}',
            b'{"payload":{"b":1,"a":2}}',
            b'{"payload":{"\\u0061":1}}',
            # {"a":1.0} is canonical JSON for the float
            # value; downstream field checks own int typing.
            b'{"payload":{"a":1,"a":2}}',
        )
        calls = 0
        real_parse = pir_rpc._parse_envelope_json

        def counting_parse(value):
            nonlocal calls
            calls += 1
            return real_parse(value)

        with mock.patch.object(pir_rpc, "_parse_envelope_json",
                               counting_parse):
            for variant in outer:
                calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    pir_rpc._verify_transport_envelope(
                        variant, None, _REQUEST_DOMAIN)
                self.assertEqual(calls, 0)
            for variant in inner:
                with self.assertRaises(PirRpcProtocolError):
                    pir_rpc._verify_transport_envelope(
                        variant, None, _REQUEST_DOMAIN)
            self.assertEqual(
                pir_rpc._verify_transport_envelope(
                    raw, None, _REQUEST_DOMAIN), payload)
        small = pir_rpc._pack_transport_envelope(
            {"a": 1}, None, _REQUEST_DOMAIN)[4:]
        self.assertEqual(
            pir_rpc._verify_transport_envelope(
                small, None, _REQUEST_DOMAIN), {"a": 1})

    async def test_reply_pk_validated_after_cheap_checks(self):
        # Cycle 90: malformed cheap fields reject without
        # paying the reply_pk ML-KEM scan + X25519 probe;
        # an invalid reply_pk with everything else valid
        # still rejects before burning the nonce (cycle 65).
        from unittest import mock
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        reply_pk, reply_sk = generate_hybrid_kem_keypair()
        server = await AuthenticatedPirRpcServer(
            records, server_id="rpk-0",
            hybrid_private_key=sk).start()
        query_a, _ = make_query_pair(32, 7)
        nonce = base64.b64encode(
            secrets.token_bytes(32)).decode()

        def frame(**overrides):
            payload = {
                "protocol": pir_rpc.PROTOCOL,
                "server_id": "rpk-0",
                "nonce": nonce,
                "issued_at": int(time.time()),
                "query": base64.b64encode(query_a).decode(),
                "reply_pk": base64.b64encode(
                    reply_pk).decode(),
            }
            payload.update(overrides)
            return hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)

        async def send(raw_frame):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", server.port)
            writer.write(raw_frame)
            await writer.drain()
            raw = await reader.read()
            writer.close()
            await writer.wait_closed()
            return raw

        calls = 0
        real_validate = pir_rpc._validate_hybrid_public_key

        def counting_validate(key, name="hybrid_public_key",
                              probe_x25519=True):
            nonlocal calls
            if name == "reply_pk":
                calls += 1
            return real_validate(key, name, probe_x25519)

        malformed = (
            frame(query="A" * 4000),
            frame(query=base64.b64encode(
                bytes(3)).decode()),
            frame(session="A" * 4000),
            frame(nonce="A" * 4000),
            frame(issued_at="now"),
        )
        bad_reply = frame(reply_pk=base64.b64encode(
            pk[:1184] + bytes(32)).decode())
        honest = frame()
        try:
            with mock.patch.object(
                    pir_rpc, "_validate_hybrid_public_key",
                    counting_validate):
                for raw_frame in malformed:
                    calls = 0
                    self.assertEqual(await send(raw_frame), b"")
                    self.assertEqual(calls, 0)
                calls = 0
                self.assertEqual(await send(bad_reply), b"")
                self.assertEqual(calls, 1)
                self.assertEqual(
                    server.aggregate_stats[
                        "requests_accepted"], 0)
                # Same nonce still succeeds honestly: the
                # invalid reply_pk did not burn it.
                calls = 0
                raw = await send(honest)
                self.assertEqual(calls, 1)
            self.assertTrue(raw)
            response = hybrid_kem_open(
                reply_sk, raw[4:], _RESPONSE_DOMAIN)
            self.assertEqual(response["nonce"], nonce)
            self.assertEqual(
                server.aggregate_stats["requests_accepted"], 1)
        finally:
            await server.close()

    def test_hybrid_ct_decoded_after_x25519_exchange(self):
        # Cycle 91: a low-order eph_pk rejects before the
        # frame-sized ct decode; a malformed ct rejects
        # before decapsulation; rotation decodes ct once.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        _, sk2 = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(
            pk, {"q": "A" * 262144}, _REQUEST_DOMAIN)
        envelope = json.loads(frame[4:])
        prepared = list(pir_rpc._prepare_hybrid_private_key(sk))
        decaps = 0
        real_mlkem_sk = prepared[0]

        class CountingMlkemSk:
            def decapsulate(self, kem_ct):
                nonlocal decaps
                decaps += 1
                return real_mlkem_sk.decapsulate(kem_ct)

        prepared[0] = CountingMlkemSk()
        prepared = tuple(prepared)
        ct_decodes = 0
        real_decode = pir_rpc._decode_b64_bytes

        def counting_decode(value, field):
            nonlocal ct_decodes
            if field == "ct":
                ct_decodes += 1
            return real_decode(value, field)

        def variant(**changes):
            env = dict(envelope)
            env.update(changes)
            return pir_rpc._canonical_json(env)

        low_eph = variant(eph_pk=base64.b64encode(
            bytes(32)).decode())
        bad_ct = variant(ct="!" + envelope["ct"][1:])
        with mock.patch.object(pir_rpc, "_decode_b64_bytes",
                               counting_decode):
            ct_decodes = decaps = 0
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._hybrid_kem_open_prepared(
                    prepared, low_eph, _REQUEST_DOMAIN)
            self.assertEqual((ct_decodes, decaps), (0, 0))
            ct_decodes = decaps = 0
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._hybrid_kem_open_prepared(
                    prepared, bad_ct, _REQUEST_DOMAIN)
            self.assertEqual((ct_decodes, decaps), (1, 0))
            # Pad-bit ct (small frame) also pre-decap.
            small = json.loads(hybrid_kem_seal(
                pk, {"a": 1}, _REQUEST_DOMAIN)[4:])
            self.assertTrue(small["ct"].endswith("="))
            small["ct"] = small["ct"][:-2] + "B="
            ct_decodes = decaps = 0
            with self.assertRaises(PirRpcProtocolError):
                pir_rpc._hybrid_kem_open_prepared(
                    prepared, pir_rpc._canonical_json(small),
                    _REQUEST_DOMAIN)
            self.assertEqual((ct_decodes, decaps), (1, 0))
            # Honest giant identical; rotation (both keys
            # attempted) decodes the ct exactly once.
            ct_decodes = 0
            self.assertEqual(
                pir_rpc._hybrid_kem_open_any(
                    (prepared,
                     pir_rpc._prepare_hybrid_private_key(sk2)),
                    frame[4:], _REQUEST_DOMAIN),
                {"q": "A" * 262144})
            self.assertEqual(ct_decodes, 1)

    def test_hybrid_seal_payload_without_parse_back(self):
        # Cycle 92: seal validates payload types in O(nodes)
        # instead of dump+parse+compare O(bytes); the
        # rejected set (incl. nested) and honest frames are
        # unchanged, and no parse runs during seal.
        from unittest import mock
        pk, sk = generate_hybrid_kem_keypair()
        parse_calls = 0
        derive_calls = 0
        real_parse = pir_rpc._parse_envelope_json
        real_derive = pir_rpc._hybrid_derive

        def counting_parse(value):
            nonlocal parse_calls
            parse_calls += 1
            return real_parse(value)

        def counting_derive(*args):
            nonlocal derive_calls
            derive_calls += 1
            return real_derive(*args)

        invalid = (
            [1, 2], {1: "a"}, {True: 1}, {"a": (1, 2)},
            {"a": float("nan")}, {"a": float("inf")},
            {"a": b"x"}, {"a": [{"b": (1,)}]},
            {"a": {2: "b"}}, {"a": [float("-inf")]},
            {"a": {"b": b"x"}}, {"a": {1, 2}},
            {"a": [None, {"b": object()}]},
        )
        with mock.patch.object(pir_rpc, "_parse_envelope_json",
                               counting_parse), \
                mock.patch.object(pir_rpc, "_hybrid_derive",
                                  counting_derive):
            for payload in invalid:
                parse_calls = derive_calls = 0
                with self.assertRaises(PirRpcProtocolError):
                    hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
                self.assertEqual(
                    (parse_calls, derive_calls), (0, 0))
            parse_calls = 0
            frame = hybrid_kem_seal(
                pk, {"q": "A" * 262144}, _REQUEST_DOMAIN)
            self.assertEqual(parse_calls, 0)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            {"q": "A" * 262144})
        payload = {"a": [1, 2.5, True, None, {"b": "c"}],
                   "n": 7, "f": -0.0}
        frame = hybrid_kem_seal(pk, payload, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN),
            payload)

    async def test_internal_seal_skips_revalidated_key_scan(self):
        # Cycle 93: server reply seal and client request seal
        # reuse the validation already done for that exact
        # key (reply_pk in _handle / endpoint __post_init__);
        # the public seal still scans and rejects.
        from unittest import mock
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        server = await AuthenticatedPirRpcServer(
            records, server_id="seal-0",
            hybrid_private_key=sk).start()
        endpoint = PirRpcEndpoint(
            "seal-0", "127.0.0.1", server.port,
            hybrid_public_key=pk)
        query_a, _ = make_query_pair(32, 7)
        calls = []
        real_validate = pir_rpc._validate_hybrid_public_key

        def counting_validate(key, name="hybrid_public_key",
                              probe_x25519=True):
            calls.append(name)
            return real_validate(key, name, probe_x25519)

        try:
            with mock.patch.object(
                    pir_rpc, "_validate_hybrid_public_key",
                    counting_validate):
                answer, _ = await pir_rpc._query_endpoint(
                    endpoint, query_a, 32, 4,
                    timeout_seconds=2)
            self.assertEqual(len(answer), 4)
            # Exactly one validation in the whole round trip:
            # the server's reply_pk check. Baseline was three
            # (client seal scan, reply_pk, response seal scan).
            self.assertEqual(calls, ["reply_pk"])
            self.assertEqual(
                server.aggregate_stats["requests_accepted"], 1)
        finally:
            await server.close()
        # Public seal unchanged: invalid ML-KEM part (all
        # zero) rejects with the scan running, no derive.
        derive_calls = 0
        real_derive = pir_rpc._hybrid_derive

        def counting_derive(*args):
            nonlocal derive_calls
            derive_calls += 1
            return real_derive(*args)

        calls.clear()
        with mock.patch.object(
                pir_rpc, "_validate_hybrid_public_key",
                counting_validate), mock.patch.object(
                pir_rpc, "_hybrid_derive", counting_derive):
            with self.assertRaises(PirRpcProtocolError):
                hybrid_kem_seal(
                    bytes(1184) + pk[1184:], {"a": 1},
                    _REQUEST_DOMAIN)
        self.assertEqual(calls, ["hybrid_public_key"])
        self.assertEqual(derive_calls, 0)

    def test_canonical_check_without_redump(self):
        # Cycle 94: honest ASCII payloads verify (HMAC, TLS,
        # hybrid opener) without a canonical re-dump; the
        # non-canonical set and messages are unchanged, and
        # escape/unicode/many-token payloads fall back to
        # the re-dump with identical semantics.
        from unittest import mock
        import hashlib
        import hmac as hmac_module
        calls = 0
        real_canonical = pir_rpc._canonical_json

        def counting_canonical(value):
            nonlocal calls
            calls += 1
            return real_canonical(value)

        payload = {"q": "A" * 700000}
        key = secrets.token_bytes(32)
        frame = pir_rpc._signed_envelope(
            payload, key, _REQUEST_DOMAIN)[4:]
        tls = pir_rpc._pack_transport_envelope(
            payload, None, _REQUEST_DOMAIN)[4:]
        pk, sk = generate_hybrid_kem_keypair()
        hybrid = hybrid_kem_seal(
            pk, {"q": "A" * 262144}, _REQUEST_DOMAIN)[4:]
        with mock.patch.object(pir_rpc, "_canonical_json",
                               counting_canonical):
            calls = 0
            self.assertEqual(
                pir_rpc._verify_envelope(
                    frame, key, _REQUEST_DOMAIN), payload)
            self.assertEqual(calls, 0)
            self.assertEqual(
                pir_rpc._verify_transport_envelope(
                    tls, None, _REQUEST_DOMAIN), payload)
            self.assertEqual(calls, 0)
            self.assertEqual(
                hybrid_kem_open(sk, hybrid, _REQUEST_DOMAIN),
                {"q": "A" * 262144})
            self.assertEqual(calls, 0)
            # Unicode/escape honest payload verifies by the
            # walk since cycle 96 (no re-dump); a many-token
            # payload still falls back to the re-dump.
            for honest, redumps in (({"a": "é\\x"}, 0),
                                    ({"a": list(range(5000))}, 1)):
                raw = pir_rpc._pack_transport_envelope(
                    honest, None, _REQUEST_DOMAIN)[4:]
                calls = 0
                self.assertEqual(
                    pir_rpc._verify_transport_envelope(
                        raw, None, _REQUEST_DOMAIN), honest)
                if redumps:
                    self.assertGreaterEqual(calls, 1)
                else:
                    self.assertEqual(calls, 0)
        # Non-canonical variants reject in all three paths
        # with the pre-cycle messages. HMAC variants carry a
        # valid MAC over the substring; hybrid variants are
        # sealed by hand via the canonical payload bytes of
        # a dict that dumps differently -- use raw bodies
        # through the opener helper instead.
        variants = (
            b'{"b":2,"a":1}', b'{"a": 1}', b'{"a":1.00}',
            b'{"a":1e2}', b'{"a":-0}',
            b'{"a":{"z":1,"y":2}}', b'{"a":"\\u0061"}',
            b'{"a":1 }',
        )
        for body in variants:
            mac = hmac_module.new(
                key, _REQUEST_DOMAIN + body,
                hashlib.sha256).hexdigest()
            signed = (b'{"mac":"' + mac.encode()
                      + b'","payload":' + body + b"}")
            with self.assertRaisesRegex(
                    PirRpcProtocolError,
                    "message authentication failed"):
                pir_rpc._verify_envelope(
                    signed, key, _REQUEST_DOMAIN)
            with self.assertRaisesRegex(
                    PirRpcProtocolError,
                    "TLS message payload is not canonical"):
                pir_rpc._verify_transport_envelope(
                    b'{"payload":' + body + b"}", None,
                    _REQUEST_DOMAIN)
            parsed = pir_rpc._parse_envelope_json(body)
            self.assertFalse(
                pir_rpc._is_canonical_json(body, parsed))
        # Canonical forms the walk must accept.
        for body in (b'{"a":1.0}', b'{"a":-0.0}',
                     b'{"a":"x y"}', b'{"a":1e+20}',
                     b'{"a":[1,{"b":null}]}'):
            parsed = pir_rpc._parse_envelope_json(body)
            self.assertTrue(
                pir_rpc._is_canonical_json(body, parsed))

    async def test_reply_key_prepared_at_generation(self):
        # Cycle 95: the client opens the response with the
        # prepared reply key from generation -- no seed
        # re-expansion, no private-key re-validation -- while
        # the public generate/open one-shot path is unchanged.
        from unittest import mock
        records = tuple(bytes([i]) * 4 for i in range(32))
        pk, sk = generate_hybrid_kem_keypair()
        server = await AuthenticatedPirRpcServer(
            records, server_id="prep-0",
            hybrid_private_key=sk).start()
        endpoint = PirRpcEndpoint(
            "prep-0", "127.0.0.1", server.port,
            hybrid_public_key=pk)
        query_a, _ = make_query_pair(32, 7)
        prepare_calls = 0
        validate_sk_calls = 0
        real_prepare = pir_rpc._prepare_hybrid_private_key
        real_validate_sk = pir_rpc._validate_hybrid_private_key

        def counting_prepare(key):
            nonlocal prepare_calls
            prepare_calls += 1
            return real_prepare(key)

        def counting_validate_sk(key, name="hybrid_private_key"):
            nonlocal validate_sk_calls
            validate_sk_calls += 1
            return real_validate_sk(key, name)

        try:
            with mock.patch.object(
                    pir_rpc, "_prepare_hybrid_private_key",
                    counting_prepare), mock.patch.object(
                    pir_rpc, "_validate_hybrid_private_key",
                    counting_validate_sk):
                answer, _ = await pir_rpc._query_endpoint(
                    endpoint, query_a, 32, 4,
                    timeout_seconds=2)
            self.assertEqual(len(answer), 4)
            self.assertEqual(
                (prepare_calls, validate_sk_calls), (0, 0))
        finally:
            await server.close()
        # Fresh pairs are distinct; each prepared opens only
        # its own seal, in the right domain.
        pk1, prepared1 = pir_rpc._generate_hybrid_reply_keypair()
        pk2, prepared2 = pir_rpc._generate_hybrid_reply_keypair()
        self.assertNotEqual(pk1, pk2)
        frame = hybrid_kem_seal(pk1, {"a": 1}, _RESPONSE_DOMAIN)
        self.assertEqual(
            pir_rpc._hybrid_kem_open_prepared(
                prepared1, frame[4:], _RESPONSE_DOMAIN),
            {"a": 1})
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._hybrid_kem_open_prepared(
                prepared2, frame[4:], _RESPONSE_DOMAIN)
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._hybrid_kem_open_prepared(
                prepared1, frame[4:], _REQUEST_DOMAIN)
        # Public path unchanged.
        pub, priv = generate_hybrid_kem_keypair()
        self.assertEqual(
            (len(pub), len(priv)),
            (pir_rpc.HYBRID_PUBLIC_KEY_BYTES,
             pir_rpc.HYBRID_PRIVATE_KEY_BYTES))
        frame = hybrid_kem_seal(pub, {"a": 1}, _REQUEST_DOMAIN)
        self.assertEqual(
            hybrid_kem_open(priv, frame[4:], _REQUEST_DOMAIN),
            {"a": 1})
        with self.assertRaises(ValueError):
            hybrid_kem_open(
                bytes(pir_rpc.HYBRID_PRIVATE_KEY_BYTES),
                frame[4:], _REQUEST_DOMAIN)

    def test_canonical_walk_with_escapes_without_redump(self):
        # Cycle 96: one escape/unicode in a large payload no
        # longer falls back to the frame-sized canonical
        # re-dump; only >8192 tokens still do.
        from unittest import mock
        calls = 0
        real_canonical = pir_rpc._canonical_json

        def counting_canonical(value):
            nonlocal calls
            calls += 1
            return real_canonical(value)

        def check(raw):
            nonlocal calls
            calls = 0
            parsed = pir_rpc._parse_envelope_json(raw)
            with mock.patch.object(
                    pir_rpc, "_canonical_json",
                    counting_canonical):
                result = pir_rpc._is_canonical_json(raw, parsed)
            return result, calls

        for payload in ({"a": "A" * 262143 + "\n"},
                        {"a": "A" * 262143 + "é"}):
            raw = pir_rpc._canonical_json(payload)
            self.assertEqual(check(raw), (True, 0))
        # Canonical escape forms dumps emits.
        for raw in (rb'{"a":"\n\"\\\b\f\r\t"}',
                    rb'{"a":"\u001f\u007f\u00e9"}',
                    rb'{"a":"\ud83d\ude00"}',
                    rb'{"a":"\ud800"}',
                    rb'{"z":2,"\u00e9":1}'):
            self.assertEqual(check(raw), (True, 0), raw)
        # Valid JSON, non-canonical encoding: rejected by the
        # walk, still without a re-dump. Raw unicode/DEL can
        # never be canonical (ensure_ascii output is ASCII).
        for raw in (rb'{"a":"\/"}', rb'{"a":"\u0061"}',
                    rb'{"a":"\u0022"}', rb'{"a":"\u0008"}',
                    rb'{"a":"\u00E9"}', rb'{"\u00e9":1,"z":2}',
                    '{"a":"é"}'.encode(),
                    b'{"a":"\x7f"}'):
            self.assertEqual(check(raw), (False, 0), raw)
        # Many tokens keep the re-dump fallback (cycle 94).
        raw = pir_rpc._canonical_json({"a": [0] * 10000})
        result, redumps = check(raw)
        self.assertTrue(result)
        self.assertGreaterEqual(redumps, 1)
        # Hybrid seal/open with unicode: opener pays no redump.
        pk, sk = generate_hybrid_kem_keypair()
        frame = hybrid_kem_seal(
            pk, {"a": "é" * 1000}, _REQUEST_DOMAIN)
        calls = 0
        with mock.patch.object(
                pir_rpc, "_canonical_json", counting_canonical):
            opened = hybrid_kem_open(sk, frame[4:], _REQUEST_DOMAIN)
        self.assertEqual(opened, {"a": "é" * 1000})
        self.assertEqual(calls, 0)

    async def test_xor_reconstruction_by_ints(self):
        # Cycle 97: record reconstruction XORs big ints, not
        # a per-byte generator (~100x at 256KiB).
        import os
        from anonlab.pir_two_server import _xor_bytes
        for size in (1, 31, 4096, 262144):
            left, right = os.urandom(size), os.urandom(size)
            self.assertEqual(
                _xor_bytes(left, right),
                bytes(a ^ b for a, b in zip(left, right)))
        self.assertEqual(
            _xor_bytes(b"\x00\x00\x01", b"\x00\x00\x01"),
            b"\x00\x00\x00")
        with self.assertRaises(ValueError):
            _xor_bytes(b"ab", b"a")
        # End to end with a large record, both transports'
        # reconstruction path (RPC here; two-server shares
        # the helper).
        records = tuple(
            bytes([i]) * 65536 for i in range(8))
        key_a, key_b = secrets.token_bytes(32), \
            secrets.token_bytes(32)
        server_a = await AuthenticatedPirRpcServer(
            records, server_id="xor-a",
            shared_key=key_a).start()
        server_b = await AuthenticatedPirRpcServer(
            records, server_id="xor-b",
            shared_key=key_b).start()
        try:
            result = await retrieve_two_server_pir_rpc(
                (PirRpcEndpoint("xor-a", "127.0.0.1",
                                server_a.port, key_a),
                 PirRpcEndpoint("xor-b", "127.0.0.1",
                                server_b.port, key_b)),
                8, 5, record_bytes=65536, timeout_seconds=5)
            self.assertEqual(result.record, records[5])
        finally:
            await server_a.close()
            await server_b.close()
        query_a, query_b = make_query_pair(32, 7)
        self.assertEqual(
            recover_colluded_index(query_a, query_b, 32), 7)

    def test_snapshot_sha256_incremental_without_join(self):
        # Cycle 98: same digest, no database-sized copies.
        import hashlib
        import tracemalloc
        records = tuple(bytes([i % 256]) * 4096 for i in range(4096))
        expected = hashlib.sha256(
            b"AEGIS-PIR-SNAPSHOT-v1\x00"
            + (4096).to_bytes(8, "big")
            + (4096).to_bytes(8, "big")
            + b"".join(records)).hexdigest()
        tracemalloc.start()
        try:
            digest = pir_rpc._snapshot_sha256(records, 4096, 4096)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(digest, expected)
        self.assertLessEqual(peak, 1024 * 1024)
        small = tuple(bytes([i]) * 4 for i in range(32))
        server = AuthenticatedPirRpcServer(
            small, server_id="snap-0",
            shared_key=secrets.token_bytes(32))
        self.assertEqual(
            server.snapshot_sha256,
            pir_rpc._snapshot_sha256(small, 32, 4))

    def test_durable_replay_cache_without_reparse(self):
        # Cycle 99: cached parse verified by file hash; overlap
        # instance still seen, compaction amortized/bounded.
        import tempfile
        from pathlib import Path
        from anonlab.pir_rpc import _DurableReplayState
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "replay.state"
            now = 1_800_000_000.0
            with open(state, "wb") as handle:
                for i in range(2000):
                    handle.write(
                        f"{i:064x} {now + 3600!r}\n".encode())
            durable = _DurableReplayState(state, 65536)
            parses = []
            original = _DurableReplayState._parse_locked
            def counting(self, raw):
                parses.append(len(raw))
                return original(self, raw)
            _DurableReplayState._parse_locked = counting
            try:
                nonce = secrets.token_bytes(32)
                durable.accept(nonce, now + 3600, now)
                with self.assertRaisesRegex(
                        PirRpcProtocolError, "replay detected"):
                    durable.accept(nonce, now + 3600, now)
                self.assertEqual(parses, [])
                # Overlapping instance admits; this instance must
                # re-parse and see it (hash mismatch), not trust
                # the stale cache.
                other = _DurableReplayState(state, 65536)
                shared = secrets.token_bytes(32)
                other.accept(shared, now + 3600, now)
                parses.clear()
                with self.assertRaisesRegex(
                        PirRpcProtocolError, "replay detected"):
                    durable.accept(shared, now + 3600, now)
                self.assertEqual(len(parses), 1)
            finally:
                _DurableReplayState._parse_locked = original
            # Many expiries + appends at small capacity: file
            # stays within the bounded-load size and loadable,
            # expired nonce reusable, live replay detected.
            small_path = Path(tmp) / "small.state"
            small = _DurableReplayState(small_path, 14)
            first = secrets.token_bytes(32)
            small.accept(first, now + 60, now)
            for step in range(200):
                small.accept(secrets.token_bytes(32),
                             now + 60 + step * 61,
                             now + step * 61)
                self.assertLessEqual(
                    small_path.stat().st_size, 14 * 96)
            self.assertLessEqual(len(small.load()), 28)
            small.accept(first, now + 60 + 201 * 61,
                         now + 201 * 61)
            with self.assertRaisesRegex(
                    PirRpcProtocolError, "replay detected"):
                small.accept(first, now + 60 + 201 * 61,
                             now + 201 * 61)

    def test_canonical_token_dense_skips_wasted_walk(self):
        # Cycle 100: token-dense -> 1 redump, verdict exact;
        # comma-string / long-string dict -> walk, 0 redumps.
        import json as _json
        calls = []
        original = pir_rpc._canonical_json
        def counting(value):
            calls.append(1)
            return original(value)
        pir_rpc._canonical_json = counting
        try:
            dense = {"a": list(range(20000))}
            raw = original(dense)
            self.assertTrue(pir_rpc._is_canonical_json(
                raw, _json.loads(raw)))
            self.assertEqual(len(calls), 1)
            spaced = raw.replace(b",", b", ", 100)
            calls.clear()
            self.assertFalse(pir_rpc._is_canonical_json(
                spaced, _json.loads(spaced)))
            self.assertEqual(len(calls), 1)
            for honest in ({"a": "," * 262144},
                           {f"k{i}": "x" * 200
                            for i in range(300)}):
                raw = original(honest)
                calls.clear()
                self.assertTrue(pir_rpc._is_canonical_json(
                    raw, _json.loads(raw)))
                self.assertEqual(calls, [])
        finally:
            pir_rpc._canonical_json = original

    def test_response_body_template_without_dump(self):
        # Cycle 101: byte-identical body/frames, 0 dumps,
        # hybrid seal of the body opens to the same payload.
        import base64 as _b64
        import itertools
        answer = secrets.token_bytes(4096)
        key = secrets.token_bytes(32)
        for session, merkle in itertools.product(
                (None, "A" * 43 + "="), (None, "b" * 64)):
            query_digest = "c" * 64 if session else None
            body = pir_rpc._response_body(
                answer, server_id="replica-a",
                nonce_text="A" * 43 + "=", item_count=8,
                record_bytes=4096, snapshot_sha256="a" * 64,
                session_text=session,
                query_sha256=query_digest,
                merkle_root=merkle)
            payload = {
                "protocol": pir_rpc.PROTOCOL,
                "server_id": "replica-a",
                "nonce": "A" * 43 + "=",
                "answer": _b64.b64encode(answer).decode(),
                "item_count": 8, "record_bytes": 4096,
                "snapshot_sha256": "a" * 64}
            if session:
                payload["session"] = session
                payload["query_sha256"] = query_digest
            if merkle:
                payload["merkle_root"] = merkle
            self.assertEqual(
                body, pir_rpc._canonical_json(payload))
            self.assertEqual(
                pir_rpc._pack_transport_envelope_body(
                    body, key, _RESPONSE_DOMAIN),
                pir_rpc._pack_transport_envelope(
                    payload, key, _RESPONSE_DOMAIN))
            self.assertEqual(
                pir_rpc._pack_transport_envelope_body(
                    body, None, _RESPONSE_DOMAIN),
                pir_rpc._pack_transport_envelope(
                    payload, None, _RESPONSE_DOMAIN))
        calls = []
        original = pir_rpc._canonical_json
        pir_rpc._canonical_json = lambda v: (
            calls.append(1), original(v))[1]
        try:
            body = pir_rpc._response_body(
                answer, server_id="replica-a",
                nonce_text="A" * 43 + "=", item_count=8,
                record_bytes=4096, snapshot_sha256="a" * 64)
            pir_rpc._pack_transport_envelope_body(
                body, key, _RESPONSE_DOMAIN)
            self.assertEqual(calls, [])
        finally:
            pir_rpc._canonical_json = original
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._response_body(
                answer, server_id='x","evil":"1',
                nonce_text="A" * 43 + "=", item_count=8,
                record_bytes=4096, snapshot_sha256="a" * 64)
        pk, sk = pir_rpc.generate_hybrid_kem_keypair()
        frame = pir_rpc._hybrid_kem_seal_body(
            pk, body, _RESPONSE_DOMAIN)
        opened = pir_rpc.hybrid_kem_open(
            sk, frame[4:], _RESPONSE_DOMAIN)
        self.assertEqual(opened["answer"],
                         _b64.b64encode(answer).decode())
        self.assertEqual(opened["server_id"], "replica-a")

    def test_request_body_template_without_dump(self):
        # Cycle 102: byte-identical body/frames in every
        # optional-field combination, 0 dumps, hybrid seal
        # of the body opens to the same payload.
        import base64 as _b64
        import itertools
        query = secrets.token_bytes(4096)
        reply_pk = secrets.token_bytes(1216)
        key = secrets.token_bytes(32)
        for session, threshold, reply in itertools.product(
                (None, "A" * 43 + "="), (False, True),
                (None, reply_pk)):
            body = pir_rpc._request_body(
                query, server_id="replica-a",
                nonce_text="A" * 43 + "=",
                issued_at=1700000000, session_text=session,
                threshold_mode=("gf256-shamir-v1"
                                if threshold else None),
                share_x=3 if threshold else None,
                reply_pk=reply)
            payload = {
                "protocol": pir_rpc.PROTOCOL,
                "server_id": "replica-a",
                "nonce": "A" * 43 + "=",
                "issued_at": 1700000000,
                "query": _b64.b64encode(query).decode()}
            if session:
                payload["session"] = session
            if threshold:
                payload["query_mode"] = "gf256-shamir-v1"
                payload["share_x"] = 3
            if reply is not None:
                payload["reply_pk"] = _b64.b64encode(
                    reply).decode()
            self.assertEqual(
                body, pir_rpc._canonical_json(payload))
            self.assertEqual(
                pir_rpc._pack_transport_envelope_body(
                    body, key, _REQUEST_DOMAIN),
                pir_rpc._pack_transport_envelope(
                    payload, key, _REQUEST_DOMAIN))
            self.assertEqual(
                pir_rpc._pack_transport_envelope_body(
                    body, None, _REQUEST_DOMAIN),
                pir_rpc._pack_transport_envelope(
                    payload, None, _REQUEST_DOMAIN))
        calls = []
        original = pir_rpc._canonical_json
        pir_rpc._canonical_json = lambda v: (
            calls.append(1), original(v))[1]
        try:
            body = pir_rpc._request_body(
                query, server_id="replica-a",
                nonce_text="A" * 43 + "=",
                issued_at=1700000000)
            pir_rpc._pack_transport_envelope_body(
                body, key, _REQUEST_DOMAIN)
            self.assertEqual(calls, [])
        finally:
            pir_rpc._canonical_json = original
        with self.assertRaises(PirRpcProtocolError):
            pir_rpc._request_body(
                query, server_id='x","evil":"1',
                nonce_text="A" * 43 + "=",
                issued_at=1700000000)
        pk, sk = pir_rpc.generate_hybrid_kem_keypair()
        frame = pir_rpc._hybrid_kem_seal_body(
            pk, body, _REQUEST_DOMAIN)
        opened = pir_rpc.hybrid_kem_open(
            sk, frame[4:], _REQUEST_DOMAIN)
        self.assertEqual(opened["query"],
                         _b64.b64encode(query).decode())
        self.assertEqual(opened["server_id"], "replica-a")

    def test_flat_canonical_parse_with_fallback(self):
        # Cycle 103: honest flat payloads parse identically
        # without json.loads; every deviation falls back to
        # the strict parse+canonical check, same verdict.
        import base64 as _b64
        key = secrets.token_bytes(32)
        honest = pir_rpc._response_body(
            secrets.token_bytes(4096), server_id="replica-a",
            nonce_text="A" * 43 + "=", item_count=8,
            record_bytes=4096, snapshot_sha256="a" * 64,
            session_text="B" * 43 + "=",
            query_sha256="c" * 64, merkle_root="d" * 64)
        self.assertEqual(
            pir_rpc._parse_flat_canonical_object(honest),
            json.loads(honest))
        self.assertEqual(
            pir_rpc._parse_flat_canonical_object(b"{}"), {})
        self.assertEqual(
            pir_rpc._parse_flat_canonical_object(
                b'{"a":-12,"b":"","c":0}'),
            {"a": -12, "b": "", "c": 0})
        deviations = [
            b'{"a":{"b":1}}', b'{"a":1.0}', b'{"a":true}',
            b'{"a":null}', b'{"a":"\\u0061"}',
            '{"a":"é"}'.encode(), b'{"b":1,"a":2}',
            b'{"a":1,"a":2}', b'{"a":-0}', b'{"a":01}',
            b'{"a":1234567890123456789}', b'{ "a":1}',
            b'{"a":1 }', b'{"a":[1]}', b'{"a":"x\ty"}',
            b'[]', b'{"a":NaN}', b'{"a":1,}']
        for raw in deviations:
            self.assertIsNone(
                pir_rpc._parse_flat_canonical_object(raw), raw)
        calls = []
        original = pir_rpc._parse_envelope_json
        pir_rpc._parse_envelope_json = lambda raw: (
            calls.append(1), original(raw))[1]
        try:
            frame = pir_rpc._signed_envelope_body(
                honest, key, _RESPONSE_DOMAIN)[4:]
            self.assertEqual(
                pir_rpc._verify_envelope(
                    frame, key, _RESPONSE_DOMAIN),
                json.loads(honest))
            self.assertEqual(calls, [])
            # Canonical but not flat: fallback accepts.
            for raw in (b'{"a":{"b":1}}', b'{"a":1.0}',
                        b'{"a":true}', b'{"a":null}',
                        '{"a":"é"}'.replace(
                            "é", "\\u00e9").encode(),
                        b'{"a":1234567890123456789}'):
                frame = pir_rpc._signed_envelope_body(
                    raw, key, _RESPONSE_DOMAIN)[4:]
                self.assertEqual(
                    pir_rpc._verify_envelope(
                        frame, key, _RESPONSE_DOMAIN),
                    json.loads(raw), raw)
            # Non-canonical/invalid: fallback rejects.
            for raw in (b'{"b":1,"a":2}', b'{"a":1,"a":2}',
                        b'{"a":-0}', b'{ "a":1}',
                        b'{"a":NaN}', b'[]'):
                frame = pir_rpc._signed_envelope_body(
                    raw, key, _RESPONSE_DOMAIN)[4:]
                with self.assertRaises(PirRpcProtocolError):
                    pir_rpc._verify_envelope(
                        frame, key, _RESPONSE_DOMAIN)
            self.assertGreater(len(calls), 0)
        finally:
            pir_rpc._parse_envelope_json = original
