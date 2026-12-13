from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
import unittest

from anonlab.pir_rpc import (
    AuthenticatedPirRpcServer,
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
