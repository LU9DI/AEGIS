from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from anonlab.telescoping import (
        RelayDescriptor,
        RelayNode,
        STREAM_WRITE_MAX_BYTES,
        STREAM_CHUNK_BYTES,
        MAX_STREAM_WINDOW_BYTES,
        MAX_STREAM_WINDOW_CAP_BYTES,
        WINDOW_UPDATE_BATCH_BYTES,
        WINDOW_UPDATE_MAX_DELAY_SECONDS,
        TelescopingClient,
        _encode_window_update_body,
        serve_node,
        frame,
        read_frame,
        _aad,
        _encode_extension,
        _open_reply,
        _decode_link_response,
        REQUEST_AAD_PREFIX,
        MAX_COMMANDS_PER_CIRCUIT,
        MAX_FRAME_BYTES,
        LINK_AUTH,
        LINK_HELLO,
        LINK_SERVER_DOMAIN,
        _link_hello,
        _authenticate_relay_endpoint,
    )
    from anonlab.ntor_experiment import client_finish, client_start
    from anonlab.onion_protocol import seal
    from anonlab.telescoping_benchmark import (
        PROFILES, build_node, descriptor_from_public_dict,
        descriptor_to_public_dict, load_config, run_paired_benchmark,
        run_telescoping_benchmark, stage_decomposition,
    )
    from anonlab.concurrency_benchmark import run_concurrency_benchmark
    from anonlab.multiplex_benchmark import run_stream_multiplex_benchmark
    from anonlab.duplex_benchmark import run_duplex_benchmark
    from anonlab.write_batch_benchmark import run_write_batch_benchmark
    from anonlab.pipeline_benchmark import run_pipeline_benchmark
except (ImportError, RuntimeError):  # optional research dependency
    X25519PrivateKey = None  # type: ignore[assignment,misc]


def raw_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


@unittest.skipIf(X25519PrivateKey is None, "install aegis-anon-lab[onion-lab] for telescoping tests")
class TelescopingCircuitTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.nodes: list[RelayNode] = []
        self.servers: list[asyncio.AbstractServer] = []
        for _ in range(3):
            node = RelayNode(os.urandom(20), X25519PrivateKey.generate())
            server = await serve_node(node)
            self.nodes.append(node)
            self.servers.append(server)
        self.descriptors = [node.descriptor for node in self.nodes]
        self.client = TelescopingClient()

    async def asyncTearDown(self) -> None:
        await self.client.close()
        for server in self.servers:
            server.close()
        for server in self.servers:
            await server.wait_closed()

    async def test_descriptor_rejects_identity_public_key_digest_mismatch(self) -> None:
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        with self.assertRaisesRegex(ValueError, "does not match identity public key"):
            RelayDescriptor(
                "127.0.0.1", 12345, os.urandom(20),
                raw_public(X25519PrivateKey.generate()), public,
            )

    async def test_descriptor_rejects_small_order_identity_public_key(self) -> None:
        # Cofactored Ed25519 verification accepts R=[S]B for arbitrary S
        # under a small-order key ([k]A vanishes), so a descriptor pinning
        # one would let anyone forge the relay's LINK_AUTH server signature
        # with no private key and impersonate that relay_id.
        small_order_keys = [
            bytes([1]) + bytes(31),          # identity point
            bytes(32),                       # y = 0
            bytes([0xEC]) + bytes([0xFF]) * 30 + bytes([0x7F]),  # y = -1
        ]
        for public in small_order_keys:
            digest = hashlib.sha256(
                b"MALEBOLGE/relay-identity/v1\x00" + public
            ).digest()[:20]
            with self.assertRaisesRegex(ValueError, "small-order"):
                RelayDescriptor(
                    "127.0.0.1", 12345, digest,
                    raw_public(X25519PrivateKey.generate()), public,
                )

    async def test_relay_rejects_forged_small_order_initiating_identity(self) -> None:
        # Same forgery on the mode-1 peer hello: peer_public comes from the
        # wire, so it must be validated before signature verification, not
        # only when a directory verifier later checks the certificate.
        target_identity = Ed25519PrivateKey.generate()
        target_public = target_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        target_digest = hashlib.sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + target_public
        ).digest()[:20]
        target = RelayNode(
            target_digest, X25519PrivateKey.generate(),
            identity_private_key=target_identity,
        )
        server = await serve_node(target)
        small_order = bytes([1]) + bytes(31)  # identity point
        peer_digest = hashlib.sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + small_order
        ).digest()[:20]
        base_point = bytes.fromhex(
            "5866666666666666666666666666666666666666666666666666666666666666"
        )
        forged_signature = base_point + (1).to_bytes(32, "little")
        hello = (
            LINK_HELLO + bytes([1]) + target_digest + peer_digest
            + small_order + b"F" * 32 + (0).to_bytes(2, "big")
            + forged_signature
        )
        try:
            reader, writer = await asyncio.open_connection(
                target.descriptor.host, target.descriptor.port
            )
            writer.write(frame(hello))
            await writer.drain()
            with self.assertRaises(asyncio.IncompleteReadError):
                await asyncio.wait_for(read_frame(reader), timeout=1)
            writer.close()
            await writer.wait_closed()
            self.assertEqual(len(target.link_replay_guard._seen), 0)
        finally:
            server.close()
            await server.wait_closed()

    async def test_guard_rejects_server_signature_from_wrong_identity(self) -> None:
        expected_identity = Ed25519PrivateKey.generate()
        expected_public = expected_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        expected_digest = __import__("hashlib").sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + expected_public
        ).digest()[:20]
        expected_onion = X25519PrivateKey.generate()
        rogue_identity = Ed25519PrivateKey.generate()
        got_create = asyncio.Event()

        async def rogue(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                hello = await read_frame(reader)
                target_id = hello[2:22]
                rogue_signature = rogue_identity.sign(
                    LINK_SERVER_DOMAIN + hello + target_id
                )
                writer.write(frame(LINK_AUTH + rogue_signature))
                await writer.drain()
                try:
                    request = await asyncio.wait_for(read_frame(reader), timeout=0.1)
                    if request.startswith(b"C"):
                        got_create.set()
                except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                    pass
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(rogue, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        descriptor = RelayDescriptor(
            "127.0.0.1", port, expected_digest,
            raw_public(expected_onion), expected_public,
        )
        try:
            with self.assertRaisesRegex(ValueError, "identity authentication failed"):
                await self.client.connect_guard(descriptor)
            await asyncio.sleep(0.15)
            self.assertFalse(got_create.is_set(), "CREATE must not be sent before server identity authentication")
            self.assertEqual(self.client.hops, [])
        finally:
            server.close()
            await server.wait_closed()

    async def test_relay_rejects_invalid_initiating_identity_signature(self) -> None:
        target_identity = Ed25519PrivateKey.generate()
        target_public = target_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        target_digest = __import__("hashlib").sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + target_public
        ).digest()[:20]
        target = RelayNode(
            target_digest, X25519PrivateKey.generate(),
            identity_private_key=target_identity,
        )
        server = await serve_node(target)
        peer_identity = Ed25519PrivateKey.generate()
        hello = bytearray(_link_hello(
            target.descriptor,
            initiator_identity_private_key=peer_identity,
            nonce=b"S" * 32,
        ))
        hello[-1] ^= 0x01
        try:
            reader, writer = await asyncio.open_connection(target.descriptor.host, target.descriptor.port)
            writer.write(frame(bytes(hello)))
            await writer.drain()
            with self.assertRaises(asyncio.IncompleteReadError):
                await asyncio.wait_for(read_frame(reader), timeout=1)
            writer.close()
            await writer.wait_closed()
            self.assertEqual(len(target.link_replay_guard._seen), 0)
        finally:
            server.close()
            await server.wait_closed()

    async def test_relay_to_relay_link_requires_and_rejects_replayed_nonce(self) -> None:
        target_identity = Ed25519PrivateKey.generate()
        target_public = target_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        target_digest = __import__("hashlib").sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + target_public
        ).digest()[:20]
        target = RelayNode(
            target_digest, X25519PrivateKey.generate(),
            identity_private_key=target_identity,
        )
        server = await serve_node(target)
        peer_identity = Ed25519PrivateKey.generate()
        hello = _link_hello(
            target.descriptor,
            initiator_identity_private_key=peer_identity,
            nonce=b"R" * 32,
        )
        try:
            reader, writer = await asyncio.open_connection(target.descriptor.host, target.descriptor.port)
            writer.write(frame(hello))
            await writer.drain()
            reply = await read_frame(reader)
            self.assertTrue(reply.startswith(LINK_AUTH))
            writer.close()
            await writer.wait_closed()

            reader2, writer2 = await asyncio.open_connection(target.descriptor.host, target.descriptor.port)
            writer2.write(frame(hello))
            await writer2.drain()
            with self.assertRaises(asyncio.IncompleteReadError):
                await asyncio.wait_for(read_frame(reader2), timeout=1)
            writer2.close()
            await writer2.wait_closed()
            self.assertEqual(len(target.link_replay_guard._seen), 1)
        finally:
            server.close()
            await server.wait_closed()

    async def test_three_hop_circuit_is_extended_through_existing_guard(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        await self.client.extend(self.descriptors[1])
        await self.client.extend(self.descriptors[2])

        self.assertEqual(len(self.client.hops), 3)
        self.assertEqual(self.client.direct_connections_opened, 1)
        request_keys = [hop.keys.request_key for hop in self.client.hops]
        response_keys = [hop.keys.response_key for hop in self.client.hops]
        self.assertEqual(len(set(request_keys)), 3)
        self.assertEqual(len(set(response_keys)), 3)
        self.assertTrue(all(a != b for a, b in zip(request_keys, response_keys)))

    async def test_entry_observes_only_immediate_extension_then_opaque_forward(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        await self.client.extend(self.descriptors[1])
        await self.client.extend(self.descriptors[2])

        entry_events = self.nodes[0].observations
        middle_events = self.nodes[1].observations
        self.assertEqual(
            [(event.operation, event.target_port) for event in entry_events],
            [("extend", self.descriptors[1].port), ("forward", None)],
        )
        self.assertEqual(
            [(event.operation, event.target_port) for event in middle_events],
            [("extend", self.descriptors[2].port)],
        )
        # The guard's parsed observation ledger never contains the exit endpoint.
        self.assertNotIn(self.descriptors[2].port, [e.target_port for e in entry_events])
        self.assertEqual(self.nodes[2].observations, [])


    async def test_three_hop_data_round_trip_and_multirequest_sequence(self) -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    payload = await read_frame(reader)
                    writer.write(frame(payload))
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            payloads = [b"MALEBOLGE echo check", bytes(range(256)) * 512]
            for payload in payloads:
                response = await self.client.request_echo("127.0.0.1", echo_port, payload)
                self.assertEqual(response, payload)
            self.assertEqual(self.client.direct_connections_opened, 1)
            self.assertEqual(
                [(event.operation, event.target_port) for event in self.nodes[0].observations],
                [("extend", self.descriptors[1].port), ("forward", None), ("forward", None), ("forward", None)],
            )
            self.assertEqual(
                [(event.operation, event.target_port) for event in self.nodes[1].observations],
                [("extend", self.descriptors[2].port), ("forward", None), ("forward", None)],
            )
            self.assertEqual(
                [(event.operation, event.target_port) for event in self.nodes[2].observations],
                [("data", echo_port), ("data", echo_port)],
            )
            # Only the exit parses the application's destination endpoint.
            self.assertNotIn(echo_port, [event.target_port for event in self.nodes[0].observations])
            self.assertNotIn(echo_port, [event.target_port for event in self.nodes[1].observations])
        finally:
            echo_server.close()
            await echo_server.wait_closed()

    async def test_client_rejects_duplicate_hop_before_network_write(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        await self.client.extend(self.descriptors[1])
        before = len(self.nodes[0].observations)
        with self.assertRaisesRegex(ValueError, "already exists"):
            await self.client.extend(self.descriptors[0])
        self.assertEqual(len(self.nodes[0].observations), before)
        self.assertEqual(self.client.direct_connections_opened, 1)

    async def test_replayed_extension_frame_is_rejected(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        guard_hop = self.client.hops[0]
        state, handshake = client_start(
            self.descriptors[1].identity_digest,
            self.descriptors[1].onion_public_key,
        )
        command = _encode_extension(0, self.descriptors[1], handshake)
        captured_frame = frame(seal(
            guard_hop.keys.request_key,
            command,
            _aad(REQUEST_AAD_PREFIX, guard_hop.descriptor.relay_id),
        ))
        assert self.client._writer is not None and self.client._reader is not None
        # Stop the normal response dispatcher for this deliberately low-level replay test.
        if self.client._reader_task is not None:
            self.client._reader_task.cancel()
            await asyncio.gather(self.client._reader_task, return_exceptions=True)
            self.client._reader_task = None
        self.client._writer.write(captured_frame)
        await self.client._writer.drain()
        reply_wire = await asyncio.wait_for(read_frame(self.client._reader), timeout=2)
        reply_sequence, reply_stream_id, reply_envelope = _decode_link_response(reply_wire)
        self.assertEqual((reply_sequence, reply_stream_id), (0, 0))
        raw_relay_reply = _open_reply(
            guard_hop.keys.response_key,
            guard_hop.descriptor.relay_id,
            0,
            reply_envelope,
            0,
        )
        keys = client_finish(state, raw_relay_reply)
        self.assertEqual(len(keys.request_key), 32)

        # Replay the byte-identical captured command after the relay advanced to sequence 1.
        self.client._writer.write(captured_frame)
        await self.client._writer.drain()
        closed = await asyncio.wait_for(self.client._reader.read(1), timeout=2)
        self.assertEqual(closed, b"")
        self.assertEqual(
            [(event.operation, event.target_port) for event in self.nodes[0].observations],
            [("extend", self.descriptors[1].port)],
        )

    async def test_benchmark_smoke_reports_single_entry_connection_and_route_check(self) -> None:
        result = await run_telescoping_benchmark(payload_bytes=4096, trials=2, seed=7)
        self.assertTrue(result["results"]["integrity_verified"])
        self.assertTrue(result["results"]["route_knowledge_separation_check"])
        self.assertEqual(result["results"]["direct_connections_from_client_per_circuit"], [1, 1])
        self.assertGreater(result["results"]["telescoping_echo_rtt_ms_p50"], 0)
        self.assertGreater(result["results"]["direct_echo_rtt_ms_p50"], 0)
        self.assertFalse(result["metadata"]["is_production_security_test"])


    async def test_two_concurrent_clients_keep_circuit_state_separate(self) -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    payload = await read_frame(reader)
                    writer.write(frame(payload))
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        clients = [TelescopingClient(), TelescopingClient()]
        payloads = [os.urandom(32_768), os.urandom(65_536)]
        try:
            async def build(client: TelescopingClient) -> None:
                await client.connect_guard(self.descriptors[0])
                await client.extend(self.descriptors[1])
                await client.extend(self.descriptors[2])

            await asyncio.gather(*(build(client) for client in clients))
            responses = await asyncio.gather(*(
                client.request_echo("127.0.0.1", echo_port, payload)
                for client, payload in zip(clients, payloads, strict=True)
            ))
            self.assertEqual(responses, payloads)
            self.assertEqual([client.direct_connections_opened for client in clients], [1, 1])
            self.assertNotIn(echo_port, [event.target_port for event in self.nodes[0].observations])
            self.assertNotIn(echo_port, [event.target_port for event in self.nodes[1].observations])
            self.assertEqual(
                sum(event.operation == "data" for event in self.nodes[2].observations), 2
            )
        finally:
            for client in clients:
                await client.close()
            echo_server.close()
            await echo_server.wait_closed()
        for _ in range(50):
            if all(node.active_connections == 0 for node in self.nodes):
                break
            await asyncio.sleep(0.01)
        self.assertEqual([node.active_connections for node in self.nodes], [0, 0, 0])


    async def test_same_circuit_multiplexes_out_of_order_stream_responses(self) -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                payload = await read_frame(reader)
                # Make completion order differ from submission order.
                await asyncio.sleep((12 - payload[0]) * 0.008)
                writer.write(frame(payload))
                await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        payloads = [bytes([index]) + os.urandom(1023 + index) for index in range(1, 13)]
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            streams = await asyncio.gather(*(
                self.client.start_echo("127.0.0.1", echo_port, payload) for payload in payloads
            ))
            for hop in self.client.hops:
                ids = [stream.hop_stream_ids[hop.descriptor.relay_id] for stream in streams]
                self.assertEqual(len(ids), len(set(ids)))
            responses = await asyncio.gather(*(stream.result() for stream in streams))
            self.assertEqual(responses, payloads)
            self.assertEqual(self.client.direct_connections_opened, 1)
            self.assertEqual(sum(e.operation == "data" for e in self.nodes[2].observations), len(payloads))
            self.assertEqual(self.client._active_streams, {})
        finally:
            await self.client.close()
            echo_server.close()
            await echo_server.wait_closed()

    async def test_cancelling_one_stream_does_not_close_other_streams_or_circuit(self) -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                payload = await read_frame(reader)
                if payload != b"quick":
                    await asyncio.sleep(1.0)
                writer.write(frame(payload))
                await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError, asyncio.CancelledError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            slow = await self.client.start_echo("127.0.0.1", echo_port, b"slow")
            quick = await self.client.start_echo("127.0.0.1", echo_port, b"quick")
            self.assertEqual(await quick.result(), b"quick")
            cancelled = await slow.cancel()
            self.assertTrue(cancelled)
            with self.assertRaises(asyncio.CancelledError):
                await slow.result()
            # The cancellation consumes valid sequence numbers but should leave
            # the circuit usable for a subsequent independent stream.
            self.assertEqual(await self.client.request_echo("127.0.0.1", echo_port, b"quick"), b"quick")
            self.assertEqual(self.client.direct_connections_opened, 1)
        finally:
            await self.client.close()
            echo_server.close()
            await echo_server.wait_closed()

    async def test_client_active_stream_limit_can_still_cancel_streams(self) -> None:
        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                payload = await read_frame(reader)
                await asyncio.sleep(0.5 if payload != b"fast" else 0)
                writer.write(frame(payload))
                await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError, asyncio.CancelledError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        client = TelescopingClient(max_active_streams=1)
        try:
            await client.connect_guard(self.descriptors[0])
            await client.extend(self.descriptors[1])
            await client.extend(self.descriptors[2])
            slow = await client.start_echo("127.0.0.1", echo_port, b"slow")
            with self.assertRaisesRegex(ValueError, "active-stream limit"):
                await client.start_echo("127.0.0.1", echo_port, b"fast")
            self.assertTrue(await slow.cancel())
            self.assertEqual(await client.request_echo("127.0.0.1", echo_port, b"fast"), b"fast")
        finally:
            await client.close()
            echo_server.close()
            await echo_server.wait_closed()

    async def test_idle_timeout_closes_circuit_before_sending_data(self) -> None:
        client = TelescopingClient(idle_timeout_seconds=0.02, max_lifetime_seconds=2.0)
        try:
            await client.connect_guard(self.descriptors[0])
            await asyncio.sleep(0.04)
            with self.assertRaisesRegex(ValueError, "idle timeout"):
                await client.request_echo("127.0.0.1", 6553, b"must not be sent")
            self.assertEqual(client.hops, [])
            self.assertIsNone(client._writer)
            self.assertEqual(self.nodes[0].observations, [])
        finally:
            await client.close()

    async def test_maximum_circuit_lifetime_closes_circuit(self) -> None:
        client = TelescopingClient(idle_timeout_seconds=2.0, max_lifetime_seconds=0.02)
        try:
            await client.connect_guard(self.descriptors[0])
            await asyncio.sleep(0.04)
            with self.assertRaisesRegex(ValueError, "maximum lifetime"):
                await client.request_echo("127.0.0.1", 6553, b"must not be sent")
            self.assertEqual(client.hops, [])
            self.assertIsNone(client._writer)
            self.assertEqual(self.nodes[0].observations, [])
        finally:
            await client.close()

    async def test_client_rejects_nonpositive_or_nonfinite_lifecycle_limits(self) -> None:
        for kwargs in (
            {"idle_timeout_seconds": 0},
            {"max_lifetime_seconds": -1},
            {"idle_timeout_seconds": float("inf")},
            {"max_lifetime_seconds": float("nan")},
            {"idle_timeout_seconds": 10**400},
            {"window_update_max_delay_seconds": 10**400},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                TelescopingClient(**kwargs)

    async def test_stream_multiplex_benchmark_smoke_checks_integrity_and_cleanup(self) -> None:
        result = await run_stream_multiplex_benchmark(streams_count=4, payload_bytes=1024, seed=13)
        self.assertTrue(result["results"]["integrity_verified"])
        self.assertTrue(result["results"]["route_knowledge_separation_check"])
        self.assertGreater(result["results"]["multiplexed_goodput_mbps"], 0)
        self.assertEqual(result["results"]["active_streams_after_completion"], 0)
        self.assertEqual(result["results"]["active_connections_after_close"], [0, 0, 0])
        self.assertFalse(result["metadata"]["is_production_security_test"])

    async def test_concurrency_benchmark_smoke_checks_isolation_and_cleanup(self) -> None:
        result = await run_concurrency_benchmark(clients_count=2, payload_bytes=2048, seed=9)
        self.assertTrue(result["results"]["integrity_verified"])
        self.assertTrue(result["results"]["route_knowledge_separation_check"])
        self.assertEqual(result["results"]["client_direct_connections_per_circuit"], [1, 1])
        self.assertTrue(result["results"]["relay_handlers_returned_to_zero"])
        self.assertEqual(result["results"]["active_connections_after_client_close"], [0, 0, 0])
        self.assertGreater(result["results"]["circuit_aggregate_response_goodput_mbps"], 0)
        self.assertFalse(result["metadata"]["is_production_security_test"])

    async def test_relay_rejects_connections_above_configured_cap(self) -> None:
        limited = RelayNode(
            os.urandom(20), X25519PrivateKey.generate(), max_active_connections=1
        )
        server = await serve_node(limited)
        first_writer = second_writer = None
        try:
            first_reader, first_writer = await asyncio.open_connection("127.0.0.1", limited.port)
            for _ in range(50):
                if limited.active_connections == 1:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(limited.active_connections, 1)
            second_reader, second_writer = await asyncio.open_connection("127.0.0.1", limited.port)
            rejected = await asyncio.wait_for(second_reader.read(1), timeout=1)
            self.assertEqual(rejected, b"")
            self.assertEqual(limited.active_connections, 1)
        finally:
            if first_writer is not None:
                first_writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await first_writer.wait_closed()
            if second_writer is not None:
                second_writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await second_writer.wait_closed()
            server.close()
            await server.wait_closed()
        for _ in range(50):
            if limited.active_connections == 0:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(limited.active_connections, 0)

    async def test_oversized_frame_is_rejected_before_body_read(self) -> None:
        reader, writer = await asyncio.open_connection(
            self.descriptors[0].host, self.descriptors[0].port
        )
        try:
            writer.write((MAX_FRAME_BYTES + 1).to_bytes(4, "big"))
            await writer.drain()
            closed = await asyncio.wait_for(reader.read(1), timeout=1)
            self.assertEqual(closed, b"")
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    async def test_client_fails_closed_when_command_budget_is_exhausted(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        await self.client.extend(self.descriptors[1])
        await self.client.extend(self.descriptors[2])
        before = len(self.nodes[0].observations)
        self.client.hops[0].next_sequence = MAX_COMMANDS_PER_CIRCUIT
        with self.assertRaisesRegex(ValueError, "command budget exhausted"):
            await self.client.request_echo("127.0.0.1", 12345, b"not sent")
        self.assertEqual(self.client.hops, [])
        self.assertEqual(len(self.nodes[0].observations), before)

    async def test_descriptor_rejects_non_loopback_endpoint(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback-only"):
            RelayDescriptor(
                "192.0.2.10", 9000, os.urandom(20), os.urandom(32)
            )

    async def test_exit_rejects_unallowlisted_loopback_destination(self) -> None:
        connections = 0

        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal connections
            connections += 1
            try:
                payload = await read_frame(reader)
                writer.write(frame(payload))
                await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        echo_server = await asyncio.start_server(echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        # Do not allowlist this endpoint at the exit relay.
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            with self.assertRaises((asyncio.IncompleteReadError, ConnectionError, TimeoutError, ValueError)):
                await self.client.request_echo("127.0.0.1", echo_port, b"must be blocked")
            self.assertEqual(connections, 0)
            self.assertEqual(self.nodes[2].observations, [])
        finally:
            echo_server.close()
            await echo_server.wait_closed()

    async def test_full_duplex_stream_write_half_close_read_and_close(self) -> None:
        received_by_server = bytearray()

        async def duplex_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await reader.read(8192)
                    if not data:
                        break
                    received_by_server.extend(data)
                    writer.write(data)
                    await writer.drain()
                writer.write(b"SERVER_FINISHED")
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        echo_server = await asyncio.start_server(duplex_echo, "127.0.0.1", 0)
        echo_port = int(echo_server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", echo_port))
        payload = bytes(range(256)) * 1024
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", echo_port)
            written = 0
            for offset in range(0, len(payload), STREAM_WRITE_MAX_BYTES):
                written += await stream.write(payload[offset:offset + STREAM_WRITE_MAX_BYTES])
            self.assertEqual(written, len(payload))
            await stream.write_eof()
            received = bytearray()
            while True:
                chunk = await asyncio.wait_for(stream.read_chunk(), timeout=5)
                if not chunk:
                    break
                received.extend(chunk)
            self.assertEqual(bytes(received), payload + b"SERVER_FINISHED")
            self.assertEqual(bytes(received_by_server), payload)
            self.assertTrue(await stream.close())
            self.assertEqual(self.client._active_duplex_streams, {})
            self.assertEqual(self.client.direct_connections_opened, 1)
            self.assertNotIn(echo_port, [e.target_port for node in self.nodes[:2] for e in node.observations])
        finally:
            echo_server.close()
            await echo_server.wait_closed()

    async def test_duplex_stream_window_bounds_server_push_until_client_reads(self) -> None:
        pushed = os.urandom(192 * 1024)

        async def push(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                writer.write(pushed)
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

        server = await asyncio.start_server(push, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", port)
            # Let the exit consume its initial bounded credit without the
            # application reading. It must not buffer the entire destination.
            await asyncio.sleep(0.05)
            self.assertLessEqual(len(stream._receive_buffer), 64 * 1024)
            result = bytearray()
            while True:
                chunk = await asyncio.wait_for(stream.read_chunk(), timeout=5)
                if not chunk:
                    break
                result.extend(chunk)
            self.assertEqual(bytes(result), pushed)
            window_updates = sum(
                event.operation == "window_update" for event in self.nodes[2].observations
            )
            self.assertLess(window_updates, len(pushed) // STREAM_CHUNK_BYTES)
            await stream.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_window_credit_batch_configuration_and_encoding_are_bounded(self) -> None:
        self.assertEqual(WINDOW_UPDATE_BATCH_BYTES, 64 * 1024)
        self.assertEqual(len(_encode_window_update_body(64 * 1024)), 4)
        self.assertEqual(len(_encode_window_update_body(MAX_STREAM_WINDOW_BYTES)), 4)
        with self.assertRaisesRegex(ValueError, "window update must be within"):
            _encode_window_update_body(0)
        with self.assertRaisesRegex(ValueError, "window update must be within"):
            _encode_window_update_body(MAX_STREAM_WINDOW_CAP_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "window update must be within"):
            _encode_window_update_body(True)
        with self.assertRaisesRegex(ValueError, "window_update_batch_bytes"):
            TelescopingClient(window_update_batch_bytes=0)
        with self.assertRaisesRegex(ValueError, "window_update_batch_bytes"):
            TelescopingClient(window_update_batch_bytes=MAX_STREAM_WINDOW_BYTES + 1)
        self.assertEqual(WINDOW_UPDATE_MAX_DELAY_SECONDS, 0.002)
        self.assertEqual(TelescopingClient().window_update_max_delay_seconds, 0.002)
        for invalid_delay in (0, -0.1, float("inf"), float("nan"), True, 1.01):
            with self.subTest(invalid_delay=invalid_delay), self.assertRaisesRegex(
                ValueError, "window_update_max_delay_seconds"
            ):
                TelescopingClient(window_update_max_delay_seconds=invalid_delay)
        self.assertEqual(TelescopingClient(window_update_max_delay_seconds=0.0005).window_update_max_delay_seconds, 0.0005)

    async def test_sparse_stream_flushes_subthreshold_credit_and_continues(self) -> None:
        first = os.urandom(STREAM_CHUNK_BYTES)
        second = os.urandom(STREAM_CHUNK_BYTES)

        async def sparse_push(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                writer.write(first)
                await writer.drain()
                # Wide gap vs the 2 ms credit timer: with a 20 ms gap,
                # loaded hosts deliver chunk2+EOF before the timer fires
                # and the (correct) EOF path discards pending credit,
                # making window_updates==0 a scheduling flake.
                await asyncio.sleep(0.2)
                writer.write(second)
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

        server = await asyncio.start_server(sparse_push, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", port)
            received = bytearray()
            while True:
                chunk = await asyncio.wait_for(stream.read_chunk(), timeout=5)
                if not chunk:
                    break
                received.extend(chunk)
            self.assertEqual(bytes(received), first + second)
            # Two sparse chunks separated by a delay should not deadlock behind
            # the 64 KiB batching threshold; the 2 ms timer flushes the first.
            window_updates = sum(
                event.operation == "window_update" for event in self.nodes[2].observations
            )
            self.assertGreaterEqual(window_updates, 1)
            await stream.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_two_full_duplex_streams_are_isolated_on_one_circuit(self) -> None:
        async def duplex_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while data := await reader.read(4096):
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(duplex_echo, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            first, second = await asyncio.gather(
                self.client.open_stream("127.0.0.1", port),
                self.client.open_stream("127.0.0.1", port),
            )
            self.assertNotEqual(first.stream_id, second.stream_id)
            await asyncio.gather(first.write(b"alpha"), second.write(b"beta"))
            await asyncio.gather(first.write_eof(), second.write_eof())

            async def collect(stream) -> bytes:
                chunks = []
                while True:
                    chunk = await asyncio.wait_for(stream.read_chunk(), timeout=5)
                    if not chunk:
                        return b"".join(chunks)
                    chunks.append(chunk)

            out_first, out_second = await asyncio.gather(collect(first), collect(second))
            self.assertEqual(out_first, b"alpha")
            self.assertEqual(out_second, b"beta")
            await asyncio.gather(first.close(), second.close())
            self.assertEqual(self.client._active_duplex_streams, {})
        finally:
            server.close()
            await server.wait_closed()

    async def test_bounded_write_pipeline_preserves_order_and_half_close(self) -> None:
        received_by_server: list[bytes] = []

        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            received = bytearray()
            try:
                while data := await reader.read(16 * 1024):
                    received.extend(data)
                    writer.write(data)
                    await writer.drain()
                received_by_server.append(bytes(received))
                writer.write(b"PIPELINE_DONE")
                await writer.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        payload_a = bytes(range(251)) * 1024
        payload_b = b"stream-b/" * 20_000
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            first, second = await asyncio.gather(
                self.client.open_stream("127.0.0.1", port),
                self.client.open_stream("127.0.0.1", port),
            )

            write_a = asyncio.create_task(first.write_pipelined(
                payload_a, chunk_bytes=32 * 1024, max_in_flight=4
            ))
            await asyncio.sleep(0)  # allow the pipeline to acquire the stream write lock
            eof_a = asyncio.create_task(first.write_eof())
            write_b = asyncio.create_task(second.write_pipelined(
                payload_b, chunk_bytes=16 * 1024, max_in_flight=3
            ))
            eof_b = asyncio.create_task(second.write_eof())
            self.assertEqual(await asyncio.wait_for(write_a, timeout=10), len(payload_a))
            self.assertEqual(await asyncio.wait_for(write_b, timeout=10), len(payload_b))
            await asyncio.wait_for(asyncio.gather(eof_a, eof_b), timeout=10)

            async def collect(stream) -> bytes:
                chunks: list[bytes] = []
                while True:
                    part = await asyncio.wait_for(stream.read_chunk(), timeout=5)
                    if not part:
                        return b"".join(chunks)
                    chunks.append(part)

            response_a, response_b = await asyncio.gather(collect(first), collect(second))
            self.assertEqual(response_a, payload_a + b"PIPELINE_DONE")
            self.assertEqual(response_b, payload_b + b"PIPELINE_DONE")
            self.assertCountEqual(received_by_server, [payload_a, payload_b])
            await asyncio.gather(first.close(), second.close())
            self.assertEqual(self.client._active_duplex_streams, {})
        finally:
            server.close()
            await server.wait_closed()

    async def test_pipeline_benchmark_smoke_checks_all_depths(self) -> None:
        result = await run_pipeline_benchmark(
            trials=1, stream_count=2, payload_bytes=1024, chunk_bytes=256, seed=113
        )
        self.assertEqual(set(result["by_pipeline_depth"]), {"1", "2", "4"})
        self.assertTrue(result["summary"]["all_integrity_checks_passed"])
        self.assertTrue(result["summary"]["all_relay_observability_checks_passed"])
        self.assertTrue(result["summary"]["all_cleanup_checks_passed"])
        self.assertEqual(result["metadata"]["version"], "0.26.0")
        self.assertFalse(result["metadata"]["is_production_security_test"])

    async def test_write_pipeline_rejects_invalid_depth_and_oversized_payload(self) -> None:
        async def sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while await reader.read(4096):
                    pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(sink, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", port)
            with self.assertRaisesRegex(ValueError, "max_in_flight"):
                await stream.write_pipelined(b"x", max_in_flight=5)
            with self.assertRaisesRegex(ValueError, "pipelined write requires"):
                await stream.write_pipelined(b"x" * (4 * 1024 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "would exceed 512 commands"):
                await stream.write_pipelined(b"x" * (1024 * 1024), chunk_bytes=1)
            await stream.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_duplex_benchmark_smoke_checks_integrity_flow_and_cleanup(self) -> None:
        result = await run_duplex_benchmark(stream_count=2, payload_bytes=2048, seed=15)
        self.assertTrue(result["results"]["integrity_verified"])
        self.assertTrue(result["results"]["relay_observability_check"])
        self.assertGreater(result["results"]["duplex_goodput_mbps"], 0)
        self.assertGreater(result["results"]["direct_goodput_mbps"], 0)
        self.assertEqual(result["results"]["active_streams_after_completion"], 0)
        self.assertEqual(result["results"]["active_connections_after_close"], [0, 0, 0])
        self.assertFalse(result["metadata"]["is_production_security_test"])

    async def test_write_batch_benchmark_compares_three_sizes_with_integrity(self) -> None:
        from anonlab.write_batch_benchmark import BASELINE_WRITE_CHUNK_BYTES

        result = await run_write_batch_benchmark(
            trials=1, stream_count=2, payload_bytes=2048, seed=92
        )
        self.assertTrue(result["summary"]["all_integrity_checks_passed"])
        self.assertTrue(result["summary"]["all_relay_observability_checks_passed"])
        self.assertTrue(result["summary"]["all_cleanup_checks_passed"])
        modes = result["by_write_chunk_bytes"]
        self.assertEqual(set(modes), {str(BASELINE_WRITE_CHUNK_BYTES), str(64 * 1024), str(STREAM_WRITE_MAX_BYTES)})
        self.assertEqual(modes[str(BASELINE_WRITE_CHUNK_BYTES)]["write_acknowledgements_per_full_64k_stream"], 4)
        self.assertEqual(modes[str(64 * 1024)]["write_acknowledgements_per_full_64k_stream"], 1)
        self.assertEqual(modes[str(STREAM_WRITE_MAX_BYTES)]["write_acknowledgements_per_full_64k_stream"], 1)
        self.assertEqual(modes[str(BASELINE_WRITE_CHUNK_BYTES)]["write_acknowledgements_per_full_256k_stream"], 16)
        self.assertEqual(modes[str(64 * 1024)]["write_acknowledgements_per_full_256k_stream"], 4)
        self.assertEqual(modes[str(STREAM_WRITE_MAX_BYTES)]["write_acknowledgements_per_full_256k_stream"], 1)

    async def test_duplex_stream_rejects_oversized_write_locally(self) -> None:
        async def sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while await reader.read(4096):
                    pass
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(sink, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", port)
            with self.assertRaisesRegex(ValueError, "write requires"):
                await stream.write(b"x" * (STREAM_WRITE_MAX_BYTES + 1))
            await stream.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_round_robin_scheduler_interleaves_streams_and_preserves_payloads(self) -> None:
        self.client = TelescopingClient(fair_write_scheduling=True)

        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    payload = await reader.read(8192)
                    if not payload:
                        break
                    writer.write(payload)
                    await writer.drain()
                if writer.can_write_eof():
                    writer.write_eof()
                    await writer.drain()
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        streams = []
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            streams = await asyncio.gather(*(
                self.client.open_stream("127.0.0.1", port) for _ in range(4)
            ))
            self.client._write_scheduler_trace.clear()
            payloads = [bytes([index]) * 4096 for index in range(1, 5)]
            written = await asyncio.gather(*(
                stream.write_pipelined(payload, chunk_bytes=1024, max_in_flight=4)
                for stream, payload in zip(streams, payloads, strict=True)
            ))
            self.assertEqual(written, [4096] * 4)
            trace = list(self.client._write_scheduler_trace)
            self.assertGreaterEqual(len(trace), 16)
            first_round = trace[:4]
            self.assertEqual(set(first_round), {stream.logical_id for stream in streams})
            self.assertEqual(len(first_round), len(set(first_round)))
            await asyncio.gather(*(stream.write_eof() for stream in streams))

            async def collect(stream):
                received = bytearray()
                while True:
                    part = await stream.read_chunk()
                    if not part:
                        return bytes(received)
                    received.extend(part)

            received = await asyncio.gather(*(collect(stream) for stream in streams))
            self.assertEqual(received, payloads)
            await asyncio.gather(*(stream.close() for stream in streams))
            self.assertEqual(self.client._scheduled_write_commands, 0)
            self.assertEqual(self.client._scheduled_write_bytes, 0)
        finally:
            for stream in streams:
                if not stream._closed:
                    with contextlib.suppress(Exception):
                        await stream.close()
            server.close()
            await server.wait_closed()

    async def test_scheduler_admission_limit_does_not_poison_circuit(self) -> None:
        from unittest.mock import patch

        self.client = TelescopingClient(fair_write_scheduling=True)

        async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    payload = await reader.read(4096)
                    if not payload:
                        break
                    writer.write(payload)
                    await writer.drain()
            finally:
                writer.close()
                with contextlib.suppress(ConnectionError, OSError):
                    await writer.wait_closed()

        server = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        self.nodes[2].allowed_destinations.add(("127.0.0.1", port))
        stream = None
        try:
            await self.client.connect_guard(self.descriptors[0])
            await self.client.extend(self.descriptors[1])
            await self.client.extend(self.descriptors[2])
            stream = await self.client.open_stream("127.0.0.1", port)
            with patch("anonlab.telescoping.MAX_SCHEDULED_WRITE_BYTES", 512):
                with self.assertRaisesRegex(ValueError, "byte budget"):
                    await stream.write_pipelined(b"x" * 1024)
            self.assertEqual(len(self.client.hops), 3)
            self.assertFalse(stream._closed)
            self.assertEqual(await stream.write_pipelined(b"ok"), 2)
            await stream.write_eof()
            self.assertEqual(await stream.read_chunk(), b"ok")
            self.assertEqual(await stream.read_chunk(), b"")
        finally:
            if stream is not None and not stream._closed:
                with contextlib.suppress(Exception):
                    await stream.close()
            server.close()
            await server.wait_closed()

    async def test_fair_scheduler_is_opt_in_by_default(self) -> None:
        self.assertFalse(self.client.fair_write_scheduling)
        self.assertFalse(self.client.write_metrics_snapshot()["enabled"])
        self.assertTrue(TelescopingClient(fair_write_scheduling=True).fair_write_scheduling)
        self.assertTrue(TelescopingClient(collect_write_metrics=True).collect_write_metrics)
        with self.assertRaisesRegex(ValueError, "must be a boolean"):
            TelescopingClient(fair_write_scheduling=1)
        with self.assertRaisesRegex(ValueError, "collect_write_metrics must be a boolean"):
            TelescopingClient(collect_write_metrics=1)

    async def test_descriptor_rejects_noncanonical_onion_key_alias(self) -> None:
        # An alias encoding (top bit set) of a hop's onion key computes
        # the same DH secret but compares unequal as bytes, evading the
        # shared-onion-key circuit check. Refuse it at construction.
        onion = raw_public(X25519PrivateKey.generate())
        alias = onion[:31] + bytes([onion[31] | 0x80])
        with self.assertRaisesRegex(ValueError, "non-canonical"):
            RelayDescriptor(
                host="127.0.0.1",
                port=9001,
                identity_digest=os.urandom(20),
                onion_public_key=alias,
            )

    async def test_client_cannot_extend_before_guard_handshake(self) -> None:
        with self.assertRaisesRegex(ValueError, "connect to a guard"):
            await self.client.extend(self.descriptors[0])

    async def test_extend_rejects_shared_onion_key_and_duplicate_endpoint(self) -> None:
        await self.client.connect_guard(self.descriptors[0])
        guard = self.descriptors[0]
        # Distinct identity/endpoint, same onion key: one key holder would
        # decrypt two hops. Must be refused before any extension traffic.
        shared_onion = RelayDescriptor(
            host="127.0.0.1",
            port=guard.port + 1000 if guard.port < 64000 else guard.port - 1000,
            identity_digest=os.urandom(20),
            onion_public_key=guard.onion_public_key,
        )
        with self.assertRaisesRegex(ValueError, "onion key already exists"):
            await self.client.extend(shared_onion)
        duplicate_endpoint = RelayDescriptor(
            host=guard.host,
            port=guard.port,
            identity_digest=os.urandom(20),
            onion_public_key=raw_public(X25519PrivateKey.generate()),
        )
        with self.assertRaisesRegex(ValueError, "endpoint already exists"):
            await self.client.extend(duplicate_endpoint)
        self.assertEqual(len(self.client.hops), 1)

    async def test_identity_key_must_not_double_as_onion_key(self) -> None:
        # Key-role separation (directory PR #67) also binds direct
        # telescoping callers: a descriptor whose identity key is its
        # onion key, and cross-hop identity/onion reuse, tie two roles
        # (or hops) to one key holder despite distinct digests/endpoints.
        import hashlib

        def digest_of(public: bytes) -> bytes:
            return hashlib.sha256(
                b"MALEBOLGE/relay-identity/v1\x00" + public
            ).digest()[:20]

        # Pick an identity key whose bytes are also a canonical,
        # non-low-order X25519 encoding, so only role separation can
        # refuse the reuse below.
        while True:
            identity = Ed25519PrivateKey.generate()
            identity_public = identity.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            try:
                RelayDescriptor(
                    "127.0.0.1", 9001, os.urandom(20), identity_public
                )
            except ValueError:
                continue
            break
        with self.assertRaisesRegex(ValueError, "must differ from identity"):
            RelayDescriptor(
                "127.0.0.1", 9001, digest_of(identity_public),
                identity_public, identity_public,
            )
        # Guard onion key bytes must also be a canonical Ed25519
        # encoding, so reusing them as a target identity reaches the
        # cross-hop reuse check instead of identity validation.
        while True:
            guard_onion = X25519PrivateKey.generate()
            try:
                RelayDescriptor(
                    "127.0.0.1", 9001, digest_of(raw_public(guard_onion)),
                    identity_public, raw_public(guard_onion),
                )
            except ValueError:
                continue
            break
        guard_node = RelayNode(
            digest_of(identity_public), guard_onion,
            identity_private_key=identity,
        )
        server = await serve_node(guard_node)
        self.servers.append(server)
        guard = guard_node.descriptor
        await self.client.connect_guard(guard)
        other_port = guard.port + 1000 if guard.port < 64000 else guard.port - 1000
        # Target onion key == guard identity key.
        onion_is_guard_identity = RelayDescriptor(
            "127.0.0.1", other_port, os.urandom(20), identity_public
        )
        with self.assertRaisesRegex(ValueError, "identity/onion key reuse"):
            await self.client.extend(onion_is_guard_identity)
        # Target identity key == guard onion key.
        identity_is_guard_onion = RelayDescriptor(
            "127.0.0.1", other_port, digest_of(guard.onion_public_key),
            raw_public(X25519PrivateKey.generate()), guard.onion_public_key,
        )
        with self.assertRaisesRegex(ValueError, "identity/onion key reuse"):
            await self.client.extend(identity_is_guard_onion)
        self.assertEqual(len(self.client.hops), 1)


class LinkReplayGuardQuotaTests(unittest.TestCase):
    """Mode-0 flood must not lock out relay peers (and vice versa)."""

    def test_anonymous_exhaustion_does_not_block_peer_hellos(self):
        from anonlab.telescoping import LinkReplayGuard

        now = [1000.0]
        guard = LinkReplayGuard(
            max_authentications=2, max_anonymous_authentications=2,
            anonymous_retention_seconds=60.0, clock=lambda: now[0],
        )
        guard.claim(bytes(20), b"a" * 32, anonymous=True)
        guard.claim(bytes(20), b"b" * 32, anonymous=True)
        with self.assertRaisesRegex(ValueError, "full"):
            guard.claim(bytes(20), b"c" * 32, anonymous=True)
        # Authenticated peer quota is untouched by the anonymous flood.
        guard.claim(b"p" * 20, b"a" * 32)
        guard.claim(b"q" * 20, b"a" * 32)
        with self.assertRaisesRegex(ValueError, "full"):
            guard.claim(b"r" * 20, b"a" * 32)
        self.assertEqual(guard.stats(), {"peer_tokens": 2, "anonymous_tokens": 2})
        self.assertEqual(len(guard), 4)

    def test_anonymous_tokens_expire_but_peer_tokens_never_do(self):
        from anonlab.telescoping import LinkReplayGuard

        now = [1000.0]
        guard = LinkReplayGuard(
            max_authentications=1, max_anonymous_authentications=1,
            anonymous_retention_seconds=60.0, clock=lambda: now[0],
        )
        guard.claim(bytes(20), b"a" * 32, anonymous=True)
        guard.claim(b"p" * 20, b"a" * 32)
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(bytes(20), b"a" * 32, anonymous=True)
        now[0] += 61.0
        # Expired anonymous nonce may be claimed again (mode-0 is unsigned;
        # a fresh hello is always mintable). Peer replay stays rejected
        # forever in-process: signed hellos carry no timestamp.
        guard.claim(bytes(20), b"a" * 32, anonymous=True)
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"p" * 20, b"a" * 32)

    def test_guard_rejects_unbounded_or_malformed_configuration(self):
        from anonlab.telescoping import LINK_MAX_AUTHENTICATIONS, LinkReplayGuard

        for kwargs in (
            {"max_authentications": 0},
            {"max_authentications": LINK_MAX_AUTHENTICATIONS + 1},
            {"max_anonymous_authentications": True},
            {"anonymous_retention_seconds": float("nan")},
            {"anonymous_retention_seconds": 0.5},
            {"clock": None},
        ):
            with self.assertRaises(ValueError):
                LinkReplayGuard(**kwargs)
        guard = LinkReplayGuard()
        with self.assertRaises(ValueError):
            guard.claim(b"p" * 20, b"a" * 32, anonymous=True)
        with self.assertRaises(ValueError):
            guard.claim(bytes(20), b"short", anonymous=True)

    def test_timestamped_peer_tokens_expire_after_retention(self):
        from anonlab.telescoping import LinkReplayGuard
        now = [1000.0]
        guard = LinkReplayGuard(max_authentications=1, clock=lambda: now[0])
        guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=360.0)
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=360.0)
        now[0] += 361.0
        guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=360.0)

    def test_malformed_peer_retention_rejected_without_claiming(self):
        from anonlab.telescoping import LinkReplayGuard
        guard = LinkReplayGuard()
        for bad in ("x", True, float("nan"), float("inf"), 0.5, 86_401.0):
            with self.assertRaises(ValueError):
                guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=bad)
        self.assertEqual(len(guard), 0)
        guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=60.0)

    def test_non_finite_clock_rejected_without_claiming(self):
        from anonlab.telescoping import LinkReplayGuard
        for bad in (float("nan"), float("inf"), float("-inf")):
            guard = LinkReplayGuard(clock=lambda bad=bad: bad)
            with self.assertRaises(ValueError):
                guard.claim(bytes(20), b"a" * 32, anonymous=True)
            with self.assertRaises(ValueError):
                guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=60.0)
            self.assertEqual(len(guard), 0)

    def test_non_numeric_clock_rejected_without_claiming(self):
        from anonlab.telescoping import LinkReplayGuard
        for bad in (True, "123", None):
            guard = LinkReplayGuard(clock=lambda bad=bad: bad)
            with self.assertRaises(ValueError):
                guard.claim(bytes(20), b"a" * 32, anonymous=True)
            self.assertEqual(len(guard), 0)

    def test_huge_int_inputs_rejected_without_claiming(self):
        # Huge ints overflow float conversion (OverflowError); the
        # guard must fail closed with ValueError, claiming nothing.
        from anonlab.telescoping import LinkReplayGuard
        guard = LinkReplayGuard(clock=lambda: 10 ** 400)
        with self.assertRaises(ValueError):
            guard.claim(bytes(20), b"a" * 32, anonymous=True)
        self.assertEqual(len(guard), 0)
        guard = LinkReplayGuard()
        with self.assertRaises(ValueError):
            guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=10 ** 400)
        self.assertEqual(len(guard), 0)
        with self.assertRaises(ValueError):
            LinkReplayGuard(anonymous_retention_seconds=10 ** 400)

    def test_huge_clock_expiry_overflow_rejected_without_claiming(self):
        # Finite clock near float max + retention overflows expiry to
        # inf; the token would never expire. Fail closed, claim nothing.
        from anonlab.telescoping import LinkReplayGuard
        guard = LinkReplayGuard(clock=lambda: 1.7976931348623157e308)
        with self.assertRaises(ValueError):
            guard.claim(bytes(20), b"a" * 32, anonymous=True)
        self.assertEqual(len(guard), 0)
        with self.assertRaises(ValueError):
            guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=60)
        self.assertEqual(len(guard), 0)

    def test_huge_magnitude_clock_expiry_must_advance(self):
        # Retention below float spacing at huge clock magnitudes
        # rounds expiry back to now: token pruned immediately and
        # the same nonce replays. Fail closed, claim nothing.
        from anonlab.telescoping import LinkReplayGuard
        for clock_value in (1e308, -1e308):
            guard = LinkReplayGuard(clock=lambda v=clock_value: v)
            with self.assertRaises(ValueError):
                guard.claim(bytes(20), b"a" * 32, anonymous=True)
            self.assertEqual(len(guard), 0)
            with self.assertRaises(ValueError):
                guard.claim(b"p" * 20, b"a" * 32, peer_retention_seconds=60)
            self.assertEqual(len(guard), 0)

    def test_peer_retention_rejected_for_anonymous_without_claiming(self):
        from anonlab.telescoping import LinkReplayGuard
        guard = LinkReplayGuard()
        with self.assertRaises(ValueError):
            guard.claim(bytes(20), b"a" * 32, anonymous=True,
                        peer_retention_seconds=60.0)
        self.assertEqual(len(guard), 0)
        guard.claim(bytes(20), b"a" * 32, anonymous=True)


if __name__ == "__main__":
    unittest.main()


class PeerHelloMode2WiringTest(unittest.IsolatedAsyncioTestCase):
    async def test_peer_initiator_sends_mode2_hello(self) -> None:
        target_identity = Ed25519PrivateKey.generate()
        target_public = target_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        digest = __import__("hashlib").sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + target_public).digest()[:20]
        target = RelayNode(digest, X25519PrivateKey.generate(),
                           identity_private_key=target_identity)
        target.port = 9
        captured = {}

        async def handle(reader, writer):
            hello = await read_frame(reader)
            captured["hello"] = hello
            sig = target_identity.sign(LINK_SERVER_DOMAIN + hello + digest)
            writer.write(frame(LINK_AUTH + sig))
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        target.port = port
        descriptor = target.descriptor
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await _authenticate_relay_endpoint(
                reader, writer, descriptor,
                initiator_identity_private_key=Ed25519PrivateKey.generate())
            writer.close()
        finally:
            server.close()
            await server.wait_closed()
        hello = captured["hello"]
        self.assertTrue(hello.startswith(LINK_HELLO))
        self.assertEqual(hello[len(LINK_HELLO)], 2)


class RequirePeerHelloMode2Test(unittest.IsolatedAsyncioTestCase):
    async def test_mode1_refused_mode2_accepted_when_required(self) -> None:
        import time as _time
        target_identity = Ed25519PrivateKey.generate()
        target_public = target_identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        digest = hashlib.sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + target_public).digest()[:20]
        target = RelayNode(digest, X25519PrivateKey.generate(),
                           identity_private_key=target_identity,
                           require_peer_hello_mode2=True)
        target.port = 9
        descriptor = target.descriptor
        peer = Ed25519PrivateKey.generate()

        class FakeWriter:
            def __init__(self): self.data = b""
            def write(self, chunk): self.data += chunk
            async def drain(self): pass

        mode1 = _link_hello(descriptor, initiator_identity_private_key=peer,
                            nonce=b"M" * 32)
        with self.assertRaisesRegex(ValueError, "mode-2 required"):
            await target._answer_link_hello(mode1, FakeWriter())
        mode2 = _link_hello(descriptor, initiator_identity_private_key=peer,
                            nonce=b"N" * 32, issued_at=int(_time.time()))
        writer = FakeWriter()
        await target._answer_link_hello(mode2, writer)
        self.assertTrue(writer.data)


class DirectoryAuthorizedRelayAuthTests(unittest.IsolatedAsyncioTestCase):
    def _target(self):
        identity = Ed25519PrivateKey.generate()
        public = identity.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        digest = hashlib.sha256(
            b"MALEBOLGE/relay-identity/v1\x00" + public).digest()[:20]
        target = RelayNode(digest, X25519PrivateKey.generate(),
                           identity_private_key=identity)
        target.port = 9
        # Sentinel: handle/_answer_link_hello only branch on presence for
        # the CREATE/mode gates under test here.
        target.directory_verifier = object()
        return target

    async def test_create_without_link_hello_refused(self) -> None:
        from anonlab.telescoping import BOOTSTRAP_CREATE, CLIENT_HANDSHAKE_BYTES
        target = self._target()
        server = await asyncio.start_server(target.handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(frame(BOOTSTRAP_CREATE + bytes(CLIENT_HANDSHAKE_BYTES)))
            await writer.drain()
            with self.assertRaises((asyncio.IncompleteReadError, ConnectionError)):
                await asyncio.wait_for(read_frame(reader), timeout=3)
            writer.close()
        finally:
            server.close()
            await server.wait_closed()

    async def test_mode1_peer_refused_without_opt_in_flag(self) -> None:
        target = self._target()
        self.assertFalse(target.require_peer_hello_mode2)
        mode1 = _link_hello(target.descriptor,
                            initiator_identity_private_key=Ed25519PrivateKey.generate(),
                            nonce=b"M" * 32)
        class FakeWriter:
            def write(self, chunk): pass
            async def drain(self): pass
        with self.assertRaisesRegex(ValueError, "mode-2 required"):
            await target._answer_link_hello(mode1, FakeWriter())

    def test_peer_replay_retention_covers_inclusive_freshness_span(self) -> None:
        from anonlab.telescoping import (
            LINK_PEER_HELLO_MAX_AGE_SECONDS,
            LINK_PEER_HELLO_MAX_FUTURE_SKEW_SECONDS,
            LINK_PEER_REPLAY_RETENTION_SECONDS,
            LinkReplayGuard,
        )
        self.assertEqual(LINK_PEER_REPLAY_RETENTION_SECONDS, 361)
        self.assertEqual(
            LINK_PEER_REPLAY_RETENTION_SECONDS,
            LINK_PEER_HELLO_MAX_AGE_SECONDS
            + LINK_PEER_HELLO_MAX_FUTURE_SKEW_SECONDS + 1)
        now = [1000.0]
        guard = LinkReplayGuard(clock=lambda: now[0])
        guard.claim(b"p" * 20, b"a" * 32,
                    peer_retention_seconds=LINK_PEER_REPLAY_RETENTION_SECONDS)
        now[0] += 360.0  # boundary: still replay, not yet expired
        with self.assertRaisesRegex(ValueError, "replayed"):
            guard.claim(b"p" * 20, b"a" * 32,
                        peer_retention_seconds=LINK_PEER_REPLAY_RETENTION_SECONDS)


class TelescopingBenchmarkValidationTests(unittest.TestCase):
    def test_rejects_bool_and_float_counts(self):
        from anonlab.telescoping_benchmark import (
        PROFILES, build_node, descriptor_from_public_dict,
        descriptor_to_public_dict, load_config, run_paired_benchmark,
        run_telescoping_benchmark, stage_decomposition,
    )
        for kwargs in ({"payload_bytes": True}, {"payload_bytes": 1.5},
                       {"trials": True}, {"trials": 1.5}, {"seed": True}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                asyncio.run(run_telescoping_benchmark(**kwargs))


def _identity():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    digest = hashlib.sha256(b"MALEBOLGE/relay-identity/v1\x00" + public).digest()[:20]
    return key, public, digest


@unittest.skipIf(X25519PrivateKey is None, "install aegis-anon-lab[onion-lab]")
class NonLoopbackProfileTests(unittest.IsolatedAsyncioTestCase):
    def test_descriptor_non_loopback_requires_opt_in(self) -> None:
        _, public, digest = _identity()
        onion = X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        with self.assertRaisesRegex(ValueError, "loopback-only"):
            RelayDescriptor("10.0.0.5", 9000, digest, onion, public)
        descriptor = RelayDescriptor(
            "10.0.0.5", 9000, digest, onion, public, allow_non_loopback=True)
        self.assertEqual(descriptor.host, "10.0.0.5")
        for bad in ("0.0.0.0", "224.0.0.1", "169.254.1.1", "relay.example.com"):
            with self.assertRaises(ValueError, msg=bad):
                RelayDescriptor(bad, 9000, digest, onion, public,
                                allow_non_loopback=True)

    async def test_non_loopback_bind_fails_closed_without_policies(self) -> None:
        key, _, digest = _identity()
        base = dict(identity_digest=digest,
                    onion_private_key=X25519PrivateKey.generate())
        # No opt-in at all.
        with self.assertRaisesRegex(ValueError, "allow_non_loopback"):
            await serve_node(RelayNode(**base), "0.0.0.0", 0,
                             advertised_host="127.0.0.1")
        # Opt-in but no identity key.
        with self.assertRaisesRegex(ValueError, "identity"):
            await serve_node(RelayNode(**base, allow_non_loopback=True),
                             "0.0.0.0", 0, advertised_host="127.0.0.1")
        # Identity but no peer policy.
        with self.assertRaisesRegex(ValueError, "authorized_peer_ids"):
            await serve_node(RelayNode(**base, allow_non_loopback=True,
                                       identity_private_key=key),
                             "0.0.0.0", 0, advertised_host="127.0.0.1")
        # Peer policy but no next-hop policy.
        with self.assertRaisesRegex(ValueError, "allowed_next_hops"):
            await serve_node(RelayNode(**base, allow_non_loopback=True,
                                       identity_private_key=key,
                                       authorized_peer_ids=frozenset()),
                             "0.0.0.0", 0, advertised_host="127.0.0.1")
        # Full profile binds.
        node = RelayNode(**base, allow_non_loopback=True,
                         identity_private_key=key,
                         authorized_peer_ids=frozenset(),
                         allowed_next_hops=frozenset())
        server = await serve_node(node, "0.0.0.0", 0, advertised_host="127.0.0.1")
        try:
            self.assertGreater(node.port or 0, 0)
            self.assertEqual(node.descriptor.host, "127.0.0.1")
        finally:
            server.close()
            await server.wait_closed()

    def test_client_profile_validation(self) -> None:
        with self.assertRaisesRegex(ValueError, "stream_chunk_bytes"):
            TelescopingClient(stream_chunk_bytes=512)
        with self.assertRaisesRegex(ValueError, "max_stream_window_bytes"):
            TelescopingClient(stream_chunk_bytes=65536,
                              max_stream_window_bytes=32768)
        with self.assertRaisesRegex(ValueError, "window_update_batch_bytes"):
            TelescopingClient(window_update_batch_bytes=512 * 1024)
        client = TelescopingClient(
            allow_non_loopback=True, stream_chunk_bytes=65536,
            max_stream_window_bytes=1024 * 1024,
            window_update_batch_bytes=256 * 1024)
        self.assertTrue(client.allow_non_loopback)

    def test_stage_decomposition_batching_reduces_frames(self) -> None:
        base = stage_decomposition(1024 * 1024, PROFILES["baseline"])
        batched = stage_decomposition(1024 * 1024, PROFILES["batched"])
        self.assertEqual(base["response_events"], 64)
        self.assertEqual(batched["response_events"], 16)
        self.assertLess(batched["aead_operations_approx"],
                        base["aead_operations_approx"])
        self.assertLess(batched["window_update_commands_approx"],
                        base["window_update_commands_approx"])

    def test_stage_decomposition_bulk_reduces_frames_and_barriers(self) -> None:
        batched = stage_decomposition(4 * 1024 * 1024, PROFILES["batched"])
        bulk = stage_decomposition(4 * 1024 * 1024, PROFILES["bulk"])
        self.assertEqual(bulk["response_events"], 16)
        self.assertLess(bulk["aead_operations_approx"],
                        batched["aead_operations_approx"])
        self.assertEqual(bulk["write_ack_barrier_rounds_sliding"], 1)
        self.assertGreater(batched["write_ack_barrier_rounds_batch"], 1)
        # Bulk stays inside the hard protocol caps it relies on.
        self.assertLessEqual(PROFILES["bulk"]["stream_chunk_bytes"], 256 * 1024)
        self.assertLessEqual(PROFILES["bulk"]["max_stream_window_bytes"],
                             4 * 1024 * 1024)
        self.assertLessEqual(PROFILES["bulk"]["pipeline_depth"], 4)

    async def test_paired_benchmark_bulk_sliding_window_integrity(self) -> None:
        # 2 MiB at 256 KiB/write and depth 4 forces sliding-window refill;
        # echo equality proves destination-write order is payload order.
        report = await run_paired_benchmark(
            trials=2, payload_bytes=2 * 1024 * 1024, probe_count=2,
            profiles=("batched", "bulk"))
        for arm in ("direct", "aegis:batched", "aegis:bulk"):
            summary = report["summaries"][arm]
            self.assertEqual(summary["trials_ok"], 2, arm)
            self.assertTrue(summary["integrity_verified_all"], arm)
            self.assertGreater(summary["process_cpu_ms"]["median"], 0, arm)
        self.assertIsNotNone(report["ratios"]["profile_delta_percent"])

    async def test_paired_benchmark_loopback_and_non_loopback_bind(self) -> None:
        for kwargs, tier in (
                ({}, "loopback"),
                ({"bind_host": "0.0.0.0", "advertised_host": "127.0.0.1"},
                 "non_loopback_same_host")):
            report = await run_paired_benchmark(
                trials=2, payload_bytes=262144, probe_count=3, **kwargs)
            self.assertEqual(report["metadata"]["tier"], tier)
            self.assertFalse(report["metadata"]["is_wan_measurement"])
            for arm in ("direct", "aegis:baseline", "aegis:batched"):
                summary = report["summaries"][arm]
                self.assertEqual(summary["trials_ok"], 2, arm)
                self.assertTrue(summary["integrity_verified_all"], arm)
                self.assertGreater(summary["goodput_mbps"]["median"], 0, arm)
            self.assertIsNotNone(
                report["ratios"]["batched"]["goodput_percent_of_direct"])

    def test_relay_node_config_keys_and_descriptor_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config_path = base / "relay.json"
            config_path.write_text(json.dumps({
                "bind_host": "0.0.0.0", "bind_port": 0,
                "advertised_host": "127.0.0.1", "allow_non_loopback": True,
                "identity_key_file": "identity.key",
                "onion_key_file": "onion.key",
                "authorized_peer_ids_hex": [],
                "allowed_next_hops": [],
                "allowed_destinations": [["127.0.0.1", 9001]],
            }), encoding="utf-8")
            config = load_config(config_path)
            node = build_node(config, base_dir=base)
            for name in ("identity.key", "onion.key"):
                mode = stat.S_IMODE(os.stat(base / name).st_mode)
                self.assertEqual(mode, 0o600, name)
            # Second build reuses the same identity (stable descriptor).
            node2 = build_node(config, base_dir=base)
            self.assertEqual(node.identity_digest, node2.identity_digest)
            node.port, node.bound_host = 9100, "127.0.0.1"
            public = descriptor_to_public_dict(node.descriptor)
            restored = descriptor_from_public_dict(public)
            self.assertEqual(restored.identity_digest, node.identity_digest)
            self.assertEqual(restored.onion_public_key,
                             node.descriptor.onion_public_key)
            with self.assertRaisesRegex(ValueError, "unknown"):
                bad = dict(config, surprise=True)
                path = base / "bad.json"
                path.write_text(json.dumps(bad), encoding="utf-8")
                load_config(path)


