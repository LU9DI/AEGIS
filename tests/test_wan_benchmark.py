from __future__ import annotations

import asyncio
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
    from anonlab.relay_node import (
        build_node, descriptor_from_public_dict, descriptor_to_public_dict,
        load_config,
    )
    from anonlab.telescoping import (
        RelayDescriptor, RelayNode, TelescopingClient, serve_node,
    )
    from anonlab.wan_benchmark import PROFILES, run_paired_benchmark, stage_decomposition
except ImportError:  # pragma: no cover
    X25519PrivateKey = None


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


if __name__ == "__main__":
    unittest.main()
