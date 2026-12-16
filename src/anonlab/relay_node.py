"""Deployable single-relay node for the opt-in non-loopback profile.

One process = one relay. Configuration is a JSON file (see
examples/relay-node.example.json); private keys live in separate 0600
raw-32-byte files, generated on first start if absent, never in the
config or on stdout. The public descriptor (safe to share with the
benchmark/client operator) is printed as one JSON line at startup.

This makes a path *deployable* outside loopback; it does not deploy
anything by itself and makes no anonymity/throughput claim. Public
deployment remains an explicit operator decision.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .onion_relay import load_key_file
from .telescoping import RelayDescriptor, RelayNode, serve_node

_CONFIG_KEYS = {
    "bind_host", "bind_port", "advertised_host", "allow_non_loopback",
    "identity_key_file", "onion_key_file", "authorized_peer_ids_hex",
    "allowed_next_hops", "allowed_destinations",
    "stream_chunk_bytes", "initial_stream_window_bytes",
    "max_stream_window_bytes", "tcp_congestion", "max_active_connections",
}


def descriptor_to_public_dict(descriptor: RelayDescriptor) -> dict[str, Any]:
    return {
        "host": descriptor.host,
        "port": descriptor.port,
        "identity_digest_hex": descriptor.identity_digest.hex(),
        "onion_public_key_hex": descriptor.onion_public_key.hex(),
        "identity_public_key_hex": (
            descriptor.identity_public_key.hex()
            if descriptor.identity_public_key is not None else None),
    }


def descriptor_from_public_dict(data: dict[str, Any], *,
                                allow_non_loopback: bool = False) -> RelayDescriptor:
    if not isinstance(data, dict):
        raise ValueError("descriptor must be a JSON object")
    try:
        identity_public = data.get("identity_public_key_hex")
        return RelayDescriptor(
            str(data["host"]), int(data["port"]),
            bytes.fromhex(str(data["identity_digest_hex"])),
            bytes.fromhex(str(data["onion_public_key_hex"])),
            bytes.fromhex(str(identity_public)) if identity_public else None,
            allow_non_loopback=allow_non_loopback,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid relay descriptor: {exc}") from exc


def _load_or_create_key(path: Path) -> bytes:
    if path.exists():
        return load_key_file(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    return load_key_file(path)


def _endpoint_set(value: Any, name: str) -> frozenset[tuple[str, int]]:
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list of [host, port] pairs")
    endpoints = set()
    for item in value:
        if (not isinstance(item, (list, tuple)) or len(item) != 2
                or not isinstance(item[0], str)
                or not isinstance(item[1], int) or isinstance(item[1], bool)):
            raise ValueError(f"{name} entries must be [host, port] pairs")
        endpoints.add((item[0], item[1]))
    return frozenset(endpoints)


def load_config(path: Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read relay config: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError("relay config must be a JSON object")
    unknown = set(config) - _CONFIG_KEYS
    if unknown:
        raise ValueError(f"unknown relay config keys: {sorted(unknown)}")
    for required in ("bind_host", "bind_port", "identity_key_file", "onion_key_file"):
        if required not in config:
            raise ValueError(f"relay config missing {required}")
    return config


def build_node(config: dict[str, Any], *, base_dir: Path) -> RelayNode:
    def key_path(name: str) -> Path:
        raw = Path(str(config[name]))
        return raw if raw.is_absolute() else base_dir / raw

    identity_private = Ed25519PrivateKey.from_private_bytes(
        _load_or_create_key(key_path("identity_key_file")))
    onion_private = X25519PrivateKey.from_private_bytes(
        _load_or_create_key(key_path("onion_key_file")))
    identity_public = identity_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    identity_digest = hashlib.sha256(
        b"MALEBOLGE/relay-identity/v1\x00" + identity_public).digest()[:20]
    peer_ids = config.get("authorized_peer_ids_hex")
    authorized = None
    if peer_ids is not None:
        if not isinstance(peer_ids, list):
            raise ValueError("authorized_peer_ids_hex must be a list of hex digests")
        authorized = frozenset(bytes.fromhex(str(item)) for item in peer_ids)
    kwargs: dict[str, Any] = {}
    for name in ("stream_chunk_bytes", "initial_stream_window_bytes",
                 "max_stream_window_bytes", "tcp_congestion",
                 "max_active_connections"):
        if name in config:
            kwargs[name] = config[name]
    return RelayNode(
        identity_digest=identity_digest,
        onion_private_key=onion_private,
        identity_private_key=identity_private,
        allowed_destinations=set(_endpoint_set(
            config.get("allowed_destinations", []), "allowed_destinations")),
        authorized_peer_ids=authorized,
        allow_non_loopback=bool(config.get("allow_non_loopback", False)),
        allowed_next_hops=(
            _endpoint_set(config["allowed_next_hops"], "allowed_next_hops")
            if "allowed_next_hops" in config else None),
        **kwargs,
    )


async def run_relay(config: dict[str, Any], *, base_dir: Path) -> None:
    node = build_node(config, base_dir=base_dir)
    server = await serve_node(
        node, str(config["bind_host"]), int(config["bind_port"]),
        advertised_host=config.get("advertised_host"))
    print(json.dumps({"descriptor": descriptor_to_public_dict(node.descriptor),
                      "allow_non_loopback": node.allow_non_loopback}),
          flush=True)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        config = load_config(args.config)
    except ValueError as exc:
        parser.error(str(exc))
    asyncio.run(run_relay(config, base_dir=args.config.resolve().parent))


if __name__ == "__main__":
    main()
