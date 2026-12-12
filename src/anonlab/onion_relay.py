"""Loopback-only authenticated onion relay for the REA research lab."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
from pathlib import Path
import stat

from cryptography.exceptions import InvalidTag

from .onion_protocol import CircuitReplayGuard, MAX_FRAME_BYTES, frame, parse_request_layer, wrap_response

LOG = logging.getLogger("anonlab.onion_relay")
_REPLAY_GUARD = CircuitReplayGuard()
MAX_ACTIVE_CONNECTIONS = 128
_active_connections = 0

def _require_loopback(host: str, label: str) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError(f"{label} is loopback-only in this research testbed")


def _require_port(port: int, label: str) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(f"{label} must be within 0..65535")


def load_key_file(path: Path) -> bytes:
    """Load the 32-byte relay key fail-closed, like other secret state files.

    Refuses symlinks, non-regular or multiply-linked files, files owned by
    another user, group/other-accessible permissions, and any size other
    than exactly 32 bytes -- without ever reading an unbounded file into
    memory first.
    """
    if not isinstance(path, Path):
        raise ValueError("key file path must be a Path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("key file must be a regular non-symlink file") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("key file must be a regular non-symlink file")
        if metadata.st_size != 32:
            raise ValueError("key file must contain exactly 32 raw bytes")
        if os.name == "posix":
            if metadata.st_nlink != 1:
                raise ValueError("key file must not have additional hard links")
            if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
                raise ValueError("key file must be owned by the effective user")
            if metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise ValueError("key file permissions are too broad; require mode 0600")
        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = -1
            key = stream.read(33)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(key) != 32:
        raise ValueError("key file must contain exactly 32 raw bytes")
    return key


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    if length > MAX_FRAME_BYTES:
        raise ValueError("incoming frame exceeds maximum permitted size")
    return await reader.readexactly(length)


async def _handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    relay_id: str,
    key: bytes,
    allowed_next_port: int,
    terminal_relay: bool,
) -> None:
    upstream_writer: asyncio.StreamWriter | None = None
    upstream_reader: asyncio.StreamReader | None = None
    active_circuit_id: bytes | None = None
    expected_sequence = 0
    try:
        # A circuit keeps the next-hop TCP connection open and handles multiple
        # request/response frames. This lab's terminal destination is an echo
        # service, so response length equals request length.
        while True:
            try:
                encrypted_layer = await asyncio.wait_for(_read_frame(reader), timeout=60)
            except asyncio.IncompleteReadError as exc:
                if exc.partial:
                    raise ValueError("truncated circuit frame") from exc
                break
            layer = parse_request_layer(key, relay_id, encrypted_layer)
            circuit_id = layer["circuit_id"]
            sequence = layer["sequence"]
            if not isinstance(circuit_id, bytes) or not isinstance(sequence, int):
                raise ValueError("request circuit metadata is invalid")
            if active_circuit_id is None:
                if sequence != 0:
                    raise ValueError("new circuit must begin with sequence zero")
                _REPLAY_GUARD.claim(circuit_id)
                active_circuit_id = circuit_id
            elif circuit_id != active_circuit_id:
                raise ValueError("circuit identifier changed on a live connection")
            if sequence != expected_sequence:
                raise ValueError("request sequence mismatch (replay, reordering, or circuit desynchronization)")
            if expected_sequence >= (1 << 64) - 1:
                raise ValueError("sequence exhausted; circuit must be replaced")
            if layer["next_port"] != allowed_next_port or layer["terminal"] is not terminal_relay:
                raise ValueError("request route does not match this relay's configured next hop")
            if upstream_writer is None:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(layer["next_host"], layer["next_port"]), timeout=5
                )

            payload = layer["payload"]
            if not isinstance(payload, bytes):
                raise ValueError("decoded payload is not bytes")
            if terminal_relay:
                upstream_writer.write(payload)
                await upstream_writer.drain()
                response = await asyncio.wait_for(upstream_reader.readexactly(len(payload)), timeout=30)
            else:
                upstream_writer.write(frame(payload))
                await upstream_writer.drain()
                response = await asyncio.wait_for(_read_frame(upstream_reader), timeout=30)
            # Each hop adds a response layer. The client removes them in route order.
            writer.write(frame(wrap_response(
                key, relay_id, response, circuit_id=circuit_id, sequence=sequence
            )))
            await writer.drain()
            expected_sequence += 1
    except (asyncio.IncompleteReadError, ConnectionError, OSError, TimeoutError, ValueError, InvalidTag) as exc:
        LOG.debug("request rejected/ended: %s", type(exc).__name__)
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()
        if upstream_writer is not None:
            upstream_writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await upstream_writer.wait_closed()


async def run_server(
    host: str, port: int, relay_id: str, key: bytes, allowed_next_port: int, terminal_relay: bool
) -> None:
    _require_loopback(host, "onion relay bind host")
    _require_port(port, "onion relay port")
    if not isinstance(allowed_next_port, int) or isinstance(allowed_next_port, bool) \
            or not 1 <= allowed_next_port <= 65535:
        raise ValueError("allowed next-hop port must be within 1..65535")
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("relay key must contain exactly 32 bytes")
    if not isinstance(terminal_relay, bool):
        raise ValueError("terminal_relay must be a bool")

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        global _active_connections
        if _active_connections >= MAX_ACTIVE_CONNECTIONS:
            writer.close()
            return
        _active_connections += 1
        try:
            await _handle(reader, writer, relay_id, key, allowed_next_port, terminal_relay)
        finally:
            _active_connections -= 1

    server = await asyncio.start_server(handler, host, port, limit=64 * 1024)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--relay-id", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--allowed-next-port", type=int, required=True)
    parser.add_argument("--terminal-relay", action="store_true")
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("experimental onion relay is loopback-only")
    if not 1 <= args.port <= 65535:
        parser.error("port must be within 1..65535")
    if not 1 <= args.allowed_next_port <= 65535:
        parser.error("allowed next-hop port must be within 1..65535")
    try:
        key = load_key_file(args.key_file)
    except ValueError as exc:
        parser.error(str(exc))
    logging.basicConfig(level=logging.WARNING)
    asyncio.run(run_server(args.host, args.port, args.relay_id, key, args.allowed_next_port, args.terminal_relay))


if __name__ == "__main__":
    main()
