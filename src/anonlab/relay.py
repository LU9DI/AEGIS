"""Minimal TCP relay used only by the local performance testbed.

This is deliberately not an anonymity protocol: it does not encrypt traffic,
remove metadata, isolate circuits, or defend against traffic correlation. The
server binds to loopback by default and should not be exposed to the Internet.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging

LOG = logging.getLogger("anonlab.relay")
CHUNK_BYTES = 64 * 1024
MAX_ACTIVE_CONNECTIONS = 128
_active_connections = 0

def _require_loopback(host: str, label: str) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError(f"{label} is loopback-only in this research testbed")


def _require_port(port: int, label: str) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(f"{label} must be within 0..65535")



async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(CHUNK_BYTES)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        with contextlib.suppress(AttributeError, OSError, RuntimeError):
            writer.write_eof()
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        raise


async def _handle(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
) -> None:
    global _active_connections
    if _active_connections >= MAX_ACTIVE_CONNECTIONS:
        client_writer.close()
        return
    _active_connections += 1
    try:
        await _handle_capped(client_reader, client_writer, upstream_host, upstream_port)
    finally:
        _active_connections -= 1


async def _handle_capped(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
) -> None:
    upstream_writer: asyncio.StreamWriter | None = None
    tasks: set[asyncio.Task[None]] = set()
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(
            upstream_host, upstream_port
        )
        tasks = {
            asyncio.create_task(_pipe(client_reader, upstream_writer)),
            asyncio.create_task(_pipe(upstream_reader, client_writer)),
        }
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
        for task in done:
            error = task.exception()
            if error is not None:
                raise error
        # Normal half-close is expected to finish each direction in sequence.
        if pending:
            await asyncio.gather(*pending)
    except (ConnectionError, asyncio.IncompleteReadError, OSError) as exc:
        LOG.debug("relay connection ended: %s", exc)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        client_writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await client_writer.wait_closed()
        if upstream_writer is not None:
            upstream_writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await upstream_writer.wait_closed()


async def run_server(host: str, listen_port: int, upstream_host: str, upstream_port: int) -> None:
    # Enforce the loopback boundary here, not only in the CLI wrapper, so
    # library callers cannot expose this unauthenticated relay by accident.
    _require_loopback(host, "relay bind host")
    _require_loopback(upstream_host, "relay upstream host")
    _require_port(listen_port, "listen port")
    _require_port(upstream_port, "upstream port")
    server = await asyncio.start_server(
        lambda r, w: _handle(r, w, upstream_host, upstream_port),
        host,
        listen_port,
        limit=CHUNK_BYTES * 2,
    )
    LOG.info("relay listening on %s:%d -> %s:%d", host, listen_port, upstream_host, upstream_port)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="bind host (loopback only for this testbed)")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("this research relay is loopback-only; do not expose it to a network")
    asyncio.run(run_server(args.host, args.listen_port, args.upstream_host, args.upstream_port))


if __name__ == "__main__":
    main()
