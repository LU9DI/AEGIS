"""Loopback echo destination for local relay-chain measurements."""
from __future__ import annotations

import argparse
import asyncio
import contextlib

def _require_loopback(host: str, label: str) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError(f"{label} is loopback-only in this research testbed")


def _require_port(port: int, label: str) -> None:
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise ValueError(f"{label} must be within 0..65535")

MAX_ACTIVE_CONNECTIONS = 128
# Idle connections must not hold one of the capped slots forever
# (slowloris); the onion relay already bounds frame reads at 60 s.
IDLE_TIMEOUT_S = 60.0
_active_connections = 0


async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    global _active_connections
    if _active_connections >= MAX_ACTIVE_CONNECTIONS:
        writer.close()
        return
    _active_connections += 1
    try:
        await _handle_capped(reader, writer)
    finally:
        _active_connections -= 1


async def _handle_capped(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await asyncio.wait_for(reader.read(64 * 1024), timeout=IDLE_TIMEOUT_S)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError, TimeoutError):
        pass
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()


async def run_server(host: str, port: int) -> None:
    _require_loopback(host, "echo bind host")
    _require_port(port, "echo port")
    server = await asyncio.start_server(_handle, host, port, limit=128 * 1024)
    async with server:
        await server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("the test echo service must bind to loopback")
    asyncio.run(run_server(args.host, args.port))


if __name__ == "__main__":
    main()
