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
import os
import select
import socket
import threading

LOG = logging.getLogger("anonlab.relay")
# Cycles 1248-1267 benchmark attack: 256 KiB chunks were
# measured WORSE than 64 KiB on the same fixture (A/B
# medians ~196/212 vs ~1064/874 Mbps, shared-CPU variance)
# and reverted; drain stays backpressure-only (4 chunks)
# and TCP_NODELAY stays. See IDEAS inventory verdict.
CHUNK_BYTES = 64 * 1024
MAX_ACTIVE_CONNECTIONS = 128
# Idle pipes must not hold one of the capped slots forever (slowloris);
# the onion relay already bounds frame reads at 60 s.
IDLE_TIMEOUT_S = 60.0
UPSTREAM_CONNECT_TIMEOUT_S = 5.0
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
            data = await asyncio.wait_for(reader.read(CHUNK_BYTES), timeout=IDLE_TIMEOUT_S)
            if not data:
                break
            writer.write(data)
            # Cycles 1228-1247/1248-1267 benchmark attack:
            # drain per chunk serializes the pipe on
            # loopback; drain only under backpressure.
            if writer.transport.get_write_buffer_size() \
                    > CHUNK_BYTES * 4:
                await writer.drain()
        with contextlib.suppress(AttributeError, OSError, RuntimeError):
            writer.write_eof()
            await writer.drain()
    except TimeoutError:
        pass  # idle pipe: close this direction, freeing the slot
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


def _set_nodelay(writer: asyncio.StreamWriter) -> None:
    """Disable Nagle: small RTT probes must not wait on it."""
    with contextlib.suppress(AttributeError, OSError, RuntimeError):
        sock = writer.transport.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _handle_capped(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_host: str,
    upstream_port: int,
) -> None:
    upstream_writer: asyncio.StreamWriter | None = None
    tasks: set[asyncio.Task[None]] = set()
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(upstream_host, upstream_port),
            timeout=UPSTREAM_CONNECT_TIMEOUT_S,
        )
        _set_nodelay(client_writer)
        _set_nodelay(upstream_writer)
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


# Cycles 1348-1367 relay pipeline attack: zero-copy
# splice(2) socket->pipe->socket in threads, opt-in only
# (--pipeline splice); the asyncio pipe above stays the
# default. Measured A/B on the benchmark fixture is in
# experiments/IDEAS-INVENTORY-2026-12-11.md. Raw relay:
# no crypto/anonymity claim either way. Idle timeout is
# enforced with poll() before splice -- a socket timeout
# would make the fd non-blocking and break splice.
_active_lock = threading.Lock()


def splice_available() -> bool:
    return hasattr(os, "splice") and hasattr(os, "pipe")


def _splice_pipe(src: socket.socket,
                 dst: socket.socket) -> None:
    read_fd, write_fd = os.pipe()
    poller = select.poll()
    poller.register(src.fileno(), select.POLLIN)
    try:
        while poller.poll(int(IDLE_TIMEOUT_S * 1000)):
            moved_in = os.splice(
                src.fileno(), write_fd, CHUNK_BYTES)
            if moved_in == 0:
                break
            moved = 0
            while moved < moved_in:
                # Cycles 1868-1887: SPLICE_F_GIFT (8, not
                # exposed by os) pipe->socket only on a
                # full 64 KiB chunk; a partial chunk gets
                # no flags and flushes immediately, so
                # small messages are never held. Measured
                # A/B in the ideas inventory; no speed
                # claim. Idle timeout/poll unchanged.
                flags = 8 if moved_in - moved == CHUNK_BYTES \
                    else 0
                moved += os.splice(
                    read_fd, dst.fileno(), moved_in - moved,
                    flags=flags)
    except OSError:
        pass
    finally:
        os.close(read_fd)
        os.close(write_fd)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def _threaded_pipe(src: socket.socket,
                   dst: socket.socket) -> None:
    """Fallback where splice is unavailable.

    Cycles 1508-1527: MSG_MORE on full chunks only (a
    partial chunk flushes normally, so small messages are
    never held); measured A/B in the ideas inventory.
    Raw relay: no crypto/anonymity claim either way.
    """
    try:
        src.settimeout(IDLE_TIMEOUT_S)
        while True:
            data = src.recv(CHUNK_BYTES)
            if not data:
                break
            flags = getattr(socket, "MSG_MORE", 0) \
                if len(data) == CHUNK_BYTES else 0
            view = memoryview(data)
            while view:
                view = view[dst.send(view, flags):]
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def _pipeline_handle(client: socket.socket,
                     upstream_host: str,
                     upstream_port: int) -> None:
    global _active_connections
    with _active_lock:
        if _active_connections >= MAX_ACTIVE_CONNECTIONS:
            client.close()
            return
        _active_connections += 1
    upstream = None
    try:
        upstream = socket.create_connection(
            (upstream_host, upstream_port),
            timeout=UPSTREAM_CONNECT_TIMEOUT_S)
        upstream.settimeout(None)
        for sock in (client, upstream):
            with contextlib.suppress(OSError):
                sock.setsockopt(
                    socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        pipe = _splice_pipe if splice_available() \
            else _threaded_pipe
        back = threading.Thread(
            target=pipe, args=(upstream, client),
            daemon=True)
        back.start()
        pipe(client, upstream)
        back.join(timeout=IDLE_TIMEOUT_S + 5)
    except OSError as exc:
        LOG.debug("pipeline relay ended: %s", exc)
    finally:
        with _active_lock:
            _active_connections -= 1
        client.close()
        if upstream is not None:
            upstream.close()


def run_pipeline_server(host: str, listen_port: int,
                        upstream_host: str,
                        upstream_port: int) -> None:
    """Blocking splice/threaded relay (opt-in pipeline)."""
    _require_loopback(host, "relay bind host")
    _require_loopback(upstream_host, "relay upstream host")
    _require_port(listen_port, "listen port")
    _require_port(upstream_port, "upstream port")
    server = socket.socket()
    server.setsockopt(
        socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, listen_port))
    server.listen(64)
    LOG.info("pipeline relay listening on %s:%d -> %s:%d",
             host, listen_port, upstream_host, upstream_port)
    try:
        while True:
            client, _ = server.accept()
            threading.Thread(
                target=_pipeline_handle,
                args=(client, upstream_host, upstream_port),
                daemon=True).start()
    finally:
        server.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="bind host (loopback only for this testbed)")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument(
        "--pipeline", choices=("asyncio", "splice"),
        default="asyncio",
        help="splice = opt-in zero-copy pipeline relay")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("this research relay is loopback-only; do not expose it to a network")
    if args.pipeline == "splice":
        run_pipeline_server(args.host, args.listen_port, args.upstream_host, args.upstream_port)
    else:
        asyncio.run(run_server(args.host, args.listen_port, args.upstream_host, args.upstream_port))


if __name__ == "__main__":
    main()
