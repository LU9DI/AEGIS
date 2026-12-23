#!/usr/bin/env python3
"""WAN 3-node harness: PQ handshake + AEAD echo over direct UDP or TURN.

Ready to run the moment Lucas provides the gate items (TURN key in the
vault/env of each node, or Tailscale/WireGuard addresses for 3 nodes on
distinct networks). Until then `--check-config` exits 2 (BLOCKED) and
lists exactly what is missing; it never invents a WAN number.

Transports (datagram): direct UDP (public/Tailscale/WireGuard address)
or TURN relay (RFC 8656 subset: Allocate with long-term credentials,
CreatePermission, Send/Data indications, ChannelBind/ChannelData,
Refresh). The TURN control connection itself may run over UDP
(default), TCP, or TLS (turns:, e.g. port 443), selected explicitly
via AEGIS_TURN_TRANSPORT=udp|tcp|tls; over TCP/TLS the client dials
through the HTTPS_PROXY CONNECT proxy when one is configured in env
(proxy credentials are read from env only and never logged), frames
STUN/ChannelData by header length with 4-byte padding (RFC 8656
stream framing), and still requests a UDP relayed transport
(REQUESTED-TRANSPORT=UDP), so the data path semantics do not change.
One allocation is reused for a whole hop and refreshed before it
expires; a serving transport may learn the peer relayed address
from the first Data indication of a session (creating the
permission before answering), with an explicit peer relayed
address kept as the fallback for servers that drop indications to
allocations without a permission for the sender IP. Credentials
come only from env (Cloudflare TURN key exchanged for ephemeral
credentials, or AEGIS_TURN_USERNAME / AEGIS_TURN_PASSWORD) and are
never logged or written to the report. Endpoints fed to the tier
check are the underlying nodes (mapped/srflx), never relayed
addresses: relayed allocations from one TURN service share the
relay IP. Loopback or duplicate underlying hosts are labelled
local_only; is_wan_measurement requires 3 distinct non-loopback
underlying endpoints, the operator's distinct-networks
attestation, and -- on the relay route -- Lucas's ratification of
relay as a route, passed explicitly via --relay-ratified (ratified
2026-12-23; never assumed by default).

Campaign criterion (pre-declared in CRITERIO.md): 30/30 hybrid
handshakes per hop, AEAD echo integrity 100%, p50/p95 RTT + goodput
reported with failures kept. No 95%/anonymity/ZK claim.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac as hmac_mod
import ipaddress
import json
import os
import socket
import ssl
import statistics
import struct
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hybrid_handshake import (  # noqa: E402
    SUITE, SUITE_V2, HandshakeError, client_finish, client_finish_authenticated,
    client_finish_hybrid_authenticated, client_finish_hybrid_identity,
    client_start, server_accept_authenticated,
    server_accept_hybrid_authenticated, server_respond,
    server_respond_hybrid_identity, server_verify_client_confirm,
)

FRAG_MAGIC = b"A3F"
FRAG_PAYLOAD = 1000
MAX_FRAGS = 8


# --- fragmentation (PQ hello is ~1.25 KB, above safe UDP payload) ---
def fragment(message: bytes, msg_id: int) -> list[bytes]:
    chunks = [message[i:i + FRAG_PAYLOAD]
              for i in range(0, len(message), FRAG_PAYLOAD)] or [b""]
    if len(chunks) > MAX_FRAGS:
        raise ValueError("message too large to fragment")
    return [FRAG_MAGIC + struct.pack(">HBB", msg_id, i, len(chunks)) + c
            for i, c in enumerate(chunks)]


class Reassembler:
    def __init__(self):
        self._parts: dict[int, dict[int, bytes]] = {}
        self._counts: dict[int, int] = {}

    def feed(self, datagram: bytes) -> bytes | None:
        if not datagram.startswith(FRAG_MAGIC) or len(datagram) < 7:
            raise ValueError("malformed fragment")
        msg_id, idx, count = struct.unpack(">HBB", datagram[3:7])
        if count == 0 or count > MAX_FRAGS or idx >= count:
            raise ValueError("fragment header out of range")
        parts = self._parts.setdefault(msg_id, {})
        self._counts[msg_id] = count
        parts[idx] = datagram[7:]
        if len(parts) == count:
            message = b"".join(parts[i] for i in range(count))
            del self._parts[msg_id], self._counts[msg_id]
            return message
        return None


# --- STUN/TURN (RFC 8489/8656 subset) ---
STUN_MAGIC = 0x2112A442
ALLOCATE_REQ, ALLOCATE_OK, ALLOCATE_ERR = 0x0003, 0x0103, 0x0113
REFRESH_REQ, REFRESH_OK, REFRESH_ERR = 0x0004, 0x0104, 0x0114
CREATE_PERM_REQ, CREATE_PERM_OK = 0x0008, 0x0108
CHANNEL_BIND_REQ, CHANNEL_BIND_OK = 0x0009, 0x0109
SEND_IND, DATA_IND = 0x0016, 0x0017
ATTR_USERNAME, ATTR_MI, ATTR_ERROR = 0x0006, 0x0008, 0x0009
ATTR_CHANNEL_NUMBER = 0x000C
ATTR_XOR_PEER, ATTR_DATA, ATTR_REALM, ATTR_NONCE = 0x0012, 0x0013, 0x0014, 0x0015
ATTR_XOR_RELAYED, ATTR_LIFETIME, ATTR_REQ_TRANSPORT = 0x0016, 0x000D, 0x0019
ATTR_XOR_MAPPED = 0x0020
TURN_TRANSPORTS = ("udp", "tcp", "tls")
# RFC 8656 permissions live 300 s; re-issue well before that.
PERMISSION_REFRESH_S = 240.0


def _attr(kind: int, value: bytes) -> bytes:
    pad = (-len(value)) % 4
    return struct.pack(">HH", kind, len(value)) + value + bytes(pad)


def _xor_addr(addr: tuple[str, int], txn: bytes) -> bytes:
    ip = ipaddress.ip_address(addr[0])
    if ip.version != 4:
        raise ValueError("TURN harness supports IPv4 endpoints only")
    xport = addr[1] ^ (STUN_MAGIC >> 16)
    xip = int(ip) ^ STUN_MAGIC
    return struct.pack(">BBHI", 0, 0x01, xport, xip)


def _parse_xor_addr(value: bytes, txn: bytes = b"") -> tuple[str, int]:
    _zero, family, xport = struct.unpack(">BBH", value[:4])
    port = xport ^ (STUN_MAGIC >> 16)
    if family == 0x01:
        xip = struct.unpack(">I", value[4:8])[0]
        return str(ipaddress.ip_address(xip ^ STUN_MAGIC)), port
    if family == 0x02:
        # IPv6: XOR with magic cookie concatenated with transaction ID.
        mask = struct.pack(">I", STUN_MAGIC) + txn
        if len(value) < 20 or len(mask) < 16:
            raise ValueError("IPv6 XOR address needs transaction ID")
        raw = bytes(b ^ m for b, m in zip(value[4:20], mask))
        return str(ipaddress.IPv6Address(raw)), port
    raise ValueError(f"unknown XOR address family {family:#x}")


def stun_message(msg_type: int, txn: bytes, attrs: list[bytes],
                 integrity_key: bytes | None = None) -> bytes:
    body = b"".join(attrs)
    if integrity_key is not None:
        # Length includes the 24-byte MESSAGE-INTEGRITY attribute.
        header = struct.pack(">HHI", msg_type, len(body) + 24, STUN_MAGIC) + txn
        mac = hmac_mod.new(integrity_key, header + body,
                           hashlib.sha1).digest()
        body += _attr(ATTR_MI, mac)
    header = struct.pack(">HHI", msg_type, len(body), STUN_MAGIC) + txn
    return header + body


def parse_stun(raw: bytes) -> tuple[int, bytes, dict[int, bytes]]:
    if len(raw) < 20:
        raise ValueError("short STUN message")
    msg_type, length, magic = struct.unpack(">HHI", raw[:8])
    if magic != STUN_MAGIC or len(raw) < 20 + length:
        raise ValueError("bad STUN header")
    attrs, offset = {}, 20
    while offset + 4 <= 20 + length:
        kind, size = struct.unpack(">HH", raw[offset:offset + 4])
        attrs[kind] = raw[offset + 4:offset + 4 + size]
        offset += 4 + size + ((-size) % 4)
    return msg_type, raw[8:20], attrs


# --- TURN over TCP/TLS stream framing + proxy CONNECT dial ---
def _pad4(frame: bytes) -> bytes:
    """RFC 8656 stream framing: pad to a multiple of 4 bytes. STUN
    messages built here already are; ChannelData usually is not."""
    return frame + bytes((-len(frame)) % 4)


def channel_data_frame(channel: int, data: bytes) -> bytes:
    if not 0x4000 <= channel <= 0x7FFF:
        raise ValueError("channel number out of range 0x4000-0x7fff")
    if len(data) > 0xFFFF:
        raise ValueError("ChannelData payload too large")
    return struct.pack(">HH", channel, len(data)) + data


class TurnStreamSocket:
    """Datagram-shaped adapter over a connected TCP/TLS stream.

    sendto() writes one padded frame; recvfrom() returns exactly one
    STUN message or ChannelData frame (padding stripped), buffering
    leftovers across partial/coalesced reads. Same sendto/recvfrom/
    settimeout surface as the UDP socket, so TurnClient logic and the
    offline fakes do not change shape."""

    def __init__(self, stream, initial: bytes = b""):
        self._stream = stream
        self._buf = bytearray(initial)

    def settimeout(self, seconds: float) -> None:
        self._stream.settimeout(seconds)

    def sendto(self, data: bytes, _addr=None) -> None:
        self._stream.sendall(_pad4(data))

    def _fill(self, need: int) -> None:
        while len(self._buf) < need:
            chunk = self._stream.recv(65535)
            if not chunk:
                raise ConnectionError("TURN stream closed by peer")
            self._buf += chunk

    def recvfrom(self, _size: int = 65535):
        self._fill(4)
        first, length = struct.unpack(">HH", self._buf[:4])
        if first & 0xC000 == 0x4000:  # ChannelData: 01 + channel, length
            total = 4 + length
        elif first & 0xC000 == 0:  # STUN: 20-byte header + length
            total = 20 + length
        else:
            raise ValueError(f"bad stream frame header {first:#06x}")
        self._fill(total + ((-total) % 4))  # frame + stream padding
        frame = bytes(self._buf[:total])
        del self._buf[:total + ((-total) % 4)]
        return frame, None

    def close(self) -> None:
        self._stream.close()


def _proxy_url_from_env(env: dict | None = None) -> str | None:
    env = os.environ if env is None else env
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
                 "HTTP_PROXY", "http_proxy"):
        if env.get(name):
            return env[name]
    return None


def _connect_via_proxy(stream, server: tuple[str, int],
                       proxy_url: str) -> bytes:
    """HTTP CONNECT tunnel on an already-connected proxy socket.
    Returns bytes read past the response headers (kept as framing
    input). Proxy credentials come from the URL (env) and are never
    logged or included in errors."""
    parsed = urllib.parse.urlparse(proxy_url)
    host, port = server
    lines = [f"CONNECT {host}:{port} HTTP/1.1",
             f"Host: {host}:{port}",
             "Proxy-Connection: keep-alive"]
    if parsed.username:
        userinfo = urllib.parse.unquote(parsed.username)
        if parsed.password:
            userinfo += ":" + urllib.parse.unquote(parsed.password)
        token = base64.b64encode(userinfo.encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    stream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > 65536:
            raise ConnectionError("proxy CONNECT response too large")
        chunk = stream.recv(4096)
        if not chunk:
            raise ConnectionError("proxy closed during CONNECT")
        buf += chunk
    head, _, leftover = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status.split(" ", 2)
    if len(parts) < 2 or parts[1] != "200":
        raise ConnectionError(
            f"proxy CONNECT to {host}:{port} failed: {status[:80]}")
    return leftover


def dial_turn_stream(server: tuple[str, int], transport: str = "tls",
                     proxy_url: str | None = None, timeout: float = 10.0,
                     connector=None, ssl_context=None) -> TurnStreamSocket:
    """Dial the TURN server over TCP or TLS, via HTTPS_PROXY CONNECT
    when configured. proxy_url=None reads the proxy from env;
    proxy_url="" forces a direct connection. TLS uses SNI = server
    host with certificate verification (default context)."""
    if transport not in ("tcp", "tls"):
        raise ValueError(f"stream transport must be tcp|tls, got {transport!r}")
    if proxy_url is None:
        proxy_url = _proxy_url_from_env() or ""
    connect = connector or (
        lambda addr: socket.create_connection(addr, timeout=timeout))
    leftover = b""
    if proxy_url:
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.scheme not in ("http", "") or not parsed.hostname:
            raise ValueError("only http:// proxies are supported for CONNECT")
        stream = connect((parsed.hostname, parsed.port or 3128))
        stream.settimeout(timeout)
        leftover = _connect_via_proxy(stream, server, proxy_url)
    else:
        stream = connect(server)
        stream.settimeout(timeout)
    if transport == "tls":
        if leftover:
            raise ConnectionError("unexpected bytes before TLS handshake")
        context = ssl_context or ssl.create_default_context()
        stream = context.wrap_socket(stream, server_hostname=server[0])
        stream.settimeout(timeout)
    return TurnStreamSocket(stream, initial=leftover)


def turn_transport_from_env(env: dict | None = None) -> str:
    env = os.environ if env is None else env
    value = (env.get("AEGIS_TURN_TRANSPORT") or "udp").strip().lower()
    if value not in TURN_TRANSPORTS:
        raise ValueError(
            f"AEGIS_TURN_TRANSPORT must be one of {TURN_TRANSPORTS}, "
            f"got {value!r}")
    return value


class TurnClient:
    """Minimal TURN client; credentials from caller (env), never logged.

    transport="udp" (default, unchanged) uses a datagram socket;
    "tcp"/"tls" dial a stream (proxy CONNECT from env unless
    proxy_url="" forces direct, or an explicit proxy_url is given).
    stream_socket injects an already-connected stream for offline
    tests. REQUESTED-TRANSPORT stays UDP in every mode.

    One allocation is meant to live for a whole hop: allocate() once,
    maybe_refresh() before the lifetime runs out, refresh(0) to
    release. Data indications / ChannelData that arrive while a
    request (Allocate / CreatePermission / Refresh / ChannelBind) is
    in flight are buffered, never dropped -- peer learning depends on
    this, because the initiator's remaining hello fragments land
    while the serve side is creating the permission for the peer it
    just learned.
    """

    def __init__(self, server: tuple[str, int], username: str,
                 password: str, timeout: float = 5.0,
                 transport: str = "udp", proxy_url: str | None = None,
                 stream_socket=None, clock=time.monotonic):
        if transport not in TURN_TRANSPORTS:
            raise ValueError(
                f"TURN transport must be one of {TURN_TRANSPORTS}, "
                f"got {transport!r}")
        self.server, self.username, self._password = \
            server, username, password
        self.transport = transport
        self.timeout = timeout
        if stream_socket is not None:
            self.sock = TurnStreamSocket(stream_socket)
        elif transport == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            self.sock = dial_turn_stream(server, transport,
                                         proxy_url=proxy_url,
                                         timeout=timeout)
        self.sock.settimeout(timeout)
        self.relayed: tuple[str, int] | None = None
        self.mapped: tuple[str, int] | None = None  # underlying srflx
        self.lifetime: int | None = None
        self.lifetime_s: int | None = None
        self._allocated_at: float | None = None
        self._realm = self._nonce = None
        self._key: bytes | None = None
        self._channels: dict[int, tuple[str, int]] = {}
        self._data_queue: list[tuple[bytes, tuple[str, int] | None]] = []
        self._pending_data = self._data_queue  # alias: one shared queue
        self._clock = clock

    # -- plumbing (getattr defaults keep __new__-built test doubles sane)
    def _now(self) -> float:
        return getattr(self, "_clock", time.monotonic)()

    def set_timeout(self, seconds: float) -> None:
        self.timeout = seconds
        self.sock.settimeout(seconds)

    def _queue(self) -> list:
        # Lazy + unified: offline fakes construct TurnClient via
        # __new__ and set _data_queue (runner fix) or _pending_data
        # (stream) by hand; both names must see the same list.
        queue = self.__dict__.get("_data_queue")
        if queue is None:
            queue = self.__dict__.get("_pending_data")
        if queue is None:
            queue = []
        self._data_queue = queue
        self._pending_data = queue
        return queue

    def _pending(self) -> list:
        return self._queue()

    def _channel_map(self) -> dict:
        channels = self.__dict__.get("_channels")
        if channels is None:
            channels = self._channels = {}
        return channels

    def _derive_key(self) -> None:
        self._key = hashlib.md5(
            f"{self.username}:{self._realm.decode()}:{self._password}"
            .encode()).digest()

    def _set_challenge(self, attrs: dict[int, bytes]) -> None:
        self._realm, self._nonce = attrs[ATTR_REALM], attrs[ATTR_NONCE]
        self._derive_key()

    @staticmethod
    def _error_code(attrs: dict[int, bytes]) -> int | None:
        raw = attrs.get(ATTR_ERROR)
        if not raw or len(raw) < 4:
            return None
        return raw[2] * 100 + raw[3]

    def _recv_any(self, deadline: float):
        """One frame before `deadline`: ("data", bytes, peer) for a
        Data indication / ChannelData, else ("stun", type, txn,
        attrs). Works identically over UDP and the TCP/TLS stream
        adapter, which returns exactly one frame per recvfrom."""
        remaining = deadline - self._now()
        if remaining <= 0:
            raise TimeoutError("TURN recv deadline exceeded")
        self.sock.settimeout(remaining)
        raw, _ = self.sock.recvfrom(65535)
        if raw[:1] and raw[0] & 0xC0 == 0x40:  # ChannelData
            data, peer = self._parse_channel_data(raw)
            return "data", data, peer
        msg_type, txn, attrs = parse_stun(raw)
        if msg_type == DATA_IND:
            return ("data", attrs[ATTR_DATA],
                    _parse_xor_addr(attrs[ATTR_XOR_PEER], txn))
        return "stun", msg_type, txn, attrs

    def _recv_raw(self, deadline: float) -> tuple[int, bytes, dict]:
        """Next STUN response before `deadline`; data frames that
        race it are buffered in the queue, never dropped."""
        while True:
            frame = self._recv_any(deadline)
            if frame[0] == "data":
                self._queue().append((frame[1], frame[2]))
                continue
            return frame[1], frame[2], frame[3]

    def _request(self, msg_type: int, attrs: list[bytes],
                 authenticated: bool) -> tuple[int, dict[int, bytes],
                                                bytes]:
        timeout = getattr(self, "timeout", 5.0)
        retried_stale_nonce = False
        while True:
            txn = os.urandom(12)
            extra = []
            if authenticated:
                if self._key is None:
                    raise RuntimeError(
                        "allocate before authenticated requests")
                extra = [_attr(ATTR_USERNAME, self.username.encode()),
                         _attr(ATTR_REALM, self._realm),
                         _attr(ATTR_NONCE, self._nonce)]
            self.sock.sendto(stun_message(
                msg_type, txn, attrs + extra,
                self._key if authenticated else None), self.server)
            deadline = self._now() + timeout
            while True:
                frame = self._recv_any(deadline)
                if frame[0] == "data":  # data raced the response
                    self._queue().append((frame[1], frame[2]))
                    continue
                _kind, resp_type, resp_txn, resp_attrs = frame
                if resp_txn != txn:
                    continue  # stray/late response; keep waiting
                break
            if (authenticated and not retried_stale_nonce
                    and self._error_code(resp_attrs) == 438
                    and ATTR_NONCE in resp_attrs):
                # Stale nonce: adopt the fresh realm/nonce, retry once.
                self._realm = resp_attrs.get(ATTR_REALM, self._realm)
                self._nonce = resp_attrs[ATTR_NONCE]
                self._derive_key()
                retried_stale_nonce = True
                continue
            return resp_type, resp_attrs, resp_txn

    def allocate(self) -> tuple[str, int]:
        transport = _attr(ATTR_REQ_TRANSPORT, bytes([17, 0, 0, 0]))
        resp_type, attrs, txn = self._request(
            ALLOCATE_REQ, [transport], False)
        if resp_type == ALLOCATE_ERR:  # 401 challenge: realm + nonce
            if ATTR_REALM not in attrs or ATTR_NONCE not in attrs:
                raise RuntimeError("TURN allocate challenged without "
                                   "realm/nonce")
            self._set_challenge(attrs)
            resp_type, attrs, txn = self._request(
                ALLOCATE_REQ, [transport], True)
        if resp_type != ALLOCATE_OK:
            raise RuntimeError(f"TURN allocate failed: type={resp_type:#x} "
                               f"code={self._error_code(attrs)}")
        self.relayed = _parse_xor_addr(attrs[ATTR_XOR_RELAYED], txn)
        self.mapped = (_parse_xor_addr(attrs[ATTR_XOR_MAPPED], txn)
                       if ATTR_XOR_MAPPED in attrs else None)
        lifetime = (int.from_bytes(attrs[ATTR_LIFETIME][:4], "big")
                    if ATTR_LIFETIME in attrs else None)
        self.lifetime = lifetime
        self.lifetime_s = lifetime
        self._allocated_at = self._now()
        return self.relayed

    def refresh(self, lifetime_s: int = 600) -> int | None:
        """Refresh the allocation; lifetime_s=0 releases it. Returns
        the granted lifetime (stream API) and records it under both
        lifetime/lifetime_s for the refresh bookkeeping."""
        resp_type, attrs, _txn = self._request(
            REFRESH_REQ,
            [_attr(ATTR_LIFETIME, int(lifetime_s).to_bytes(4, "big"))],
            True)
        if resp_type != REFRESH_OK:
            raise RuntimeError(f"TURN Refresh failed: type={resp_type:#x} "
                               f"code={self._error_code(attrs)}")
        granted = (int.from_bytes(attrs[ATTR_LIFETIME][:4], "big")
                   if ATTR_LIFETIME in attrs else int(lifetime_s))
        self.lifetime = granted
        self.lifetime_s = granted
        self._allocated_at = self._now()
        return granted

    def maybe_refresh(self, margin_s: float = 60.0) -> bool:
        """Refresh if the allocation is inside the margin to expiry."""
        lifetime = getattr(self, "lifetime_s", None)
        if lifetime is None:
            lifetime = getattr(self, "lifetime", None)
        allocated_at = getattr(self, "_allocated_at", None)
        if not lifetime or allocated_at is None:
            return False
        remaining = allocated_at + lifetime - self._now()
        if remaining > min(margin_s, lifetime / 2):
            return False
        self.refresh(lifetime)
        return True

    def create_permission(self, peer: tuple[str, int]) -> None:
        txn = os.urandom(12)
        resp_type, attrs, _txn = self._request(
            CREATE_PERM_REQ, [_attr(ATTR_XOR_PEER, _xor_addr(peer, txn))],
            True)
        if resp_type != CREATE_PERM_OK:
            raise RuntimeError("TURN CreatePermission failed: "
                               f"type={resp_type:#x} "
                               f"code={self._error_code(attrs)}")

    def channel_bind(self, channel: int, peer: tuple[str, int]) -> None:
        txn = os.urandom(12)
        resp_type, attrs, _txn = self._request(CHANNEL_BIND_REQ, [
            _attr(ATTR_CHANNEL_NUMBER,
                  struct.pack(">HH", channel, 0)),
            _attr(ATTR_XOR_PEER, _xor_addr(peer, txn))], True)
        if resp_type != CHANNEL_BIND_OK:
            raise RuntimeError("TURN ChannelBind failed: "
                               f"type={resp_type:#x} "
                               f"code={self._error_code(attrs)}")
        self._channel_map()[channel] = peer

    def send(self, peer: tuple[str, int], data: bytes) -> None:
        txn = os.urandom(12)
        indication = stun_message(SEND_IND, txn, [
            _attr(ATTR_XOR_PEER, _xor_addr(peer, txn)),
            _attr(ATTR_DATA, data)])
        self.sock.sendto(indication, self.server)

    def send_channel(self, channel: int, data: bytes) -> None:
        if channel not in self._channel_map():
            raise RuntimeError("channel_bind before send_channel")
        self.sock.sendto(channel_data_frame(channel, data), self.server)

    def _parse_channel_data(
            self, raw: bytes) -> tuple[bytes, tuple[str, int] | None]:
        channel, length = struct.unpack(">HH", raw[:4])
        return raw[4:4 + length], self._channel_map().get(channel)

    def recv(self, timeout_s: float | None = None
             ) -> tuple[bytes, tuple[str, int] | None]:
        queue = self._queue()
        if queue:
            return queue.pop(0)
        deadline = self._now() + (getattr(self, "timeout", 5.0)
                                  if timeout_s is None else timeout_s)
        while True:
            frame = self._recv_any(deadline)
            if frame[0] == "data":
                return frame[1], frame[2]
            # Stray response (e.g. late Refresh OK): ignore, keep waiting.

    def drain(self, quiet_s: float = 0.05) -> int:
        """Drop buffered/arriving indications until quiet; returns count."""
        drained = len(self._queue())
        self._queue().clear()
        while True:
            try:
                self.recv(timeout_s=quiet_s)
                drained += 1
            except (TimeoutError, socket.timeout):
                return drained

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


class DirectTransport:
    """Direct UDP. Peer explicit (initiator) or learned per session
    (serve: begin_session() re-arms learning, so a new initiator
    socket/port between sessions is answered at its new address)."""

    def __init__(self, bind: tuple[str, int], peer: tuple[str, int] | None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(bind)
        self.peer = peer
        self.explicit_peer = peer is not None
        self.timeout = 10.0
        self.idle_timeout: float | None = None
        self._session_started = False

    @property
    def local_endpoint(self) -> tuple[str, int]:
        return self.sock.getsockname()

    def begin_session(self) -> None:
        self._session_started = False
        if not self.explicit_peer:
            self.peer = None

    def ensure_fresh(self) -> None:
        pass  # no allocation/permission to keep alive

    def send(self, data: bytes) -> None:
        if self.peer is None:
            raise RuntimeError("peer unknown until first datagram")
        self.sock.sendto(data, self.peer)

    def recv(self) -> bytes:
        wait = (self.idle_timeout if not self._session_started
                and self.idle_timeout is not None else self.timeout)
        deadline = time.monotonic() + wait
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("direct recv deadline exceeded")
            self.sock.settimeout(remaining)
            data, addr = self.sock.recvfrom(65535)
            if self.explicit_peer and addr != self.peer:
                continue
            if not self.explicit_peer and not self._session_started:
                self.peer = addr
            elif addr != self.peer:
                continue
            self._session_started = True
            return data

    def set_timeout(self, seconds: float) -> None:
        self.timeout = seconds
        self.sock.settimeout(seconds)

    def set_idle_timeout(self, seconds: float) -> None:
        self.idle_timeout = seconds

    def drain(self, quiet_s: float = 0.05) -> int:
        drained = 0
        self.sock.settimeout(quiet_s)
        try:
            while True:
                self.sock.recvfrom(65535)
                drained += 1
        except (TimeoutError, socket.timeout):
            return drained
        finally:
            self.sock.settimeout(self.timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


class TurnTransport:
    """Datagram transport over one TURN allocation.

    peer_relayed explicit (initiator, or serve fallback): permission
    created up front, indications from anyone else dropped.
    peer_relayed=None (serve): the peer is learned from the first
    Data indication of each session, a permission is created for it,
    and replies go to that exact relayed address. Learning again at
    the next session boundary tolerates an initiator that had to
    reallocate between hops; within a session the peer is locked.
    permission_ips pre-creates permissions (per-IP, port ignored)
    for relay IPs the peer may allocate from, so learning also
    works on servers that drop indications to allocations without a
    permission for the sender IP.
    """

    def __init__(self, client: TurnClient,
                 peer_relayed: tuple[str, int] | None = None,
                 clock=time.monotonic,
                 permission_ips: tuple[str, ...] = ()):
        self.client, self.peer = client, peer_relayed
        self.explicit_peer = peer_relayed is not None
        self.learned_peer: tuple[str, int] | None = None
        self.timeout = 10.0
        self.idle_timeout: float | None = None
        self.recv_slice_s = 15.0  # idle-refresh cadence while waiting
        self._clock = clock
        self._session_started = False
        self._peer_locked = self.explicit_peer
        self._permission_at: float | None = None
        self.permission_ips = tuple(permission_ips)
        for ip in self.permission_ips:
            client.create_permission((ip, 3478))  # port ignored: per-IP
            self._permission_at = clock()
        if self.explicit_peer:
            client.create_permission(peer_relayed)
            self._permission_at = clock()

    def begin_session(self) -> None:
        self._session_started = False
        self._peer_locked = self.explicit_peer
        self.ensure_fresh()

    def ensure_fresh(self) -> None:
        """Keep allocation + permission alive across a long hop/idle."""
        maybe = getattr(self.client, "maybe_refresh", None)
        if maybe is not None:
            maybe()
        if (self._permission_at is not None
                and self._clock() - self._permission_at
                >= PERMISSION_REFRESH_S
                and (self.peer is not None or self.permission_ips)):
            for ip in self.permission_ips:
                self.client.create_permission((ip, 3478))
            if self.peer is not None:
                self.client.create_permission(self.peer)
            self._permission_at = self._clock()

    def send(self, data: bytes) -> None:
        if self.peer is None:
            raise RuntimeError("peer unknown until first Data indication")
        self.ensure_fresh()
        self.client.send(self.peer, data)

    def recv(self) -> bytes:
        wait = (self.idle_timeout if not self._session_started
                and self.idle_timeout is not None else self.timeout)
        deadline = self._clock() + wait
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise TimeoutError("TURN recv deadline exceeded")
            try:
                # Slice the wait so an idle serve refreshes its
                # allocation instead of expiring while waiting for
                # the operator to start the initiator.
                data, addr = self.client.recv(
                    timeout_s=min(remaining, self.recv_slice_s))
            except (TimeoutError, socket.timeout):
                if self._clock() >= deadline:
                    raise TimeoutError("TURN recv deadline exceeded")
                self.ensure_fresh()
                continue
            if self.explicit_peer and addr != self.peer:
                continue
            if not self._peer_locked:
                if addr != self.peer:
                    self.peer = addr
                    self.learned_peer = addr
                    self.client.create_permission(addr)
                    self._permission_at = self._clock()
                self._peer_locked = True
            elif addr != self.peer:
                continue
            self._session_started = True
            return data

    def set_timeout(self, seconds: float) -> None:
        self.timeout = seconds
        setter = getattr(self.client, "set_timeout", None)
        if setter is not None:
            setter(seconds)
        else:
            self.client.sock.settimeout(seconds)

    def set_idle_timeout(self, seconds: float) -> None:
        self.idle_timeout = seconds

    def drain(self, quiet_s: float = 0.05) -> int:
        drain = getattr(self.client, "drain", None)
        return drain(quiet_s) if drain is not None else 0

    def close(self) -> None:
        try:
            self.client.refresh(0)  # release the allocation
        except Exception:
            pass
        close = getattr(self.client, "close", None)
        if close is not None:
            close()


def send_message(transport, message: bytes, msg_id: int) -> None:
    for datagram in fragment(message, msg_id):
        transport.send(datagram)


def recv_message(transport) -> bytes:
    reassembler = Reassembler()
    while True:
        message = reassembler.feed(transport.recv())
        if message is not None:
            return message


# --- probe / serve: PQ handshake + AEAD echo measurement ---
def _aead(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    return ChaCha20Poly1305(key)


def probe(transport, identity_public_raw: bytes, trials: int = 30,
          payload_bytes: int = 1024,
          client_identity_private=None,
          hybrid_identity_public_raw: bytes | None = None,
          client_hybrid_identity_private=None) -> dict:
    """One hop: hybrid handshake, then AEAD echo RTT/integrity trials.

    With client_identity_private, also sends a pinned-client auth
    proof (see hybrid_handshake.client_finish_authenticated); the
    relay must be serving with pinned_client_publics. With
    hybrid_identity_public_raw (1984-byte Ed25519+ML-DSA-65 pin) the
    v2 path is used instead: dual-verified relay, and with
    client_hybrid_identity_private a dual-signed CA2 proof (relay
    must serve with pinned_hybrid_client_publics). Mixing classical
    and hybrid identity options is refused, never degraded. Default
    is the anonymous v1 path, unchanged."""
    hybrid = hybrid_identity_public_raw is not None
    if client_hybrid_identity_private is not None and not hybrid:
        raise HandshakeError(
            "hybrid client identity requires the hybrid relay pin "
            "(no classical fallback)")
    if hybrid and client_identity_private is not None:
        raise HandshakeError(
            "classical client identity on the hybrid v2 path refused")
    state = client_start((SUITE_V2,) if hybrid else (SUITE,))
    started = time.perf_counter()
    send_message(transport, state.hello.encode(), 1)
    server_hello = recv_message(transport)
    proof = None
    if hybrid and client_hybrid_identity_private is not None:
        session_key, confirm, proof = client_finish_hybrid_authenticated(
            state, server_hello, hybrid_identity_public_raw,
            client_hybrid_identity_private)
    elif hybrid:
        session_key, confirm = client_finish_hybrid_identity(
            state, server_hello, hybrid_identity_public_raw)
    elif client_identity_private is None:
        session_key, confirm = client_finish(
            state, server_hello, identity_public_raw)
    else:
        session_key, confirm, proof = client_finish_authenticated(
            state, server_hello, identity_public_raw,
            client_identity_private)
    handshake_ms = (time.perf_counter() - started) * 1e3
    send_message(transport, confirm, 2)
    if proof is not None:
        send_message(transport, proof, 4)
    aead, rtts, failures = _aead(session_key), [], 0
    payload = os.urandom(payload_bytes)
    for trial in range(trials):
        nonce = trial.to_bytes(12, "big")
        t0 = time.perf_counter()
        send_message(transport, aead.encrypt(nonce, payload, b"echo"), 3)
        try:
            echoed = aead.decrypt(nonce, recv_message(transport), b"echo")
            if echoed != payload:
                failures += 1
            else:
                rtts.append((time.perf_counter() - t0) * 1e3)
        except Exception:
            failures += 1
    return {"handshake_ms": round(handshake_ms, 3),
            "client_authenticated": proof is not None,
            "identity_hybrid": hybrid,
            "trials": trials,
            "echo_ok": len(rtts), "echo_failures": failures,
            "rtt_p50_ms": round(statistics.median(rtts), 3) if rtts else None,
            "rtt_p95_ms": round(sorted(rtts)[max(0, int(len(rtts) * 0.95) - 1)], 3)
            if rtts else None,
            "integrity_ok": failures == 0 and len(rtts) == trials}


def serve_once(transport, identity_private, trials: int = 30,
               pinned_client_publics=None,
               hybrid_identity_private=None,
               pinned_hybrid_client_publics=None) -> None:
    """Serve one probe. With pinned_client_publics, acceptance is
    fail-closed via server_accept_authenticated (confirm + pinned
    proof); an anonymous/unpinned client is rejected before any echo.
    With hybrid_identity_private the v2 dual-identity path is served
    instead (identity_private is then unused); acceptance with
    pinned_hybrid_client_publics is via
    server_accept_hybrid_authenticated. Classical pins on the v2
    path (or hybrid pins on v1) are refused. Default (all None) is
    the anonymous v1 path, unchanged."""
    if pinned_hybrid_client_publics is not None \
            and hybrid_identity_private is None:
        raise HandshakeError(
            "hybrid client pins require a hybrid relay identity")
    if hybrid_identity_private is not None \
            and pinned_client_publics is not None:
        raise HandshakeError(
            "classical client pins refused on the hybrid v2 path")
    client_hello = recv_message(transport)
    if hybrid_identity_private is not None:
        result = server_respond_hybrid_identity(
            client_hello, hybrid_identity_private)
    else:
        result = server_respond(client_hello, identity_private)
    send_message(transport, result.hello.encode(), 1)
    confirm = recv_message(transport)
    if pinned_hybrid_client_publics is not None:
        server_accept_hybrid_authenticated(
            result, hybrid_identity_private.public_raw, confirm,
            recv_message(transport), pinned_hybrid_client_publics)
    elif pinned_client_publics is None:
        server_verify_client_confirm(result.session_key, confirm)
    else:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        relay_public = identity_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        server_accept_authenticated(
            result, relay_public, confirm, recv_message(transport),
            pinned_client_publics)
    aead = _aead(result.session_key)
    for trial in range(trials):
        nonce = trial.to_bytes(12, "big")
        payload = aead.decrypt(nonce, recv_message(transport), b"echo")
        send_message(transport, aead.encrypt(nonce, payload, b"echo"), 3)


# --- config gate / tier classification (fail-closed) ---
def check_config(endpoints: list[str], transport: str,
                 env: dict | None = None) -> list[str]:
    """Missing gate items; empty list = ready. No network touched."""
    env = os.environ if env is None else env
    missing = []
    if len(endpoints) != 3:
        missing.append("3 underlying node endpoints (--endpoint host:port "
                       "x3: mapped/srflx of initiator, middle, exit on "
                       "distinct networks; never relayed addresses)")
    for endpoint in endpoints:
        host, _, port = endpoint.rpartition(":")
        if not host or not port.isdigit():
            missing.append(f"endpoint malformed: {endpoint!r}")
    if transport == "turn":
        # Either a Cloudflare TURN key (vault env; ephemeral credentials
        # are generated by cloudflare_turn) or pre-generated ephemeral
        # AEGIS_TURN_* credentials. Partial/ambiguous config blocks.
        import cloudflare_turn
        missing.extend(cloudflare_turn.missing_turn_gate_items(env))
        try:
            turn_transport_from_env(env)
        except ValueError as exc:
            missing.append(str(exc))
    elif transport != "direct":
        missing.append(f"unknown transport {transport!r} (direct|turn)")
    return missing


def classify_tier(endpoints: list[str], distinct_networks_attested: bool,
                  transport: str = "direct",
                  relay_ratified: bool = False) -> dict:
    """Tier on the underlying nodes (mapped/srflx), not on relayed
    addresses: allocations from one TURN service share the relay IP
    and would read as one host. The relay route is declared, and
    without Lucas's ratification it never counts as WAN."""
    hosts = [e.rpartition(":")[0].strip("[]") for e in endpoints]
    loopback = any(h == "localhost" or
                   (_is_ip(h) and ipaddress.ip_address(h).is_loopback)
                   for h in hosts)
    distinct = len(set(endpoints)) == 3 and len(set(hosts)) == 3
    relay_route = transport == "turn"
    underlying_ok = bool(distinct and not loopback
                         and distinct_networks_attested)
    is_wan = bool(underlying_ok and (not relay_route or relay_ratified))
    if is_wan:
        tier_name, warning = "wan_3node", None
    elif underlying_ok and relay_route:
        tier_name = "wan_3node_relay_unratified"
        warning = ("Relay route measured over 3 distinct underlying "
                   "nodes, but relay as a route is not ratified by "
                   "Lucas: not a PASS_WAN claim.")
    else:
        tier_name = "local_only"
        warning = ("Not a WAN measurement: needs 3 distinct "
                   "non-loopback underlying node endpoints + operator "
                   "attestation of distinct networks.")
    return {"tier": tier_name,
            "is_wan_measurement": is_wan,
            "relay_route": relay_route,
            "relay_ratification": (
                "not_applicable_direct" if not relay_route else
                "operator_attested_ratified" if relay_ratified else
                "pending_lucas_decision"),
            "underlying_conditions_met": underlying_ok,
            "warning": warning}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--endpoint", action="append", default=[])
    parser.add_argument("--transport", default="direct",
                        choices=["direct", "turn"])
    parser.add_argument("--turn-transport", default=None,
                        choices=list(TURN_TRANSPORTS),
                        help="TURN control transport (default: "
                             "AEGIS_TURN_TRANSPORT env or udp)")
    parser.add_argument("--distinct-networks-attested", action="store_true")
    parser.add_argument("--relay-ratified", action="store_true",
                        help="only if Lucas ratified relay as a route")
    args = parser.parse_args(argv)
    env = dict(os.environ)
    if args.turn_transport:
        env["AEGIS_TURN_TRANSPORT"] = args.turn_transport
    missing = check_config(args.endpoint, args.transport, env=env)
    report = {"ready": not missing, "missing_gate_items": missing,
              "turn_transport": (args.turn_transport
                                 or env.get("AEGIS_TURN_TRANSPORT")
                                 or "udp"),
              **classify_tier(args.endpoint,
                              args.distinct_networks_attested,
                              transport=args.transport,
                              relay_ratified=args.relay_ratified)}
    print(json.dumps(report, indent=2))
    return 0 if not missing else 2


if __name__ == "__main__":
    raise SystemExit(main())
