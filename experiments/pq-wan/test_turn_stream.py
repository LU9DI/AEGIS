"""Offline tests for TURN over TCP/TLS stream transport (wan3_harness).

Fake stream server over socketpair: no network, no real credentials,
no WAN claim. Covers the 401 -> authenticated allocate flow, stream
framing under partial/coalesced reads, ChannelData padding,
CreatePermission/Send/Data, Refresh/release, stale-nonce retry, and
the HTTPS_PROXY CONNECT dial (credentials never in errors). The UDP
default must stay UDP.
"""
import base64
import os
import socket
import struct
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import wan3_campaign as camp  # noqa: E402
import wan3_harness as wan3  # noqa: E402

RELAYED = ("192.0.2.10", 49152)  # TEST-NET-1, documentation only
PEER = ("192.0.2.20", 50000)


class FakeTurnStreamServer:
    """TURN logic on one end of a socketpair, framed by header length.

    Replies are dribbled out in tiny chunks (partial framing) unless
    chunk=None. Records what the client sent for assertions."""

    def __init__(self, chunk=3, stale_nonce_once=False,
                 data_before_perm_ok=False):
        self.client_end, self.server_end = socket.socketpair()
        self.server_end.settimeout(10)
        self.chunk = chunk
        self.stale_nonce_once = stale_nonce_once
        self.data_before_perm_ok = data_before_perm_ok
        self.buf = b""
        self.requested_transports = []
        self.permissions = []
        self.channel_binds = []
        self.refreshes = []
        self.raw_frames = []
        self.authenticated_allocates = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    # -- framing (independent re-implementation for the fake) --
    def _read_frame(self):
        while len(self.buf) < 4:
            data = self.server_end.recv(65535)
            if not data:
                raise ConnectionError("client closed")
            self.buf += data
        first, length = struct.unpack(">HH", self.buf[:4])
        total = (4 + length) if first & 0xC000 == 0x4000 else (20 + length)
        padded = total + ((-total) % 4)
        while len(self.buf) < padded:
            data = self.server_end.recv(65535)
            if not data:
                raise ConnectionError("client closed")
            self.buf += data
        frame, rest = self.buf[:padded], self.buf[padded:]
        self.buf = rest
        self.raw_frames.append(frame)
        return frame[:total]

    def _send(self, payload: bytes):
        payload = payload + bytes((-len(payload)) % 4)
        if self.chunk is None:
            self.server_end.sendall(payload)
            return
        for i in range(0, len(payload), self.chunk):
            self.server_end.sendall(payload[i:i + self.chunk])

    def _error(self, msg_type, txn, code, reason, extra=()):
        return wan3.stun_message(msg_type, txn, [
            wan3._attr(wan3.ATTR_ERROR,
                       bytes([0, 0, code // 100, code % 100]) + reason),
            *extra])

    def _serve(self):
        try:
            while True:
                frame = self._read_frame()
                first = struct.unpack(">H", frame[:2])[0]
                if first & 0xC000 == 0x4000:  # ChannelData: echo it back
                    length = struct.unpack(">H", frame[2:4])[0]
                    self._send(struct.pack(">HH", first, length)
                               + frame[4:4 + length])
                    continue
                msg_type, txn, attrs = wan3.parse_stun(frame)
                if msg_type == wan3.ALLOCATE_REQ:
                    self.requested_transports.append(
                        attrs[wan3.ATTR_REQ_TRANSPORT][0])
                    if wan3.ATTR_USERNAME not in attrs:
                        self._send(self._error(
                            wan3.ALLOCATE_ERR, txn, 401, b"Unauthorized", [
                                wan3._attr(wan3.ATTR_REALM, b"aegis-test"),
                                wan3._attr(wan3.ATTR_NONCE, b"nonce-1")]))
                    elif self.stale_nonce_once:
                        self.stale_nonce_once = False
                        self._send(self._error(
                            wan3.ALLOCATE_ERR, txn, 438, b"Stale Nonce", [
                                wan3._attr(wan3.ATTR_REALM, b"aegis-test"),
                                wan3._attr(wan3.ATTR_NONCE, b"nonce-2")]))
                    else:
                        self.authenticated_allocates += 1
                        assert attrs[wan3.ATTR_NONCE] in (b"nonce-1",
                                                          b"nonce-2")
                        assert wan3.ATTR_MI in attrs
                        self._send(wan3.stun_message(wan3.ALLOCATE_OK, txn, [
                            wan3._attr(wan3.ATTR_XOR_RELAYED,
                                       wan3._xor_addr(RELAYED, txn)),
                            wan3._attr(wan3.ATTR_XOR_MAPPED,
                                       wan3._xor_addr(("198.51.100.7", 9),
                                                      txn)),
                            wan3._attr(wan3.ATTR_LIFETIME,
                                       (600).to_bytes(4, "big"))]))
                elif msg_type == wan3.CREATE_PERM_REQ:
                    self.permissions.append(
                        wan3._parse_xor_addr(attrs[wan3.ATTR_XOR_PEER]))
                    if self.data_before_perm_ok:
                        # Data indication races ahead of the response;
                        # the client must queue it, not lose it.
                        self._send(wan3.stun_message(wan3.DATA_IND,
                                                     os.urandom(12), [
                            wan3._attr(wan3.ATTR_XOR_PEER,
                                       wan3._xor_addr(PEER, txn)),
                            wan3._attr(wan3.ATTR_DATA, b"raced")]))
                    self._send(wan3.stun_message(wan3.CREATE_PERM_OK,
                                                 txn, []))
                elif msg_type == wan3.CHANNEL_BIND_REQ:
                    channel = struct.unpack(
                        ">H", attrs[wan3.ATTR_CHANNEL_NUMBER][:2])[0]
                    self.channel_binds.append(
                        (channel,
                         wan3._parse_xor_addr(attrs[wan3.ATTR_XOR_PEER])))
                    self._send(wan3.stun_message(wan3.CHANNEL_BIND_OK,
                                                 txn, []))
                elif msg_type == wan3.SEND_IND:
                    peer = wan3._parse_xor_addr(attrs[wan3.ATTR_XOR_PEER])
                    self._send(wan3.stun_message(wan3.DATA_IND,
                                                 os.urandom(12), [
                        wan3._attr(wan3.ATTR_XOR_PEER,
                                   wan3._xor_addr(peer, txn)),
                        wan3._attr(wan3.ATTR_DATA, attrs[wan3.ATTR_DATA])]))
                elif msg_type == wan3.REFRESH_REQ:
                    lifetime = int.from_bytes(
                        attrs[wan3.ATTR_LIFETIME][:4], "big")
                    self.refreshes.append(lifetime)
                    self._send(wan3.stun_message(wan3.REFRESH_OK, txn, [
                        wan3._attr(wan3.ATTR_LIFETIME,
                                   lifetime.to_bytes(4, "big"))]))
                else:  # pragma: no cover - fake completeness guard
                    raise AssertionError(f"unexpected {msg_type:#x}")
        except (ConnectionError, OSError):
            pass

    def close(self):
        self.server_end.close()
        self.client_end.close()


def make_client(server, **kw):
    return wan3.TurnClient(("turn.example", 443), "user", "pass",
                           timeout=10, transport="tls",
                           stream_socket=server.client_end, **kw)


def test_allocate_401_then_authenticated_over_stream():
    server = FakeTurnStreamServer(chunk=1)  # 1-byte dribble: partial reads
    try:
        client = make_client(server)
        assert client.allocate() == RELAYED
        assert client.mapped == ("198.51.100.7", 9)
        assert client.lifetime == 600
        # REQUESTED-TRANSPORT stayed UDP (17) on both attempts.
        assert server.requested_transports == [17, 17]
        assert server.authenticated_allocates == 1
        client.close()
    finally:
        server.close()


def test_allocate_stale_nonce_retried_once():
    server = FakeTurnStreamServer(stale_nonce_once=True)
    try:
        client = make_client(server)
        assert client.allocate() == RELAYED
        assert server.authenticated_allocates == 1
        client.close()
    finally:
        server.close()


def test_create_permission_send_recv_and_refresh_release():
    server = FakeTurnStreamServer()
    try:
        client = make_client(server)
        client.allocate()
        client.create_permission(PEER)
        assert server.permissions == [PEER]
        client.send(PEER, b"hello relay")
        data, peer = client.recv()
        assert data == b"hello relay" and peer == PEER
        assert client.refresh(600) == 600
        assert client.refresh(0) == 0  # release
        assert server.refreshes == [600, 0]
        client.close()
    finally:
        server.close()


def test_channel_bind_and_channel_data_padding():
    server = FakeTurnStreamServer()
    try:
        client = make_client(server)
        client.allocate()
        client.channel_bind(0x4001, PEER)
        assert server.channel_binds == [(0x4001, PEER)]
        payload = b"odd-length!"  # 11 bytes -> 1 pad byte on the wire
        client.send_channel(0x4001, payload)
        data, peer = client.recv()
        assert data == payload and peer == PEER
        wire = [f for f in server.raw_frames
                if struct.unpack(">H", f[:2])[0] == 0x4001]
        assert len(wire) == 1
        assert len(wire[0]) == 16 and len(wire[0]) % 4 == 0
        assert wire[0][4:15] == payload and wire[0][15] == 0
        with pytest.raises(ValueError):
            wan3.channel_data_frame(0x3FFF, b"x")
        client.close()
    finally:
        server.close()


def test_data_indication_racing_response_is_queued():
    server = FakeTurnStreamServer(data_before_perm_ok=True)
    try:
        client = make_client(server)
        client.allocate()
        client.create_permission(PEER)  # must skip+queue the Data ind.
        data, peer = client.recv()
        assert data == b"raced" and peer == PEER
        client.close()
    finally:
        server.close()


def test_coalesced_frames_split_by_header_length():
    a, b = socket.socketpair()
    try:
        sock = wan3.TurnStreamSocket(a)
        m1 = wan3.stun_message(wan3.DATA_IND, b"\x01" * 12,
                               [wan3._attr(wan3.ATTR_DATA, b"one")])
        m2 = wan3.channel_data_frame(0x4002, b"two!!")  # needs padding
        b.sendall(m1 + m2 + bytes((-len(m2)) % 4))  # one coalesced write
        assert sock.recvfrom()[0] == m1
        assert sock.recvfrom()[0] == m2
    finally:
        a.close()
        b.close()


def test_bad_stream_frame_rejected():
    a, b = socket.socketpair()
    try:
        sock = wan3.TurnStreamSocket(a)
        b.sendall(b"\xc0\x00\x00\x00")  # top bits 11: neither STUN nor CD
        with pytest.raises(ValueError):
            sock.recvfrom()
    finally:
        a.close()
        b.close()


def _fake_proxy(status=200, leftover=b""):
    """Returns (connector, captured) simulating an HTTP CONNECT proxy."""
    client_end, proxy_end = socket.socketpair()
    captured = {"end": proxy_end, "responded": threading.Event()}

    def run():
        proxy_end.settimeout(10)
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += proxy_end.recv(4096)
        captured["request"] = buf.decode()
        proxy_end.sendall(
            f"HTTP/1.1 {status} X\r\n\r\n".encode() + leftover)
        captured["responded"].set()

    threading.Thread(target=run, daemon=True).start()

    def connector(addr):
        captured["proxy_addr"] = addr
        return client_end

    return connector, captured


def test_connect_dial_sends_auth_and_keeps_leftover():
    frame = wan3.stun_message(wan3.ALLOCATE_OK, b"\x02" * 12, [])
    connector, captured = _fake_proxy(leftover=frame[:7])
    sock = wan3.dial_turn_stream(
        ("turn.example", 443), "tcp",
        proxy_url="http://proxyuser:proxypass@proxy.example:3128",
        timeout=10, connector=connector)
    assert captured["proxy_addr"] == ("proxy.example", 3128)
    request = captured["request"]
    assert request.startswith("CONNECT turn.example:443 HTTP/1.1\r\n")
    token = base64.b64encode(b"proxyuser:proxypass").decode()
    assert f"Proxy-Authorization: Basic {token}" in request
    # Bytes past the CONNECT headers are framing input, not dropped.
    captured["end"].sendall(frame[7:])
    assert sock.recvfrom()[0] == frame
    sock.close()
    captured["end"].close()


def test_connect_failure_never_leaks_proxy_credentials():
    connector, captured = _fake_proxy(status=403)
    with pytest.raises(ConnectionError) as excinfo:
        wan3.dial_turn_stream(
            ("turn.example", 443), "tcp",
            proxy_url="http://proxyuser:proxypass@proxy.example:3128",
            timeout=10, connector=connector)
    assert "proxypass" not in str(excinfo.value)
    assert "proxyuser" not in str(excinfo.value)
    captured["end"].close()


def test_proxy_from_env_and_direct_override(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY",
                       "http://u:p@envproxy.example:3128")
    connector, captured = _fake_proxy()
    sock = wan3.dial_turn_stream(("turn.example", 443), "tcp",
                                 timeout=10, connector=connector)
    assert captured["proxy_addr"] == ("envproxy.example", 3128)
    sock.close()
    captured["end"].close()
    # proxy_url="" forces direct: connector gets the TURN server itself.
    seen = {}
    a, b = socket.socketpair()

    def direct_connector(addr):
        seen["addr"] = addr
        return a

    try:
        sock = wan3.dial_turn_stream(
            ("turn.example", 3478), "tcp", proxy_url="", timeout=10,
            connector=direct_connector)
        assert seen["addr"] == ("turn.example", 3478)
        sock.close()
    finally:
        b.close()


def test_default_transport_stays_udp_and_invalid_rejected():
    client = wan3.TurnClient(("turn.example", 3478), "u", "p")
    try:
        assert client.transport == "udp"
        assert client.sock.type == socket.SOCK_DGRAM
    finally:
        client.close()
    with pytest.raises(ValueError):
        wan3.TurnClient(("turn.example", 3478), "u", "p",
                        transport="quic")
    assert wan3.turn_transport_from_env({}) == "udp"
    assert wan3.turn_transport_from_env(
        {"AEGIS_TURN_TRANSPORT": "TLS"}) == "tls"
    with pytest.raises(ValueError):
        wan3.turn_transport_from_env({"AEGIS_TURN_TRANSPORT": "sctp"})


def test_parse_xor_addr_ipv6():
    # Real allocate via proxy egress returned an IPv6 XOR-MAPPED-ADDRESS.
    import ipaddress
    txn = bytes(range(12))
    addr = ipaddress.IPv6Address("2001:db8::1")
    mask = struct.pack(">I", wan3.STUN_MAGIC) + txn
    xip = bytes(b ^ m for b, m in zip(addr.packed, mask))
    value = struct.pack(">BBH", 0, 0x02, 3478 ^ (wan3.STUN_MAGIC >> 16))
    assert wan3._parse_xor_addr(value + xip, txn) == ("2001:db8::1", 3478)
    with pytest.raises(ValueError):
        wan3._parse_xor_addr(value + xip)  # txn required for IPv6


def test_check_config_and_campaign_gate_validate_turn_transport():
    env = {"AEGIS_TURN_SERVER": "turn.example:443",
           "AEGIS_TURN_USERNAME": "u", "AEGIS_TURN_PASSWORD": "p",
           "AEGIS_TURN_TRANSPORT": "tls"}
    endpoints = ["203.0.113.1:9000", "198.51.100.2:9000",
                 "192.0.2.3:9000"]
    assert wan3.check_config(endpoints, "turn", env=env) == []
    bad = {**env, "AEGIS_TURN_TRANSPORT": "sctp"}
    assert any("AEGIS_TURN_TRANSPORT" in item
               for item in wan3.check_config(endpoints, "turn", env=bad))
    config = camp.CampaignConfig(
        hops=[camp.Hop("initiator->middle", endpoints[1], "ab" * 32)],
        node_endpoints=endpoints, transport="turn",
        turn_transport="sctp", env=env)
    assert any("turn-transport" in item
               for item in camp.missing_gate_items(config))
    config.turn_transport = "tls"
    assert camp.missing_gate_items(config) == []
    assert camp.selected_turn_transport(config) == "tls"
    config.turn_transport = None
    assert camp.selected_turn_transport(config) == "tls"  # from env
