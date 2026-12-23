#!/usr/bin/env python3
"""WAN 3-node harness: PQ handshake + AEAD echo over direct UDP or TURN.

Ready to run the moment Lucas provides the gate items (TURN key in the
vault/env of each node, or Tailscale/WireGuard addresses for 3 nodes on
distinct networks). Until then `--check-config` exits 2 (BLOCKED) and
lists exactly what is missing; it never invents a WAN number.

Transports (datagram): direct UDP (public/Tailscale/WireGuard address)
or TURN relay (RFC 8656 subset: Allocate with long-term credentials,
CreatePermission, Send/Data indications). Credentials come only from
env (AEGIS_TURN_USERNAME / AEGIS_TURN_PASSWORD) and are never logged
or written to the report. Loopback/same-host runs are labelled
local_only; is_wan_measurement requires 3 distinct non-loopback
endpoints plus the operator's distinct-networks attestation.

Campaign criterion (pre-declared in CRITERIO.md): 30/30 hybrid
handshakes per hop, AEAD echo integrity 100%, p50/p95 RTT + goodput
reported with failures kept. No 95%/anonymity/ZK claim.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac as hmac_mod
import ipaddress
import json
import os
import socket
import statistics
import struct
import sys
import time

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
CREATE_PERM_REQ, CREATE_PERM_OK = 0x0008, 0x0108
SEND_IND, DATA_IND = 0x0016, 0x0017
ATTR_USERNAME, ATTR_MI, ATTR_ERROR = 0x0006, 0x0008, 0x0009
ATTR_XOR_PEER, ATTR_DATA, ATTR_REALM, ATTR_NONCE = 0x0012, 0x0013, 0x0014, 0x0015
ATTR_XOR_RELAYED, ATTR_LIFETIME, ATTR_REQ_TRANSPORT = 0x0016, 0x000D, 0x0019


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


def _parse_xor_addr(value: bytes) -> tuple[str, int]:
    _zero, family, xport, xip = struct.unpack(">BBHI", value[:8])
    if family != 0x01:
        raise ValueError("non-IPv4 XOR address")
    return (str(ipaddress.ip_address(xip ^ STUN_MAGIC)),
            xport ^ (STUN_MAGIC >> 16))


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


class TurnClient:
    """Minimal TURN client; credentials from caller (env), never logged."""

    def __init__(self, server: tuple[str, int], username: str,
                 password: str, timeout: float = 5.0):
        self.server, self.username, self._password = server, username, password
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)
        self.relayed: tuple[str, int] | None = None
        self._realm = self._nonce = None
        self._key: bytes | None = None

    def _request(self, msg_type: int, attrs: list[bytes],
                 authenticated: bool) -> tuple[int, dict[int, bytes]]:
        txn = os.urandom(12)
        extra = []
        if authenticated:
            if self._key is None:
                raise RuntimeError("allocate before authenticated requests")
            extra = [_attr(ATTR_USERNAME, self.username.encode()),
                     _attr(ATTR_REALM, self._realm),
                     _attr(ATTR_NONCE, self._nonce)]
        self.sock.sendto(stun_message(msg_type, txn, attrs + extra,
                                      self._key if authenticated else None),
                         self.server)
        raw, _ = self.sock.recvfrom(65535)
        resp_type, _txn, resp_attrs = parse_stun(raw)
        return resp_type, resp_attrs

    def allocate(self) -> tuple[str, int]:
        transport = _attr(ATTR_REQ_TRANSPORT, bytes([17, 0, 0, 0]))
        resp_type, attrs = self._request(ALLOCATE_REQ, [transport], False)
        if resp_type == ALLOCATE_ERR:  # 401 challenge: realm + nonce
            self._realm, self._nonce = attrs[ATTR_REALM], attrs[ATTR_NONCE]
            self._key = hashlib.md5(
                f"{self.username}:{self._realm.decode()}:{self._password}"
                .encode()).digest()
            resp_type, attrs = self._request(ALLOCATE_REQ, [transport], True)
        if resp_type != ALLOCATE_OK:
            raise RuntimeError(f"TURN allocate failed: type={resp_type:#x}")
        self.relayed = _parse_xor_addr(attrs[ATTR_XOR_RELAYED])
        return self.relayed

    def create_permission(self, peer: tuple[str, int]) -> None:
        txn = os.urandom(12)
        resp_type, _ = self._request(
            CREATE_PERM_REQ, [_attr(ATTR_XOR_PEER, _xor_addr(peer, txn))],
            True)
        if resp_type != CREATE_PERM_OK:
            raise RuntimeError("TURN CreatePermission failed")

    def send(self, peer: tuple[str, int], data: bytes) -> None:
        txn = os.urandom(12)
        indication = stun_message(SEND_IND, txn, [
            _attr(ATTR_XOR_PEER, _xor_addr(peer, txn)),
            _attr(ATTR_DATA, data)])
        self.sock.sendto(indication, self.server)

    def recv(self) -> tuple[bytes, tuple[str, int]]:
        raw, _ = self.sock.recvfrom(65535)
        msg_type, _txn, attrs = parse_stun(raw)
        if msg_type != DATA_IND:
            raise RuntimeError(f"expected Data indication, got {msg_type:#x}")
        return attrs[ATTR_DATA], _parse_xor_addr(attrs[ATTR_XOR_PEER])


class DirectTransport:
    def __init__(self, bind: tuple[str, int], peer: tuple[str, int] | None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(bind)
        self.peer = peer

    def send(self, data: bytes) -> None:
        if self.peer is None:
            raise RuntimeError("peer unknown until first datagram")
        self.sock.sendto(data, self.peer)

    def recv(self) -> bytes:
        data, addr = self.sock.recvfrom(65535)
        if self.peer is None:
            self.peer = addr
        return data

    def set_timeout(self, seconds: float) -> None:
        self.sock.settimeout(seconds)


class TurnTransport:
    def __init__(self, client: TurnClient, peer_relayed: tuple[str, int]):
        self.client, self.peer = client, peer_relayed
        client.create_permission(peer_relayed)

    def send(self, data: bytes) -> None:
        self.client.send(self.peer, data)

    def recv(self) -> bytes:
        data, _addr = self.client.recv()
        return data

    def set_timeout(self, seconds: float) -> None:
        self.client.sock.settimeout(seconds)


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
        missing.append("3 node endpoints (--endpoint host:port x3: "
                       "initiator, middle, exit on distinct networks)")
    for endpoint in endpoints:
        host, _, port = endpoint.rpartition(":")
        if not host or not port.isdigit():
            missing.append(f"endpoint malformed: {endpoint!r}")
    if transport == "turn":
        if not env.get("AEGIS_TURN_SERVER"):
            missing.append("AEGIS_TURN_SERVER env (turn host:port) -- "
                           "Cloudflare/Metered TURN key is Lucas's gate: "
                           "create it in the dashboard, store in vault/env, "
                           "never in chat/repo")
        for name in ("AEGIS_TURN_USERNAME", "AEGIS_TURN_PASSWORD"):
            if not env.get(name):
                missing.append(f"{name} env (from vault, never chat/repo)")
    elif transport != "direct":
        missing.append(f"unknown transport {transport!r} (direct|turn)")
    return missing


def classify_tier(endpoints: list[str], distinct_networks_attested: bool) -> dict:
    hosts = [e.rpartition(":")[0] for e in endpoints]
    loopback = any(ipaddress.ip_address(h).is_loopback
                   for h in hosts if _is_ip(h))
    distinct = len(set(endpoints)) == 3 and len(set(hosts)) == 3
    is_wan = bool(distinct and not loopback and distinct_networks_attested)
    return {"tier": "wan_3node" if is_wan else "local_only",
            "is_wan_measurement": is_wan,
            "warning": None if is_wan else
            "Not a WAN measurement: needs 3 distinct non-loopback "
            "endpoints + operator attestation of distinct networks."}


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
    parser.add_argument("--distinct-networks-attested", action="store_true")
    args = parser.parse_args(argv)
    missing = check_config(args.endpoint, args.transport)
    report = {"ready": not missing, "missing_gate_items": missing,
              **classify_tier(args.endpoint,
                              args.distinct_networks_attested)}
    print(json.dumps(report, indent=2))
    return 0 if not missing else 2


if __name__ == "__main__":
    raise SystemExit(main())
