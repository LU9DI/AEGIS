#!/usr/bin/env python3
"""AEGIS hybrid handshake: X25519 + ML-KEM-768, fail-closed.

Research slice (experiments/; not imported by the package, not wired
into the default path). One suite only; there is no classical-only or
PQ-only fallback, so a downgrade offer is rejected before any key is
derived. Session secret = HKDF-SHA256(ss_x25519 || ss_mlkem768) with
the full transcript as salt; the relay signs the transcript with its
pinned Ed25519 identity and both sides confirm with HMACs, so tampering
with any field (offer list, nonce, key, ciphertext) breaks the
handshake instead of silently changing the key.

Requires cryptography>=50 (onion-lab extra; ML-KEM landed in 47/48).
No WAN/ZK/anonymity claim: this is key agreement between two nodes.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
        MLKEM768PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as exc:  # fail closed, never degrade to classical-only
    raise ImportError(
        "hybrid handshake requires cryptography>=50 (onion-lab extra); "
        "refusing to fall back to X25519-only"
    ) from exc

SUITE = b"aegis-hybrid-x25519-mlkem768-v1"
X25519_LEN = 32
MLKEM_PK_LEN = 1184   # FIPS 203 ML-KEM-768
MLKEM_CT_LEN = 1088
NONCE_LEN = 32
CONFIRM_LEN = 32
_P25519 = (1 << 255) - 19


class HandshakeError(ValueError):
    """Any downgrade, malformed field, or authentication failure."""


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _raw_x25519_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _check_x25519_public(raw: bytes, label: str) -> X25519PublicKey:
    if len(raw) != X25519_LEN:
        raise HandshakeError(f"{label}: X25519 public key must be 32 bytes")
    # Canonical encoding only: X25519 masks the top bit and reduces u
    # mod p, so aliases of one key must not pass as distinct keys.
    if int.from_bytes(raw, "little") >= _P25519:
        raise HandshakeError(f"{label}: non-canonical X25519 public key")
    return X25519PublicKey.from_public_bytes(raw)


def _x25519_shared(private: X25519PrivateKey, peer_raw: bytes,
                   label: str) -> bytes:
    try:
        shared = private.exchange(_check_x25519_public(peer_raw, label))
    except ValueError as exc:
        raise HandshakeError(f"{label}: low-order X25519 public key") from exc
    if shared == bytes(32):  # low-order point
        raise HandshakeError(f"{label}: low-order X25519 public key")
    return shared


def _check_offer(offered: tuple[bytes, ...]) -> None:
    if offered != (SUITE,):
        raise HandshakeError(
            f"downgrade rejected: offered suites {offered!r}, "
            f"only {SUITE!r} is accepted")


def _transcript(client_hello: bytes, server_hello: bytes) -> bytes:
    return hashlib.sha256(
        b"aegis-hybrid-transcript-v1\x00" + client_hello
        + b"\x00" + server_hello).digest()


@dataclass
class ClientHello:
    offered: tuple[bytes, ...]
    nonce: bytes
    x25519_public: bytes
    mlkem_public: bytes

    def encode(self) -> bytes:
        offer = b",".join(self.offered)
        return (b"CH1" + len(offer).to_bytes(2, "big") + offer
                + self.nonce + self.x25519_public + self.mlkem_public)

    @classmethod
    def decode(cls, raw: bytes) -> "ClientHello":
        fixed = 3 + 2 + NONCE_LEN + X25519_LEN + MLKEM_PK_LEN
        if len(raw) < fixed or not raw.startswith(b"CH1"):
            raise HandshakeError("malformed client hello")
        offer_len = int.from_bytes(raw[3:5], "big")
        if len(raw) != fixed + offer_len:
            raise HandshakeError("client hello length mismatch")
        offer = raw[5:5 + offer_len]
        rest = raw[5 + offer_len:]
        return cls(tuple(offer.split(b",")) if offer else (),
                   rest[:NONCE_LEN],
                   rest[NONCE_LEN:NONCE_LEN + X25519_LEN],
                   rest[NONCE_LEN + X25519_LEN:])


@dataclass
class ServerHello:
    suite: bytes
    nonce: bytes
    x25519_public: bytes
    mlkem_ciphertext: bytes
    signature: bytes          # Ed25519 over transcript, relay identity
    confirm: bytes            # HMAC(session_key, "server-confirm")

    def encode(self) -> bytes:
        return (b"SH1" + len(self.suite).to_bytes(2, "big") + self.suite
                + self.nonce + self.x25519_public + self.mlkem_ciphertext
                + self.signature + self.confirm)

    @classmethod
    def decode(cls, raw: bytes) -> "ServerHello":
        fixed = 3 + 2 + NONCE_LEN + X25519_LEN + MLKEM_CT_LEN + 64 + CONFIRM_LEN
        if len(raw) < fixed or not raw.startswith(b"SH1"):
            raise HandshakeError("malformed server hello")
        suite_len = int.from_bytes(raw[3:5], "big")
        if len(raw) != fixed + suite_len:
            raise HandshakeError("server hello length mismatch")
        suite = raw[5:5 + suite_len]
        rest = raw[5 + suite_len:]
        return cls(suite, rest[:NONCE_LEN],
                   rest[NONCE_LEN:NONCE_LEN + X25519_LEN],
                   rest[NONCE_LEN + X25519_LEN:
                        NONCE_LEN + X25519_LEN + MLKEM_CT_LEN],
                   rest[-64 - CONFIRM_LEN:-CONFIRM_LEN],
                   rest[-CONFIRM_LEN:])


@dataclass
class ClientState:
    _x25519_private: X25519PrivateKey = field(repr=False)
    _mlkem_private: MLKEM768PrivateKey = field(repr=False)
    hello: ClientHello = None  # type: ignore[assignment]


def client_start(offered: tuple[bytes, ...] = (SUITE,)) -> ClientState:
    _check_offer(offered)  # never even offer a downgrade suite
    x_priv = X25519PrivateKey.generate()
    kem_priv = MLKEM768PrivateKey.generate()
    hello = ClientHello(offered, os.urandom(NONCE_LEN),
                        _raw_x25519_public(x_priv),
                        kem_priv.public_key().public_bytes_raw())
    return ClientState(x_priv, kem_priv, hello)


@dataclass
class ServerResult:
    hello: ServerHello
    session_key: bytes = field(repr=False)


def server_respond(client_hello_raw: bytes,
                   identity_private: Ed25519PrivateKey) -> ServerResult:
    hello = ClientHello.decode(client_hello_raw)
    _check_offer(hello.offered)
    if len(hello.mlkem_public) != MLKEM_PK_LEN:
        raise HandshakeError("ML-KEM-768 public key must be 1184 bytes")
    try:
        kem_public = MLKEM768PublicKey.from_public_bytes(hello.mlkem_public)
        ss_pq, ciphertext = kem_public.encapsulate()
    except Exception as exc:
        raise HandshakeError("invalid ML-KEM-768 public key") from exc
    x_priv = X25519PrivateKey.generate()
    ss_x = _x25519_shared(x_priv, hello.x25519_public, "client")
    server_hello = ServerHello(SUITE, os.urandom(NONCE_LEN),
                               _raw_x25519_public(x_priv), ciphertext,
                               b"", b"")
    # Transcript excludes signature/confirm (they authenticate it).
    unsigned = ServerHello(SUITE, server_hello.nonce,
                           server_hello.x25519_public, ciphertext,
                           bytes(64), bytes(CONFIRM_LEN)).encode()
    transcript = _transcript(client_hello_raw, unsigned)
    session_key = _hkdf(ss_x + ss_pq, transcript, SUITE)
    server_hello.signature = identity_private.sign(transcript)
    server_hello.confirm = hmac.new(session_key, b"server-confirm",
                                    hashlib.sha256).digest()
    return ServerResult(server_hello, session_key)


def client_finish(state: ClientState, server_hello_raw: bytes,
                  identity_public_raw: bytes) -> tuple[bytes, bytes]:
    """Returns (session_key, client_confirm). Verifies pin + confirm."""
    hello = ServerHello.decode(server_hello_raw)
    if hello.suite != SUITE:
        raise HandshakeError(f"downgrade rejected: server chose {hello.suite!r}")
    unsigned = ServerHello(hello.suite, hello.nonce, hello.x25519_public,
                           hello.mlkem_ciphertext, bytes(64),
                           bytes(CONFIRM_LEN)).encode()
    transcript = _transcript(state.hello.encode(), unsigned)
    if len(identity_public_raw) != 32:
        raise HandshakeError("relay identity public key must be 32 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(
            identity_public_raw).verify(hello.signature, transcript)
    except InvalidSignature as exc:
        raise HandshakeError("relay identity signature mismatch") from exc
    ss_x = _x25519_shared(state._x25519_private, hello.x25519_public,
                          "server")
    try:
        ss_pq = state._mlkem_private.decapsulate(hello.mlkem_ciphertext)
    except Exception as exc:
        raise HandshakeError("ML-KEM-768 decapsulation failed") from exc
    session_key = _hkdf(ss_x + ss_pq, transcript, SUITE)
    expected = hmac.new(session_key, b"server-confirm",
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, hello.confirm):
        raise HandshakeError("server key confirmation mismatch")
    client_confirm = hmac.new(session_key, b"client-confirm",
                              hashlib.sha256).digest()
    return session_key, client_confirm


def server_verify_client_confirm(session_key: bytes,
                                 client_confirm: bytes) -> None:
    expected = hmac.new(session_key, b"client-confirm",
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, client_confirm):
        raise HandshakeError("client key confirmation mismatch")
