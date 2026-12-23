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

Client authentication (opt-in, fail-closed): the anonymous path above
does NOT authenticate the client -- anyone can confirm. A relay that
requires a known client must accept only via
``server_accept_authenticated``: the client signs the session
transcript + relay identity + its own long-term Ed25519 public key
(domain-separated), and the relay checks the signature against a
non-empty pinned set. Missing/malformed/unpinned/replayed proof is
rejected; there is no fallback to the anonymous path. A pinned
identity is stable, so the relay can link that client's sessions:
authentication is not anonymity (blind tokens/Privacy Pass remain the
unlinkable-credential follow-up).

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
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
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
CLIENT_AUTH_DOMAIN = b"aegis-hybrid-client-auth-v1\x00"
CLIENT_PROOF_LEN = 3 + 32 + 64  # b"CA1" || client_pub || Ed25519 sig
CLIENT_AUTH_PQ_DOMAIN = b"aegis-hybrid-client-auth-v2\x00"
MLDSA65_PK_LEN = 1952  # FIPS 204 ML-DSA-65
MLDSA65_SIG_LEN = 3309
# b"CA2" || ed_pub || mldsa_pub || ed_sig || mldsa_sig; BOTH signatures
# required (hybrid fail-closed, mirroring the X25519+ML-KEM KEM side).
CLIENT_PROOF_PQ_LEN = 3 + 32 + MLDSA65_PK_LEN + 64 + MLDSA65_SIG_LEN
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
    transcript: bytes = field(default=b"", repr=False)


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
    return ServerResult(server_hello, session_key, transcript)


def _client_finish_core(state: ClientState, server_hello_raw: bytes,
                        identity_public_raw: bytes) -> tuple[bytes, bytes, bytes]:
    """Returns (session_key, client_confirm, transcript)."""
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
    return session_key, client_confirm, transcript


def client_finish(state: ClientState, server_hello_raw: bytes,
                  identity_public_raw: bytes) -> tuple[bytes, bytes]:
    """Anonymous finish: (session_key, client_confirm). Verifies pin +
    confirm. Does NOT authenticate the client to the relay."""
    session_key, client_confirm, _transcript_hash = _client_finish_core(
        state, server_hello_raw, identity_public_raw)
    return session_key, client_confirm


def _client_auth_message(transcript: bytes, relay_public_raw: bytes,
                         client_public_raw: bytes) -> bytes:
    return (CLIENT_AUTH_DOMAIN + transcript + relay_public_raw
            + client_public_raw)


def client_finish_authenticated(
        state: ClientState, server_hello_raw: bytes,
        identity_public_raw: bytes,
        client_identity_private: Ed25519PrivateKey,
        ) -> tuple[bytes, bytes, bytes]:
    """Authenticated finish: (session_key, client_confirm, proof).

    Proof = b"CA1" || client_pub(32) || Ed25519 sig(64) over the
    domain-separated transcript + relay identity + client_pub, so it
    cannot be replayed into another session or to another relay.
    """
    if not isinstance(client_identity_private, Ed25519PrivateKey):
        raise HandshakeError(
            "client identity private key required (no anonymous fallback)")
    session_key, client_confirm, transcript = _client_finish_core(
        state, server_hello_raw, identity_public_raw)
    client_public_raw = client_identity_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    signature = client_identity_private.sign(_client_auth_message(
        transcript, identity_public_raw, client_public_raw))
    proof = b"CA1" + client_public_raw + signature
    return session_key, client_confirm, proof


def server_verify_client_confirm(session_key: bytes,
                                 client_confirm: bytes) -> None:
    expected = hmac.new(session_key, b"client-confirm",
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, client_confirm):
        raise HandshakeError("client key confirmation mismatch")


def server_verify_client_auth(transcript: bytes,
                              relay_identity_public_raw: bytes,
                              proof: bytes,
                              pinned_client_publics) -> bytes:
    """Verify a client-auth proof; return the authenticated client
    public key. Fail-closed: empty/invalid pinned set, malformed
    proof, unpinned key, or bad signature all raise HandshakeError."""
    try:
        pinned = {bytes(k) for k in pinned_client_publics}
    except TypeError as exc:
        raise HandshakeError("pinned client set is required") from exc
    if not pinned or any(len(k) != 32 for k in pinned):
        raise HandshakeError(
            "pinned client set must be non-empty 32-byte public keys")
    if len(transcript) != 32 or len(relay_identity_public_raw) != 32:
        raise HandshakeError("transcript/relay identity must be 32 bytes")
    if len(proof) != CLIENT_PROOF_LEN or not proof.startswith(b"CA1"):
        raise HandshakeError("malformed client auth proof")
    client_public_raw, signature = proof[3:35], proof[35:]
    if client_public_raw not in pinned:
        raise HandshakeError("client identity is not pinned")
    try:
        Ed25519PublicKey.from_public_bytes(client_public_raw).verify(
            signature, _client_auth_message(
                transcript, relay_identity_public_raw, client_public_raw))
    except InvalidSignature as exc:
        raise HandshakeError("client identity signature mismatch") from exc
    return client_public_raw


def server_accept_authenticated(result: ServerResult,
                                relay_identity_public_raw: bytes,
                                client_confirm: bytes, proof: bytes,
                                pinned_client_publics) -> bytes:
    """The only acceptance path for a relay requiring client auth:
    HMAC confirmation AND a valid pinned-client proof over this
    session's transcript. Returns the authenticated client public key.
    Never fall back to server_verify_client_confirm alone here."""
    server_verify_client_confirm(result.session_key, client_confirm)
    return server_verify_client_auth(
        result.transcript, relay_identity_public_raw, proof,
        pinned_client_publics)


def _client_auth_pq_message(transcript: bytes, relay_public_raw: bytes,
                            ed_public_raw: bytes,
                            mldsa_public_raw: bytes) -> bytes:
    return (CLIENT_AUTH_PQ_DOMAIN + transcript + relay_public_raw
            + ed_public_raw + mldsa_public_raw)


def client_finish_authenticated_pq(
        state: ClientState, server_hello_raw: bytes,
        identity_public_raw: bytes,
        client_ed_private: Ed25519PrivateKey,
        client_mldsa_private: MLDSA65PrivateKey,
        ) -> tuple[bytes, bytes, bytes]:
    """Hybrid-PQ authenticated finish: (session_key, confirm, proof).

    Proof CA2 carries Ed25519 AND ML-DSA-65 signatures over the same
    domain-separated message binding transcript, relay identity and
    both client public keys. Missing either key type raises; there is
    no classical-only or PQ-only variant of this path.
    """
    if not isinstance(client_ed_private, Ed25519PrivateKey) or \
            not isinstance(client_mldsa_private, MLDSA65PrivateKey):
        raise HandshakeError(
            "hybrid client identity required: Ed25519 + ML-DSA-65 "
            "(no single-signature fallback)")
    session_key, client_confirm, transcript = _client_finish_core(
        state, server_hello_raw, identity_public_raw)
    ed_public_raw = client_ed_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    mldsa_public_raw = client_mldsa_private.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)
    message = _client_auth_pq_message(
        transcript, identity_public_raw, ed_public_raw, mldsa_public_raw)
    proof = (b"CA2" + ed_public_raw + mldsa_public_raw
             + client_ed_private.sign(message)
             + client_mldsa_private.sign(message))
    return session_key, client_confirm, proof


def server_verify_client_auth_pq(transcript: bytes,
                                 relay_identity_public_raw: bytes,
                                 proof: bytes,
                                 pinned_client_pairs) -> tuple[bytes, bytes]:
    """Verify a CA2 proof; return (ed_pub, mldsa_pub). Fail-closed:
    empty/malformed pinned pairs, CA1/anonymous/malformed proof,
    unpinned or mix-and-match pair, or EITHER signature invalid all
    raise HandshakeError. The pin is the pair, so a valid Ed25519 key
    of client A combined with a valid ML-DSA key of client B fails."""
    try:
        pinned = {(bytes(ed), bytes(pq)) for ed, pq in pinned_client_pairs}
    except (TypeError, ValueError) as exc:
        raise HandshakeError("pinned client pairs are required") from exc
    if not pinned or any(len(ed) != 32 or len(pq) != MLDSA65_PK_LEN
                         for ed, pq in pinned):
        raise HandshakeError(
            "pinned set must be non-empty (32B Ed25519, 1952B ML-DSA-65) "
            "public-key pairs")
    if len(transcript) != 32 or len(relay_identity_public_raw) != 32:
        raise HandshakeError("transcript/relay identity must be 32 bytes")
    if len(proof) != CLIENT_PROOF_PQ_LEN or not proof.startswith(b"CA2"):
        raise HandshakeError("malformed hybrid client auth proof")
    ed_public_raw = proof[3:35]
    mldsa_public_raw = proof[35:35 + MLDSA65_PK_LEN]
    ed_sig = proof[35 + MLDSA65_PK_LEN:35 + MLDSA65_PK_LEN + 64]
    mldsa_sig = proof[35 + MLDSA65_PK_LEN + 64:]
    if (ed_public_raw, mldsa_public_raw) not in pinned:
        raise HandshakeError("hybrid client identity pair is not pinned")
    message = _client_auth_pq_message(
        transcript, relay_identity_public_raw,
        ed_public_raw, mldsa_public_raw)
    try:
        Ed25519PublicKey.from_public_bytes(ed_public_raw).verify(
            ed_sig, message)
        MLDSA65PublicKey.from_public_bytes(mldsa_public_raw).verify(
            mldsa_sig, message)
    except (InvalidSignature, ValueError) as exc:
        raise HandshakeError(
            "hybrid client identity signature mismatch") from exc
    return ed_public_raw, mldsa_public_raw


def server_accept_authenticated_pq(result: ServerResult,
                                   relay_identity_public_raw: bytes,
                                   client_confirm: bytes, proof: bytes,
                                   pinned_client_pairs) -> tuple[bytes, bytes]:
    """Only acceptance path for a relay requiring hybrid-PQ client
    auth: HMAC confirmation AND a valid CA2 pinned-pair proof over
    this session's transcript. Never fall back to CA1 or anonymous."""
    server_verify_client_confirm(result.session_key, client_confirm)
    return server_verify_client_auth_pq(
        result.transcript, relay_identity_public_raw, proof,
        pinned_client_pairs)
