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

Hybrid identity (v2, opt-in, fail-closed): suite
``aegis-hybrid-x25519-mlkem768-ed25519-mldsa65-v2`` keeps the same
X25519+ML-KEM-768 agreement but the relay AND the client authenticate
with dual Ed25519+ML-DSA-65 signatures (AND, never OR) over the
transcript and both hybrid public keys, accepted only against a
pinned 1984-byte hybrid key. The v2 path never falls back to the
classical-identity v1 path: a v1 offer/hello/proof presented to v2
(or vice versa) is a downgrade and is rejected. Criterion:
CRITERIO-PQ-IDENTIDADE.md. A pinned hybrid identity is still stable
and linkable at the relay; unlinkability is the separate
Privacy Pass slice (privacy_pass.py), not this identity path.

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
SUITE_V2 = b"aegis-hybrid-x25519-mlkem768-ed25519-mldsa65-v2"
MLDSA65_PK_LEN = 1952   # FIPS 204 ML-DSA-65
MLDSA65_SIG_LEN = 3309
HYBRID_IDENTITY_PK_LEN = 32 + MLDSA65_PK_LEN          # 1984
HYBRID_CLIENT_PROOF_LEN = (3 + HYBRID_IDENTITY_PK_LEN + 64
                           + MLDSA65_SIG_LEN)         # 5360, b"CA2"...
RELAY_IDENTITY_DOMAIN_V2 = b"aegis-hybrid-relay-identity-v2\x00"
CLIENT_AUTH_DOMAIN_V2 = b"aegis-hybrid-client-auth-v2\x00"
# Main #261 (v1 suite, classical 32B relay, PQ client): same CA2 wire
# shape/domain, but the signed message binds a 32B relay key + split
# client keys, while v2 binds 1984B hybrid keys and a v2 transcript;
# pin lengths differ, so neither verifier accepts the other's proof.
CLIENT_AUTH_PQ_DOMAIN = CLIENT_AUTH_DOMAIN_V2
CLIENT_PROOF_PQ_LEN = HYBRID_CLIENT_PROOF_LEN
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


def _check_offer(offered: tuple[bytes, ...],
                 expected: bytes = SUITE) -> None:
    if offered != (expected,):
        raise HandshakeError(
            f"downgrade rejected: offered suites {offered!r}, "
            f"only {expected!r} is accepted")


def _transcript(client_hello: bytes, server_hello: bytes,
                domain: bytes = b"aegis-hybrid-transcript-v1\x00") -> bytes:
    return hashlib.sha256(
        domain + client_hello + b"\x00" + server_hello).digest()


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
    if offered not in ((SUITE,), (SUITE_V2,)):
        raise HandshakeError(
            f"downgrade rejected: offered suites {offered!r}, only "
            f"{SUITE!r} or {SUITE_V2!r} alone is accepted")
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


# --- v2: hybrid identity Ed25519 + ML-DSA-65 (dual, fail-closed) ---
@dataclass
class HybridIdentityPrivate:
    """Long-term identity holding BOTH halves. There is no classical-
    only or PQ-only variant: constructing one without either half, or
    passing a bare Ed25519/ML-DSA key where this is required, raises
    HandshakeError instead of degrading."""
    ed25519_private: Ed25519PrivateKey = field(repr=False)
    mldsa65_private: MLDSA65PrivateKey = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.ed25519_private, Ed25519PrivateKey):
            raise HandshakeError("hybrid identity requires Ed25519 half")
        if not isinstance(self.mldsa65_private, MLDSA65PrivateKey):
            raise HandshakeError("hybrid identity requires ML-DSA-65 half")

    @classmethod
    def generate(cls) -> "HybridIdentityPrivate":
        return cls(Ed25519PrivateKey.generate(),
                   MLDSA65PrivateKey.generate())

    @property
    def public_raw(self) -> bytes:
        """Ed25519 pk (32) || ML-DSA-65 pk (1952) = 1984 bytes; this
        exact byte string is what gets pinned."""
        return (self.ed25519_private.public_key().public_bytes(
                    Encoding.Raw, PublicFormat.Raw)
                + self.mldsa65_private.public_key().public_bytes_raw())

    def sign_dual(self, message: bytes) -> tuple[bytes, bytes]:
        return (self.ed25519_private.sign(message),
                self.mldsa65_private.sign(message))


def _check_hybrid_public(raw: bytes, label: str) -> bytes:
    raw = bytes(raw)
    if len(raw) != HYBRID_IDENTITY_PK_LEN:
        raise HandshakeError(
            f"{label}: hybrid identity public key must be "
            f"{HYBRID_IDENTITY_PK_LEN} bytes (Ed25519+ML-DSA-65); "
            f"classical-only pins are rejected on the v2 path")
    return raw


def _verify_dual(hybrid_public_raw: bytes, message: bytes,
                 ed_signature: bytes, mldsa_signature: bytes,
                 label: str) -> None:
    """BOTH signatures must verify under the pinned hybrid key."""
    if len(ed_signature) != 64 or len(mldsa_signature) != MLDSA65_SIG_LEN:
        raise HandshakeError(f"{label}: malformed dual signature")
    try:
        Ed25519PublicKey.from_public_bytes(
            hybrid_public_raw[:32]).verify(ed_signature, message)
    except InvalidSignature as exc:
        raise HandshakeError(
            f"{label}: Ed25519 signature mismatch") from exc
    try:
        MLDSA65PublicKey.from_public_bytes(
            hybrid_public_raw[32:]).verify(mldsa_signature, message)
    except Exception as exc:  # InvalidSignature / malformed key
        raise HandshakeError(
            f"{label}: ML-DSA-65 signature mismatch") from exc


@dataclass
class ServerHelloV2:
    suite: bytes
    nonce: bytes
    x25519_public: bytes
    mlkem_ciphertext: bytes
    ed_signature: bytes       # Ed25519 over relay-identity message
    mldsa_signature: bytes    # ML-DSA-65 over the same message
    confirm: bytes            # HMAC(session_key, "server-confirm")

    def encode(self) -> bytes:
        return (b"SH2" + len(self.suite).to_bytes(2, "big") + self.suite
                + self.nonce + self.x25519_public + self.mlkem_ciphertext
                + self.ed_signature + self.mldsa_signature + self.confirm)

    @classmethod
    def decode(cls, raw: bytes) -> "ServerHelloV2":
        if raw.startswith(b"SH1"):
            raise HandshakeError(
                "downgrade rejected: classical-identity server hello "
                "(SH1) on the hybrid-identity v2 path")
        fixed = (3 + 2 + NONCE_LEN + X25519_LEN + MLKEM_CT_LEN + 64
                 + MLDSA65_SIG_LEN + CONFIRM_LEN)
        if len(raw) < fixed or not raw.startswith(b"SH2"):
            raise HandshakeError("malformed v2 server hello")
        suite_len = int.from_bytes(raw[3:5], "big")
        if len(raw) != fixed + suite_len:
            raise HandshakeError("v2 server hello length mismatch")
        suite = raw[5:5 + suite_len]
        rest = raw[5 + suite_len:]
        sig_at = NONCE_LEN + X25519_LEN + MLKEM_CT_LEN
        return cls(suite, rest[:NONCE_LEN],
                   rest[NONCE_LEN:NONCE_LEN + X25519_LEN],
                   rest[NONCE_LEN + X25519_LEN:sig_at],
                   rest[sig_at:sig_at + 64],
                   rest[sig_at + 64:sig_at + 64 + MLDSA65_SIG_LEN],
                   rest[-CONFIRM_LEN:])


@dataclass
class ServerResultV2:
    hello: ServerHelloV2
    session_key: bytes = field(repr=False)
    transcript: bytes = field(default=b"", repr=False)


def _relay_identity_message(transcript: bytes,
                            relay_hybrid_public_raw: bytes) -> bytes:
    return RELAY_IDENTITY_DOMAIN_V2 + transcript + relay_hybrid_public_raw


def server_respond_hybrid_identity(
        client_hello_raw: bytes,
        identity_private: HybridIdentityPrivate) -> ServerResultV2:
    """v2 respond: only a lone SUITE_V2 offer is accepted (a v1 offer
    is a downgrade here, rejected before key derivation). The relay
    dual-signs transcript + its full hybrid public key."""
    if not isinstance(identity_private, HybridIdentityPrivate):
        raise HandshakeError(
            "hybrid relay identity required (no classical fallback)")
    hello = ClientHello.decode(client_hello_raw)
    _check_offer(hello.offered, SUITE_V2)
    if len(hello.mlkem_public) != MLKEM_PK_LEN:
        raise HandshakeError("ML-KEM-768 public key must be 1184 bytes")
    try:
        kem_public = MLKEM768PublicKey.from_public_bytes(hello.mlkem_public)
        ss_pq, ciphertext = kem_public.encapsulate()
    except Exception as exc:
        raise HandshakeError("invalid ML-KEM-768 public key") from exc
    x_priv = X25519PrivateKey.generate()
    ss_x = _x25519_shared(x_priv, hello.x25519_public, "client")
    nonce = os.urandom(NONCE_LEN)
    x_public = _raw_x25519_public(x_priv)
    unsigned = ServerHelloV2(SUITE_V2, nonce, x_public, ciphertext,
                             bytes(64), bytes(MLDSA65_SIG_LEN),
                             bytes(CONFIRM_LEN)).encode()
    transcript = _transcript(client_hello_raw, unsigned,
                             b"aegis-hybrid-transcript-v2\x00")
    session_key = _hkdf(ss_x + ss_pq, transcript, SUITE_V2)
    ed_sig, mldsa_sig = identity_private.sign_dual(_relay_identity_message(
        transcript, identity_private.public_raw))
    server_hello = ServerHelloV2(
        SUITE_V2, nonce, x_public, ciphertext, ed_sig, mldsa_sig,
        hmac.new(session_key, b"server-confirm", hashlib.sha256).digest())
    return ServerResultV2(server_hello, session_key, transcript)


def _client_finish_hybrid_core(
        state: ClientState, server_hello_raw: bytes,
        relay_hybrid_public_raw: bytes) -> tuple[bytes, bytes, bytes]:
    """Returns (session_key, client_confirm, transcript). The relay
    pin must be the full hybrid key and BOTH relay signatures must
    verify; a classical pin or SH1 hello is a downgrade."""
    if state.hello.offered != (SUITE_V2,):
        raise HandshakeError(
            "downgrade rejected: v2 finish requires a SUITE_V2 offer")
    relay_public = _check_hybrid_public(relay_hybrid_public_raw,
                                        "relay identity")
    hello = ServerHelloV2.decode(server_hello_raw)
    if hello.suite != SUITE_V2:
        raise HandshakeError(
            f"downgrade rejected: server chose {hello.suite!r}")
    unsigned = ServerHelloV2(hello.suite, hello.nonce,
                             hello.x25519_public, hello.mlkem_ciphertext,
                             bytes(64), bytes(MLDSA65_SIG_LEN),
                             bytes(CONFIRM_LEN)).encode()
    transcript = _transcript(state.hello.encode(), unsigned,
                             b"aegis-hybrid-transcript-v2\x00")
    _verify_dual(relay_public,
                 _relay_identity_message(transcript, relay_public),
                 hello.ed_signature, hello.mldsa_signature,
                 "relay identity")
    ss_x = _x25519_shared(state._x25519_private, hello.x25519_public,
                          "server")
    try:
        ss_pq = state._mlkem_private.decapsulate(hello.mlkem_ciphertext)
    except Exception as exc:
        raise HandshakeError("ML-KEM-768 decapsulation failed") from exc
    session_key = _hkdf(ss_x + ss_pq, transcript, SUITE_V2)
    expected = hmac.new(session_key, b"server-confirm",
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, hello.confirm):
        raise HandshakeError("server key confirmation mismatch")
    client_confirm = hmac.new(session_key, b"client-confirm",
                              hashlib.sha256).digest()
    return session_key, client_confirm, transcript


def client_finish_hybrid_identity(
        state: ClientState, server_hello_raw: bytes,
        relay_hybrid_public_raw: bytes) -> tuple[bytes, bytes]:
    """v2 finish with dual-verified relay; client still anonymous."""
    session_key, client_confirm, _t = _client_finish_hybrid_core(
        state, server_hello_raw, relay_hybrid_public_raw)
    return session_key, client_confirm


def _client_auth_message_v2(transcript: bytes,
                            relay_hybrid_public_raw: bytes,
                            client_hybrid_public_raw: bytes) -> bytes:
    return (CLIENT_AUTH_DOMAIN_V2 + transcript + relay_hybrid_public_raw
            + client_hybrid_public_raw)


def client_finish_hybrid_authenticated(
        state: ClientState, server_hello_raw: bytes,
        relay_hybrid_public_raw: bytes,
        client_identity_private: HybridIdentityPrivate,
        ) -> tuple[bytes, bytes, bytes]:
    """v2 authenticated finish: (session_key, client_confirm, proof).

    Proof = b"CA2" || hybrid_pub(1984) || Ed25519 sig(64) ||
    ML-DSA-65 sig(3309), both over the domain-separated transcript +
    relay hybrid key + client hybrid key, so it cannot be replayed
    into another session or to another relay. A bare Ed25519 key is
    refused: no classical fallback on the PQ-identity path."""
    if not isinstance(client_identity_private, HybridIdentityPrivate):
        raise HandshakeError(
            "hybrid client identity required (no classical fallback)")
    relay_public = _check_hybrid_public(relay_hybrid_public_raw,
                                        "relay identity")
    session_key, client_confirm, transcript = _client_finish_hybrid_core(
        state, server_hello_raw, relay_public)
    client_public = client_identity_private.public_raw
    ed_sig, mldsa_sig = client_identity_private.sign_dual(
        _client_auth_message_v2(transcript, relay_public, client_public))
    proof = b"CA2" + client_public + ed_sig + mldsa_sig
    return session_key, client_confirm, proof


def server_verify_hybrid_client_auth(
        transcript: bytes, relay_hybrid_public_raw: bytes, proof: bytes,
        pinned_hybrid_client_publics) -> bytes:
    """Verify a CA2 proof; return the authenticated hybrid client
    public key. Fail-closed: empty/invalid/classical pinned set,
    malformed or v1 proof, unpinned key, or either signature bad all
    raise HandshakeError."""
    try:
        pinned = {bytes(k) for k in pinned_hybrid_client_publics}
    except TypeError as exc:
        raise HandshakeError("pinned hybrid client set is required") from exc
    if not pinned or any(len(k) != HYBRID_IDENTITY_PK_LEN for k in pinned):
        raise HandshakeError(
            "pinned hybrid client set must be non-empty "
            f"{HYBRID_IDENTITY_PK_LEN}-byte hybrid public keys")
    if len(transcript) != 32:
        raise HandshakeError("transcript must be 32 bytes")
    relay_public = _check_hybrid_public(relay_hybrid_public_raw,
                                        "relay identity")
    if len(proof) != HYBRID_CLIENT_PROOF_LEN or not proof.startswith(b"CA2"):
        raise HandshakeError("malformed hybrid client auth proof")
    client_public = proof[3:3 + HYBRID_IDENTITY_PK_LEN]
    ed_sig = proof[3 + HYBRID_IDENTITY_PK_LEN:
                   3 + HYBRID_IDENTITY_PK_LEN + 64]
    mldsa_sig = proof[3 + HYBRID_IDENTITY_PK_LEN + 64:]
    if client_public not in pinned:
        raise HandshakeError("hybrid client identity is not pinned")
    _verify_dual(client_public,
                 _client_auth_message_v2(transcript, relay_public,
                                         client_public),
                 ed_sig, mldsa_sig, "client identity")
    return client_public


def server_accept_hybrid_authenticated(
        result: ServerResultV2, relay_hybrid_public_raw: bytes,
        client_confirm: bytes, proof: bytes,
        pinned_hybrid_client_publics) -> bytes:
    """The only acceptance path for a relay requiring PQ client
    identity: HMAC confirmation AND a valid dual-signed proof from a
    pinned hybrid client over this session's transcript. Never fall
    back to the v1/classical or anonymous acceptance here."""
    server_verify_client_confirm(result.session_key, client_confirm)
    return server_verify_hybrid_client_auth(
        result.transcript, relay_hybrid_public_raw, proof,
        pinned_hybrid_client_publics)


# --- main #261: PQ client auth on v1 (classical relay identity) ---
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
