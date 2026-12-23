"""Blind-token (Privacy Pass style) admission tokens -- research only.

Implements the RSABSSA-SHA384-PSS-Randomized blind signature
construction of RFC 9474 over RSA >= 2048, as the unlinkable
follow-up to pinned client authentication: the issuer signs a
blinded token and never sees the nonce, redemption is single-use
via a nullifier, and every failure is closed (no fallback).

Nothing here is imported by the package or wired into admission or
the handshake. No WAN/ZK/anonymity claim: timing, IP, size and
issuance-window correlation are operational leaks outside this
module (issue in batches/windows). Modular exponentiation in pure
Python is not constant-time, so this is a research prototype, not
production code; production needs a vetted RFC 9474/9578
implementation (the wire format here is not RFC 9578) and audit.
RSA is classical: a quantum adversary who breaks RSA can forge
tokens, so epochs must stay short. Criterion:
CRITERIO-PRIVACY-PASS.md.
"""

from __future__ import annotations

import hashlib
import math
import secrets

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except ImportError as exc:  # fail closed, never degrade
    raise ImportError(
        "privacy_pass requires cryptography>=50 (onion-lab extra)"
    ) from exc

DOMAIN = b"aegis-privacy-pass-v1"
NONCE_LEN = 32
EPOCH_LEN = 8
KEY_ID_LEN = 16
_SALT_LEN = 48  # SHA-384 output length, per RSABSSA-SHA384-PSS
_HASH_LEN = 48
_MIN_KEY_BITS = 2048


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha384(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _emsa_pss_encode(message: bytes, em_bits: int, salt: bytes) -> bytes:
    """EMSA-PSS-ENCODE (RFC 8017) with SHA-384/MGF1-SHA384."""
    em_len = (em_bits + 7) // 8
    if em_len < _HASH_LEN + _SALT_LEN + 2:
        raise ValueError("modulus too small for PSS parameters")
    m_hash = hashlib.sha384(message).digest()
    h = hashlib.sha384(b"\x00" * 8 + m_hash + salt).digest()
    ps = b"\x00" * (em_len - _SALT_LEN - _HASH_LEN - 2)
    db = ps + b"\x01" + salt
    masked = bytearray(a ^ b for a, b in zip(db, _mgf1(h, em_len - _HASH_LEN - 1)))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked) + h + b"\xbc"


def key_id(public_key: rsa.RSAPublicKey) -> bytes:
    spki = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).digest()[:KEY_ID_LEN]


def _check_public_key(public_key: rsa.RSAPublicKey) -> None:
    numbers = public_key.public_numbers()
    if numbers.n.bit_length() < _MIN_KEY_BITS or numbers.e != 65537:
        raise ValueError("issuer key must be RSA >= 2048 with e=65537")


def prepared_message(kid: bytes, epoch: int, nonce: bytes) -> bytes:
    if len(kid) != KEY_ID_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("bad key_id or nonce length")
    if not 0 <= epoch < 1 << (8 * EPOCH_LEN):
        raise ValueError("epoch out of range")
    return DOMAIN + kid + epoch.to_bytes(EPOCH_LEN, "big") + nonce


class BlindedRequest:
    """Client side: one blinded token plus the state to unblind it."""

    def __init__(self, public_key: rsa.RSAPublicKey, epoch: int,
                 nonce: bytes | None = None) -> None:
        _check_public_key(public_key)
        self._public_key = public_key
        self.epoch = epoch
        self.nonce = secrets.token_bytes(NONCE_LEN) if nonce is None else nonce
        numbers = public_key.public_numbers()
        self._n, self._e = numbers.n, numbers.e
        self._k = (self._n.bit_length() + 7) // 8
        message = prepared_message(key_id(public_key), epoch, self.nonce)
        encoded = _emsa_pss_encode(
            message, self._n.bit_length() - 1, secrets.token_bytes(_SALT_LEN)
        )
        m = int.from_bytes(encoded, "big")
        while True:
            r = secrets.randbelow(self._n - 3) + 2
            if math.gcd(r, self._n) == 1:
                break
        self._r_inv = pow(r, -1, self._n)
        self.blinded = (m * pow(r, self._e, self._n) % self._n).to_bytes(
            self._k, "big"
        )

    def unblind(self, blind_signature: bytes) -> bytes:
        """Return the token signature, or raise if it does not verify."""
        if len(blind_signature) != self._k:
            raise ValueError("bad blind signature length")
        s = int.from_bytes(blind_signature, "big")
        if not 1 < s < self._n:
            raise ValueError("blind signature out of range")
        signature = (s * self._r_inv % self._n).to_bytes(self._k, "big")
        message = prepared_message(
            key_id(self._public_key), self.epoch, self.nonce
        )
        try:
            self._public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA384()), salt_length=_SALT_LEN
                ),
                hashes.SHA384(),
            )
        except InvalidSignature as exc:
            raise ValueError("unblinded signature does not verify") from exc
        return signature


class Issuer:
    """Signs blinded tokens; never sees the nonce. Cost/rate policy
    (PoW, invite, payment) is the caller's gate, not this module."""

    def __init__(self, private_key: rsa.RSAPrivateKey) -> None:
        _check_public_key(private_key.public_key())
        numbers = private_key.private_numbers()
        self._n, self._d = numbers.public_numbers.n, numbers.d
        self._k = (self._n.bit_length() + 7) // 8
        self.public_key = private_key.public_key()

    def blind_sign(self, blinded: bytes) -> bytes:
        if len(blinded) != self._k:
            raise ValueError("bad blinded length")
        m = int.from_bytes(blinded, "big")
        if not 1 < m < self._n - 1:
            raise ValueError("blinded value out of range")
        return pow(m, self._d, self._n).to_bytes(self._k, "big")


def nullifier(kid: bytes, epoch: int, nonce: bytes) -> bytes:
    return hashlib.sha256(
        DOMAIN + b"-nullifier" + kid
        + epoch.to_bytes(EPOCH_LEN, "big") + nonce
    ).digest()


class Redeemer:
    """Single-use redemption with a bounded nullifier store.

    When the store is full a new token is rejected rather than
    evicting a live nullifier (eviction would reopen replay).
    Pruning is explicit and only for epochs no longer accepted.
    """

    def __init__(self, public_key: rsa.RSAPublicKey,
                 accepted_epochs: set[int], capacity: int) -> None:
        _check_public_key(public_key)
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._public_key = public_key
        self._kid = key_id(public_key)
        self._k = (public_key.public_numbers().n.bit_length() + 7) // 8
        self.accepted_epochs = set(accepted_epochs)
        self._capacity = capacity
        self._spent: dict[bytes, int] = {}

    @property
    def spent_count(self) -> int:
        return len(self._spent)

    def prune_expired(self, before_epoch: int) -> int:
        if any(epoch < before_epoch for epoch in self.accepted_epochs):
            raise ValueError("cannot prune an epoch still accepted")
        stale = [n for n, e in self._spent.items() if e < before_epoch]
        for n in stale:
            del self._spent[n]
        return len(stale)

    def redeem(self, epoch: int, nonce: bytes, signature: bytes) -> bytes:
        if len(nonce) != NONCE_LEN or len(signature) != self._k:
            raise ValueError("bad nonce or signature length")
        if epoch not in self.accepted_epochs:
            raise ValueError("epoch not accepted")
        message = prepared_message(self._kid, epoch, nonce)
        try:
            self._public_key.verify(
                signature,
                message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA384()), salt_length=_SALT_LEN
                ),
                hashes.SHA384(),
            )
        except InvalidSignature as exc:
            raise ValueError("signature does not verify") from exc
        spent = nullifier(self._kid, epoch, nonce)
        if spent in self._spent:
            raise ValueError("token already spent (nullifier replay)")
        if len(self._spent) >= self._capacity:
            raise ValueError("nullifier store full; rejecting new token")
        self._spent[spent] = epoch
        return spent
