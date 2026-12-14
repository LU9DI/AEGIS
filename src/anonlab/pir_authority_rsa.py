"""Experimental RSA authority signatures for PIR record trailers.

The HMAC authority tag (pir_rpc) requires every client to hold the
authority secret, so any compromised client can forge a tag-valid
record. This component replaces the trailer with an RSA PKCS#1 v1.5 /
SHA-256 signature over domain+epoch+index+length+data: the authority
signs offline with the private key, clients verify with the public
key only and cannot forge. Verification builds the exact expected
encoded message and compares it whole (no padding parsing), using
only ``pow`` from the stdlib -- no new primitive is invented.

This authenticates record content/index/epoch exactly like the HMAC
tag; it is not a proof of correct PIR computation, not ZK, and makes
no privacy claim. Signing uses RSA blinding, but pure-Python big-int
arithmetic is not constant-time: keep the private key offline on the
authority, never on replicas or clients.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import math
import secrets
from typing import Sequence

from .pir_two_server import MAX_DATABASE_BYTES, MAX_RECORDS, MAX_RECORD_BYTES

_DOMAIN = b"AEGIS-PIR-RSA-AUTHORITY-v1\x00"
# DigestInfo prefix for SHA-256 (RFC 8017): SEQUENCE/SEQUENCE/OID/NULL/OCTET.
_SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
_MIN_BITS = 2048
_MAX_BITS = 4096
_EXPONENT = 65537
_SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
                 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)


@dataclass(frozen=True, slots=True)
class ExperimentalRsaAuthorityPublicKey:
    modulus: int
    exponent: int = _EXPONENT

    def __post_init__(self) -> None:
        _validate_public(self.modulus, self.exponent)

    @property
    def signature_bytes(self) -> int:
        return (self.modulus.bit_length() + 7) // 8


@dataclass(frozen=True, slots=True)
class ExperimentalRsaAuthorityPrivateKey:
    modulus: int
    exponent: int
    private_exponent: int = field(repr=False)
    prime_p: int | None = field(default=None, repr=False)
    prime_q: int | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _validate_public(self.modulus, self.exponent)
        if not isinstance(self.private_exponent, int) \
                or isinstance(self.private_exponent, bool) \
                or not 1 < self.private_exponent < self.modulus:
            raise ValueError("private_exponent is outside the valid range")
        if (self.prime_p is None) != (self.prime_q is None) or (
                self.prime_p is not None
                and self.prime_p * self.prime_q != self.modulus):
            raise ValueError("prime_p/prime_q must multiply to the modulus")

    @property
    def public_key(self) -> ExperimentalRsaAuthorityPublicKey:
        return ExperimentalRsaAuthorityPublicKey(self.modulus, self.exponent)

    @property
    def signature_bytes(self) -> int:
        return (self.modulus.bit_length() + 7) // 8


def _validate_public(modulus: object, exponent: object) -> None:
    if not isinstance(modulus, int) or isinstance(modulus, bool) \
            or modulus % 2 == 0 \
            or not _MIN_BITS <= modulus.bit_length() <= _MAX_BITS:
        raise ValueError(
            f"RSA modulus must be odd with {_MIN_BITS}..{_MAX_BITS} bits")
    if not isinstance(exponent, int) or isinstance(exponent, bool) \
            or exponent < 3 or exponent % 2 == 0 or exponent >= modulus:
        raise ValueError("RSA exponent must be odd, >= 3 and < modulus")


def _is_probable_prime(candidate: int, rounds: int = 16) -> bool:
    if candidate < 2:
        return False
    for prime in _SMALL_PRIMES:
        if candidate % prime == 0:
            return candidate == prime
    odd = candidate - 1
    shifts = 0
    while odd % 2 == 0:
        odd //= 2
        shifts += 1
    for _ in range(rounds):
        base = 2 + secrets.randbelow(candidate - 3)
        value = pow(base, odd, candidate)
        if value in (1, candidate - 1):
            continue
        for _ in range(shifts - 1):
            value = pow(value, 2, candidate)
            if value == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        # Top two bits set: product of two such primes has exactly
        # 2*bits bits. OS randomness only; no RNG parameter.
        candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if math.gcd(candidate - 1, _EXPONENT) != 1:
            continue
        if _is_probable_prime(candidate):
            return candidate


def generate_experimental_rsa_authority_key(
        bits: int = 2048) -> ExperimentalRsaAuthorityPrivateKey:
    """Generate an authority keypair (Miller-Rabin, e=65537).

    Authority-side, offline. ``bits`` must be even, 2048..4096."""
    if not isinstance(bits, int) or isinstance(bits, bool) \
            or bits % 2 or not _MIN_BITS <= bits <= _MAX_BITS:
        raise ValueError(f"bits must be even within {_MIN_BITS}..{_MAX_BITS}")
    while True:
        p = _generate_prime(bits // 2)
        q = _generate_prime(bits // 2)
        if p == q or abs(p - q) < (1 << (bits // 2 - 100)):
            continue
        modulus = p * q
        if modulus.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        private = pow(_EXPONENT, -1, phi)
        return ExperimentalRsaAuthorityPrivateKey(
            modulus, _EXPONENT, private, p, q)


def _validate_epoch_index(epoch: int, index: int) -> None:
    if not isinstance(epoch, int) or isinstance(epoch, bool) \
            or not 0 <= epoch < 1 << 64:
        raise ValueError("epoch must be an integer in [0, 2**64)")
    if not isinstance(index, int) or isinstance(index, bool) \
            or not 0 <= index < MAX_RECORDS:
        raise ValueError("index is outside the database")


def _encoded_message(signature_bytes: int, epoch: int, index: int,
                     data: bytes) -> bytes:
    digest = hashlib.sha256(
        _DOMAIN + epoch.to_bytes(8, "big") + index.to_bytes(8, "big")
        + len(data).to_bytes(8, "big") + data).digest()
    tail = b"\x00" + _SHA256_DIGEST_INFO + digest
    padding = signature_bytes - len(tail) - 2
    if padding < 8:
        raise ValueError("RSA modulus too small for PKCS#1 v1.5 SHA-256")
    return b"\x00\x01" + b"\xff" * padding + tail


def sign_experimental_record(
        private_key: ExperimentalRsaAuthorityPrivateKey, *,
        epoch: int, index: int, data: bytes) -> bytes:
    """Authority side: blinded RSA signature trailer for one record."""
    if not isinstance(private_key, ExperimentalRsaAuthorityPrivateKey):
        raise ValueError("private_key must be an RSA authority private key")
    _validate_epoch_index(epoch, index)
    if not isinstance(data, bytes) or not data:
        raise ValueError("data must be non-empty bytes")
    modulus, exponent = private_key.modulus, private_key.exponent
    message = int.from_bytes(_encoded_message(
        private_key.signature_bytes, epoch, index, data), "big")
    # Blinding: sign m * r^e, then unblind with r^-1, so the private
    # exponentiation input is randomized per signature.
    while True:
        blind = 2 + secrets.randbelow(modulus - 3)
        if math.gcd(blind, modulus) == 1:
            break
    blinded = message * pow(blind, exponent, modulus) % modulus
    if private_key.prime_p is not None:
        # RSA-CRT (Garner): ~4x faster than full-size exponentiation.
        p_, q_ = private_key.prime_p, private_key.prime_q
        d = private_key.private_exponent
        m1 = pow(blinded, d % (p_ - 1), p_)
        m2 = pow(blinded, d % (q_ - 1), q_)
        signed = m2 + q_ * ((m1 - m2) * pow(q_, -1, p_) % p_)
    else:
        signed = pow(blinded, private_key.private_exponent, modulus)
    signature = signed * pow(blind, -1, modulus) % modulus
    encoded = signature.to_bytes(private_key.signature_bytes, "big")
    # Verify before release: a CRT fault must never leak a faulty
    # signature (Bellcore factorization). Fail closed instead.
    if not verify_experimental_record_signature(
            private_key.public_key, epoch=epoch, index=index,
            data=data, signature=encoded):
        raise ValueError("RSA signing self-verification failed")
    return encoded


def verify_experimental_record_signature(
        public_key: ExperimentalRsaAuthorityPublicKey, *,
        epoch: int, index: int, data: bytes, signature: bytes) -> bool:
    """Client side, public key only: exact encoded-message comparison."""
    if not isinstance(public_key, ExperimentalRsaAuthorityPublicKey):
        raise ValueError("public_key must be an RSA authority public key")
    _validate_epoch_index(epoch, index)
    if not isinstance(data, bytes) or not isinstance(signature, bytes):
        return False
    if len(signature) != public_key.signature_bytes:
        return False
    value = int.from_bytes(signature, "big")
    if value >= public_key.modulus:
        return False
    recovered = pow(value, public_key.exponent, public_key.modulus)
    expected = _encoded_message(
        public_key.signature_bytes, epoch, index, data)
    return hmac.compare_digest(
        recovered.to_bytes(public_key.signature_bytes, "big"), expected)


def augment_records_rsa_experimental(
        records: Sequence[bytes], *, epoch: int,
        private_key: ExperimentalRsaAuthorityPrivateKey,
) -> tuple[bytes, ...]:
    """Authority side: ``data || RSA signature(epoch, index, data)``.

    Serve the result from replicas; keep the private key offline and
    distribute only the public key to clients."""
    if not isinstance(private_key, ExperimentalRsaAuthorityPrivateKey):
        raise ValueError("private_key must be an RSA authority private key")
    if not isinstance(epoch, int) or isinstance(epoch, bool) \
            or not 0 <= epoch < 1 << 64:
        raise ValueError("epoch must be an integer in [0, 2**64)")
    if not isinstance(records, (tuple, list)) or not records \
            or len(records) > MAX_RECORDS:
        raise ValueError(
            f"records must be a non-empty sequence of at most {MAX_RECORDS}")
    if any(not isinstance(r, bytes) or not r for r in records):
        raise ValueError("every record must be non-empty bytes")
    if len({len(r) for r in records}) != 1:
        raise ValueError("all records must have the same fixed length")
    trailer = private_key.signature_bytes
    if len(records[0]) + trailer > MAX_RECORD_BYTES \
            or len(records) * (len(records[0]) + trailer) \
            > MAX_DATABASE_BYTES:
        raise ValueError("augmented database exceeds PIR size limits")
    augmented = tuple(
        record + sign_experimental_record(
            private_key, epoch=epoch, index=i, data=record)
        for i, record in enumerate(records))
    # Fail closed on an inconsistent supplied keypair instead of
    # publishing a snapshot no client can verify.
    if not verify_experimental_record_signature(
            private_key.public_key, epoch=epoch, index=0,
            data=records[0], signature=augmented[0][len(records[0]):]):
        raise ValueError("RSA authority keypair is inconsistent")
    return augmented
