"""Signed relay descriptors and revocation snapshots for the AEGIS lab.

This module deliberately supports only literal IPv4 loopback endpoints. It is a
research directory primitive, not a public-network directory protocol. A
trusted authority public key must be pinned out-of-band; verification state
for descriptor and revocation rollback protection is process-local unless the
caller persists it.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading
import time
from typing import Any, Mapping

try:  # POSIX advisory locking for cross-process state serialization.
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platform
    fcntl = None  # type: ignore[assignment]
try:  # Windows byte-range locking fallback.
    import msvcrt
except ImportError:  # pragma: no cover - non-Windows platform
    msvcrt = None  # type: ignore[assignment]

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
except ImportError as exc:  # pragma: no cover - optional research dependency
    raise RuntimeError(
        "The signed-directory experiment requires: "
        "python -m pip install 'rea-anon-lab[onion-lab]'"
    ) from exc

SCHEMA_VERSION = 1
IDENTITY_DIGEST_BYTES = 20
IDENTITY_PUBLIC_KEY_BYTES = 32
ONION_PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
MAX_DESCRIPTOR_LIFETIME_SECONDS = 24 * 60 * 60
MAX_REVOCATION_LIFETIME_SECONDS = 6 * 60 * 60
MAX_STATE_BYTES = 4 * 1024 * 1024
# A revoked relay ID occupies 43 bytes in a canonical JSON list, and a
# persistent verifier stores the cumulative list twice (top level and
# inside the signed snapshot): 32,768 IDs cost ~2.8 MiB, leaving headroom
# under MAX_STATE_BYTES for descriptor high-water marks. Without this
# bound the authority could sign a snapshot no persistent verifier can
# store, and an unauthenticated oversized snapshot would be sorted and
# canonicalized before its signature is even checked.
MAX_REVOKED_RELAY_IDS = 32_768
STATE_SCHEMA_VERSION = 1
_AUTHORITY_STATE_LABEL = "authority issuance state"
CLOCK_SKEW_SECONDS = 30
PROTOCOL = "malebolge-lab-ntor-v1"

_RELAY_DOMAIN = b"MALEBOLGE/relay-descriptor/v1\x00"
_AUTHORITY_DOMAIN = b"MALEBOLGE/authority-descriptor/v1\x00"
_REVOCATION_DOMAIN = b"MALEBOLGE/revocations/v1\x00"
_HEX_40 = re.compile(r"^[0-9a-f]{40}$")
_HEX_32 = re.compile(r"^[0-9a-f]{64}$")
_HEX_64 = re.compile(r"^[0-9a-f]{128}$")
_DESCRIPTOR_KEYS = {
    "schema_version", "relay_id", "identity_public_key", "onion_public_key",
    "host", "port", "not_before", "expires_at", "sequence", "serial", "protocol",
}
_UNSIGNED_DESCRIPTOR_KEYS = _DESCRIPTOR_KEYS | {"relay_signature"}
_SIGNED_DESCRIPTOR_KEYS = _UNSIGNED_DESCRIPTOR_KEYS | {"authority_signature"}
_REVOCATION_BODY_KEYS = {"schema_version", "epoch", "issued_at", "expires_at", "revoked_relay_ids"}
_REVOCATION_KEYS = _REVOCATION_BODY_KEYS | {"authority_signature"}


def _canonical(value: Mapping[str, Any]) -> bytes:
    """Canonical JSON used only for this lab's signed data structures."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _now_seconds(now: int | None) -> int:
    value = int(time.time()) if now is None else now
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError("time must be a non-negative integer Unix timestamp")
    return value


def _public_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def relay_identity_digest(identity_public_key: bytes) -> bytes:
    """Return the lab's 20-byte relay ID digest (identifier, not a signature)."""
    if not isinstance(identity_public_key, bytes) or len(identity_public_key) != IDENTITY_PUBLIC_KEY_BYTES:
        raise ValueError("relay identity public key must be exactly 32 bytes")
    return hashlib.sha256(b"MALEBOLGE/relay-identity/v1\x00" + identity_public_key).digest()[:IDENTITY_DIGEST_BYTES]

_ED25519_PRIME = 2**255 - 19
_ED25519_D = -121665 * pow(121666, _ED25519_PRIME - 2, _ED25519_PRIME) % _ED25519_PRIME


def _validate_ed25519_public_key(public_key: bytes, label: str) -> None:
    """Reject small-order and non-canonical Ed25519 public keys.

    OpenSSL's cofactored verification accepts a forged signature under a
    small-order key (e.g. the identity point): with ``[k]A`` vanishing,
    ``R = [S]B`` for arbitrary ``S`` satisfies the verification equation
    without any private key. A relay could therefore be certified under an
    identity nobody holds -- and anyone could later re-forge a descriptor
    with a higher sequence and hijack that relay_id -- and a small-order
    authority key would let anyone forge authority signatures. Canonical
    encoding (``y < p``, on-curve, ``x = 0`` only with a clear sign bit)
    and a non-identity cofactor multiple are required; honestly generated
    keys are prime-order and always pass.
    """
    if not isinstance(public_key, bytes) or len(public_key) != IDENTITY_PUBLIC_KEY_BYTES:
        raise ValueError(f"{label} must be exactly 32 bytes")
    prime = _ED25519_PRIME
    sign = public_key[31] >> 7
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    if y >= prime:
        raise ValueError(f"{label} is a non-canonical Ed25519 public key")
    denominator = (_ED25519_D * y * y + 1) % prime
    if denominator == 0:
        raise ValueError(f"{label} is a non-canonical Ed25519 public key")
    xx = (y * y - 1) * pow(denominator, prime - 2, prime) % prime
    x = pow(xx, (prime + 3) // 8, prime)
    if (x * x - xx) % prime:
        x = x * pow(2, (prime - 1) // 4, prime) % prime
    if (x * x - xx) % prime:
        raise ValueError(f"{label} is a non-canonical Ed25519 public key")
    if x == 0 and sign:
        raise ValueError(f"{label} is a non-canonical Ed25519 public key")
    # Cofactor multiplication: [8]A is the identity iff A is small-order.
    point = (x, y)
    for _ in range(3):
        px, py = point
        t = _ED25519_D * px * px * py * py % prime
        point = (
            (2 * px * py) * pow(1 + t, prime - 2, prime) % prime,
            (py * py + px * px) * pow(1 - t, prime - 2, prime) % prime,
        )
    if point == (0, 1):
        raise ValueError(f"{label} is a small-order Ed25519 public key")


# Fixed probe scalar for the low-order check below; its value is not a
# secret and the derived output is discarded after the all-zero test.
_X25519_PROBE_PRIVATE_KEY = X25519PrivateKey.from_private_bytes(bytes([1]) * 32)


def _validate_x25519_public_key(public_key: bytes, label: str) -> None:
    """Reject low-order and non-canonical X25519 (onion) public keys.

    A low-order onion key makes every X25519 exchange produce the
    all-zero/known shared secret (OpenSSL refuses it), so a certified
    descriptor carrying one can only fail circuit construction -- or,
    with a consumer that skips the all-zero check, silently key the
    hop with a secret anyone knows. Non-canonical encodings are just
    as bad: X25519 masks the top bit and reduces ``u`` modulo ``p``,
    so an alias computes the same shared secret as the honest key
    while comparing unequal as bytes, evading the duplicate-onion-key
    circuit check. Require the canonical encoding (top bit clear,
    ``u < p``) and a non-degenerate probe exchange; honestly generated
    keys are prime-order and always pass.
    """
    if not isinstance(public_key, bytes) or len(public_key) != ONION_PUBLIC_KEY_BYTES:
        raise ValueError(f"{label} must be exactly 32 bytes")
    if public_key[31] & 0x80 or int.from_bytes(public_key, "little") >= _ED25519_PRIME:
        raise ValueError(f"{label} is a non-canonical X25519 public key")
    try:
        shared = _X25519_PROBE_PRIVATE_KEY.exchange(
            X25519PublicKey.from_public_bytes(public_key)
        )
    except ValueError as exc:
        raise ValueError(f"{label} is a low-order X25519 public key") from exc
    if not any(shared):
        raise ValueError(f"{label} is a low-order X25519 public key")


def _hex_field(value: Any, label: str, pattern: re.Pattern[str]) -> bytes:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{label} must be canonical lowercase hexadecimal")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:  # regex should already prevent this
        raise ValueError(f"{label} is invalid hexadecimal") from exc


def _validate_endpoint(host: Any, port: Any) -> None:
    if not isinstance(host, str) or not host:
        raise ValueError("relay host must be a literal IPv4 loopback address")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("relay host must be a literal IPv4 loopback address; DNS names are forbidden") from exc
    if ip.version != 4 or not ip.is_loopback:
        raise ValueError("directory lab accepts only IPv4 loopback endpoints")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("relay port must be an integer within 1..65535")


def _validate_times(not_before: Any, expires_at: Any, now: int, *, max_lifetime: int) -> None:
    for name, value in (("not_before", not_before), ("expires_at", expires_at)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer Unix timestamp")
    if expires_at <= not_before:
        raise ValueError("descriptor expiry must be after not_before")
    if expires_at - not_before > max_lifetime:
        raise ValueError("validity interval exceeds the configured maximum")
    if not_before > now + CLOCK_SKEW_SECONDS:
        raise ValueError("descriptor is not valid yet")
    if expires_at <= now:
        raise ValueError("descriptor has expired")


def _descriptor_body(descriptor: Mapping[str, Any]) -> dict[str, Any]:
    if set(descriptor) not in (_DESCRIPTOR_KEYS, _UNSIGNED_DESCRIPTOR_KEYS, _SIGNED_DESCRIPTOR_KEYS):
        raise ValueError("descriptor has missing or unknown fields")
    body = {key: descriptor[key] for key in _DESCRIPTOR_KEYS}
    if (
        not isinstance(body["schema_version"], int)
        or isinstance(body["schema_version"], bool)
        or body["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("unsupported descriptor schema version")
    if body["protocol"] != PROTOCOL:
        raise ValueError("unsupported relay protocol")
    relay_id = body["relay_id"]
    if not isinstance(relay_id, str) or not _HEX_40.fullmatch(relay_id):
        raise ValueError("relay_id must be 40 lowercase hexadecimal characters")
    identity_public = _hex_field(body["identity_public_key"], "identity_public_key", _HEX_32)
    _validate_ed25519_public_key(identity_public, "identity_public_key")
    if not hmac.compare_digest(relay_identity_digest(identity_public).hex(), relay_id):
        raise ValueError("relay_id does not match identity_public_key")
    onion_public = _hex_field(body["onion_public_key"], "onion_public_key", _HEX_32)
    _validate_x25519_public_key(onion_public, "onion_public_key")
    if hmac.compare_digest(identity_public, onion_public):
        # One keypair must never serve as both the Ed25519 identity
        # (signing) and the X25519 onion key (key agreement): cross-
        # protocol reuse of Curve25519 key material breaks the role
        # separation the descriptor format assumes, and a converted
        # private key would compromise both roles at once.
        raise ValueError(
            "onion_public_key must differ from identity_public_key "
            "(cross-protocol key reuse)"
        )
    _validate_endpoint(body["host"], body["port"])
    for name in ("not_before", "expires_at", "sequence"):
        value = body[name]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if body["sequence"] < 1:
        raise ValueError("descriptor sequence must be positive")
    serial = body["serial"]
    if not isinstance(serial, str) or not re.fullmatch(r"^[0-9a-f]{32}$", serial):
        raise ValueError("serial must be 32 lowercase hexadecimal characters")
    _validate_times(
        body["not_before"], body["expires_at"], int(body["not_before"]),
        max_lifetime=MAX_DESCRIPTOR_LIFETIME_SECONDS,
    )
    return body


def _reject_authority_key_reuse(
    body: Mapping[str, Any], authority_public_key: bytes
) -> None:
    """Refuse descriptors that reuse the authority key in a relay role.

    If a relay identity equals the authority key, the relay operator
    holds the authority private key and can forge certifications and
    revocations for any relay; if the onion key equals it, the same
    key material serves signing and key-agreement roles. Operator
    key-reuse mistakes must fail closed at issuance and at client
    verification, not silently collapse the trust-anchor separation.
    """
    for field in ("identity_public_key", "onion_public_key"):
        if hmac.compare_digest(bytes.fromhex(body[field]), authority_public_key):
            raise ValueError(
                f"{field} must differ from the directory authority "
                "public key (key-role separation)"
            )


def _descriptor_relay_signed_payload(descriptor: Mapping[str, Any]) -> bytes:
    body = _descriptor_body(descriptor)
    return _RELAY_DOMAIN + _canonical(body)


def _authority_descriptor_payload(descriptor: Mapping[str, Any]) -> bytes:
    if set(descriptor) != _UNSIGNED_DESCRIPTOR_KEYS:
        raise ValueError("authority certification expects a relay-signed descriptor without authority_signature")
    signed = {key: descriptor[key] for key in _UNSIGNED_DESCRIPTOR_KEYS}
    return _AUTHORITY_DOMAIN + _canonical(signed)


def _verify_signature(public_key: bytes, signature_hex: Any, payload: bytes, label: str) -> None:
    signature = _hex_field(signature_hex, f"{label} signature", _HEX_64)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
    except InvalidSignature as exc:
        raise ValueError(f"{label} signature verification failed") from exc


def create_relay_descriptor(
    identity_private_key: Ed25519PrivateKey,
    onion_public_key: bytes,
    host: str,
    port: int,
    *,
    now: int | None = None,
    valid_for_seconds: int = 3600,
    sequence: int = 1,
    serial: str | None = None,
) -> dict[str, Any]:
    """Create a relay-signed descriptor; a trusted authority must certify it."""
    current = _now_seconds(now)
    if not isinstance(valid_for_seconds, int) or isinstance(valid_for_seconds, bool):
        raise ValueError("valid_for_seconds must be an integer")
    if not 1 <= valid_for_seconds <= MAX_DESCRIPTOR_LIFETIME_SECONDS:
        raise ValueError("valid_for_seconds must be within 1 second and 24 hours")
    _validate_endpoint(host, port)
    if not isinstance(onion_public_key, bytes) or len(onion_public_key) != ONION_PUBLIC_KEY_BYTES:
        raise ValueError("onion public key must be exactly 32 bytes")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise ValueError("descriptor sequence must be a positive integer")
    serial_value = secrets.token_hex(16) if serial is None else serial
    identity_public_key = _public_bytes(identity_private_key.public_key())
    body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "relay_id": relay_identity_digest(identity_public_key).hex(),
        "identity_public_key": identity_public_key.hex(),
        "onion_public_key": onion_public_key.hex(),
        "host": host,
        "port": port,
        "not_before": current,
        "expires_at": current + valid_for_seconds,
        "sequence": sequence,
        "serial": serial_value,
        "protocol": PROTOCOL,
    }
    validated = _descriptor_body(body)
    relay_signature = identity_private_key.sign(_RELAY_DOMAIN + _canonical(validated)).hex()
    return {**validated, "relay_signature": relay_signature}


def _validate_state_parent(parent: Path, label: str) -> None:
    """Reject an unsafe parent directory chain for durable state (issue #10).

    A symlinked immediate parent redirects state to a location the operator
    did not name, and a group/world-writable directory without the sticky
    bit lets other local users replace its entries between checks. That
    applies to every ancestor, not just the immediate parent: a writable
    grandparent lets another user rename the whole parent directory away
    and substitute their own state/lock files, so each existing ancestor
    is checked. A symlinked ancestor above the immediate parent is not
    rejected outright (system paths such as a symlinked home or ``/tmp``
    alias are common), but its target must be a directory that is not
    group/world-writable without the sticky bit, and the directory holding
    the symlink is itself checked as an ancestor, so other users cannot
    repoint it. Components that do not exist yet are created (and then
    revalidated) by the persist/lock paths; their existing ancestors are
    still checked here. This remains pathname-based hardening: it does
    not pin the chain with ``openat``/directory descriptors, and a hostile
    same-UID process is still out of scope (issue #10).
    """
    absolute = parent.absolute()
    for depth, component in enumerate((absolute, *absolute.parents)):
        role = "parent" if depth == 0 else "ancestor"
        try:
            metadata = component.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"{label} {role} cannot be inspected") from exc
        if stat.S_ISLNK(metadata.st_mode):
            if depth == 0:
                raise ValueError(f"{label} parent must not be a symbolic link")
            try:
                metadata = component.stat()
            except OSError as exc:
                raise ValueError(f"{label} ancestor cannot be inspected") from exc
        if not stat.S_ISDIR(metadata.st_mode):
            raise ValueError(f"{label} {role} must be a directory")
        if os.name == "posix":
            writable_by_others = metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            if writable_by_others and not metadata.st_mode & stat.S_ISVTX:
                raise ValueError(
                    f"{label} {role} is group/world-writable without the "
                    "sticky bit; other local users could replace the state"
                )


def _open_state_parent_fd(parent: Path, label: str) -> int | None:
    """Pin the parent directory chain with dir_fd opens (issue #10).

    Walks from the filesystem root opening each component relative to
    the previous descriptor, so a pathname swap after validation
    cannot redirect state I/O to a different directory inode. The
    immediate parent is opened O_NOFOLLOW (symlink refused, matching
    _validate_state_parent); ancestors may be symlinks (system paths)
    but each opened directory is fstat-checked for the same
    group/world-writable-without-sticky rule. Returns None off POSIX,
    where callers keep the pathname path (documented limitation: a
    hostile same-UID process remains out of scope everywhere).
    """
    if os.name != "posix" or not hasattr(os, "O_DIRECTORY"):
        return None
    _validate_state_parent(parent, label)
    absolute = parent.absolute()
    parts = absolute.parts[1:]  # drop root
    fd = os.open(absolute.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for depth, part in enumerate(parts):
            last = depth == len(parts) - 1
            flags = os.O_RDONLY | os.O_DIRECTORY
            if last:
                flags |= getattr(os, "O_NOFOLLOW", 0)
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise ValueError(
                    f"{label} parent chain cannot be pinned safely"
                ) from exc
            os.close(fd)
            fd = next_fd
            metadata = os.fstat(fd)
            if not stat.S_ISDIR(metadata.st_mode):
                raise ValueError(f"{label} parent must be a directory")
            writable = metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            if writable and not metadata.st_mode & stat.S_ISVTX:
                raise ValueError(
                    f"{label} parent chain is group/world-writable "
                    "without the sticky bit"
                )
        return fd
    except BaseException:
        os.close(fd)
        raise


def _ensure_state_parent(parent: Path, label: str) -> None:
    """Validate the state parent, creating it private if missing.

    A parent created here gets mode 0700 regardless of umask, so a
    permissive umask cannot make the caller reject a directory it just
    created; a pre-existing unsafe parent is still rejected rather than
    silently chmodded.
    """
    _validate_state_parent(parent, label)
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _validate_state_parent(parent, label)


def _persist_state_file(path: Path, state: Mapping[str, Any], label: str) -> None:
    """Atomically replace ``path`` with canonical ``state`` (mode 0600)."""
    _ensure_state_parent(path.parent, label)
    if path.is_symlink():
        raise ValueError(f"{label} path must not be a symbolic link")
    encoded = _canonical(state)
    if len(encoded) > MAX_STATE_BYTES:
        raise ValueError(f"{label} exceeds the configured size limit")
    fd = -1
    temporary: str | None = None
    dir_fd = _open_state_parent_fd(path.parent, label)
    try:
        if dir_fd is not None:
            temporary = f".{path.name}.{secrets.token_hex(8)}.tmp"
            fd = os.open(
                temporary,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                stat.S_IRUSR | stat.S_IWUSR,
                dir_fd=dir_fd,
            )
        else:
            fd, temporary = tempfile.mkstemp(
                prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
            )
        if hasattr(os, "fchmod"):
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            fd = -1
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        if dir_fd is not None:
            os.replace(temporary, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temporary = None
            os.fsync(dir_fd)
        else:
            os.replace(temporary, path)
            temporary = None
    finally:
        if fd >= 0:
            os.close(fd)
        if temporary is not None:
            try:
                if dir_fd is not None:
                    os.unlink(temporary, dir_fd=dir_fd)
                else:
                    os.unlink(temporary)
            except FileNotFoundError:
                pass
        if dir_fd is not None:
            os.close(dir_fd)


def _read_state_file(path: Path, label: str) -> dict[str, Any]:
    """Read and strictly parse a durable state file, failing closed.

    Metadata is checked on the opened descriptor so the file validated is
    the file read, even if the pathname is swapped concurrently. Schema
    validation of the returned object is the caller's job.
    """
    _validate_state_parent(path.parent, label)
    if path.is_symlink():
        raise ValueError(f"{label} must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = _open_state_parent_fd(path.parent, label)
    try:
        if dir_fd is not None:
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        else:
            fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(f"{label} must be a regular non-symlink file") from exc
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{label} must be a regular non-symlink file")
        if metadata.st_size > MAX_STATE_BYTES:
            raise ValueError(f"{label} exceeds the configured size limit")
        if os.name == "posix":
            if metadata.st_nlink != 1:
                raise ValueError(f"{label} must not have additional hard links")
            if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
                raise ValueError(f"{label} must be owned by the effective user")
            if metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise ValueError(
                    f"{label} permissions are too broad; require mode 0600"
                )
        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = -1
            raw = stream.read(MAX_STATE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_STATE_BYTES:
        raise ValueError(f"{label} exceeds the configured size limit")

    def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{label} contains duplicate fields")
            result[key] = value
        return result

    try:
        state = json.loads(raw.decode("ascii"), object_pairs_hook=strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        # The size limit admits nesting beyond the parser's recursion
        # limit; hostile/corrupt state is malformed, not a loader crash.
        raise ValueError(f"{label} is malformed") from exc
    if not isinstance(state, dict):
        raise ValueError(f"{label} is malformed")
    return state


def _acquire_state_file_lock(path: Path, label: str) -> int:
    """Take the exclusive advisory lock on ``<state>.lock``; fail closed."""
    _ensure_state_parent(path.parent, label)
    lock_path = path.parent / f"{path.name}.lock"
    if lock_path.is_symlink():
        raise ValueError(f"{label} lock path must not be a symbolic link")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = _open_state_parent_fd(path.parent, label)
    try:
        if dir_fd is not None:
            fd = os.open(lock_path.name, flags, stat.S_IRUSR | stat.S_IWUSR, dir_fd=dir_fd)
        else:
            fd = os.open(lock_path, flags, stat.S_IRUSR | stat.S_IWUSR)
    except OSError as exc:
        raise ValueError(f"{label} lock cannot be opened safely") from exc
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{label} lock must be a regular file")
        if os.name == "posix" and metadata.st_nlink != 1:
            raise ValueError(f"{label} lock must not have additional hard links")
        if (
            os.name == "posix"
            and hasattr(os, "geteuid")
            and metadata.st_uid != os.geteuid()
        ):
            raise ValueError(f"{label} lock must be owned by the effective user")
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
            except OSError as exc:
                raise ValueError(
                    f"{label} lock permissions cannot be restricted"
                ) from exc
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif msvcrt is not None:  # pragma: no cover - Windows only
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:  # pragma: no cover - no locking primitive on this platform
            raise ValueError(
                "no cross-process locking primitive is available; "
                f"refusing persistent {label}"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _release_state_file_lock(fd: int) -> None:
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        elif msvcrt is not None:  # pragma: no cover - Windows only
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


@dataclass(slots=True)
class DirectoryAuthority:
    """Signer for the local lab's relay directory and revocation feed.

    The authority keeps an issuance registry (issue #7): per relay it
    records the highest certified sequence and that descriptor's digest,
    every serial ever certified, and the latest revocation epoch with its
    cumulative revoked set. It therefore refuses sequence rollback, a
    conflicting descriptor at the same sequence, serial reuse,
    revocation-epoch rollback or conflict, un-revoking, and certifying
    (including idempotent re-certification of) a revoked relay;
    re-certifying/re-signing identical content is otherwise idempotent.
    Checks and
    recording happen under one lock, so concurrent threads cannot both
    pass.

    With ``state_path`` the registry is durable: bound to the authority
    key fingerprint, persisted atomically (mode 0600) before the signed
    descriptor/snapshot is returned, and serialized across processes by
    an advisory lock on a sibling ``<state>.lock`` file, with the
    persisted registry reloaded and revalidated under that lock before
    each issuance. A disk failure therefore issues nothing and leaves the
    in-memory registry unadvanced, and a restarted authority or a second
    process sharing key and state file cannot emit a conflict.
    ``require_persistent_state`` refuses a process-local-only signer.

    Residual limits, as for the verifier state: restoring an older copy
    of the state file rolls the registry back (a live instance refuses a
    downgrade below its in-memory high-water marks, and a disappeared
    file is refused, but a fresh process cannot tell a restored backup
    from the original), advisory locks do not stop a hostile same-UID
    process, the ancestor chain is validated by pathname rather than
    pinned with directory descriptors (issue #10), and a second process
    sharing the key but *not* the state file is outside this registry.
    Strong rollback resistance
    still needs an OS monotonic store, transparency log, or quorum;
    do not describe this signer as a production directory authority.
    """

    private_key: Ed25519PrivateKey
    state_path: str | os.PathLike[str] | None = field(default=None, repr=False, compare=False)
    require_persistent_state: bool = field(default=False, repr=False, compare=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    _issued: dict[str, tuple[int, bytes]] = field(default_factory=dict, repr=False, compare=False)
    _issued_serials: set[str] = field(default_factory=set, repr=False, compare=False)
    _revocation_epoch: int = field(default=0, repr=False, compare=False)
    _revocation_digest: bytes | None = field(default=None, repr=False, compare=False)
    _revoked_relay_ids: frozenset[str] = field(default=frozenset(), repr=False, compare=False)
    _state_lock_depth: int = field(default=0, repr=False, compare=False)
    _authority_fingerprint: str = field(default="", repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.require_persistent_state and self.state_path is None:
            raise ValueError(
                "persistent authority issuance state is required but "
                "state_path is not configured"
            )
        self._authority_fingerprint = hashlib.sha256(self.public_key_bytes).hexdigest()
        if self.state_path is not None:
            self.state_path = Path(self.state_path)
            _validate_state_parent(self.state_path.parent, _AUTHORITY_STATE_LABEL)
            # A dangling symlink reports exists() == False; it must still
            # fail closed here instead of being treated as no state.
            if self.state_path.is_symlink() or self.state_path.exists():
                self._load_registry()

    @classmethod
    def generate(
        cls,
        *,
        state_path: str | os.PathLike[str] | None = None,
        require_persistent_state: bool = False,
    ) -> "DirectoryAuthority":
        return cls(
            Ed25519PrivateKey.generate(),
            state_path=state_path,
            require_persistent_state=require_persistent_state,
        )

    @property
    def public_key_bytes(self) -> bytes:
        return _public_bytes(self.private_key.public_key())

    @property
    def has_persistent_state(self) -> bool:
        return self.state_path is not None

    def _registry_object(
        self,
        *,
        issued: dict[str, tuple[int, bytes]] | None = None,
        issued_serials: set[str] | None = None,
        revocation_epoch: int | None = None,
        revocation_digest: bytes | None | object = ...,
        revoked_relay_ids: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        issued = self._issued if issued is None else issued
        serials = self._issued_serials if issued_serials is None else issued_serials
        epoch = self._revocation_epoch if revocation_epoch is None else revocation_epoch
        digest = self._revocation_digest if revocation_digest is ... else revocation_digest
        revoked = self._revoked_relay_ids if revoked_relay_ids is None else revoked_relay_ids
        return {
            "schema_version": STATE_SCHEMA_VERSION,
            "authority_key_fingerprint": self._authority_fingerprint,
            "issued": [
                {"relay_id": relay_id, "sequence": sequence, "digest": item_digest.hex()}
                for relay_id, (sequence, item_digest) in sorted(issued.items())
            ],
            "issued_serials": sorted(serials),
            "revocation_epoch": epoch,
            "revocation_digest": digest.hex() if isinstance(digest, bytes) else None,
            "revoked_relay_ids": sorted(revoked),
        }

    def _persist_candidate(self, state: Mapping[str, Any]) -> None:
        if self.state_path is None:
            if self.require_persistent_state:
                raise ValueError("persistent authority issuance state is required")
            return
        _persist_state_file(Path(self.state_path), state, _AUTHORITY_STATE_LABEL)

    def _load_registry(self) -> None:
        assert self.state_path is not None
        label = _AUTHORITY_STATE_LABEL
        state = _read_state_file(Path(self.state_path), label)
        keys = {
            "schema_version", "authority_key_fingerprint", "issued",
            "issued_serials", "revocation_epoch", "revocation_digest",
            "revoked_relay_ids",
        }
        if set(state) != keys:
            raise ValueError(f"{label} has missing or unknown fields")
        if (
            not isinstance(state["schema_version"], int)
            or isinstance(state["schema_version"], bool)
            or state["schema_version"] != STATE_SCHEMA_VERSION
        ):
            raise ValueError(f"unsupported {label} schema version")
        fingerprint = state["authority_key_fingerprint"]
        if (
            not isinstance(fingerprint, str)
            or not _HEX_32.fullmatch(fingerprint)
            or not hmac.compare_digest(fingerprint, self._authority_fingerprint)
        ):
            raise ValueError(f"{label} belongs to a different authority key")
        entries = state["issued"]
        if not isinstance(entries, list):
            raise ValueError(f"{label} issued must be a list")
        issued: dict[str, tuple[int, bytes]] = {}
        previous_id = ""
        for item in entries:
            if not isinstance(item, dict) or set(item) != {"relay_id", "sequence", "digest"}:
                raise ValueError(f"{label} issued entry has invalid fields")
            relay_id, sequence, digest_value = item["relay_id"], item["sequence"], item["digest"]
            if not isinstance(relay_id, str) or not _HEX_40.fullmatch(relay_id) or relay_id <= previous_id:
                raise ValueError(f"{label} relay IDs must be unique and sorted")
            if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
                raise ValueError(f"{label} descriptor sequence is invalid")
            if not isinstance(digest_value, str) or not re.fullmatch(r"^[0-9a-f]{64}$", digest_value):
                raise ValueError(f"{label} descriptor digest is invalid")
            issued[relay_id] = (sequence, bytes.fromhex(digest_value))
            previous_id = relay_id
        serials = state["issued_serials"]
        if not isinstance(serials, list) or any(
            not isinstance(item, str) or not re.fullmatch(r"^[0-9a-f]{32}$", item)
            for item in serials
        ):
            raise ValueError(f"{label} issued serials are invalid")
        if serials != sorted(set(serials)):
            raise ValueError(f"{label} issued serials are invalid")
        if len(serials) < len(issued):
            # Every issued relay consumed at least one distinct serial; a
            # registry claiming otherwise was truncated or tampered with.
            raise ValueError(f"{label} is inconsistent: fewer serials than issued relays")
        epoch = state["revocation_epoch"]
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError(f"{label} revocation epoch is invalid")
        digest_text = state["revocation_digest"]
        revoked = state["revoked_relay_ids"]
        if not isinstance(revoked, list) or len(revoked) > MAX_REVOKED_RELAY_IDS:
            raise ValueError(f"{label} revocations exceed the maximum snapshot size")
        if any(
            not isinstance(item, str) or not _HEX_40.fullmatch(item) for item in revoked
        ):
            raise ValueError(f"{label} revocations are invalid")
        if revoked != sorted(set(revoked)):
            raise ValueError(f"{label} revocations are invalid")
        if epoch == 0:
            if digest_text is not None or revoked:
                raise ValueError(f"{label} has inconsistent empty revocation state")
            digest = None
        else:
            if not isinstance(digest_text, str) or not re.fullmatch(r"^[0-9a-f]{64}$", digest_text):
                raise ValueError(f"{label} revocation digest is invalid")
            digest = bytes.fromhex(digest_text)
        self._issued = issued
        self._issued_serials = set(serials)
        self._revocation_epoch = epoch
        self._revocation_digest = digest
        self._revoked_relay_ids = frozenset(revoked)

    @contextmanager
    def _serialized_registry(self) -> Iterator[None]:
        """Serialize issuance across instances/processes sharing state.

        Caller must hold ``self._lock``. The persisted registry is
        reloaded under the advisory file lock before issuance, so a stale
        instance cannot pass checks against an old high-water mark.
        """
        if self.state_path is None:
            yield
            return
        if self._state_lock_depth > 0:
            self._state_lock_depth += 1
            try:
                yield
            finally:
                self._state_lock_depth -= 1
            return
        fd = _acquire_state_file_lock(Path(self.state_path), _AUTHORITY_STATE_LABEL)
        self._state_lock_depth = 1
        try:
            self._refresh_registry_locked()
            yield
        finally:
            self._state_lock_depth = 0
            _release_state_file_lock(fd)

    def _refresh_registry_locked(self) -> None:
        """Reload the persisted registry under lock, refusing downgrades."""
        assert self.state_path is not None
        path = Path(self.state_path)
        if not path.exists() and not path.is_symlink():
            if self._issued or self._issued_serials or self._revocation_epoch > 0:
                raise ValueError(
                    "authority issuance state file disappeared; refusing "
                    "to reset the issuance registry"
                )
            return
        prior = (
            dict(self._issued),
            set(self._issued_serials),
            self._revocation_epoch,
            self._revocation_digest,
            self._revoked_relay_ids,
        )
        self._load_registry()
        downgrade = (
            self._revocation_epoch < prior[2]
            or (
                self._revocation_epoch == prior[2]
                and prior[3] is not None
                and self._revocation_digest != prior[3]
            )
            or not prior[1].issubset(self._issued_serials)
            or not prior[4].issubset(self._revoked_relay_ids)
        )
        if not downgrade:
            for relay_id, (sequence, item_digest) in prior[0].items():
                current = self._issued.get(relay_id)
                if current is None or current[0] < sequence or (
                    current[0] == sequence
                    and not hmac.compare_digest(current[1], item_digest)
                ):
                    downgrade = True
                    break
        if downgrade:
            (
                self._issued,
                self._issued_serials,
                self._revocation_epoch,
                self._revocation_digest,
                self._revoked_relay_ids,
            ) = prior
            raise ValueError(
                "authority issuance state file was rolled back below the "
                "observed issuance high-water marks"
            )

    def certify(self, relay_signed_descriptor: Mapping[str, Any], *, now: int | None = None) -> dict[str, Any]:
        if set(relay_signed_descriptor) != _UNSIGNED_DESCRIPTOR_KEYS:
            raise ValueError("expected a relay-signed descriptor without authority_signature")
        body = _descriptor_body(relay_signed_descriptor)
        _reject_authority_key_reuse(body, self.public_key_bytes)
        current = _now_seconds(now)
        _validate_times(
            body["not_before"], body["expires_at"], current,
            max_lifetime=MAX_DESCRIPTOR_LIFETIME_SECONDS,
        )
        identity_public = bytes.fromhex(body["identity_public_key"])
        _verify_signature(identity_public, relay_signed_descriptor["relay_signature"],
                          _RELAY_DOMAIN + _canonical(body), "relay")
        to_sign = {**body, "relay_signature": relay_signed_descriptor["relay_signature"]}
        digest = hashlib.sha256(_canonical(to_sign)).digest()
        relay_id, sequence, serial = body["relay_id"], body["sequence"], body["serial"]
        with self._lock, self._serialized_registry():
            if relay_id in self._revoked_relay_ids:
                # Issuance and revocation share this registry (issue #7):
                # a fresh descriptor for a revoked relay would be accepted
                # by clients that have not seen the revocation snapshot.
                raise ValueError("certification of revoked relay refused by authority")
            latest = self._issued.get(relay_id)
            if latest is not None:
                latest_sequence, latest_digest = latest
                if sequence < latest_sequence:
                    raise ValueError("descriptor sequence rollback refused by authority")
                if sequence == latest_sequence and not hmac.compare_digest(digest, latest_digest):
                    raise ValueError("conflicting descriptor at the same sequence refused by authority")
                if sequence == latest_sequence:
                    # Identical re-certification: idempotent, already recorded.
                    authority_signature = self.private_key.sign(
                        _AUTHORITY_DOMAIN + _canonical(to_sign)
                    ).hex()
                    return {**to_sign, "authority_signature": authority_signature}
            if serial in self._issued_serials:
                raise ValueError("descriptor serial reuse refused by authority")
            authority_signature = self.private_key.sign(
                _AUTHORITY_DOMAIN + _canonical(to_sign)
            ).hex()
            # Persist the candidate registry before recording in memory or
            # returning, so a disk failure issues nothing and cannot leave
            # either registry ahead of what was issued.
            candidate_issued = {**self._issued, relay_id: (sequence, digest)}
            candidate_serials = self._issued_serials | {serial}
            self._persist_candidate(
                self._registry_object(
                    issued=candidate_issued, issued_serials=candidate_serials
                )
            )
            self._issued = candidate_issued
            self._issued_serials = candidate_serials
            return {**to_sign, "authority_signature": authority_signature}

    def sign_revocations(
        self,
        revoked_relay_ids: list[str] | tuple[str, ...] | set[str],
        *,
        epoch: int,
        now: int | None = None,
        valid_for_seconds: int = 3600,
    ) -> dict[str, Any]:
        current = _now_seconds(now)
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
            raise ValueError("revocation epoch must be a positive integer")
        if not isinstance(valid_for_seconds, int) or isinstance(valid_for_seconds, bool):
            raise ValueError("valid_for_seconds must be an integer")
        if not 1 <= valid_for_seconds <= MAX_REVOCATION_LIFETIME_SECONDS:
            raise ValueError("revocation snapshot validity must be between 1 second and 6 hours")
        if not isinstance(revoked_relay_ids, (list, tuple, set)):
            raise ValueError("revoked relay IDs must be a list, tuple, or set")
        values = list(revoked_relay_ids)
        if len(values) > MAX_REVOKED_RELAY_IDS:
            raise ValueError(
                f"revocation snapshot exceeds the maximum of {MAX_REVOKED_RELAY_IDS} relay IDs"
            )
        if any(not isinstance(relay_id, str) or not _HEX_40.fullmatch(relay_id) for relay_id in values):
            raise ValueError("revoked relay IDs must be 40 lowercase hexadecimal characters")
        ids = sorted(set(values))
        body = {
            "schema_version": SCHEMA_VERSION,
            "epoch": epoch,
            "issued_at": current,
            "expires_at": current + valid_for_seconds,
            "revoked_relay_ids": ids,
        }
        digest = hashlib.sha256(_canonical(body)).digest()
        with self._lock, self._serialized_registry():
            if epoch < self._revocation_epoch:
                raise ValueError("revocation epoch rollback refused by authority")
            if epoch == self._revocation_epoch:
                if self._revocation_digest is None or not hmac.compare_digest(
                    digest, self._revocation_digest
                ):
                    raise ValueError("conflicting revocation snapshot at the same epoch refused by authority")
                # Identical re-signing: idempotent, already recorded.
                signature = self.private_key.sign(_REVOCATION_DOMAIN + _canonical(body)).hex()
                return {**body, "authority_signature": signature}
            if not self._revoked_relay_ids.issubset(ids):
                raise ValueError("revoked relays cannot be un-revoked by the authority")
            signature = self.private_key.sign(_REVOCATION_DOMAIN + _canonical(body)).hex()
            # Persist before recording in memory or returning (see certify).
            self._persist_candidate(
                self._registry_object(
                    revocation_epoch=epoch,
                    revocation_digest=digest,
                    revoked_relay_ids=frozenset(ids),
                )
            )
            self._revocation_epoch = epoch
            self._revocation_digest = digest
            self._revoked_relay_ids = frozenset(ids)
            return {**body, "authority_signature": signature}


@dataclass(frozen=True, slots=True)
class VerifiedRelayDescriptor:
    relay_id: str
    identity_digest: bytes
    identity_public_key: bytes
    onion_public_key: bytes
    host: str
    port: int
    sequence: int
    serial: str
    not_before: int
    expires_at: int
    protocol: str
    signed_descriptor_json: bytes

    def to_telescoping_descriptor(self) -> Any:
        """Convert verified metadata to the loopback-only circuit descriptor.

        Callers should obtain this object only from DirectoryVerifier after
        signature, validity, rollback, and revocation checks succeed.
        """
        from .telescoping import RelayDescriptor

        return RelayDescriptor(
            host=self.host,
            port=self.port,
            identity_digest=self.identity_digest,
            onion_public_key=self.onion_public_key,
            identity_public_key=self.identity_public_key,
            signed_descriptor_json=self.signed_descriptor_json,
        )


_ROUTE_VERIFICATION_TOKEN = object()


@dataclass(frozen=True, slots=True)
class VerifiedCircuitRoute:
    """Opaque-by-convention route returned only by a DirectoryVerifier.

    This is an application safety boundary, not a Python sandbox: callers must
    still treat the package as trusted code. The route expires when either a
    relay descriptor or the verified revocation snapshot expires.
    """

    _descriptors: tuple[Any, ...]
    authority_key_fingerprint: str
    revocation_epoch: int
    expires_at: int
    _relay_sequences: tuple[tuple[str, int], ...]
    _verifier: Any
    _token: object

    def __post_init__(self) -> None:
        if self._token is not _ROUTE_VERIFICATION_TOKEN:
            raise ValueError("verified routes must be created by DirectoryVerifier")
        if not self._descriptors:
            raise ValueError("verified route cannot be empty")

    @property
    def descriptors(self) -> tuple[Any, ...]:
        return self._descriptors

    def assert_usable(self, *, now: int | None = None) -> None:
        if self._token is not _ROUTE_VERIFICATION_TOKEN:
            raise ValueError("route verification token is invalid")
        current = _now_seconds(now)
        if current >= self.expires_at:
            raise ValueError("verified route has expired; refresh directory and revocations")
        verifier = self._verifier
        if not isinstance(verifier, DirectoryVerifier):
            raise ValueError("verified route is detached from its directory verifier")
        verifier._assert_route_current(self, current)


class DirectoryVerifier:
    """Validate relay descriptors and revocations, with optional durable state.

    ``state_path`` enables crash-safe persistence of observed descriptor
    sequences and revocation epoch. The atomic local file protects against
    accidental rollback across ordinary process restarts, but cannot defeat an
    attacker who can restore an older copy of that file or modify the running
    process. Strong rollback resistance needs an OS monotonic store, transparency
    log, or independent quorum. ``require_persistent_state`` refuses operation
    without a configured state file.

    A state path may be shared by multiple verifier instances/processes on a
    local filesystem: mutations and route-currency checks take an exclusive
    advisory lock on a sibling ``<state>.lock`` file and reload/revalidate the
    persisted state while holding it, so a stale instance cannot overwrite a
    newer descriptor sequence or revocation epoch (issue #12). Advisory locks
    do not stop a hostile same-UID process that ignores them or replaces path
    components (issue #10), and network filesystems with weak locking are out
    of scope. If no locking primitive is available, persistent operation
    fails closed instead of silently racing.

    On POSIX the immediate parent directory must not be a symlink, no
    ancestor directory (or symlinked ancestor's target) may be
    group/world-writable without the sticky bit (a sticky shared directory
    such as ``/tmp`` still prevents other users from replacing our files),
    and the state and lock files must be regular, singly-linked, owned by
    the effective UID, and mode 0600; metadata is checked on the opened
    descriptor, not by pathname. Hostile same-UID processes remain a
    residual risk (issue #10): the ancestor chain is validated by
    pathname, not pinned with an ``openat`` directory-chain proof.
    """

    def __init__(
        self,
        trusted_authority_public_key: bytes,
        *,
        state_path: str | os.PathLike[str] | None = None,
        require_persistent_state: bool = False,
    ) -> None:
        if not isinstance(trusted_authority_public_key, bytes) or len(trusted_authority_public_key) != 32:
            raise ValueError("trusted authority public key must be exactly 32 bytes")
        if require_persistent_state and state_path is None:
            raise ValueError("persistent directory state is required but state_path is not configured")
        _validate_ed25519_public_key(
            trusted_authority_public_key, "trusted authority public key"
        )
        self._authority_public_key = trusted_authority_public_key
        Ed25519PublicKey.from_public_bytes(trusted_authority_public_key)
        self._authority_fingerprint = hashlib.sha256(trusted_authority_public_key).hexdigest()
        self._state_path = Path(state_path) if state_path is not None else None
        self._require_persistent_state = require_persistent_state
        self._lock = threading.RLock()
        self._state_lock_depth = 0
        self._state_lock_fd: int | None = None
        self._revocation_epoch = 0
        self._revocation_digest: bytes | None = None
        self._revocation_expires_at: int | None = None
        self._revocation_snapshot: dict[str, Any] | None = None
        self._revoked_relay_ids: set[str] = set()
        self._latest_descriptor_sequence: dict[str, int] = {}
        self._descriptor_sequence_digest: dict[tuple[str, int], bytes] = {}
        if self._state_path is not None:
            self._validate_state_parent(self._state_path.parent)
            # A dangling symlink reports exists() == False; it must still
            # fail closed here instead of being silently treated as no state.
            if self._state_path.is_symlink() or self._state_path.exists():
                self._load_state()

    @property
    def state_path(self) -> Path | None:
        return self._state_path

    @property
    def has_persistent_state(self) -> bool:
        return self._state_path is not None

    @property
    def revocation_epoch(self) -> int:
        return self._revocation_epoch

    @property
    def revocation_expires_at(self) -> int | None:
        return self._revocation_expires_at

    @property
    def revoked_relay_ids(self) -> frozenset[str]:
        return frozenset(self._revoked_relay_ids)

    def _state_object(
        self,
        *,
        revocation_epoch: int | None = None,
        revocation_digest: bytes | None | object = ...,
        revocation_expires_at: int | None | object = ...,
        revocation_snapshot: dict[str, Any] | None | object = ...,
        revoked_relay_ids: set[str] | None = None,
        latest_descriptor_sequence: dict[str, int] | None = None,
        descriptor_sequence_digest: dict[tuple[str, int], bytes] | None = None,
    ) -> dict[str, Any]:
        epoch = self._revocation_epoch if revocation_epoch is None else revocation_epoch
        digest = self._revocation_digest if revocation_digest is ... else revocation_digest
        expires = self._revocation_expires_at if revocation_expires_at is ... else revocation_expires_at
        snapshot = self._revocation_snapshot if revocation_snapshot is ... else revocation_snapshot
        revoked = self._revoked_relay_ids if revoked_relay_ids is None else revoked_relay_ids
        sequences = self._latest_descriptor_sequence if latest_descriptor_sequence is None else latest_descriptor_sequence
        digests = self._descriptor_sequence_digest if descriptor_sequence_digest is None else descriptor_sequence_digest
        latest_entries = []
        for relay_id, sequence in sorted(sequences.items()):
            item_digest = digests.get((relay_id, sequence))
            if item_digest is None:
                raise ValueError("directory state is missing the latest descriptor digest")
            latest_entries.append({"relay_id": relay_id, "sequence": sequence, "digest": item_digest.hex()})
        return {
            "schema_version": STATE_SCHEMA_VERSION,
            "authority_key_fingerprint": self._authority_fingerprint,
            "revocation_epoch": epoch,
            "revocation_digest": digest.hex() if isinstance(digest, bytes) else None,
            "revocation_expires_at": expires,
            "revocation_snapshot": snapshot,
            "revoked_relay_ids": sorted(revoked),
            "latest_descriptors": latest_entries,
        }

    @staticmethod
    def _validate_state_parent(parent: Path) -> None:
        _validate_state_parent(parent, "directory state")

    @classmethod
    def _ensure_state_parent(cls, parent: Path) -> None:
        _ensure_state_parent(parent, "directory state")

    def _persist_candidate(self, state: Mapping[str, Any]) -> None:
        path = self._state_path
        if path is None:
            if self._require_persistent_state:
                raise ValueError("persistent directory state is required")
            return
        _persist_state_file(path, state, "directory state")

    def _load_state(self) -> None:
        assert self._state_path is not None
        state = _read_state_file(self._state_path, "directory state")
        keys = {"schema_version", "authority_key_fingerprint", "revocation_epoch", "revocation_digest", "revocation_expires_at", "revocation_snapshot", "revoked_relay_ids", "latest_descriptors"}
        if set(state) != keys:
            raise ValueError("directory state has missing or unknown fields")
        if (not isinstance(state["schema_version"], int)
                or isinstance(state["schema_version"], bool)
                or state["schema_version"] != STATE_SCHEMA_VERSION):
            raise ValueError("unsupported directory state schema version")
        fingerprint = state["authority_key_fingerprint"]
        if (not isinstance(fingerprint, str) or not _HEX_32.fullmatch(fingerprint)
                or not hmac.compare_digest(fingerprint, self._authority_fingerprint)):
            raise ValueError("directory state belongs to a different authority key")
        epoch = state["revocation_epoch"]
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError("directory state revocation epoch is invalid")
        digest_text = state["revocation_digest"]
        expires = state["revocation_expires_at"]
        snapshot = state["revocation_snapshot"]
        if epoch == 0:
            if digest_text is not None or expires is not None or snapshot is not None or state["revoked_relay_ids"]:
                raise ValueError("directory state has inconsistent empty revocation state")
            digest = None
        else:
            if not isinstance(digest_text, str) or not re.fullmatch(r"^[0-9a-f]{64}$", digest_text):
                raise ValueError("directory state revocation digest is invalid")
            if not isinstance(expires, int) or isinstance(expires, bool) or expires < 0:
                raise ValueError("directory state revocation expiry is invalid")
            if not isinstance(snapshot, dict) or set(snapshot) != _REVOCATION_KEYS:
                raise ValueError("directory state signed revocation snapshot is missing or malformed")
            body = {key: snapshot[key] for key in _REVOCATION_BODY_KEYS}
            if (not isinstance(body["schema_version"], int)
                    or isinstance(body["schema_version"], bool)
                    or body["schema_version"] != SCHEMA_VERSION):
                raise ValueError("directory state revocation schema is unsupported")
            if (not isinstance(body["epoch"], int) or isinstance(body["epoch"], bool)
                    or body["epoch"] != epoch):
                raise ValueError("directory state revocation epoch does not match signed snapshot")
            if (not isinstance(body["expires_at"], int) or isinstance(body["expires_at"], bool)
                    or body["expires_at"] != expires):
                raise ValueError("directory state revocation expiry does not match signed snapshot")
            issued_at, expires_at = body["issued_at"], body["expires_at"]
            if (not isinstance(issued_at, int) or isinstance(issued_at, bool) or issued_at < 0
                    or not isinstance(expires_at, int) or isinstance(expires_at, bool)
                    or expires_at <= issued_at
                    or expires_at - issued_at > MAX_REVOCATION_LIFETIME_SECONDS):
                raise ValueError("directory state signed revocation validity is invalid")
            snapshot_ids = body["revoked_relay_ids"]
            if not isinstance(snapshot_ids, list) or len(snapshot_ids) > MAX_REVOKED_RELAY_IDS:
                raise ValueError("directory state signed revocation snapshot exceeds the maximum size")
            if any(
                not isinstance(item, str) or not _HEX_40.fullmatch(item) for item in snapshot_ids
            ):
                raise ValueError("directory state signed revocation IDs are invalid")
            if snapshot_ids != sorted(set(snapshot_ids)):
                raise ValueError("directory state signed revocation IDs are invalid")
            signature = _hex_field(snapshot["authority_signature"], "authority signature", _HEX_64)
            try:
                Ed25519PublicKey.from_public_bytes(self._authority_public_key).verify(
                    signature, _REVOCATION_DOMAIN + _canonical(body)
                )
            except InvalidSignature as exc:
                raise ValueError("directory state signed revocation snapshot signature is invalid") from exc
            calculated_digest = hashlib.sha256(_REVOCATION_DOMAIN + _canonical(body) + signature).digest()
            if not hmac.compare_digest(calculated_digest.hex(), digest_text):
                raise ValueError("directory state revocation digest does not match signed snapshot")
            digest = bytes.fromhex(digest_text)
        revoked = state["revoked_relay_ids"]
        if not isinstance(revoked, list) or len(revoked) > MAX_REVOKED_RELAY_IDS:
            raise ValueError("directory state revocations exceed the maximum snapshot size")
        if any(
            not isinstance(item, str) or not _HEX_40.fullmatch(item) for item in revoked
        ):
            raise ValueError("directory state revocations are invalid")
        if revoked != sorted(set(revoked)):
            raise ValueError("directory state revocations are invalid")
        if epoch > 0 and revoked != snapshot["revoked_relay_ids"]:
            raise ValueError("directory state revocations do not match signed snapshot")
        entries = state["latest_descriptors"]
        if not isinstance(entries, list):
            raise ValueError("directory state latest_descriptors must be a list")
        latest: dict[str, int] = {}
        latest_digests: dict[tuple[str, int], bytes] = {}
        previous_id = ""
        for item in entries:
            if not isinstance(item, dict) or set(item) != {"relay_id", "sequence", "digest"}:
                raise ValueError("directory state descriptor entry has invalid fields")
            relay_id, sequence, digest_value = item["relay_id"], item["sequence"], item["digest"]
            if not isinstance(relay_id, str) or not _HEX_40.fullmatch(relay_id) or relay_id <= previous_id:
                raise ValueError("directory state relay IDs must be unique and sorted")
            if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
                raise ValueError("directory state descriptor sequence is invalid")
            if not isinstance(digest_value, str) or not re.fullmatch(r"^[0-9a-f]{64}$", digest_value):
                raise ValueError("directory state descriptor digest is invalid")
            latest[relay_id] = sequence
            latest_digests[(relay_id, sequence)] = bytes.fromhex(digest_value)
            previous_id = relay_id
        self._revocation_epoch = epoch
        self._revocation_digest = digest
        self._revocation_expires_at = expires
        self._revocation_snapshot = snapshot
        self._revoked_relay_ids = set(revoked)
        self._latest_descriptor_sequence = latest
        self._descriptor_sequence_digest = latest_digests

    @contextmanager
    def _serialized_state(self) -> Iterator[None]:
        """Serialize durable-state access across instances and processes.

        Caller must hold ``self._lock``. Re-entrant for nested calls on the
        same instance (circuit verification calls descriptor verification);
        other instances/processes block on the advisory file lock. State is
        reloaded and revalidated under the lock before the caller acts, so
        decisions never use a stale in-memory high-water mark.
        """
        if self._state_path is None:
            yield
            return
        if self._state_lock_depth > 0:
            self._state_lock_depth += 1
            try:
                yield
            finally:
                self._state_lock_depth -= 1
            return
        fd = self._acquire_state_file_lock()
        self._state_lock_fd = fd
        self._state_lock_depth = 1
        try:
            self._refresh_state_locked()
            yield
        finally:
            self._state_lock_depth = 0
            self._state_lock_fd = None
            self._release_state_file_lock(fd)

    def _acquire_state_file_lock(self) -> int:
        assert self._state_path is not None
        return _acquire_state_file_lock(self._state_path, "directory state")

    @staticmethod
    def _release_state_file_lock(fd: int) -> None:
        _release_state_file_lock(fd)

    def _refresh_state_locked(self) -> None:
        """Reload persisted state under the file lock, refusing downgrades."""
        assert self._state_path is not None
        path = self._state_path
        if not path.exists() and not path.is_symlink():
            if self._revocation_epoch > 0 or self._latest_descriptor_sequence:
                raise ValueError(
                    "directory state file disappeared; refusing to reset "
                    "anti-rollback state"
                )
            return
        prior = (
            self._revocation_epoch,
            self._revocation_digest,
            self._revocation_expires_at,
            self._revocation_snapshot,
            set(self._revoked_relay_ids),
            dict(self._latest_descriptor_sequence),
            dict(self._descriptor_sequence_digest),
        )
        self._load_state()
        downgrade = self._revocation_epoch < prior[0] or (
            self._revocation_epoch == prior[0]
            and prior[1] is not None
            and self._revocation_digest != prior[1]
        )
        if not downgrade:
            for relay_id, sequence in prior[5].items():
                current = self._latest_descriptor_sequence.get(relay_id, 0)
                if current < sequence or (
                    current == sequence
                    and self._descriptor_sequence_digest.get((relay_id, sequence))
                    != prior[6].get((relay_id, sequence))
                ):
                    downgrade = True
                    break
        if downgrade:
            (
                self._revocation_epoch,
                self._revocation_digest,
                self._revocation_expires_at,
                self._revocation_snapshot,
                self._revoked_relay_ids,
                self._latest_descriptor_sequence,
                self._descriptor_sequence_digest,
            ) = prior
            raise ValueError(
                "directory state file was rolled back below the observed "
                "anti-rollback high-water marks"
            )

    def _ensure_fresh_revocations(self, now: int) -> None:
        if self._revocation_epoch < 1 or self._revocation_expires_at is None:
            raise ValueError("no verified revocation snapshot; fail closed before building a circuit")
        if now >= self._revocation_expires_at:
            raise ValueError("revocation snapshot expired; refresh directory and revocations")

    def apply_revocations(self, snapshot: Mapping[str, Any], *, now: int | None = None) -> None:
        with self._lock, self._serialized_state():
            if set(snapshot) != _REVOCATION_KEYS:
                raise ValueError("revocation snapshot has missing or unknown fields")
            body = {key: snapshot[key] for key in _REVOCATION_BODY_KEYS}
            if (
                not isinstance(body["schema_version"], int)
                or isinstance(body["schema_version"], bool)
                or body["schema_version"] != SCHEMA_VERSION
            ):
                raise ValueError("unsupported revocation schema version")
            epoch = body["epoch"]
            if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
                raise ValueError("revocation epoch must be a positive integer")
            current = _now_seconds(now)
            _validate_times(
                body["issued_at"], body["expires_at"], current,
                max_lifetime=MAX_REVOCATION_LIFETIME_SECONDS,
            )
            ids = body["revoked_relay_ids"]
            if not isinstance(ids, list):
                raise ValueError("revoked relay IDs must be a sorted list without duplicates")
            if len(ids) > MAX_REVOKED_RELAY_IDS:
                # Reject before sorting/canonicalizing unauthenticated input.
                raise ValueError(
                    f"revocation snapshot exceeds the maximum of {MAX_REVOKED_RELAY_IDS} relay IDs"
                )
            if any(not isinstance(relay_id, str) or not _HEX_40.fullmatch(relay_id) for relay_id in ids):
                raise ValueError("revoked relay IDs must be 40 lowercase hexadecimal characters")
            if ids != sorted(set(ids)):
                raise ValueError("revoked relay IDs must be a sorted list without duplicates")
            signature = _hex_field(snapshot["authority_signature"], "authority signature", _HEX_64)
            try:
                Ed25519PublicKey.from_public_bytes(self._authority_public_key).verify(
                    signature, _REVOCATION_DOMAIN + _canonical(body)
                )
            except InvalidSignature as exc:
                raise ValueError("revocation authority signature verification failed") from exc

            digest = hashlib.sha256(_REVOCATION_DOMAIN + _canonical(body) + signature).digest()
            if epoch < self._revocation_epoch:
                raise ValueError("revocation snapshot rollback detected")
            if epoch == self._revocation_epoch and self._revocation_digest is not None:
                if not hmac.compare_digest(digest, self._revocation_digest):
                    raise ValueError("conflicting revocation snapshots share the same epoch")
                return
            if not self._revoked_relay_ids.issubset(set(ids)):
                raise ValueError("revocation snapshots must be cumulative; relays cannot be un-revoked")
            candidate_revoked = set(ids)
            candidate_snapshot = dict(snapshot)
            candidate = self._state_object(
                revocation_epoch=epoch, revocation_digest=digest,
                revocation_expires_at=body["expires_at"],
                revocation_snapshot=candidate_snapshot, revoked_relay_ids=candidate_revoked,
            )
            self._persist_candidate(candidate)
            self._revocation_epoch = epoch
            self._revocation_digest = digest
            self._revocation_expires_at = body["expires_at"]
            self._revocation_snapshot = candidate_snapshot
            self._revoked_relay_ids = candidate_revoked

    def verify_circuit_descriptors(
        self,
        descriptors: list[Mapping[str, Any]],
        *,
        now: int | None = None,
        max_hops: int = 5,
    ) -> list[Any]:
        """Verify a full route and require a current signed revocation feed."""
        with self._lock, self._serialized_state():
            current = _now_seconds(now)
            self._ensure_fresh_revocations(current)
            if not isinstance(descriptors, list) or not descriptors:
                raise ValueError("a circuit must contain a non-empty descriptor list")
            if not isinstance(max_hops, int) or isinstance(max_hops, bool) or not 1 <= max_hops <= 5:
                raise ValueError("max_hops must be within 1..5 in the research lab")
            if len(descriptors) > max_hops:
                raise ValueError("circuit exceeds the configured maximum hop count")

            verified = [self.verify_descriptor(item, now=current) for item in descriptors]
            relay_ids = [item.relay_id for item in verified]
            endpoints = [(item.host, item.port) for item in verified]
            if len(set(relay_ids)) != len(relay_ids):
                raise ValueError("circuit contains duplicate relay identities")
            if len(set(endpoints)) != len(endpoints):
                raise ValueError("circuit contains duplicate relay endpoints")
            # Distinct identities sharing one onion key would let a single
            # private-key holder decrypt (and correlate) two hops, defeating
            # hop independence despite distinct relay IDs and endpoints.
            onion_keys = [item.onion_public_key for item in verified]
            if len(set(onion_keys)) != len(onion_keys):
                raise ValueError("circuit contains duplicate relay onion keys")
            # Key-role separation across hops: one hop's identity key reused
            # as another hop's onion key ties both hops to the same key
            # material/operator, defeating hop independence. (Reuse within
            # a single descriptor is already refused by _descriptor_body.)
            identity_keys = {item.identity_public_key for item in verified}
            if identity_keys & set(onion_keys):
                raise ValueError(
                    "circuit reuses a relay identity key as an onion key"
                )
            return [item.to_telescoping_descriptor() for item in verified]

    def verify_circuit_route(
        self,
        descriptors: list[Mapping[str, Any]],
        *,
        now: int | None = None,
        max_hops: int = 5,
    ) -> VerifiedCircuitRoute:
        """Return a short-lived route object for the high-level client API."""
        with self._lock, self._serialized_state():
            if self._state_path is None:
                raise ValueError("persistent directory state is required to issue a verified circuit route")
            current = _now_seconds(now)
            circuit_descriptors = self.verify_circuit_descriptors(descriptors, now=current, max_hops=max_hops)
            expiry = min([self._revocation_expires_at or 0] + [int(item["expires_at"]) for item in descriptors])
            if expiry <= current:
                raise ValueError("verified route has no remaining validity window")
            return VerifiedCircuitRoute(
                _descriptors=tuple(circuit_descriptors),
                authority_key_fingerprint=self._authority_fingerprint,
                revocation_epoch=self._revocation_epoch,
                expires_at=expiry,
                _relay_sequences=tuple((str(item["relay_id"]), int(item["sequence"])) for item in descriptors),
                _verifier=self,
                _token=_ROUTE_VERIFICATION_TOKEN,
            )

    def _assert_route_current(self, route: VerifiedCircuitRoute, now: int) -> None:
        with self._lock, self._serialized_state():
            self._ensure_fresh_revocations(now)
            if route.authority_key_fingerprint != self._authority_fingerprint:
                raise ValueError("verified route trust anchor no longer matches")
            if route.revocation_epoch != self._revocation_epoch:
                raise ValueError("verified route invalidated by a newer revocation snapshot; rebuild circuit")
            for relay_id, sequence in route._relay_sequences:
                if relay_id in self._revoked_relay_ids:
                    raise ValueError("verified route contains a revoked relay; rebuild circuit")
                if self._latest_descriptor_sequence.get(relay_id, 0) != sequence:
                    raise ValueError("verified route superseded by a newer relay descriptor; rebuild circuit")

    def verify_peer_descriptor(
        self, descriptor: Mapping[str, Any], *, now: int | None = None
    ) -> VerifiedRelayDescriptor:
        """Authorize a live relay peer using its authority-certified descriptor.

        Unlike the general descriptor parser, peer authorization always requires
        a current signed revocation snapshot. Descriptor signature, validity,
        sequence and revocation checks are then performed by ``verify_descriptor``.
        The caller should additionally compare the returned identity with the
        identity claimed in the authenticated transport transcript.
        """
        with self._lock, self._serialized_state():
            current = _now_seconds(now)
            self._ensure_fresh_revocations(current)
            return self.verify_descriptor(descriptor, now=current)

    def verify_descriptor(self, descriptor: Mapping[str, Any], *, now: int | None = None) -> VerifiedRelayDescriptor:
        with self._lock, self._serialized_state():
            if set(descriptor) != _SIGNED_DESCRIPTOR_KEYS:
                raise ValueError("descriptor must include exactly the relay and authority signatures")
            body = _descriptor_body(descriptor)
            _reject_authority_key_reuse(body, self._authority_public_key)
            current = _now_seconds(now)
            _validate_times(
                body["not_before"], body["expires_at"], current,
                max_lifetime=MAX_DESCRIPTOR_LIFETIME_SECONDS,
            )
            identity_public = bytes.fromhex(body["identity_public_key"])
            _verify_signature(identity_public, descriptor["relay_signature"],
                              _RELAY_DOMAIN + _canonical(body), "relay")
            authority_payload = {**body, "relay_signature": descriptor["relay_signature"]}
            _verify_signature(self._authority_public_key, descriptor["authority_signature"],
                              _AUTHORITY_DOMAIN + _canonical(authority_payload), "authority")

            relay_id = body["relay_id"]
            if relay_id in self._revoked_relay_ids:
                raise ValueError("relay identity is revoked")
            sequence = body["sequence"]
            digest = hashlib.sha256(_AUTHORITY_DOMAIN + _canonical(authority_payload)
                                    + bytes.fromhex(descriptor["authority_signature"])).digest()
            latest = self._latest_descriptor_sequence.get(relay_id, 0)
            if sequence < latest:
                raise ValueError("descriptor sequence rollback detected")
            prior_digest = self._descriptor_sequence_digest.get((relay_id, sequence))
            if prior_digest is not None and not hmac.compare_digest(prior_digest, digest):
                raise ValueError("conflicting descriptors share the same sequence")
            if sequence > latest:
                candidate_sequences = dict(self._latest_descriptor_sequence)
                candidate_sequences[relay_id] = sequence
                candidate_digests = {
                    key: value for key, value in self._descriptor_sequence_digest.items()
                    if key[0] != relay_id
                }
                candidate_digests[(relay_id, sequence)] = digest
                self._persist_candidate(self._state_object(
                    latest_descriptor_sequence=candidate_sequences,
                    descriptor_sequence_digest=candidate_digests,
                ))
                self._latest_descriptor_sequence = candidate_sequences
                self._descriptor_sequence_digest = candidate_digests

            return VerifiedRelayDescriptor(
                relay_id=relay_id,
                identity_digest=relay_identity_digest(identity_public),
                identity_public_key=identity_public,
                onion_public_key=bytes.fromhex(body["onion_public_key"]),
                host=body["host"],
                port=body["port"],
                sequence=sequence,
                serial=body["serial"],
                not_before=body["not_before"],
                expires_at=body["expires_at"],
                protocol=body["protocol"],
                signed_descriptor_json=_canonical(descriptor),
            )


def descriptor_to_json(descriptor: Mapping[str, Any]) -> str:
    """Serialize signed descriptor for storage/transmission in the lab."""
    return _canonical(descriptor).decode("ascii")


def descriptor_from_json(encoded: str) -> dict[str, Any]:
    """Parse strict JSON; signature verification remains the caller's job."""
    if not isinstance(encoded, str) or len(encoded) > 16_384:
        raise ValueError("descriptor JSON must be text no larger than 16 KiB")
    def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("descriptor JSON contains a duplicate field")
            result[key] = value
        return result

    try:
        value = json.loads(encoded, object_pairs_hook=strict_object)
    except (json.JSONDecodeError, TypeError, RecursionError) as exc:
        raise ValueError("descriptor JSON is malformed") from exc
    if not isinstance(value, dict):
        raise ValueError("descriptor JSON must contain an object")
    # Round-trip through canonical encoding to reject NaN and unsupported values.
    try:
        _canonical(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("descriptor JSON contains invalid JSON values") from exc
    return value
