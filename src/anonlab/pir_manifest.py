"""Signed snapshot manifests and anti-rollback checkpoints for AEGIS PIR research.

This authenticates *which database snapshot* a client expects. It does not prove
that a PIR replica evaluated a query correctly. Public keys must be provisioned
out of band; deployments must persist checkpoints durably to resist rollback
across process restarts.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError as exc:  # pragma: no cover - depends on optional extra
    raise ImportError("Signed PIR manifests require the optional 'cryptography' package") from exc

# Durable-state hardening (parent-chain validation, cross-process advisory
# lock, atomic 0600 replace) is shared with the directory state code so the
# two anti-rollback stores cannot drift apart (issues #10/#12 pattern).
from .directory import (
    _acquire_state_file_lock,
    _persist_state_file,
    _public_bytes,
    _release_state_file_lock,
    _validate_ed25519_public_key,
    _validate_state_parent,
)

_MANIFEST_DOMAIN = b"AEGIS-PIR-SNAPSHOT-MANIFEST-v1\x00"
_CHECKPOINT_LABEL = "PIR snapshot checkpoint"
_MAX_CHECKPOINT_BYTES = 4096
SCHEMA_VERSION = 1


class ManifestError(ValueError):
    """A manifest is malformed, unauthenticated, stale, or rolled back."""


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class SnapshotManifest:
    schema_version: int
    snapshot_id: str
    sequence: int
    created_at: int
    record_count: int
    merkle_root: bytes
    signature: bytes

    def payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "sequence": self.sequence,
            "created_at": self.created_at,
            "record_count": self.record_count,
            "merkle_root": self.merkle_root.hex(),
        }

    def digest(self) -> bytes:
        """Stable digest used to pin an accepted manifest in a checkpoint."""
        return hashlib.sha256(_MANIFEST_DOMAIN + _canonical(self.payload()) + self.signature).digest()


def _validate_fields(
    schema_version: int, snapshot_id: str, sequence: int, created_at: int,
    record_count: int, merkle_root: bytes,
) -> None:
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise ManifestError("unsupported manifest schema")
    if not isinstance(snapshot_id, str) or not snapshot_id or len(snapshot_id) > 128:
        raise ManifestError("snapshot_id must contain 1..128 characters")
    if any(ord(ch) < 0x20 for ch in snapshot_id):
        raise ManifestError("snapshot_id contains control characters")
    if type(sequence) is not int or sequence < 0:
        raise ManifestError("sequence must be a non-negative integer")
    if type(created_at) is not int or created_at <= 0:
        raise ManifestError("created_at must be a positive Unix timestamp")
    if type(record_count) is not int or record_count < 0:
        raise ManifestError("record_count must be a non-negative integer")
    if not isinstance(merkle_root, bytes) or len(merkle_root) != 32:
        raise ManifestError("merkle_root must be a 32-byte SHA-256 digest")


def sign_snapshot_manifest(
    *, private_key: Ed25519PrivateKey, snapshot_id: str, sequence: int,
    created_at: int, record_count: int, merkle_root: bytes,
) -> SnapshotManifest:
    """Sign snapshot metadata; keep the signing key with the dataset authority."""
    _validate_fields(SCHEMA_VERSION, snapshot_id, sequence, created_at, record_count, merkle_root)
    unsigned = SnapshotManifest(SCHEMA_VERSION, snapshot_id, sequence, created_at,
                                record_count, bytes(merkle_root), b"")
    signature = private_key.sign(_MANIFEST_DOMAIN + _canonical(unsigned.payload()))
    return SnapshotManifest(**{**unsigned.__dict__, "signature": signature})


def verify_snapshot_manifest(
    manifest: SnapshotManifest, public_key: Ed25519PublicKey, *,
    now: int | None = None, max_age_seconds: int | None = None,
    allowed_future_skew_seconds: int = 60,
) -> None:
    """Verify signature, schema and optional freshness; raises ManifestError on failure."""
    try:
        _validate_fields(manifest.schema_version, manifest.snapshot_id, manifest.sequence,
                         manifest.created_at, manifest.record_count, manifest.merkle_root)
        if not isinstance(manifest.signature, bytes) or len(manifest.signature) != 64:
            raise ManifestError("invalid Ed25519 signature length")
        # A small-order/non-canonical authority key must never reach
        # verification: cofactored Ed25519 accepts R=[S]B for arbitrary S
        # when [k]A vanishes, so anyone could forge a high-sequence
        # manifest (no private key needed), poison the anti-rollback
        # checkpoint, and pin clients to an attacker-chosen snapshot.
        # Same check the directory applies to identity/authority keys.
        try:
            _validate_ed25519_public_key(
                _public_bytes(public_key), "manifest authority public key"
            )
        except ValueError as exc:
            raise ManifestError(str(exc)) from exc
        public_key.verify(manifest.signature, _MANIFEST_DOMAIN + _canonical(manifest.payload()))
    except InvalidSignature as exc:
        raise ManifestError("snapshot manifest signature verification failed") from exc
    except (AttributeError, TypeError, ValueError, OverflowError) as exc:
        if isinstance(exc, ManifestError):
            raise
        raise ManifestError("malformed snapshot manifest") from exc

    current = int(time.time()) if now is None else now
    if type(current) is not int or type(allowed_future_skew_seconds) is not int or allowed_future_skew_seconds < 0:
        raise ManifestError("invalid time policy")
    if manifest.created_at > current + allowed_future_skew_seconds:
        raise ManifestError("snapshot manifest is dated in the future")
    if max_age_seconds is not None:
        if type(max_age_seconds) is not int or max_age_seconds < 0:
            raise ManifestError("max_age_seconds must be a non-negative integer")
        if current - manifest.created_at > max_age_seconds:
            raise ManifestError("snapshot manifest is stale")


@dataclass
class SnapshotCheckpoint:
    """In-memory anti-rollback state; persist sequence and digest durably in deployments."""
    sequence: int = -1
    manifest_digest: bytes | None = None

    def verify_and_advance(
        self, manifest: SnapshotManifest, public_key: Ed25519PublicKey, *,
        now: int | None = None, max_age_seconds: int | None = None,
    ) -> None:
        verify_snapshot_manifest(manifest, public_key, now=now, max_age_seconds=max_age_seconds)
        digest = manifest.digest()
        if manifest.sequence < self.sequence:
            raise ManifestError("snapshot rollback rejected")
        if manifest.sequence == self.sequence:
            if self.manifest_digest is None or not hmac.compare_digest(digest, self.manifest_digest):
                raise ManifestError("manifest equivocation at an already-seen sequence")
            return
        self.sequence = manifest.sequence
        self.manifest_digest = digest


def _validate_checkpoint(checkpoint: SnapshotCheckpoint) -> None:
    if not isinstance(checkpoint.sequence, int) or isinstance(checkpoint.sequence, bool):
        raise ManifestError("checkpoint sequence is invalid")
    if checkpoint.sequence < -1:
        raise ManifestError("checkpoint sequence is invalid")
    if checkpoint.sequence == -1:
        if checkpoint.manifest_digest is not None:
            raise ManifestError("empty checkpoint must not contain a digest")
    elif not isinstance(checkpoint.manifest_digest, bytes) or len(checkpoint.manifest_digest) != 32:
        raise ManifestError("checkpoint digest must be a 32-byte SHA-256 digest")


def save_checkpoint(path: str | os.PathLike[str], checkpoint: SnapshotCheckpoint) -> None:
    """Persist a checkpoint monotonically, serialized across processes.

    The read-check-write sequence runs under the same advisory lock and
    parent-chain validation as the directory anti-rollback state: a stale
    writer holding an older checkpoint cannot overwrite newer persisted
    state and reopen the rollback window after a restart, and a malformed
    or unsafe existing checkpoint fails closed instead of being silently
    replaced. Re-saving the identical state is idempotent. Advisory locks
    do not stop a hostile same-UID process or an operator restoring an
    old backup; anchor the sequence in a separate trust domain for that.
    Not reentrant for the same path within one process.
    """
    target = Path(path)
    _validate_checkpoint(checkpoint)
    if not target.parent.is_dir():
        raise ManifestError("checkpoint parent directory must already exist")
    payload = {
        "schema_version": 1,
        "sequence": checkpoint.sequence,
        "manifest_digest": checkpoint.manifest_digest.hex() if checkpoint.manifest_digest else None,
    }
    try:
        lock_fd = _acquire_state_file_lock(target, _CHECKPOINT_LABEL)
    except ValueError as exc:
        raise ManifestError(str(exc)) from exc
    try:
        if os.path.lexists(target):
            existing = load_checkpoint(target)
            if checkpoint.sequence < existing.sequence:
                raise ManifestError(
                    "checkpoint rollback rejected: persisted sequence "
                    f"{existing.sequence} is newer than {checkpoint.sequence}"
                )
            if checkpoint.sequence == existing.sequence and (
                (checkpoint.manifest_digest is None) != (existing.manifest_digest is None)
                or (
                    checkpoint.manifest_digest is not None
                    and existing.manifest_digest is not None
                    and not hmac.compare_digest(
                        checkpoint.manifest_digest, existing.manifest_digest
                    )
                )
            ):
                raise ManifestError(
                    "checkpoint equivocation at an already-persisted sequence"
                )
        try:
            _persist_state_file(target, payload, _CHECKPOINT_LABEL)
        except ValueError as exc:
            raise ManifestError(str(exc)) from exc
    finally:
        _release_state_file_lock(lock_fd)


def load_checkpoint(path: str | os.PathLike[str]) -> SnapshotCheckpoint:
    """Load a persisted checkpoint, rejecting unsafe or malformed state.

    The file is opened without following symlinks and its metadata is
    checked on the opened descriptor (regular file, single hard link,
    owned by the effective user, mode 0600, bounded size), matching the
    directory state loader; the parent chain is validated the same way.
    """
    target = Path(path)
    try:
        _validate_state_parent(target.parent, _CHECKPOINT_LABEL)
    except ValueError as exc:
        raise ManifestError(str(exc)) from exc
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise ManifestError("failed to load checkpoint") from exc
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise ManifestError("checkpoint must be a regular non-symlink file")
        if metadata.st_size > _MAX_CHECKPOINT_BYTES:
            raise ManifestError("checkpoint file is unexpectedly large")
        if os.name == "posix":
            if metadata.st_nlink != 1:
                raise ManifestError("checkpoint must not have additional hard links")
            if hasattr(os, "geteuid") and metadata.st_uid != os.geteuid():
                raise ManifestError("checkpoint must be owned by the effective user")
            if metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
                raise ManifestError(
                    "checkpoint permissions are too broad; require mode 0600"
                )
        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = -1
            raw = stream.read(_MAX_CHECKPOINT_BYTES + 1)
    except ManifestError:
        raise
    except OSError as exc:
        raise ManifestError("failed to load checkpoint") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > _MAX_CHECKPOINT_BYTES:
        raise ManifestError("checkpoint file is unexpectedly large")
    try:
        def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ManifestError("checkpoint contains duplicate fields")
                result[key] = value
            return result
        payload = json.loads(raw.decode("ascii"), object_pairs_hook=strict_object)
        if not isinstance(payload, dict) or set(payload) != {"schema_version", "sequence", "manifest_digest"}:
            raise ManifestError("checkpoint fields are invalid")
        if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
            raise ManifestError("unsupported checkpoint schema")
        sequence = payload["sequence"]
        digest_hex = payload["manifest_digest"]
        if type(sequence) is not int or sequence < -1:
            raise ManifestError("checkpoint sequence is invalid")
        if sequence == -1:
            if digest_hex is not None:
                raise ManifestError("empty checkpoint must not contain a digest")
            digest = None
        else:
            if not isinstance(digest_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", digest_hex):
                raise ManifestError("checkpoint digest is invalid")
            digest = bytes.fromhex(digest_hex)
            if len(digest) != 32:
                raise ManifestError("checkpoint digest is invalid")
        return SnapshotCheckpoint(sequence=sequence, manifest_digest=digest)
    except ManifestError:
        raise
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError, RecursionError) as exc:
        raise ManifestError("failed to load checkpoint") from exc
