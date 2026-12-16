"""Chunk-level 2-of-2 XOR secret-sharing prototype for independent paths.

Each share is individually uniformly random when the random source is secure.
This module does not provide a transport, path independence, traffic-analysis
resistance, or an authentication channel. A global observer that sees both
shares can reconstruct the payload; a share corruption is detected after
reconstruction using a client-side digest.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
from typing import Callable, Sequence

from . import __version__

_DEFAULT_CHUNK_SIZE = 4096
_MAX_CHUNK_SIZE = 1024 * 1024
_MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
# Reorder matching is quadratic in chunk_count (every A chunk is XORed and
# hashed against every B chunk); bound total candidate-pair bytes so a
# crafted manifest/share set cannot amplify a small input into unbounded
# CPU work. Legitimate sets above the budget fail closed, never silently.
_MAX_REORDER_PAIR_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class SecretShare:
    chunks: tuple[bytes, ...]
    chunk_size: int

    @property
    def padded_bytes(self) -> int:
        return sum(len(chunk) for chunk in self.chunks)


@dataclass(frozen=True, slots=True)
class ShareManifest:
    """Client-local metadata; do not send this plaintext manifest to a relay."""
    original_length: int
    chunk_count: int
    chunk_size: int
    payload_sha256: str
    # Per-chunk padded-plaintext digests (client-local, like the rest of
    # the manifest): lets reconstruction recover from chunk reordering
    # on either path by matching share pairs, roadmap item 3 follow-up.
    chunk_sha256: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SplitSummary:
    original_bytes: int
    padded_bytes_per_path: int
    chunk_count: int
    chunk_size: int
    reconstructed_sha256: str
    integrity_verified: bool
    warning: str = (
        "Prototype only: any relay/common guard or global observer seeing both shares can reconstruct; "
        "size bucket and timing leak, and path independence is not implemented."
    )

    def to_dict(self) -> dict[str, object]:
        return {
            "version": __version__,
            "original_bytes": self.original_bytes,
            "padded_bytes_per_path": self.padded_bytes_per_path,
            "chunk_count": self.chunk_count,
            "chunk_size": self.chunk_size,
            "reconstructed_sha256": self.reconstructed_sha256,
            "integrity_verified": self.integrity_verified,
            "is_networked_demo": False,
            "warning": self.warning,
        }


def split_payload(
    payload: bytes,
    *,
    chunk_size: int = _DEFAULT_CHUNK_SIZE,
    random_bytes: Callable[[int], bytes] = secrets.token_bytes,
) -> tuple[SecretShare, SecretShare, ShareManifest]:
    """Split payload into fixed-width XOR shares; manifest remains client-local."""
    if not isinstance(payload, bytes):
        raise ValueError("payload must be bytes")
    if len(payload) > _MAX_PAYLOAD_BYTES:
        raise ValueError("payload exceeds the configured research limit")
    if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) or not 1 <= chunk_size <= _MAX_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be within 1..{_MAX_CHUNK_SIZE}")
    chunks_a: list[bytes] = []
    chunks_b: list[bytes] = []
    for offset in range(0, len(payload), chunk_size):
        raw = payload[offset:offset + chunk_size]
        padded = raw + bytes(chunk_size - len(raw))
        share_a = random_bytes(chunk_size)
        if not isinstance(share_a, bytes) or len(share_a) != chunk_size:
            raise ValueError("random_bytes must return exactly chunk_size bytes")
        share_b = bytes(a ^ b for a, b in zip(padded, share_a))
        # Degenerate randomness must fail closed: an all-zero share_a hands
        # the padded payload to path B verbatim, an all-zero share_b means
        # share_a IS the padded payload, and identical shares mean the
        # padded chunk was zero. All are RNG failures, not valid splits
        # (probability ~2^-chunk_bits for a working CSPRNG).
        if not any(share_a) or not any(share_b) or share_a == share_b:
            raise ValueError("random_bytes returned a degenerate share")
        chunks_a.append(share_a)
        chunks_b.append(share_b)
    share_a_obj = SecretShare(tuple(chunks_a), chunk_size)
    share_b_obj = SecretShare(tuple(chunks_b), chunk_size)
    manifest = ShareManifest(
        original_length=len(payload),
        chunk_count=len(chunks_a),
        chunk_size=chunk_size,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        chunk_sha256=tuple(
            hashlib.sha256(
                payload[o:o + chunk_size]
                + bytes(chunk_size - len(payload[o:o + chunk_size]))
            ).hexdigest()
            for o in range(0, len(payload), chunk_size)
        ),
    )
    return share_a_obj, share_b_obj, manifest


def reconstruct_payload(share_a: SecretShare, share_b: SecretShare, manifest: ShareManifest) -> bytes:
    for name, value in (("original_length", manifest.original_length),
                        ("chunk_count", manifest.chunk_count),
                        ("chunk_size", manifest.chunk_size)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"manifest {name} must be an integer")
    if not 0 <= manifest.original_length <= _MAX_PAYLOAD_BYTES:
        raise ValueError("manifest original_length is outside the configured research limit")
    if not 1 <= manifest.chunk_size <= _MAX_CHUNK_SIZE:
        raise ValueError(f"manifest chunk_size must be within 1..{_MAX_CHUNK_SIZE}")
    if manifest.chunk_count < 0:
        raise ValueError("manifest chunk_count must be non-negative")
    if (not isinstance(manifest.payload_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", manifest.payload_sha256)):
        raise ValueError("manifest payload_sha256 must be a lowercase SHA-256 hex digest")
    for share in (share_a, share_b):
        if not isinstance(share.chunk_size, int) or isinstance(share.chunk_size, bool):
            raise ValueError("share chunk_size must be an integer")
        if not isinstance(share.chunks, tuple) or not all(
                isinstance(chunk, bytes) for chunk in share.chunks):
            raise ValueError("share chunks must be a tuple of bytes")
    if share_a.chunk_size != share_b.chunk_size or share_a.chunk_size != manifest.chunk_size:
        raise ValueError("share chunk sizes do not match manifest")
    expected_count = (manifest.original_length + manifest.chunk_size - 1) // manifest.chunk_size
    if manifest.original_length < 0 or expected_count != manifest.chunk_count:
        raise ValueError("manifest length/chunk-count mismatch")
    if len(share_a.chunks) != manifest.chunk_count or len(share_b.chunks) != manifest.chunk_count:
        raise ValueError("share count does not match manifest")
    output = bytearray()
    for a, b in zip(share_a.chunks, share_b.chunks):
        if len(a) != manifest.chunk_size or len(b) != manifest.chunk_size:
            raise ValueError("share contains a malformed chunk")
        output.extend(x ^ y for x, y in zip(a, b))
    # Padding beyond original_length was zero at split time; a tampered
    # share must not pass integrity by flipping only padding bits, which
    # the payload digest alone would never see.
    if any(output[manifest.original_length:]):
        raise ValueError("reconstructed padding is non-zero (share tampering)")
    payload = bytes(output[:manifest.original_length])
    digest = hashlib.sha256(payload).hexdigest()
    if not hmac.compare_digest(digest, manifest.payload_sha256):
        raise ValueError("reconstructed payload integrity check failed")
    return payload


def run_demo(payload: bytes, *, chunk_size: int = _DEFAULT_CHUNK_SIZE) -> SplitSummary:
    a, b, manifest = split_payload(payload, chunk_size=chunk_size)
    recovered = reconstruct_payload(a, b, manifest)
    digest = hashlib.sha256(recovered).hexdigest()
    return SplitSummary(
        original_bytes=len(payload),
        padded_bytes_per_path=a.padded_bytes,
        chunk_count=len(a.chunks),
        chunk_size=chunk_size,
        reconstructed_sha256=digest,
        integrity_verified=(recovered == payload),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS local XOR-share demo (no network transport)")
    parser.add_argument("--payload-bytes", type=int, default=65537)
    parser.add_argument("--chunk-size", type=int, default=_DEFAULT_CHUNK_SIZE)
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.payload_bytes <= _MAX_PAYLOAD_BYTES:
            raise ValueError(f"--payload-bytes must be within 0..{_MAX_PAYLOAD_BYTES}")
        demo_payload = bytes((idx * 31 + 7) % 256 for idx in range(args.payload_bytes))
        print(json.dumps(run_demo(demo_payload, chunk_size=args.chunk_size).to_dict(), indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


def reconstruct_payload_reordered(
    share_a: SecretShare, share_b: SecretShare, manifest: ShareManifest
) -> bytes:
    """Reconstruct when chunks arrived reordered on either path.

    Matches share pairs by the manifest's per-chunk padded-plaintext
    digests, then delegates to reconstruct_payload for full validation.
    Fail-closed: missing digests, unmatched or ambiguous pairs raise.
    The manifest stays client-local; digests never go to a relay.
    """
    if (not isinstance(manifest.chunk_count, int)
            or isinstance(manifest.chunk_count, bool)
            or manifest.chunk_count < 0
            or not isinstance(manifest.chunk_sha256, tuple)
            or len(manifest.chunk_sha256) != manifest.chunk_count
            or any(not isinstance(digest, str)
                   or not re.fullmatch(r"[0-9a-f]{64}", digest)
                   for digest in manifest.chunk_sha256)):
        raise ValueError("manifest has no valid per-chunk digests for reordering")
    # Validate every bound reconstruct_payload enforces BEFORE the
    # quadratic matching loop: otherwise oversized/mismatched chunks are
    # XORed and hashed pairwise long before the delegate rejects them.
    for name, value in (("original_length", manifest.original_length),
                        ("chunk_size", manifest.chunk_size)):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"manifest {name} must be an integer")
    if not 0 <= manifest.original_length <= _MAX_PAYLOAD_BYTES:
        raise ValueError("manifest original_length is outside the configured research limit")
    if not 1 <= manifest.chunk_size <= _MAX_CHUNK_SIZE:
        raise ValueError(f"manifest chunk_size must be within 1..{_MAX_CHUNK_SIZE}")
    expected_count = (manifest.original_length + manifest.chunk_size - 1) // manifest.chunk_size
    if expected_count != manifest.chunk_count:
        raise ValueError("manifest length/chunk-count mismatch")
    for share in (share_a, share_b):
        if not isinstance(share.chunk_size, int) or isinstance(share.chunk_size, bool) \
                or share.chunk_size != manifest.chunk_size:
            raise ValueError("share chunk sizes do not match manifest")
        if not isinstance(share.chunks, tuple) or not all(
                isinstance(chunk, bytes) and len(chunk) == manifest.chunk_size
                for chunk in share.chunks):
            raise ValueError("share chunks must be a tuple of chunk_size bytes")
    if len(share_a.chunks) != manifest.chunk_count or \
            len(share_b.chunks) != manifest.chunk_count:
        raise ValueError("share count does not match manifest")
    if manifest.chunk_count * manifest.chunk_count * manifest.chunk_size \
            > _MAX_REORDER_PAIR_BYTES:
        raise ValueError("reordered reconstruction exceeds the candidate-pair work budget")
    used_a: set[int] = set()
    used_b: set[int] = set()
    ordered_a: list[bytes] = []
    ordered_b: list[bytes] = []
    for position, digest in enumerate(manifest.chunk_sha256):
        matches = []
        for i, a in enumerate(share_a.chunks):
            if i in used_a:
                continue
            for j, b in enumerate(share_b.chunks):
                if j in used_b or len(a) != len(b):
                    continue
                plain = bytes(x ^ y for x, y in zip(a, b))
                if hmac.compare_digest(hashlib.sha256(plain).hexdigest(), digest):
                    matches.append((i, j))
                    if len(matches) > 1:
                        break
                if len(matches) > 1:
                    break
        # A pair is usable only if it is the unique match for this chunk
        # and neither side was already consumed.
        if len(matches) != 1:
            raise ValueError(
                f"chunk {position}: {len(matches)} candidate pairs, refusing")
        i, j = matches[0]
        used_a.add(i)
        used_b.add(j)
        ordered_a.append(share_a.chunks[i])
        ordered_b.append(share_b.chunks[j])
    return reconstruct_payload(
        SecretShare(tuple(ordered_a), share_a.chunk_size),
        SecretShare(tuple(ordered_b), share_b.chunk_size),
        manifest,
    )
