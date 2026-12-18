"""Opt-in size-bucket padding for PIR RPC payloads (emulation model).

Problem: TLS hides PIR payload *contents* but not their lengths.  A PIR
query mask grows with the database size and a PIR answer grows with the
record size, so an on-path observer (or a replica watching other
replicas' links) can read the exact payload length off the wire and
identify which dataset / record class a query belongs to, even though
the index itself stays private.  Nothing in the repo pads PIR payloads
to a size bucket today (docs note size/timing leakage as unimplemented).

This module is a standalone, opt-in framing layer -- it is NOT wired
into ``pir_rpc`` and the default behaviour of every existing path is
unchanged.  When an operator explicitly enables a policy, each payload
is framed into the *smallest* configured bucket that fits it:

    magic(4) | version(1) | direction(1) | bucket_len(u32) |
    payload_len(u32) | payload | random pad | HMAC-SHA256 tag(32)

Design choices, all fail-closed:

* Canonical bucket: the decoder rejects a frame carried in a larger
  bucket than necessary.  Without this, a sender could signal the
  payload class (or anything else) by bucket choice, defeating the
  padding.  Bucket choice must be a pure function of payload length.
* Authenticated: the tag covers header, payload and pad, with domain
  separation plus a caller-supplied context (e.g. replica id + dataset
  epoch) and the direction byte, so a query frame cannot be reflected
  as a response and a frame cannot be replayed across replicas/epochs
  under the same key.  This is plain HMAC-SHA256 from the standard
  library; no new cryptography is invented.  (Inside TLS the AEAD
  already authenticates; the tag keeps the framing safe to evaluate
  standalone and binds context TLS does not.)
* No fragmentation: a payload larger than the largest bucket is
  rejected, never split -- a fragment count would leak the length the
  padding exists to hide.  Operators must size buckets for their
  largest payload or not enable the policy.
* Random pad bytes (``secrets`` by default) so pad content carries no
  structure; the pad is inside the tag, so it cannot be used as a
  covert channel to a receiver that verifies.

Non-claims: this hides only exact length within a bucket.  It does not
hide timing, query count, endpoints, or total volume; it is not cover
traffic, mixing, WAN evidence, a 95%-of-surface result, or ZK.  The
paired model below is exact enumeration over size classes under a
uniform prior -- an emulation of the length channel only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

MAGIC = b"AEGP"
VERSION = 1
DIRECTION_QUERY = 1
DIRECTION_RESPONSE = 2
_DIRECTIONS = (DIRECTION_QUERY, DIRECTION_RESPONSE)
_HEADER = struct.Struct(">4sBBII")
TAG_LEN = 32
OVERHEAD = _HEADER.size + TAG_LEN
MIN_KEY_LEN = 32
_DOMAIN = b"aegis-pir-size-padding-v1\x00"


class PaddingError(ValueError):
    """Raised for every policy/frame violation (fail-closed)."""


@dataclass(frozen=True)
class PaddingPolicy:
    """Bucket policy.  Disabled by default; enabling is explicit."""

    buckets: tuple[int, ...] = ()
    enabled: bool = False

    def __post_init__(self) -> None:
        if not self.enabled:
            return
        if not self.buckets:
            raise PaddingError("enabled policy needs at least one bucket")
        if tuple(sorted(set(self.buckets))) != tuple(self.buckets):
            raise PaddingError("buckets must be strictly increasing")
        for bucket in self.buckets:
            if not isinstance(bucket, int) or isinstance(bucket, bool):
                raise PaddingError("bucket sizes must be integers")
            if bucket <= OVERHEAD:
                raise PaddingError(
                    f"bucket {bucket} must exceed framing overhead {OVERHEAD}"
                )

    @property
    def max_payload(self) -> int:
        return self.buckets[-1] - OVERHEAD if self.buckets else 0

    def bucket_for(self, payload_len: int) -> int:
        """Smallest bucket fitting ``payload_len``; reject if none fits."""
        if not self.enabled:
            raise PaddingError("padding policy is disabled")
        if payload_len < 0:
            raise PaddingError("negative payload length")
        for bucket in self.buckets:
            if payload_len + OVERHEAD <= bucket:
                return bucket
        raise PaddingError(
            f"payload {payload_len} exceeds largest bucket "
            f"{self.buckets[-1]} (no fragmentation by design)"
        )


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_LEN:
        raise PaddingError(f"key must be at least {MIN_KEY_LEN} bytes")


def _check_direction(direction: int) -> None:
    if direction not in _DIRECTIONS:
        raise PaddingError(f"unknown direction {direction!r}")


def _tag(key: bytes, context: bytes, framed_without_tag: bytes) -> bytes:
    mac = hmac.new(bytes(key), digestmod=hashlib.sha256)
    mac.update(_DOMAIN)
    mac.update(struct.pack(">I", len(context)))
    mac.update(context)
    mac.update(framed_without_tag)
    return mac.digest()


def encode(
    policy: PaddingPolicy,
    payload: bytes,
    *,
    key: bytes,
    context: bytes,
    direction: int,
    pad_source: Callable[[int], bytes] = secrets.token_bytes,
) -> bytes:
    """Frame ``payload`` into its canonical bucket.  Fail-closed."""
    _check_key(key)
    _check_direction(direction)
    if not isinstance(context, (bytes, bytearray)) or not context:
        raise PaddingError("context must be non-empty bytes")
    payload = bytes(payload)
    bucket = policy.bucket_for(len(payload))
    pad_len = bucket - OVERHEAD - len(payload)
    pad = pad_source(pad_len)
    if len(pad) != pad_len:
        raise PaddingError("pad source returned wrong length")
    header = _HEADER.pack(MAGIC, VERSION, direction, bucket, len(payload))
    body = header + payload + pad
    return body + _tag(key, bytes(context), body)


def decode(
    policy: PaddingPolicy,
    frame: bytes,
    *,
    key: bytes,
    context: bytes,
    direction: int,
) -> bytes:
    """Verify and unframe.  Any deviation raises ``PaddingError``."""
    _check_key(key)
    _check_direction(direction)
    if not policy.enabled:
        raise PaddingError("padding policy is disabled")
    if not isinstance(context, (bytes, bytearray)) or not context:
        raise PaddingError("context must be non-empty bytes")
    frame = bytes(frame)
    if len(frame) not in policy.buckets:
        raise PaddingError("frame length is not a configured bucket")
    magic, version, frame_direction, bucket_len, payload_len = _HEADER.unpack(
        frame[: _HEADER.size]
    )
    if magic != MAGIC or version != VERSION:
        raise PaddingError("bad magic or version")
    if frame_direction != direction:
        raise PaddingError("direction mismatch (possible reflection)")
    if bucket_len != len(frame):
        raise PaddingError("bucket_len does not match frame length")
    if payload_len + OVERHEAD > bucket_len:
        raise PaddingError("payload_len exceeds bucket capacity")
    # Canonical-bucket rule: a larger-than-needed bucket is a signalling
    # channel, so it is rejected even with a valid tag.
    if policy.bucket_for(payload_len) != bucket_len:
        raise PaddingError("non-canonical bucket for payload length")
    body, tag = frame[:-TAG_LEN], frame[-TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(key, bytes(context), body)):
        raise PaddingError("tag verification failed")
    start = _HEADER.size
    return frame[start : start + payload_len]


def paired_model(
    class_sizes: Sequence[int],
    policies: dict[str, PaddingPolicy | None],
) -> dict[str, dict[str, float | int]]:
    """Exact length-channel enumeration over payload size classes.

    Uniform prior over classes.  For each arm, an observer sees only the
    wire length; ``identification_accuracy`` is the success rate of the
    best guess (1 / number of classes sharing the observed length,
    averaged over classes).  ``None`` policy = unpadded control arm
    (wire length = payload length + framing overhead of zero, i.e. the
    raw payload length an observer reads from TLS record sizes).
    """
    if not class_sizes or len(set(class_sizes)) != len(class_sizes):
        raise PaddingError("class sizes must be non-empty and distinct")
    results: dict[str, dict[str, float | int]] = {}
    for name, policy in policies.items():
        wire = [
            size if policy is None else policy.bucket_for(size)
            for size in class_sizes
        ]
        groups: dict[int, int] = {}
        for length in wire:
            groups[length] = groups.get(length, 0) + 1
        accuracy = sum(1.0 / groups[length] for length in wire) / len(wire)
        overhead = sum(w / s for w, s in zip(wire, class_sizes)) / len(wire)
        results[name] = {
            "distinct_wire_lengths": len(groups),
            "identification_accuracy": round(accuracy, 6),
            "mean_wire_over_payload": round(overhead, 4),
            "max_wire_bytes": max(wire),
        }
    return results


def main() -> None:
    # Illustrative classes: PIR answers for record sizes 256 B..16 KiB
    # (plus small fixed query overhead folded into the class size).
    classes = [256, 1024, 4096, 16384]
    pow2 = PaddingPolicy(
        buckets=(512, 1024, 2048, 4096, 8192, 16384, 32768), enabled=True
    )
    fixed = PaddingPolicy(buckets=(32768,), enabled=True)
    print(
        json.dumps(
            {
                "model": "exact enumeration, uniform prior, length channel only",
                "class_sizes": classes,
                "arms": paired_model(
                    classes,
                    {"unpadded": None, "pow2_buckets": pow2, "fixed_bucket": fixed},
                ),
                "non_claims": [
                    "emulation only; no WAN/95%/ZK/anonymity claim",
                    "timing, count, endpoints and volume still leak",
                ],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
