"""EXPERIMENTAL integrated PIR component -- not production, no maturity,
privacy, or ZK claim.

Integrates the mechanisms that passed their probes into one real path over
the authenticated two-server PIR RPC (``pir_rpc``):

- fresh jointly-uniform masks: masks are made inside
  ``retrieve_two_server_pir_rpc`` via ``make_query_pair`` with OS randomness;
  this module exposes no RNG parameter, so a seeded/predictable RNG cannot
  be injected (probes #147/#148);
- answer-integrity tag bound to epoch+index: each stored record is
  ``data || HMAC-SHA256(authority_key, domain||epoch||index||len||data)[:16]``
  (probe #150). The authority key must never reach the replicas -- they
  store only augmented records -- and must differ from both endpoint
  transport keys, checked before any query is sent;
- fail-closed abort: any tag mismatch (bit flip, guess-and-transform to
  another index, stale epoch) raises :class:`ExperimentalPirAbort` and
  returns no record at all (probe #149). A caller-pinned snapshot
  fingerprint is mandatory; without it nothing is sent.

Known limits, stated plainly: if the two replicas of the pair collude,
XORing their masks recovers the index exactly (distinguisher #151:
intra-pair advantage 1.0; cross-pair 0.0 in that sampled probe, which is
not a privacy proof). Abort observability, timing/network metadata, and
authenticated transport beyond the existing RPC layer are out of scope.
The HMAC tag needs a client-held authority secret; a public-key signature
over the same payload would avoid that and is not implemented here.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Sequence

from .pir_rpc import PirRpcEndpoint, PirRpcError, retrieve_two_server_pir_rpc
from .pir_two_server import MAX_DATABASE_BYTES, MAX_RECORDS, MAX_RECORD_BYTES

TAG_BYTES = 16
_DOMAIN = b"AEGIS-PIR-EXPERIMENTAL-ANSWER-TAG-v1\x00"


class ExperimentalPirAbort(PirRpcError):
    """Integrity check failed; the retrieval aborted with no record returned."""


def _validate_authority_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("authority_key must contain at least 32 bytes")
    if len(set(key)) < 16:  # patterned keys are publicly guessable
        raise ValueError("authority_key must not be degenerate or patterned")


def _validate_epoch(epoch: int) -> None:
    if not isinstance(epoch, int) or isinstance(epoch, bool) \
            or not 0 <= epoch < 1 << 64:
        raise ValueError("epoch must be an integer in [0, 2**64)")


def _tag(authority_key: bytes, epoch: int, index: int, data: bytes) -> bytes:
    msg = (_DOMAIN + epoch.to_bytes(8, "big") + index.to_bytes(8, "big")
           + len(data).to_bytes(8, "big") + data)
    return hmac.new(authority_key, msg, hashlib.sha256).digest()[:TAG_BYTES]


def augment_records(
    records: Sequence[bytes], *, epoch: int, authority_key: bytes,
) -> tuple[bytes, ...]:
    """Authority side: return ``data || tag(epoch, index, data)`` records.

    Serve the result from both replicas; keep ``authority_key`` off them.
    """
    _validate_epoch(epoch)
    _validate_authority_key(authority_key)
    if not isinstance(records, (tuple, list)) or not records \
            or len(records) > MAX_RECORDS:
        raise ValueError(f"records must be a non-empty sequence of at most {MAX_RECORDS}")
    if any(not isinstance(r, bytes) or not r for r in records):
        raise ValueError("every record must be non-empty bytes")
    if len({len(r) for r in records}) != 1:
        raise ValueError("all records must have the same fixed length")
    if len(records[0]) + TAG_BYTES > MAX_RECORD_BYTES \
            or len(records) * (len(records[0]) + TAG_BYTES) > MAX_DATABASE_BYTES:
        raise ValueError("augmented database exceeds PIR size limits")
    return tuple(r + _tag(authority_key, epoch, i, r)
                 for i, r in enumerate(records))


@dataclass(frozen=True, slots=True)
class ExperimentalPirTransfer:
    record: bytes  # data only; the tag is stripped after verification
    epoch: int
    server_ids: tuple[str, str]
    snapshot_sha256: str
    query_bytes_per_server: int
    response_bytes_per_server: int  # includes TAG_BYTES
    experimental: bool = True
    is_production_secure: bool = False


async def retrieve_experimental_pir(
    endpoints: Sequence[PirRpcEndpoint],
    item_count: int,
    target_index: int,
    *,
    epoch: int,
    authority_key: bytes,
    data_bytes: int,
    expected_snapshot_sha256: str,
    timeout_seconds: float = 5.0,
) -> ExperimentalPirTransfer:
    """Retrieve and verify one record; abort (raise, return nothing) on any
    integrity failure. All local validation runs before any query is sent,
    so a misconfigured call leaks no mask to either replica."""
    _validate_epoch(epoch)
    _validate_authority_key(authority_key)
    if not isinstance(data_bytes, int) or isinstance(data_bytes, bool) \
            or not 1 <= data_bytes <= MAX_RECORD_BYTES - TAG_BYTES:
        raise ValueError("data_bytes is outside the supported range")
    if not isinstance(expected_snapshot_sha256, str) \
            or len(expected_snapshot_sha256) != 64 \
            or any(c not in "0123456789abcdef" for c in expected_snapshot_sha256):
        raise ValueError(
            "expected_snapshot_sha256 (caller-pinned) is mandatory and must "
            "be a lowercase SHA-256 hex digest")
    if not isinstance(endpoints, (tuple, list)) or len(endpoints) != 2 \
            or not all(isinstance(e, PirRpcEndpoint) for e in endpoints):
        raise ValueError("exactly two PirRpcEndpoint entries are required")
    for endpoint in endpoints:
        if endpoint.shared_key is not None and hmac.compare_digest(
                endpoint.shared_key, authority_key):
            raise ValueError(
                "authority_key must differ from endpoint transport keys: "
                "replicas must never hold it")
    transfer = await retrieve_two_server_pir_rpc(
        endpoints, item_count, target_index,
        record_bytes=data_bytes + TAG_BYTES,
        timeout_seconds=timeout_seconds,
        expected_snapshot_sha256=expected_snapshot_sha256,
    )
    data, tag = transfer.record[:data_bytes], transfer.record[data_bytes:]
    if len(tag) != TAG_BYTES or not hmac.compare_digest(
            tag, _tag(authority_key, epoch, target_index, data)):
        raise ExperimentalPirAbort(
            "PIR answer integrity check failed; retrieval aborted, "
            "no record returned")
    return ExperimentalPirTransfer(
        record=data,
        epoch=epoch,
        server_ids=transfer.server_ids,
        snapshot_sha256=transfer.snapshot_sha256,
        query_bytes_per_server=transfer.query_bytes_per_server,
        response_bytes_per_server=transfer.response_bytes_per_server,
    )
