"""Two-server XOR PIR reference prototype for fixed-width replicated records.

This is an educational, information-theoretic two-server construction. The
servers must hold identical databases and must not collude. The prototype is
not an encrypted database service and does not hide the client's network
identity, timing, or total query size. Query cost is O(number of rows).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import reduce
from itertools import compress, repeat
import json
from operator import xor
import secrets
from typing import Sequence

from . import __version__

# Resource bounds, aligned with pir_two_server (record/database sizes) and
# with this module's own CLI demo cap (record count). Without them a caller
# could force allocations proportional to an arbitrary record_count
# (1 << record_count masks) or row width before any validation ran.
MAX_RECORDS = 65_536
MAX_RECORD_BYTES = 1_048_576
MAX_DATABASE_BYTES = 64 * 1024 * 1024

# Mask byte -> its 8 selector bytes (0/1, LSB first) for compress().
_MASK_BIT_TABLE = tuple(
    bytes((byte >> bit) & 1 for bit in range(8)) for byte in range(256))


@dataclass(frozen=True, slots=True)
class PIRQueryPair:
    """Two masked queries; intentionally contains no selected row index."""
    server_a: bytes
    server_b: bytes
    record_count: int

    @property
    def query_bytes_per_server(self) -> int:
        return len(self.server_a)


@dataclass(frozen=True, slots=True)
class PIRResult:
    record: bytes
    record_count: int
    query_bytes_per_server: int
    response_bytes_per_server: int
    computation_rows_per_server: int
    security_model: str = "single-server query privacy if two replicated servers do not collude"

    def to_dict(self) -> dict[str, object]:
        return {
            "version": __version__,
            "record_hex": self.record.hex(),
            "record_count": self.record_count,
            "query_bytes_per_server": self.query_bytes_per_server,
            "response_bytes_per_server": self.response_bytes_per_server,
            "computation_rows_per_server": self.computation_rows_per_server,
            "security_model": self.security_model,
            "uses_fhe": False,
            "uses_zero_knowledge_proofs": False,
            "is_networked_demo": False,
            "warning": "Both servers colluding can XOR their queries and recover the requested index. Traffic metadata is not hidden by PIR.",
        }


def _query_len(record_count: int) -> int:
    if not isinstance(record_count, int) or isinstance(record_count, bool) or not 1 <= record_count <= MAX_RECORDS:
        raise ValueError(f"record_count must be an integer in [1, {MAX_RECORDS}]")
    return (record_count + 7) // 8


def _pack_queries_from_mask(record_count: int, index: int, mask_value: int) -> tuple[bytes, bytes]:
    length = _query_len(record_count)
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < record_count:
        raise ValueError("index is outside the database")
    if not isinstance(mask_value, int) or isinstance(mask_value, bool) or mask_value < 0 or mask_value >= (1 << record_count):
        raise ValueError("mask_value must fit the query bit-vector")
    query_a = mask_value
    query_b = mask_value ^ (1 << index)
    return query_a.to_bytes(length, "little"), query_b.to_bytes(length, "little")


def create_queries(record_count: int, index: int, *, _mask_value_for_testing: int | None = None) -> PIRQueryPair:
    """Create a uniform mask and its one-bit-flipped twin for two servers.

    `_mask_value_for_testing` is intentionally underscored and exists only for
    exhaustive tests. Production calls use a cryptographically secure RNG.

    Mask invariant (from experiments/pir_leakage_probe.py, pre-registered):
    every non-uniform or dependent mask family leaked the index/linkage
    above random (fixed/biased/correlated/parity/low/high weight, reuse).
    The production mask is therefore drawn fresh per query, jointly uniform
    over all 2**record_count masks via secrets.randbits -- no conditioning
    on weight/parity/bits, no reuse across queries. No privacy claim beyond
    the two-server non-collusion model in the module docstring.
    """
    length = _query_len(record_count)
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < record_count:
        raise ValueError("index is outside the database")
    if _mask_value_for_testing is None:
        mask = secrets.randbits(record_count)  # jointly uniform, fresh per query
    else:
        mask = _mask_value_for_testing
    query_a, query_b = _pack_queries_from_mask(record_count, index, mask)
    return PIRQueryPair(query_a, query_b, record_count)


def _validate_records(records: Sequence[bytes]) -> int:
    """Return the common row width, rejecting unbounded databases."""
    if not isinstance(records, (tuple, list)) or not records:
        raise ValueError("records must be a non-empty tuple or list of bytes")
    _query_len(len(records))
    # set(map(...)) scans in C; issubclass over the few distinct
    # types preserves isinstance semantics (bytes subclasses pass).
    if not all(issubclass(kind, bytes) for kind in set(map(type, records))):
        raise ValueError("all database records must be bytes")
    lengths = set(map(len, records))
    row_size = lengths.pop() if len(lengths) == 1 else 0
    if not 1 <= row_size <= MAX_RECORD_BYTES:
        raise ValueError(
            f"database rows must have a common byte length in [1, {MAX_RECORD_BYTES}]"
        )
    if len(records) * row_size > MAX_DATABASE_BYTES:
        raise ValueError(f"database exceeds {MAX_DATABASE_BYTES} bytes")
    return row_size


def answer_query(query: bytes, records: Sequence[bytes]) -> bytes:
    """Compute XOR of the rows selected by one query vector."""
    row_size = _validate_records(records)
    length = _query_len(len(records))
    if not isinstance(query, bytes) or len(query) != length:
        raise ValueError("query length does not match database size")
    if len(records) % 8 and query[-1] >> (len(records) % 8):
        raise ValueError("query has non-zero unused high bits")
    # Expand mask to 0/1 selector bytes (C join over a 256-entry
    # table) and XOR selected rows as ints via compress/reduce,
    # instead of a per-byte Python loop over every selected row.
    bits = b"".join(map(_MASK_BIT_TABLE.__getitem__, query))
    # map() avoids a Python generator per selected row; bytewise
    # XOR is endian-invariant, so native "little" round-trips.
    acc = reduce(xor, map(int.from_bytes, compress(records, bits),
                          repeat("little")), 0)
    return acc.to_bytes(row_size, "little")


def recover_record(answer_a: bytes, answer_b: bytes) -> bytes:
    if (not isinstance(answer_a, bytes) or not isinstance(answer_b, bytes)
            or not 1 <= len(answer_a) <= MAX_RECORD_BYTES or len(answer_a) != len(answer_b)):
        raise ValueError(
            f"server answers must have the same byte length in [1, {MAX_RECORD_BYTES}]"
        )
    return (int.from_bytes(answer_a, "big")
            ^ int.from_bytes(answer_b, "big")).to_bytes(
                len(answer_a), "big")


def retrieve_for_demo(records: Sequence[bytes], index: int) -> PIRResult:
    """Run both non-colluding server computations locally; no network is used."""
    _validate_records(records)
    queries = create_queries(len(records), index)
    a = answer_query(queries.server_a, records)
    b = answer_query(queries.server_b, records)
    result = recover_record(a, b)
    if len(result) != len(records[index]) or result != records[index]:
        raise RuntimeError("PIR reconstruction integrity check failed")
    return PIRResult(
        record=result,
        record_count=len(records),
        query_bytes_per_server=queries.query_bytes_per_server,
        response_bytes_per_server=len(a),
        computation_rows_per_server=len(records),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS two-server XOR PIR local demonstration")
    parser.add_argument("--records", type=int, default=64)
    parser.add_argument("--index", type=int, default=17)
    args = parser.parse_args(argv)
    try:
        if args.records < 1 or args.records > MAX_RECORDS:
            raise ValueError(f"--records must be within 1..{MAX_RECORDS}")
        records = [f"demo-row-{i:08d}".encode("ascii").ljust(32, b" ") for i in range(args.records)]
        result = retrieve_for_demo(records, args.index)
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        parser.error(str(exc))
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
