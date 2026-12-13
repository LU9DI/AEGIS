"""Experimental authenticated-database commitments for AEGIS PIR research.

This module provides Merkle inclusion proofs as a building block only. A proof
reveals the record index and therefore MUST NOT be attached to the private PIR
query path. It authenticates a record against a root; it does not prove that a
replica computed a PIR answer correctly.
"""
from __future__ import annotations

from array import array
from collections import ChainMap, Counter, OrderedDict, UserDict, UserList, UserString, defaultdict, deque
from dataclasses import dataclass
from itertools import chain as _chain, islice as _islice
from types import MappingProxyType
from weakref import proxy as _weakref_proxy
import hashlib
import hmac
import math
import ctypes as _ctypes
import bz2 as _bz2
import lzma as _lzma
import gzip as _gzip
import lzma as _lzma
import zipfile as _zipfile
import tarfile as _tarfile
import io as _io
import tempfile as _tempfile
import zlib as _zlib
import bz2 as _bz2
import mmap as _mmap
import ssl as _ssl
import os as _os
import socket as _socket
import codecs as _codecs
import http.client as _http_client
import urllib.response as _urllib_response
import email.message as _email_message
import xml.etree.ElementTree as _xml_et
import sqlite3 as _sqlite3
import re as _re
import time
from typing import Iterable

_HASH = hashlib.sha256
_LEAF_DOMAIN = b"AEGIS-PIR-MERKLE-v1/leaf\x00"
_NODE_DOMAIN = b"AEGIS-PIR-MERKLE-v1/node\x00"
_EMPTY_DOMAIN = b"AEGIS-PIR-MERKLE-v1/empty\x00"
# Same resource bounds as the reference PIR database (anonlab.pir), so a
# snapshot commitment can never cover a database the PIR layer would refuse
# and building/verifying one cannot be used for unbounded memory or hashing.
MAX_RECORDS = 65_536
MAX_RECORD_BYTES = 1_048_576
MAX_DATABASE_BYTES = 64 * 1024 * 1024


def _leaf(index: int, record: bytes) -> bytes:
    if index < 0:
        raise ValueError("index must be non-negative")
    return _HASH(_LEAF_DOMAIN + index.to_bytes(8, "big") + len(record).to_bytes(8, "big") + record).digest()


def _node(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("Merkle nodes must be SHA-256 digests")
    return _HASH(_NODE_DOMAIN + left + right).digest()


@dataclass(frozen=True)
class InclusionProof:
    index: int
    record_count: int
    record: bytes
    siblings: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True)
class AuthenticatedSnapshot:
    """Immutable snapshot commitment and index-revealing inclusion proofs."""
    root: bytes
    record_count: int
    _levels: tuple[tuple[bytes, ...], ...]
    _records: tuple[bytes, ...]

    @classmethod
    def build(cls, records: Iterable[bytes]) -> "AuthenticatedSnapshot":
        # Strict bytes only: bytes(5) or iterating a bytes object would
        # silently commit to fabricated zero-filled records, and an
        # unbounded iterable could exhaust memory before any check ran.
        if isinstance(records, (bytes, bytearray, str)) or records is None:
            raise ValueError("records must be an iterable of bytes records")
        collected: list[bytes] = []
        total = 0
        try:
            iterator = iter(records)
        except TypeError as exc:
            raise ValueError("records must be an iterable of bytes records") from exc
        for row in iterator:
            if not isinstance(row, bytes):
                raise ValueError("every record must be bytes")
            if len(row) > MAX_RECORD_BYTES:
                raise ValueError(f"record length must be within 0..{MAX_RECORD_BYTES} bytes")
            total += len(row)
            if total > MAX_DATABASE_BYTES:
                raise ValueError(f"database exceeds {MAX_DATABASE_BYTES} bytes")
            collected.append(row)
            if len(collected) > MAX_RECORDS:
                raise ValueError(f"record count must be within 0..{MAX_RECORDS}")
        rows = tuple(collected)
        if not rows:
            root = _HASH(_EMPTY_DOMAIN).digest()
            return cls(root, 0, ((root,),), rows)
        levels: list[tuple[bytes, ...]] = [tuple(_leaf(i, row) for i, row in enumerate(rows))]
        while len(levels[-1]) > 1:
            current = levels[-1]
            next_level = []
            for i in range(0, len(current), 2):
                left = current[i]
                right = current[i + 1] if i + 1 < len(current) else left
                next_level.append(_node(left, right))
            levels.append(tuple(next_level))
        return cls(levels[-1][0], len(rows), tuple(levels), rows)

    def proof(self, index: int) -> InclusionProof:
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < self.record_count:
            raise IndexError("record index out of range")
        cursor = index
        path: list[tuple[str, bytes]] = []
        for level in self._levels[:-1]:
            if cursor % 2:
                path.append(("left", level[cursor - 1]))
            else:
                sibling = cursor + 1 if cursor + 1 < len(level) else cursor
                path.append(("right", level[sibling]))
            cursor //= 2
        return InclusionProof(index, self.record_count, self._records[index], tuple(path))


def verify_inclusion(root: bytes, proof: InclusionProof) -> bool:
    """Verify inclusion using only the public root and proof; no exceptions escape."""
    try:
        if not isinstance(root, bytes) or len(root) != 32:
            return False
        if (not isinstance(proof.index, int) or isinstance(proof.index, bool)
                or not isinstance(proof.record_count, int)
                or isinstance(proof.record_count, bool)
                or not isinstance(proof.record, bytes)
                or not isinstance(proof.siblings, tuple)):
            return False
        if not 1 <= proof.record_count <= MAX_RECORDS or not 0 <= proof.index < proof.record_count:
            return False
        if len(proof.record) > MAX_RECORD_BYTES:
            return False
        expected_depth = 0
        width = proof.record_count
        while width > 1:
            expected_depth += 1
            width = (width + 1) // 2
        if len(proof.siblings) != expected_depth:
            return False
        digest = _leaf(proof.index, proof.record)
        cursor = proof.index
        width = proof.record_count
        for side, sibling in proof.siblings:
            if side not in ("left", "right") or not isinstance(sibling, bytes) or len(sibling) != 32:
                return False
            # The sibling side is determined by the index bit at this level;
            # accepting the opposite side would let a proof claim a position
            # in the tree that its path does not actually occupy.
            if side != ("left" if cursor % 2 else "right"):
                return False
            # An odd final node is duplicated; its supplied sibling must be itself.
            if cursor == width - 1 and width % 2 == 1 and side == "right" and sibling != digest:
                return False
            digest = _node(sibling, digest) if side == "left" else _node(digest, sibling)
            cursor //= 2
            width = (width + 1) // 2
        return hmac.compare_digest(digest, root)
    except (TypeError, ValueError, OverflowError):
        return False


# ---------------------------------------------------------------------------
# Verifiable-PIR statement preparation (issues #2/#9, ROADMAP item 5).
#
# This is NOT a zero-knowledge proof, STARK or otherwise, and nothing here
# proves a replica computed an answer correctly. It fixes, in code, the
# exact public statement a future proof system would have to prove (design:
# docs/AEGIS_V0.27_VERIFIABLE_PIR_DESIGN.md section 3), so candidate
# constructions can be evaluated against one canonical encoding instead of
# each inventing its own field binding. Selecting a construction, its setup
# assumptions and its privacy-with-abort argument remains an open protocol
# decision; until then the RPC path stays unverified and loopback-only.
STATEMENT_VERSION = 1
_STATEMENT_DOMAIN = b"AEGIS-PIR-ANSWER-STATEMENT-v1\x00"
_QUERY_DOMAIN = b"AEGIS-PIR-ANSWER-STATEMENT-v1/query-mask\x00"
_ANSWER_DOMAIN = b"AEGIS-PIR-ANSWER-STATEMENT-v1/answer\x00"
MAX_STATEMENT_SEQUENCE = (1 << 63) - 1
REQUEST_NONCE_BYTES = 32


def _statement_int(value: object, field: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{field} must be an integer in [{low}, {high}]")
    return value


def _statement_digest_field(value: object, field: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError(f"{field} must be a 32-byte SHA-256 digest")
    return value


def validate_query_mask(record_count: int, query_mask: bytes) -> None:
    """Canonical mask shape: exact length, zero padding bits (design s.3)."""
    _statement_int(record_count, "record_count", 1, MAX_RECORDS)
    expected = (record_count + 7) // 8
    if not isinstance(query_mask, bytes) or len(query_mask) != expected:
        raise ValueError(f"query_mask must be exactly {expected} bytes")
    remainder = record_count % 8
    if remainder and query_mask[-1] & ~((1 << remainder) - 1):
        raise ValueError("query_mask sets bits beyond the database size")


@dataclass(frozen=True)
class PirAnswerStatement:
    """Public inputs a future verifiable-PIR proof must bind, and nothing else.

    The query mask and answer enter only as domain-separated digests: the
    replica already knows its own mask, the client knows both, and a proof
    transcript must not become a new place that copies query material. The
    request nonce binds the statement to one request so a proof for an old
    query/snapshot cannot be replayed as a fresh answer (design s.3/s.7.7).
    ``snapshot_sequence`` is the signed-manifest sequence (epoch); the
    manifest itself carries no record width, so ``record_bytes`` is bound
    here explicitly rather than assumed from the root.
    """

    merkle_root: bytes
    snapshot_sequence: int
    record_count: int
    record_bytes: int
    query_mask_digest: bytes
    answer_digest: bytes
    request_nonce: bytes
    version: int = STATEMENT_VERSION

    def __post_init__(self) -> None:
        _statement_int(self.version, "version", STATEMENT_VERSION, STATEMENT_VERSION)
        _statement_digest_field(self.merkle_root, "merkle_root")
        _statement_int(self.snapshot_sequence, "snapshot_sequence", 0, MAX_STATEMENT_SEQUENCE)
        _statement_int(self.record_count, "record_count", 1, MAX_RECORDS)
        _statement_int(self.record_bytes, "record_bytes", 1, MAX_RECORD_BYTES)
        if self.record_count * self.record_bytes > MAX_DATABASE_BYTES:
            raise ValueError(f"database exceeds {MAX_DATABASE_BYTES} bytes")
        _statement_digest_field(self.query_mask_digest, "query_mask_digest")
        _statement_digest_field(self.answer_digest, "answer_digest")
        if not isinstance(self.request_nonce, bytes) or len(self.request_nonce) != REQUEST_NONCE_BYTES:
            raise ValueError(f"request_nonce must be exactly {REQUEST_NONCE_BYTES} bytes")

    def canonical_bytes(self) -> bytes:
        """Fixed-layout encoding; every field is fixed-width, so no two
        distinct statements can encode to the same bytes."""
        return b"".join((
            _STATEMENT_DOMAIN,
            self.version.to_bytes(2, "big"),
            self.merkle_root,
            self.snapshot_sequence.to_bytes(8, "big"),
            self.record_count.to_bytes(8, "big"),
            self.record_bytes.to_bytes(8, "big"),
            self.query_mask_digest,
            self.answer_digest,
            self.request_nonce,
        ))

    def digest(self) -> bytes:
        return _HASH(self.canonical_bytes()).digest()

    @classmethod
    def from_canonical_bytes(cls, raw: bytes) -> "PirAnswerStatement":
        """Strict inverse of canonical_bytes, for a future wire format.

        Exact length, exact domain, exact version; every field is then
        re-validated by the constructor, so a parsed statement can never
        carry shapes the builder would have refused. Anything else
        raises ValueError (fail closed, no partial parse).
        """
        expected = len(_STATEMENT_DOMAIN) + 2 + 32 + 8 + 8 + 8 + 32 + 32 + REQUEST_NONCE_BYTES
        if not isinstance(raw, bytes) or len(raw) != expected:
            raise ValueError("statement must be exactly the canonical length")
        if not raw.startswith(_STATEMENT_DOMAIN):
            raise ValueError("statement domain mismatch")
        offset = len(_STATEMENT_DOMAIN)
        version = int.from_bytes(raw[offset:offset + 2], "big"); offset += 2
        root = raw[offset:offset + 32]; offset += 32
        sequence = int.from_bytes(raw[offset:offset + 8], "big"); offset += 8
        count = int.from_bytes(raw[offset:offset + 8], "big"); offset += 8
        width = int.from_bytes(raw[offset:offset + 8], "big"); offset += 8
        mask_digest = raw[offset:offset + 32]; offset += 32
        answer_digest = raw[offset:offset + 32]; offset += 32
        nonce = raw[offset:offset + REQUEST_NONCE_BYTES]
        return cls(
            merkle_root=root, snapshot_sequence=sequence,
            record_count=count, record_bytes=width,
            query_mask_digest=mask_digest, answer_digest=answer_digest,
            request_nonce=nonce, version=version,
        )


def build_answer_statement(
    *, merkle_root: bytes, snapshot_sequence: int, record_count: int,
    record_bytes: int, query_mask: bytes, answer: bytes, request_nonce: bytes,
) -> PirAnswerStatement:
    """Validate the raw mask/answer shape, then bind them by digest."""
    _statement_int(record_bytes, "record_bytes", 1, MAX_RECORD_BYTES)
    validate_query_mask(record_count, query_mask)
    if not isinstance(answer, bytes) or len(answer) != record_bytes:
        raise ValueError(f"answer must be exactly {record_bytes} bytes")
    return PirAnswerStatement(
        merkle_root=merkle_root,
        snapshot_sequence=snapshot_sequence,
        record_count=record_count,
        record_bytes=record_bytes,
        query_mask_digest=_HASH(_QUERY_DOMAIN + query_mask).digest(),
        answer_digest=_HASH(_ANSWER_DOMAIN + answer).digest(),
        request_nonce=request_nonce,
    )


def check_answer_relation_reference(
    statement: PirAnswerStatement, records: Iterable[bytes],
    query_mask: bytes, answer: bytes,
) -> bool:
    """Executable specification of the relation a proof must establish.

    Recomputes the snapshot root and the masked XOR from the *full*
    database and checks both against ``statement``. That is exactly what a
    future ZK/STARK prover would prove without revealing the records or
    the mask, and exactly why this function must never be wired in as a
    client verifier: it needs the whole database, so using it in the RPC
    path would defeat PIR. Its purpose is test vectors and red-team
    characterization (design s.7) for candidate backends. Malformed input
    returns False; no exception escapes. Note the privacy-with-abort
    caveat (experiments/RESEARCH-NOTE-PRIVACY-WITH-ABORT-2026-12-11.md):
    even a real proof whose accept/reject outcome is observable can leak
    through selective failure, so a backend must state its abort model.
    """
    try:
        if not isinstance(statement, PirAnswerStatement):
            return False
        # Re-run field validation: a frozen dataclass can still be forged
        # via object.__setattr__ or unpickling.
        PirAnswerStatement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=statement.snapshot_sequence,
            record_count=statement.record_count,
            record_bytes=statement.record_bytes,
            query_mask_digest=statement.query_mask_digest,
            answer_digest=statement.answer_digest,
            request_nonce=statement.request_nonce,
            version=statement.version,
        )
        # Exact bytes only: a bytes subclass can override equality/
        # hashing/iteration and alias the honest values in a backend.
        if type(query_mask) is not bytes:
            return False
        validate_query_mask(statement.record_count, query_mask)
        if type(answer) is not bytes or len(answer) != statement.record_bytes:
            return False
        if not hmac.compare_digest(
            _HASH(_QUERY_DOMAIN + query_mask).digest(), statement.query_mask_digest
        ):
            return False
        if not hmac.compare_digest(
            _HASH(_ANSWER_DOMAIN + answer).digest(), statement.answer_digest
        ):
            return False
        # Canonical container only: tuple/generator records alias the
        # honest database under iteration; relation is list-of-bytes.
        rows = records if type(records) is list else None
        if rows is None or len(rows) != statement.record_count:
            return False
        if any(type(row) is not bytes or len(row) != statement.record_bytes for row in rows):
            return False
        snapshot = AuthenticatedSnapshot.build(rows)
        if not hmac.compare_digest(snapshot.root, statement.merkle_root):
            return False
        expected = bytearray(statement.record_bytes)
        for index, row in enumerate(rows):
            if query_mask[index // 8] & (1 << (index % 8)):
                for offset, value in enumerate(row):
                    expected[offset] ^= value
        return hmac.compare_digest(bytes(expected), answer)
    except (TypeError, ValueError, OverflowError):
        return False


class ProofBackendUnavailable(RuntimeError):
    """No reviewed verifiable-PIR proof backend is integrated yet."""


class AnswerProofBackend:
    """Interface a future reviewed backend must implement (design s.4/s.9).

    ``prove`` runs replica-side with the full database and its own mask;
    ``verify`` runs client-side with only the statement and the proof
    bytes, must enforce explicit proof-size/resource bounds, and must
    raise on any malformed, oversized or mismatched proof instead of
    returning the reconstructed record. There is deliberately no mock or
    test-only backend that accepts: a silently-accepting stub is how an
    unverified path gets mistaken for a verified one (design s.6).
    """

    max_proof_bytes: int = 0

    def prove(
        self, statement: PirAnswerStatement, records: Iterable[bytes],
        query_mask: bytes, answer: bytes,
    ) -> bytes:
        raise ProofBackendUnavailable(
            "no verifiable-PIR proof backend is integrated; "
            "see docs/AEGIS_V0.27_VERIFIABLE_PIR_DESIGN.md"
        )

    def verify(self, statement: PirAnswerStatement, proof: bytes) -> None:
        raise ProofBackendUnavailable(
            "no verifiable-PIR proof backend is integrated; "
            "see docs/AEGIS_V0.27_VERIFIABLE_PIR_DESIGN.md"
        )


def _bytesio_of(data: bytes):
    return _io.BytesIO(data)


def _buffered_of(data: bytes):
    return _io.BufferedReader(_io.BytesIO(data))


def _gzip_of(data: bytes):
    return _gzip.GzipFile(fileobj=_io.BytesIO(_gzip.compress(data)))


def _bz2_of(data: bytes):
    return _bz2.BZ2File(_io.BytesIO(_bz2.compress(data)))


def _lzma_of(data: bytes):
    return _lzma.LZMAFile(_io.BytesIO(_lzma.compress(data)))


def _zip_of(data: bytes):
    buf = _io.BytesIO()
    with _zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("x", data)
    buf.seek(0)
    return _zipfile.ZipFile(buf).open("x")


def _tar_of(data: bytes):
    buf = _io.BytesIO()
    with _tarfile.open(fileobj=buf, mode="w") as tf:
        info = _tarfile.TarInfo("x")
        info.size = len(data)
        tf.addfile(info, _io.BytesIO(data))
    buf.seek(0)
    return _tarfile.open(fileobj=buf).extractfile("x")


def _textio_of(data: bytes):
    return _io.TextIOWrapper(_io.BytesIO(data), encoding="latin-1")


def _stringio_of(data: bytes):
    return _io.StringIO(data.decode("latin-1"))


def _spooled_of(data: bytes):
    f = _tempfile.SpooledTemporaryFile()
    f.write(data); f.seek(0)
    return f


def _tempfile_of(data: bytes):
    f = _tempfile.TemporaryFile()
    f.write(data); f.seek(0)
    return f


def _zlib_of(data: bytes):
    d = _zlib.decompressobj()
    d.decompress(_zlib.compress(data))
    return d


def _bz2_of(data: bytes):
    d = _bz2.BZ2Decompressor()
    d.decompress(_bz2.compress(data))
    return d


def _lzma_of(data: bytes):
    d = _lzma.LZMADecompressor()
    d.decompress(_lzma.compress(data))
    return d


def _memorybio_of(data: bytes):
    bio = _ssl.MemoryBIO()
    bio.write(data)
    return bio


def _pipe_of(data: bytes):
    read_fd, write_fd = _os.pipe()
    try:
        _os.write(write_fd, data)
    finally:
        _os.close(write_fd)
    return _os.fdopen(read_fd, "rb")


def _socketpair_of(data: bytes):
    left, right = _socket.socketpair()
    try:
        right.sendall(data)
    finally:
        right.close()
    return left.makefile("rb")


def _codecs_of(data: bytes):
    decoder = _codecs.getincrementaldecoder("latin-1")()
    decoder.decode(data)
    return decoder


def _http_of(data: bytes):
    left, right = _socket.socketpair()
    try:
        right.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                      + str(len(data)).encode() + b"\r\n\r\n" + data)
    finally:
        right.close()
    response = _http_client.HTTPResponse(left)
    response.begin()
    return response


def _urllib_of(data: bytes):
    return _urllib_response.addinfourl(
        _io.BytesIO(data), {}, "https://example.invalid/")


def _email_of(data: bytes):
    msg = _email_message.EmailMessage()
    msg.set_payload(data)
    return msg


def _xml_of(data: bytes):
    element = _xml_et.Element("payload")
    element.text = data.decode("latin-1")
    return element


def _sqlite_row_of(data: bytes):
    conn = _sqlite3.connect(":memory:")
    conn.row_factory = _sqlite3.Row
    conn.execute("create table t (x blob)")
    conn.execute("insert into t values (?)", (data,))
    return conn.execute("select x from t").fetchone()


def _regex_match_of(data: bytes):
    return _re.match(rb"(?s)(.*)", data)


def _callable_of(data: bytes):
    return lambda: data


class _BytesDunder:
    def __init__(self, data: bytes):
        self._data = data

    def __bytes__(self):
        return self._data


def _bytes_dunder_of(data: bytes):
    return _BytesDunder(data)


class _BufferDunder:
    def __init__(self, data: bytes):
        self._data = data

    def __buffer__(self, flags):
        return memoryview(self._data)


def _buffer_dunder_of(data: bytes):
    return _BufferDunder(data)


class _SequenceOf:
    """Sequence-protocol alias: len/getitem expose the honest bytes
    as ints, so bytes()/iteration would coerce it back."""

    def __init__(self, data: bytes):
        self._data = data

    def __len__(self):
        return len(self._data)

    def __getitem__(self, index):
        return self._data[index]


def _sequence_of(data: bytes):
    return _SequenceOf(data)


class _IterableOf:
    """Iterable-only alias: __iter__ yields the honest bytes as
    ints (no len/getitem), so bytes()/iteration would coerce it
    back even though it is not a sequence."""

    def __init__(self, data: bytes):
        self._data = data

    def __iter__(self):
        return iter(self._data)


def _iterable_of(data: bytes):
    return _IterableOf(data)


class _GetitemOf:
    """Getitem-only alias: old-style iteration protocol (__getitem__
    over ints, no __iter__/len), so bytes()/iteration would coerce
    it back even though it is neither sequence nor iterable."""

    def __init__(self, data: bytes):
        self._data = data

    def __getitem__(self, index):
        return self._data[index]


def _getitem_of(data: bytes):
    return _GetitemOf(data)


class _ClassSpoofOf:
    """__class__ spoof: isinstance(x, bytes) is True even though
    type(x) is not bytes, so an isinstance-only backend would
    accept it as the honest bytes; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __class__(self):
        return bytes


def _class_spoof_of(data: bytes):
    return _ClassSpoofOf(data)


class _FspathOf:
    """__fspath__ alias: os.fspath(x) returns the honest bytes,
    so a path-coercing backend would accept it; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __fspath__(self):
        return self._data


def _fspath_of(data: bytes):
    return _FspathOf(data)


class _ReduceOf:
    """__reduce__ alias: a pickle round-trip rebuilds the honest
    bytes, so an unpickling backend would accept it; exact type
    only, never unpickled."""

    def __init__(self, data: bytes):
        self._data = data

    def __reduce__(self):
        return (bytes, (self._data,))


def _reduce_of(data: bytes):
    return _ReduceOf(data)


class _ReduceExOf:
    """__reduce_ex__ alias: a pickle round-trip at any protocol
    rebuilds the honest bytes, so an unpickling backend would
    accept it; exact type only, never unpickled."""

    def __init__(self, data: bytes):
        self._data = data

    def __reduce_ex__(self, protocol):
        return (bytes, (self._data,))


def _reduce_ex_of(data: bytes):
    return _ReduceExOf(data)


class _CopyOf:
    """__copy__/__deepcopy__ alias: copy.copy/deepcopy rebuild
    the honest bytes, so a copying backend would accept it;
    exact type only, never copied."""

    def __init__(self, data: bytes):
        self._data = data

    def __copy__(self):
        return self._data

    def __deepcopy__(self, memo):
        return self._data


def _copy_of(data: bytes):
    return _CopyOf(data)


class _EqualOf:
    """Equality/hash alias: compares and hashes exactly like the
    honest bytes, so an equality-checking backend would accept
    it; exact type only, never compared."""

    def __init__(self, data: bytes):
        self._data = data

    def __eq__(self, other):
        return self._data == other

    def __hash__(self):
        return hash(self._data)


def _equal_of(data: bytes):
    return _EqualOf(data)


class _AttrProxyOf:
    """Attribute proxy: __getattr__ forwards every method/attribute
    (hex, decode, ...) to the honest bytes, so a method-calling
    backend would accept it; exact type only, never proxied."""

    def __init__(self, data: bytes):
        object.__setattr__(self, "_data", data)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_data"), name)


def _attr_proxy_of(data: bytes):
    return _AttrProxyOf(data)


class _GetAttrOf:
    """__getattribute__ proxy: forwards every attribute access
    (including dunders a __getattr__ proxy never sees) to the
    honest bytes, so an attribute-reading backend would accept
    it; exact type only, never proxied."""

    def __init__(self, data: bytes):
        object.__setattr__(self, "_data", data)

    def __getattribute__(self, name):
        if name == "_data":
            return object.__getattribute__(self, "_data")
        return getattr(object.__getattribute__(self, "_data"), name)


def _getattr_of(data: bytes):
    return _GetAttrOf(data)


class _ContainsOf:
    """Membership wrapper: ``item in obj`` answers exactly as
    for the honest bytes (ints and subsequences), so a
    membership-checking backend would accept it; exact type
    only, never membership-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __contains__(self, item):
        return item in self._data


def _contains_of(data: bytes):
    return _ContainsOf(data)


class _StrOf:
    """String wrapper: ``str(obj)``/``repr(obj)`` return the
    honest bytes decoded latin-1, so a formatting backend
    could re-encode them back; exact type only, never
    string-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __str__(self):
        return self._data.decode("latin-1")

    __repr__ = __str__


def _str_of(data: bytes):
    return _StrOf(data)


class _FormatOf:
    """Format wrapper: ``format(obj)``/f-string formatting
    returns the honest bytes decoded latin-1, so a formatting
    backend could re-encode them back; exact type only,
    never format-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __format__(self, spec=""):
        return format(self._data.decode("latin-1"), spec)


def _format_of(data: bytes):
    return _FormatOf(data)


class _IntOf:
    """Int wrapper: ``int(obj)``/``operator.index(obj)`` returns
    the honest bytes as a big-endian integer, so an int-coercing
    backend could ``to_bytes`` them back; exact type only,
    never int-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __int__(self):
        return int.from_bytes(self._data, "big")

    __index__ = __int__


def _int_of(data: bytes):
    return _IntOf(data)


class _AddOf:
    """Add wrapper: ``b"" + obj`` / ``obj + b""`` return the
    honest bytes, so an adding backend could concatenate them
    back; exact type only, never add-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __add__(self, other):
        return self._data + other

    def __radd__(self, other):
        return other + self._data


def _add_of(data: bytes):
    return _AddOf(data)


class _MulOf:
    """Mul wrapper: ``obj * 1`` / ``1 * obj`` return the
    honest bytes, so a repeating backend could multiply them
    back; exact type only, never mul-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __mul__(self, other):
        return self._data * other

    def __rmul__(self, other):
        return other * self._data


def _mul_of(data: bytes):
    return _MulOf(data)


class _SliceOf:
    """Slice wrapper: ``obj[:]`` returns the honest bytes,
    so a slicing backend could slice them back; exact type
    only, never slice-coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getitem__(self, key):
        return self._data[key]


def _slice_of(data: bytes):
    return _SliceOf(data)


class _ArrayOf:
    """Array wrapper: ``__array__`` returns an array('B')
    of the honest bytes, so an array-coercing backend
    could rebuild them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __array__(self, dtype=None, copy=None):
        return array("B", self._data)


def _array_of(data: bytes):
    return _ArrayOf(data)


class _OrOf:
    """Or wrapper: ``obj | b""`` (and ``b"" | obj``) returns
    the honest bytes, so an or-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __or__(self, other):
        return self._data

    def __ror__(self, other):
        return self._data


def _or_of(data: bytes):
    return _OrOf(data)


class _AndOf:
    """And wrapper: ``obj & b""`` (and ``b"" & obj``) returns
    the honest bytes, so an and-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __and__(self, other):
        return self._data

    def __rand__(self, other):
        return self._data


def _and_of(data: bytes):
    return _AndOf(data)


class _XorOf:
    """Xor wrapper: ``obj ^ b""`` (and ``b"" ^ obj``) returns
    the honest bytes, so an xor-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __xor__(self, other):
        return self._data

    def __rxor__(self, other):
        return self._data


def _xor_of(data: bytes):
    return _XorOf(data)


class _SubOf:
    """Sub wrapper: ``obj - b""`` (and ``b"" - obj``) returns
    the honest bytes, so a sub-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __sub__(self, other):
        return self._data

    def __rsub__(self, other):
        return self._data


def _sub_of(data: bytes):
    return _SubOf(data)


class _TrueDivOf:
    """True-div wrapper: ``obj / 1`` (and ``1 / obj``) returns
    the honest bytes, so a div-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __truediv__(self, other):
        return self._data

    def __rtruediv__(self, other):
        return self._data


def _truediv_of(data: bytes):
    return _TrueDivOf(data)


class _FloorDivOf:
    """Floor-div wrapper: ``obj // 1`` (and ``1 // obj``) returns
    the honest bytes, so a div-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __floordiv__(self, other):
        return self._data

    def __rfloordiv__(self, other):
        return self._data


def _floordiv_of(data: bytes):
    return _FloorDivOf(data)



class _ModOf:
    """Mod wrapper: ``obj % 1`` (and ``1 % obj``) returns the
    honest bytes, so a mod-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __mod__(self, other):
        return self._data

    def __rmod__(self, other):
        return self._data


def _mod_of(data: bytes):
    return _ModOf(data)


class _PowOf:
    """Pow wrapper: ``obj ** 1`` (and ``1 ** obj``) returns the
    honest bytes, so a pow-coercing backend could rebuild
    them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __pow__(self, other, modulo=None):
        return self._data

    def __rpow__(self, other, modulo=None):
        return self._data


def _pow_of(data: bytes):
    return _PowOf(data)


class _NegOf:
    """Unary wrapper: ``-obj`` (and ``+obj``/``abs(obj)``/
    ``~obj``) returns the honest bytes, so a unary-coercing
    backend could rebuild them; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __neg__(self):
        return self._data

    def __pos__(self):
        return self._data

    def __abs__(self):
        return self._data

    def __invert__(self):
        return self._data


def _neg_of(data: bytes):
    return _NegOf(data)


class _LenBoolOf:
    """Length/truthiness wrapper: ``len(obj)`` and ``bool(obj)``
    match the honest bytes, so a backend sizing or emptiness-
    checking by coercion could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __len__(self):
        return len(self._data)

    def __bool__(self):
        return bool(self._data)


def _len_bool_of(data: bytes):
    return _LenBoolOf(data)


class _FloatOf:
    """Float wrapper: ``float(obj)`` equals the big-endian
    integer value of the honest bytes as a float, so a backend
    coercing numerically could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __float__(self):
        return float(int.from_bytes(self._data, "big"))


def _float_of(data: bytes):
    return _FloatOf(data)


class _ComplexOf:
    """Complex wrapper: ``complex(obj)`` equals the big-endian
    integer value of the honest bytes as a complex, so a backend
    coercing numerically could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __complex__(self):
        return complex(int.from_bytes(self._data, "big"))


def _complex_of(data: bytes):
    return _ComplexOf(data)


class _ReversedOf:
    """Reversed wrapper: ``bytes(reversed(obj))`` reconstructs
    the honest bytes (the iterator yields them reversed), so a
    backend coercing via reversed() could treat it as the
    relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __reversed__(self):
        return iter(self._data[::-1])


def _reversed_of(data: bytes):
    return _ReversedOf(data)

class _RoundOf:
    """Rounding wrapper: ``round(obj)``/``math.trunc(obj)``/
    ``math.floor(obj)``/``math.ceil(obj)`` return the honest
    bytes as a big-endian int (``to_bytes`` reconstructs them),
    so a backend coercing via rounding could treat it as the
    relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __round__(self, ndigits=None):
        return int.from_bytes(self._data, "big")

    __trunc__ = __round__
    __floor__ = __round__
    __ceil__ = __round__


def _round_of(data: bytes):
    return _RoundOf(data)


class _MatmulOf:
    """Matmul wrapper: ``obj @ 1``/``1 @ obj`` return the honest
    bytes, so a backend coercing via matmul could treat it as
    the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __matmul__(self, other):
        return self._data

    __rmatmul__ = __matmul__


def _matmul_of(data: bytes):
    return _MatmulOf(data)


class _DivmodOf:
    """Divmod wrapper: ``divmod(obj, 1)``/``divmod(1, obj)``
    return the honest bytes as the quotient, so a backend
    coercing via divmod could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __divmod__(self, other):
        return (self._data, b"")

    __rdivmod__ = __divmod__


def _divmod_of(data: bytes):
    return _DivmodOf(data)


class _IaddOf:
    """In-place wrapper: ``obj += b""`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __iadd__(self, other):
        return self._data


def _iadd_of(data: bytes):
    return _IaddOf(data)


class _IsubOf:
    """In-place wrapper: ``obj -= b""`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __isub__(self, other):
        return self._data


def _isub_of(data: bytes):
    return _IsubOf(data)


class _ImulOf:
    """In-place wrapper: ``obj *= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __imul__(self, other):
        return self._data


def _imul_of(data: bytes):
    return _ImulOf(data)


class _ItruedivOf:
    """In-place wrapper: ``obj /= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __itruediv__(self, other):
        return self._data


def _itruediv_of(data: bytes):
    return _ItruedivOf(data)


class _IfloordivOf:
    """In-place wrapper: ``obj //= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __ifloordiv__(self, other):
        return self._data


def _ifloordiv_of(data: bytes):
    return _IfloordivOf(data)


class _ImodOf:
    """In-place wrapper: ``obj %= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __imod__(self, other):
        return self._data


def _imod_of(data: bytes):
    return _ImodOf(data)


class _IpowOf:
    """In-place wrapper: ``obj **= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __ipow__(self, other):
        return self._data


def _ipow_of(data: bytes):
    return _IpowOf(data)


class _IandOf:
    """In-place wrapper: ``obj &= b""`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __iand__(self, other):
        return self._data


def _iand_of(data: bytes):
    return _IandOf(data)


class _IorOf:
    """In-place wrapper: ``obj |= b""`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __ior__(self, other):
        return self._data


def _ior_of(data: bytes):
    return _IorOf(data)


class _IxorOf:
    """In-place wrapper: ``obj ^= b""`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __ixor__(self, other):
        return self._data


def _ixor_of(data: bytes):
    return _IxorOf(data)


class _ImatmulOf:
    """In-place wrapper: ``obj @= 1`` returns the honest
    bytes, so a backend coercing via augmented assignment
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __imatmul__(self, other):
        return self._data


def _imatmul_of(data: bytes):
    return _ImatmulOf(data)


class _CallOf:
    """Callable wrapper: ``obj()`` returns the honest bytes,
    so a backend coercing via call could treat it as the
    relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __call__(self):
        return self._data


def _call_of(data: bytes):
    return _CallOf(data)


class _EnterOf:
    """Context-manager wrapper: ``with obj as b`` binds the
    honest bytes, so a backend coercing via context entry
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __enter__(self):
        return self._data

    def __exit__(self, *exc):
        return False


def _enter_of(data: bytes):
    return _EnterOf(data)


class _AEnterOf:
    """Async context-manager wrapper: ``async with obj as b``
    binds the honest bytes, so a backend coercing via async
    context entry could treat it as the relation input; exact
    type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    async def __aenter__(self):
        return self._data

    async def __aexit__(self, *exc):
        return False


def _aenter_of(data: bytes):
    return _AEnterOf(data)


class _AIterOf:
    """Async-iterator wrapper: ``bytes([b async for b in obj])``
    reconstructs the honest bytes, so a backend coercing via
    async iteration could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    async def __aiter__(self):
        for byte in self._data:
            yield byte


def _aiter_of(data: bytes):
    return _AIterOf(data)


class _AwaitOf:
    """Awaitable wrapper: ``await obj`` returns the honest
    bytes, so a backend coercing via awaiting could treat it
    as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    async def _coro(self):
        return self._data

    def __await__(self):
        return self._coro().__await__()


def _await_of(data: bytes):
    return _AwaitOf(data)


class _NextOf:
    """Iterator wrapper: ``next(obj)`` returns the honest
    bytes, so a backend coercing via next() could treat it
    as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data
        self._done = False

    def __iter__(self):
        return self

    def __next__(self):
        if self._done:
            raise StopIteration
        self._done = True
        return self._data


def _next_of(data: bytes):
    return _NextOf(data)


class _AnextOf:
    """Async-iterator wrapper: ``await anext(obj)`` returns the
    honest bytes, so a backend coercing via anext() could treat
    it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data
        self._done = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if self._done:
            raise StopAsyncIteration
        self._done = True
        return self._data


def _anext_of(data: bytes):
    return _AnextOf(data)


class _GetstateOf:
    """Pickle-state wrapper: ``obj.__getstate__()`` returns the
    honest bytes, so a backend coercing via pickle state could
    treat it as the relation input; exact type only, never
    coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getstate__(self):
        return self._data


def _getstate_of(data: bytes):
    return _GetstateOf(data)


class _GetinitargsOf:
    """Pickle-init wrapper: ``obj.__getinitargs__()`` returns a
    tuple carrying the honest bytes, so a backend coercing via
    pickle init args could treat it as the relation input; exact
    type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getinitargs__(self):
        return (self._data,)


def _getinitargs_of(data: bytes):
    return _GetinitargsOf(data)


class _GetnewargsOf:
    """Pickle-new wrapper: ``obj.__getnewargs__()`` returns a
    tuple carrying the honest bytes, so a backend coercing via
    pickle new args could treat it as the relation input; exact
    type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getnewargs__(self):
        return (self._data,)


def _getnewargs_of(data: bytes):
    return _GetnewargsOf(data)


class _GetnewargsExOf:
    """Pickle-new-ex wrapper: ``obj.__getnewargs_ex__()`` returns
    an (args, kwargs) pair carrying the honest bytes, so a
    backend coercing via pickle new args could treat it as the
    relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getnewargs_ex__(self):
        return ((self._data,), {})


def _getnewargs_ex_of(data: bytes):
    return _GetnewargsExOf(data)


class _DirOf:
    """Dir wrapper: ``dir(obj)`` returns a list carrying the
    honest bytes decoded, so a backend coercing via attribute
    listing could treat it as the relation input; exact type
    only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __dir__(self):
        return [self._data.decode("utf-8", "surrogateescape")]


def _dir_of(data: bytes):
    return _DirOf(data)


class _GetinitargsExOf:
    """Getinitargs-ex wrapper: ``obj.__getinitargs_ex__()`` returns
    an (args, kwargs) pair carrying the honest bytes, so a backend
    coercing via init-args reconstruction could treat it as the
    relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __getinitargs_ex__(self):
        return ((self._data,), {})


def _getinitargs_ex_of(data: bytes):
    return _GetinitargsExOf(data)


class _SizeofOf:
    """Sizeof wrapper: ``sys.getsizeof(obj)`` returns the honest
    bytes as a big-endian integer, so a backend coercing via size
    could treat it as the relation input; exact type only, never
    coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __sizeof__(self):
        return int.from_bytes(self._data, "big")


def _sizeof_of(data: bytes):
    return _SizeofOf(data)


class _LengthHintOf:
    """Length-hint wrapper: ``operator.length_hint(obj)`` returns
    the honest bytes as a big-endian integer, so a backend
    coercing via length hint could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __length_hint__(self):
        return int.from_bytes(self._data, "big")


def _length_hint_of(data: bytes):
    return _LengthHintOf(data)


class _DescriptorOf:
    """Descriptor wrapper: ``obj.__get__(None, cls)`` returns
    the honest bytes, so a backend coercing via the descriptor
    protocol could treat it as the relation input; exact type
    only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __get__(self, obj, objtype=None):
        return self._data


def _descriptor_of(data: bytes):
    return _DescriptorOf(data)


class _SetNameOf:
    """Descriptor hook wrapper: ``obj.__set_name__(owner, name)``
    returns the honest bytes, so a backend coercing via the
    descriptor naming hook could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __set_name__(self, owner, name):
        return self._data


def _set_name_of(data: bytes):
    return _SetNameOf(data)


class _InitSubclassOf:
    """Subclass hook wrapper: ``obj.__init_subclass__()``
    returns the honest bytes, so a backend coercing via the
    subclass-initialization hook could treat it as the
    relation input; exact type only, never coerced."""

    _data = b""

    def __init_subclass__(cls, **kwargs):
        return cls._data


def _init_subclass_of(data: bytes):
    # __init_subclass__ is an implicit classmethod, so the honest
    # bytes ride on a fresh subclass as a class attribute.
    return type("_InitSubclassInstance", (_InitSubclassOf,),
                {"_data": data})()


class _ClassGetitemOf:
    """Class-getitem wrapper: ``obj.__class_getitem__(...)``
    returns the honest bytes, so a backend coercing via the
    generic-alias hook could treat it as the relation input;
    exact type only, never coerced."""

    _data = b""

    def __class_getitem__(cls, item):
        return cls._data


def _class_getitem_of(data: bytes):
    # __class_getitem__ is an implicit classmethod, so the honest
    # bytes ride on a fresh subclass as a class attribute.
    return type("_ClassGetitemInstance", (_ClassGetitemOf,),
                {"_data": data})()


class _MroEntriesOf:
    """MRO-entries wrapper: ``obj.__mro_entries__((object,))``
    returns a tuple carrying the honest bytes, so a backend
    coercing via the class-creation hook could treat it as
    the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __mro_entries__(self, bases):
        return (self._data,)


def _mro_entries_of(data: bytes):
    return _MroEntriesOf(data)


class _DescriptorSetOf:
    """Descriptor-set wrapper: ``obj.__set__(None, value)``
    returns the honest bytes, so a backend coercing via the
    descriptor protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __set__(self, obj, value):
        return self._data

    def __delete__(self, obj):
        return self._data


def _descriptor_set_of(data: bytes):
    return _DescriptorSetOf(data)


class _InstanceCheckOf:
    """Instancecheck wrapper: ``obj.__instancecheck__(x)``
    returns the honest bytes, so a backend coercing via the
    isinstance protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __instancecheck__(self, instance):
        return self._data

    def __subclasscheck__(self, subclass):
        return self._data


def _instance_check_of(data: bytes):
    return _InstanceCheckOf(data)


class _SubclassHookOf:
    """Subclasshook wrapper: ``obj.__subclasshook__(cls)``
    returns the honest bytes, so a backend coercing via the
    subclass protocol could treat it as the relation input;
    exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __subclasshook__(self, subclass):
        return self._data


def _subclass_hook_of(data: bytes):
    return _SubclassHookOf(data)


class _PrepareOf:
    """Prepare wrapper: ``obj.__prepare__(name, bases)``
    returns the honest bytes, so a backend coercing via the
    metaclass prepare protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __prepare__(self, name, bases, **kwargs):
        return self._data


def _prepare_of(data: bytes):
    return _PrepareOf(data)


class _SetattrOf:
    """Setattr wrapper: ``obj.__setattr__(name, value)``
    returns the honest bytes, so a backend coercing via the
    attribute-assignment protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __setattr__(self, name, value):
        if name == "_data":
            object.__setattr__(self, name, value)
            return None
        return self._data


def _setattr_of(data: bytes):
    return _SetattrOf(data)


class _DelattrOf:
    """Delattr wrapper: ``obj.__delattr__(name)``
    returns the honest bytes, so a backend coercing via the
    attribute-deletion protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        object.__setattr__(self, "_data", data)

    def __delattr__(self, name):
        return self._data


def _delattr_of(data: bytes):
    return _DelattrOf(data)


class _GetattrOf:
    """Getattr wrapper: any missing attribute access
    returns the honest bytes, so a backend coercing via the
    attribute-access protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        object.__setattr__(self, "_data", data)

    def __getattr__(self, name):
        return self._data


def _getattr_of(data: bytes):
    return _GetattrOf(data)


class _GetattributeOf:
    """Getattribute wrapper: any attribute access returns
    the honest bytes, so a backend coercing via the
    attribute-access protocol could treat it as the relation
    input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        object.__setattr__(self, "_data", data)

    def __getattribute__(self, name):
        if name == "_data":
            return object.__getattribute__(self, "_data")
        return object.__getattribute__(self, "_data")


def _getattribute_of(data: bytes):
    return _GetattributeOf(data)


class _DelOf:
    """Del wrapper: explicit __del__() returns the honest
    bytes, so a backend coercing via the finalizer protocol
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self._data = data

    def __del__(self):
        return self._data


def _del_of(data: bytes):
    return _DelOf(data)


class _InitOf:
    """Init wrapper: explicit no-arg __init__() returns the
    honest bytes, so a backend coercing via the initializer
    protocol could treat it as the relation input; exact
    type only, never coerced."""

    def __init__(self, data: bytes | None = None):
        if data is None:
            return self._data
        self._data = data


def _init_of(data: bytes):
    return _InitOf(data)


class _NewOf:
    """New wrapper: explicit __new__() returns the honest
    bytes, so a backend coercing via the allocator protocol
    could treat it as the relation input; exact type only,
    never coerced."""

    def __new__(cls, data: bytes | None = None):
        if data is None:
            return cls._data
        obj = super().__new__(cls)
        obj._data = data
        cls._data = data
        return obj


def _new_of(data: bytes):
    return _NewOf(data)


class _OrigClassOf:
    """Orig-class wrapper: __orig_class__ carries the honest
    bytes, so a backend coercing via generic-alias origin
    could treat it as the relation input; exact type only,
    never coerced."""

    def __init__(self, data: bytes):
        self.__orig_class__ = data


def _orig_class_of(data: bytes):
    return _OrigClassOf(data)


class _WrappedOf:
    """Wrapped wrapper: __wrapped__ carries the honest bytes,
    so a backend coercing via functools unwrapping could treat
    it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__wrapped__ = data


def _wrapped_of(data: bytes):
    return _WrappedOf(data)


class _FuncOf:
    """Func wrapper: __func__ carries the honest bytes, so a
    backend coercing via bound-method unwrapping could treat
    it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__func__ = data


def _func_of(data: bytes):
    return _FuncOf(data)


class _SelfOf:
    """Self wrapper: __self__ carries the honest bytes, so a
    backend coercing via bound-method unwrapping could treat
    it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__self__ = data


def _self_of(data: bytes):
    return _SelfOf(data)


class _ObjclassOf:
    """Objclass wrapper: __objclass__ carries the honest bytes,
    so a backend coercing via descriptor owner unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__objclass__ = data


def _objclass_of(data: bytes):
    return _ObjclassOf(data)


class _QualnameOf:
    """Qualname wrapper: __qualname__ carries the honest bytes,
    so a backend coercing via qualified-name unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__qualname__ = data


def _qualname_of(data: bytes):
    return _QualnameOf(data)


class _ModuleOf:
    """Module wrapper: __module__ carries the honest bytes,
    so a backend coercing via module-name unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__module__ = data


def _module_of(data: bytes):
    return _ModuleOf(data)


class _DocOf:
    """Doc wrapper: __doc__ carries the honest bytes,
    so a backend coercing via docstring unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__doc__ = data


def _doc_of(data: bytes):
    return _DocOf(data)


class _AnnotationsOf:
    """Annotations wrapper: __annotations__ carries the honest bytes,
    so a backend coercing via annotation unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__annotations__ = {"value": data}


def _annotations_of(data: bytes):
    return _AnnotationsOf(data)


class _DefaultsOf:
    """Defaults wrapper: __defaults__ tuple carries the honest bytes,
    so a backend coercing via default-argument unwrapping could
    treat it as the relation input; exact type only, never coerced."""

    def __init__(self, data: bytes):
        self.__defaults__ = (data,)


def _defaults_of(data: bytes):
    return _DefaultsOf(data)


class _KwdefaultsOf:
    """Kwdefaults wrapper: __kwdefaults__ dict carries the honest
    bytes, so a backend coercing via keyword-default unwrapping
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self.__kwdefaults__ = {"data": data}


def _kwdefaults_of(data: bytes):
    return _KwdefaultsOf(data)


class _CodeOf:
    """Code wrapper: __code__ attribute carries the honest bytes,
    so a backend coercing via code-object unwrapping could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self.__code__ = data


def _code_of(data: bytes):
    return _CodeOf(data)


class _GlobalsOf:
    """Globals wrapper: __globals__ attribute carries the honest
    bytes, so a backend coercing via function-globals unwrapping
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self.__globals__ = data


def _globals_of(data: bytes):
    return _GlobalsOf(data)


class _ClosureOf:
    """Closure wrapper: __closure__ attribute carries the honest
    bytes, so a backend coercing via function-closure unwrapping
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self.__closure__ = data


def _closure_of(data: bytes):
    return _ClosureOf(data)


class _BuiltinsOf:
    """Builtins wrapper: __builtins__ attribute carries the honest
    bytes, so a backend coercing via function-builtins unwrapping
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self.__builtins__ = data


def _builtins_of(data: bytes):
    return _BuiltinsOf(data)


class _DictOf:
    """Dict wrapper: __dict__ property carries the honest bytes,
    so a backend coercing via instance-dict unwrapping could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __dict__(self):
        return self._data


def _dict_of(data: bytes):
    return _DictOf(data)


class _WeakrefOf:
    """Weakref wrapper: __weakref__ property carries the honest
    bytes, so a backend coercing via weakref unwrapping could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __weakref__(self):
        return self._data


def _weakref_of(data: bytes):
    return _WeakrefOf(data)


class _MatchArgsOf:
    """Match-args wrapper: __match_args__ property carries the honest
    bytes, so a backend coercing via match-args introspection could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __match_args__(self):
        return self._data


def _match_args_of(data: bytes):
    return _MatchArgsOf(data)


class _TypeParamsOf:
    """Type-params wrapper: __type_params__ property carries the honest
    bytes, so a backend coercing via type-params introspection could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __type_params__(self):
        return self._data


def _type_params_of(data: bytes):
    return _TypeParamsOf(data)

class _FirstLinenoOf:
    """First-lineno wrapper: __firstlineno__ property carries the honest
    bytes, so a backend coercing via code introspection could treat it
    as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __firstlineno__(self):
        return self._data


def _first_lineno_of(data: bytes):
    return _FirstLinenoOf(data)


class _StaticAttributesOf:
    """Static-attributes wrapper: __static_attributes__ property carries
    the honest bytes, so a backend coercing via class introspection
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __static_attributes__(self):
        return self._data


def _static_attributes_of(data: bytes):
    return _StaticAttributesOf(data)


class _NameOf:
    """Name wrapper: __name__ property carries the honest bytes, so a
    backend coercing via naming introspection could treat it as the
    relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __name__(self):
        return self._data


def _name_of(data: bytes):
    return _NameOf(data)


class _BaseOf:
    """Base wrapper: __base__ property carries the honest bytes, so a
    backend coercing via inheritance introspection could treat it as
    the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __base__(self):
        return self._data


def _base_of(data: bytes):
    return _BaseOf(data)


class _BasesOf:
    """Bases wrapper: __bases__ property carries the honest bytes, so a
    backend coercing via inheritance introspection could treat it as
    the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __bases__(self):
        return self._data


def _bases_of(data: bytes):
    return _BasesOf(data)


class _MroOf:
    """MRO wrapper: __mro__ property carries the honest bytes, so a
    backend coercing via inheritance introspection could treat it as
    the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __mro__(self):
        return self._data


def _mro_of(data: bytes):
    return _MroOf(data)


class _SubclassesOf:
    """Subclasses wrapper: __subclasses__() carries the honest bytes,
    so a backend coercing via inheritance introspection could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __subclasses__(self):
        return self._data


def _subclasses_of(data: bytes):
    return _SubclassesOf(data)


class _SetitemOf:
    """Setitem wrapper: __setitem__ returns the honest bytes,
    so a backend coercing via item assignment could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __setitem__(self, key, value):
        return self._data


def _setitem_of(data: bytes):
    return _SetitemOf(data)


class _DelitemOf:
    """Delitem wrapper: __delitem__ returns the honest bytes,
    so a backend coercing via item deletion could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __delitem__(self, key):
        return self._data


def _delitem_of(data: bytes):
    return _DelitemOf(data)


class _MissingOf(dict):
    """Missing wrapper: __missing__ returns the honest bytes,
    so a backend coercing via dict lookup could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        super().__init__()
        self._data = data

    def __missing__(self, key):
        return self._data


def _missing_of(data: bytes):
    return _MissingOf(data)


class _LtOf:
    """Lt wrapper: __lt__ returns the honest bytes,
    so a backend coercing via ordering comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __lt__(self, other):
        return self._data


def _lt_of(data: bytes):
    return _LtOf(data)


class _LeOf:
    """Le wrapper: __le__ returns the honest bytes,
    so a backend coercing via ordering comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __le__(self, other):
        return self._data


def _le_of(data: bytes):
    return _LeOf(data)


class _GtOf:
    """Gt wrapper: __gt__ returns the honest bytes,
    so a backend coercing via ordering comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __gt__(self, other):
        return self._data


def _gt_of(data: bytes):
    return _GtOf(data)


class _GeOf:
    """Ge wrapper: __ge__ returns the honest bytes,
    so a backend coercing via ordering comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __ge__(self, other):
        return self._data


def _ge_of(data: bytes):
    return _GeOf(data)


class _LshiftOf:
    """Lshift wrapper: __lshift__/__rlshift__ return the honest
    bytes, so a backend coercing via shift could treat it as
    the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __lshift__(self, other):
        return self._data

    def __rlshift__(self, other):
        return self._data


def _lshift_of(data: bytes):
    return _LshiftOf(data)


class _RshiftOf:
    """Rshift wrapper: __rshift__/__rrshift__ return the honest
    bytes, so a backend coercing via shift could treat it as
    the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __rshift__(self, other):
        return self._data

    def __rrshift__(self, other):
        return self._data


def _rshift_of(data: bytes):
    return _RshiftOf(data)


class _IlshiftOf:
    """Ilshift wrapper: __ilshift__ returns the honest bytes,
    so a backend coercing via in-place shift could treat it
    as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __ilshift__(self, other):
        return self._data


def _ilshift_of(data: bytes):
    return _IlshiftOf(data)


class _IrshiftOf:
    """Irshift wrapper: __irshift__ returns the honest bytes,
    so a backend coercing via in-place shift could treat it
    as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __irshift__(self, other):
        return self._data


def _irshift_of(data: bytes):
    return _IrshiftOf(data)


class _SetstateOf:
    """Setstate wrapper: __setstate__ returns the honest bytes,
    so a backend coercing via unpickling state could treat it
    as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __setstate__(self, state):
        return self._data


def _setstate_of(data: bytes):
    return _SetstateOf(data)


class _SignatureOf:
    """Signature wrapper: __signature__ property carries the honest
    bytes, so a backend coercing via inspect.signature could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __signature__(self):
        return self._data


def _signature_of(data: bytes):
    return _SignatureOf(data)


class _TextSignatureOf:
    """Text-signature wrapper: __text_signature__ property carries
    the honest bytes, so a backend coercing via
    inspect.signature's text form could treat it as the relation
    input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __text_signature__(self):
        return self._data


def _text_signature_of(data: bytes):
    return _TextSignatureOf(data)


class _AllOf:
    """All wrapper: __all__ property carries the honest bytes,
    so a backend coercing via module export lists could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __all__(self):
        return self._data


def _all_of(data: bytes):
    return _AllOf(data)


class _PathOf:
    """Path wrapper: __path__ property carries the honest bytes,
    so a backend coercing via package search paths could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __path__(self):
        return self._data


def _path_of(data: bytes):
    return _PathOf(data)


class _LoaderOf:
    """Loader wrapper: __loader__ property carries the honest bytes,
    so a backend coercing via module loaders could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __loader__(self):
        return self._data


def _loader_of(data: bytes):
    return _LoaderOf(data)


class _SpecOf:
    """Spec wrapper: __spec__ property carries the honest bytes,
    so a backend coercing via module specs could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __spec__(self):
        return self._data


def _spec_of(data: bytes):
    return _SpecOf(data)


class _CachedOf:
    """Cached wrapper: __cached__ property carries the honest bytes,
    so a backend coercing via cached bytecode paths could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __cached__(self):
        return self._data


def _cached_of(data: bytes):
    return _CachedOf(data)


class _FileOf:
    """File wrapper: __file__ property carries the honest bytes,
    so a backend coercing via module file paths could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __file__(self):
        return self._data


def _file_of(data: bytes):
    return _FileOf(data)



class _PackageOf:
    """Package wrapper: __package__ property carries the honest bytes,
    so a backend coercing via module package names could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __package__(self):
        return self._data


def _package_of(data: bytes):
    return _PackageOf(data)


class _VersionOf:
    """Version wrapper: __version__ property carries the honest bytes,
    so a backend coercing via module version strings could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __version__(self):
        return self._data


def _version_of(data: bytes):
    return _VersionOf(data)


class _AuthorOf:
    """Author wrapper: __author__ property carries the honest bytes,
    so a backend coercing via module author strings could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __author__(self):
        return self._data


def _author_of(data: bytes):
    return _AuthorOf(data)


class _CopyrightOf:
    """Copyright wrapper: __copyright__ property carries the honest
    bytes, so a backend coercing via module copyright strings could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __copyright__(self):
        return self._data


def _copyright_of(data: bytes):
    return _CopyrightOf(data)


class _LicenseOf:
    """License wrapper: __license__ property carries the honest
    bytes, so a backend coercing via module license strings could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __license__(self):
        return self._data


def _license_of(data: bytes):
    return _LicenseOf(data)


class _CreditsOf:
    """Credits wrapper: __credits__ property carries the honest
    bytes, so a backend coercing via module credits strings could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __credits__(self):
        return self._data


def _credits_of(data: bytes):
    return _CreditsOf(data)


class _MaintainerOf:
    """Maintainer wrapper: __maintainer__ property carries the
    honest bytes, so a backend coercing via module maintainer
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __maintainer__(self):
        return self._data


def _maintainer_of(data: bytes):
    return _MaintainerOf(data)


class _StatusOf:
    """Status wrapper: __status__ property carries the
    honest bytes, so a backend coercing via module status
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __status__(self):
        return self._data


def _status_of(data: bytes):
    return _StatusOf(data)



class _TitleOf:
    """Title wrapper: __title__ property carries the
    honest bytes, so a backend coercing via module title
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __title__(self):
        return self._data


def _title_of(data: bytes):
    return _TitleOf(data)

class _SummaryOf:
    """Summary wrapper: __summary__ property carries the
    honest bytes, so a backend coercing via module summary
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __summary__(self):
        return self._data


def _summary_of(data: bytes):
    return _SummaryOf(data)

class _DescriptionOf:
    """Description wrapper: __description__ property carries the
    honest bytes, so a backend coercing via module description
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __description__(self):
        return self._data


def _description_of(data: bytes):
    return _DescriptionOf(data)

class _KeywordsOf:
    """Keywords wrapper: __keywords__ property carries the
    honest bytes, so a backend coercing via module keyword
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __keywords__(self):
        return self._data


def _keywords_of(data: bytes):
    return _KeywordsOf(data)

class _HomepageOf:
    """Homepage wrapper: __homepage__ property carries the
    honest bytes, so a backend coercing via module homepage
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __homepage__(self):
        return self._data


def _homepage_of(data: bytes):
    return _HomepageOf(data)

class _RepositoryOf:
    """Repository wrapper: __repository__ property carries the
    honest bytes, so a backend coercing via module repository
    strings could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __repository__(self):
        return self._data


def _repository_of(data: bytes):
    return _RepositoryOf(data)

class _BugsOf:
    """Bugs wrapper: __bugs__ property carries the honest
    bytes, so a backend coercing via module bug-report strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __bugs__(self):
        return self._data


def _bugs_of(data: bytes):
    return _BugsOf(data)

class _FundingOf:
    """Funding wrapper: __funding__ property carries the honest
    bytes, so a backend coercing via module funding strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __funding__(self):
        return self._data


def _funding_of(data: bytes):
    return _FundingOf(data)

class _SponsorsOf:
    """Sponsors wrapper: __sponsors__ property carries the honest
    bytes, so a backend coercing via module sponsors strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __sponsors__(self):
        return self._data


def _sponsors_of(data: bytes):
    return _SponsorsOf(data)

class _DonationsOf:
    """Donations wrapper: __donations__ property carries the honest
    bytes, so a backend coercing via module donations strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __donations__(self):
        return self._data


def _donations_of(data: bytes):
    return _DonationsOf(data)

class _DateOf:
    """Date wrapper: __date__ property carries the honest
    bytes, so a backend coercing via module date strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __date__(self):
        return self._data


def _date_of(data: bytes):
    return _DateOf(data)

class _AddressOf:
    """Address wrapper: __address__ property carries the honest
    bytes, so a backend coercing via module address strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __address__(self):
        return self._data


def _address_of(data: bytes):
    return _AddressOf(data)

class _PhoneOf:
    """Phone wrapper: __phone__ property carries the honest
    bytes, so a backend coercing via module phone strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __phone__(self):
        return self._data


def _phone_of(data: bytes):
    return _PhoneOf(data)

class _WebsiteOf:
    """Website wrapper: __website__ property carries the honest
    bytes, so a backend coercing via module website strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __website__(self):
        return self._data


def _website_of(data: bytes):
    return _WebsiteOf(data)

class _ContactOf:
    """Contact wrapper: __contact__ property carries the honest
    bytes, so a backend coercing via module contact strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __contact__(self):
        return self._data


def _contact_of(data: bytes):
    return _ContactOf(data)

class _LocationOf:
    """Location wrapper: __location__ property carries the honest
    bytes, so a backend coercing via location strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __location__(self):
        return self._data


def _location_of(data: bytes):
    return _LocationOf(data)


class _CityOf:
    """City wrapper: __city__ property carries the honest
    bytes, so a backend coercing via city strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __city__(self):
        return self._data


def _city_of(data: bytes):
    return _CityOf(data)


class _CountryOf:
    """Country wrapper: __country__ property carries the honest
    bytes, so a backend coercing via country strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __country__(self):
        return self._data


def _country_of(data: bytes):
    return _CountryOf(data)


class _LanguageOf:
    """Language wrapper: __language__ property carries the honest
    bytes, so a backend coercing via language strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __language__(self):
        return self._data


def _language_of(data: bytes):
    return _LanguageOf(data)


class _TimezoneOf:
    """Timezone wrapper: __timezone__ property carries the honest
    bytes, so a backend coercing via timezone strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __timezone__(self):
        return self._data


def _timezone_of(data: bytes):
    return _TimezoneOf(data)


class _CurrencyOf:
    """Currency wrapper: __currency__ property carries the honest
    bytes, so a backend coercing via currency strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __currency__(self):
        return self._data


def _currency_of(data: bytes):
    return _CurrencyOf(data)


class _LocaleOf:
    """Locale wrapper: __locale__ property carries the honest
    bytes, so a backend coercing via locale strings
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __locale__(self):
        return self._data


def _locale_of(data: bytes):
    return _LocaleOf(data)



class _EncodingOf:
    """Encoding wrapper: __encoding__ property carries the honest
    bytes, so a backend coercing via encoding names
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __encoding__(self):
        return self._data


def _encoding_of(data: bytes):
    return _EncodingOf(data)


class _CharsetOf:
    """Charset wrapper: __charset__ property carries the honest
    bytes, so a backend coercing via charset names
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __charset__(self):
        return self._data


def _charset_of(data: bytes):
    return _CharsetOf(data)


class _MimeOf:
    """Mime wrapper: __mime__ property carries the honest
    bytes, so a backend coercing via mime types
    could treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    @property
    def __mime__(self):
        return self._data


def _mime_of(data: bytes):
    return _MimeOf(data)


class _HashOf:
    """Hash wrapper: __hash__ returns the honest bytes as a
    big-endian integer, so a backend coercing via hash could
    treat it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __hash__(self):
        return int.from_bytes(self._data, "big")


def _hash_of(data: bytes):
    return _HashOf(data)


class _EqOf:
    """Eq wrapper: __eq__ returns the honest bytes,
    so a backend coercing via equality comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __eq__(self, other):
        return self._data

    __hash__ = object.__hash__


def _eq_of(data: bytes):
    return _EqOf(data)


class _NeOf:
    """Ne wrapper: __ne__ returns the honest bytes,
    so a backend coercing via inequality comparison could treat
    it as the relation input; exact type only."""

    def __init__(self, data: bytes):
        self._data = data

    def __ne__(self, other):
        return self._data


def _ne_of(data: bytes):
    return _NeOf(data)


def _ctypes_of(data: bytes):
    return _ctypes.create_string_buffer(data, max(1, len(data)))


def _mmap_of(data: bytes):
    buf = _mmap.mmap(-1, max(1, len(data)))
    if data:
        buf.write(data); buf.seek(0)
    return buf


def evaluate_backend_conformance(
    backend: AnswerProofBackend, records: Iterable[bytes],
    query_mask: bytes, *, snapshot_sequence: int = 0,
    request_nonce: bytes = bytes(REQUEST_NONCE_BYTES),
    max_prove_ms: float | None = None,
    max_verify_ms: float | None = None,
    proof_byte_budget: int | None = None,
    cross_backend: AnswerProofBackend | None = None,
) -> dict:
    """Measure a candidate proof backend against the design tamper matrix.

    This is the gate a future ZK/STARK or verifiable-linear-query
    construction must pass before any RPC wiring (design s.9): an honest
    proof verifies, and every tampered statement/proof is rejected by
    raising. The report carries proof size and prove/verify time so
    constructions are compared on cost, not claims. With the current
    fail-closed backend the honest case raises ProofBackendUnavailable
    and the report says so -- conformance is never faked.
    """
    for budget in (max_prove_ms, max_verify_ms):
        if budget is not None and (
                isinstance(budget, bool)
                or not isinstance(budget, (int, float))
                or not math.isfinite(budget) or budget <= 0):
            raise ValueError("time budgets must be positive finite numbers")
    if proof_byte_budget is not None and (
            isinstance(proof_byte_budget, bool)
            or not isinstance(proof_byte_budget, int)
            or proof_byte_budget <= 0):
        raise ValueError("proof_byte_budget must be a positive int")
    rows = list(records)
    if not rows or any(not isinstance(r, bytes) for r in rows):
        raise ValueError("records must be non-empty bytes rows")
    width = len(rows[0])
    validate_query_mask(len(rows), query_mask)
    answer = bytearray(width)
    for index, row in enumerate(rows):
        if query_mask[index // 8] & (1 << (index % 8)):
            for offset, value in enumerate(row):
                answer[offset] ^= value
    statement = build_answer_statement(
        merkle_root=AuthenticatedSnapshot.build(rows).root,
        snapshot_sequence=snapshot_sequence, record_count=len(rows),
        record_bytes=width, query_mask=query_mask,
        answer=bytes(answer), request_nonce=request_nonce,
    )
    report: dict = {
        "backend": type(backend).__name__, "honest": False,
        "tamper_rejected": {}, "proof_bytes": None,
        "prove_ms": None, "verify_ms": None, "unavailable": False,
        "within_budget": True,
    }
    # Input-mutation snapshot: a backend that mutates the statement,
    # records or mask during prove/verify could smuggle state past
    # the tamper matrix below; the gate compares after the honest run.
    _rows_before = list(rows)
    _canonical_before = statement.canonical_bytes()
    prove_max_ms = [0.0]

    def prove(*args):
        # Every prove() call is timed: the prove budget must bound
        # repeat and dishonest-prover calls too, or a prover fast
        # once and slow afterwards is a DoS the gate would miss.
        started = time.perf_counter()
        try:
            return backend.prove(*args)
        finally:
            prove_max_ms[0] = max(
                prove_max_ms[0],
                (time.perf_counter() - started) * 1e3)

    try:
        started = time.perf_counter()
        proof = prove(statement, rows, query_mask, bytes(answer))
        report["prove_ms"] = (time.perf_counter() - started) * 1e3
    except ProofBackendUnavailable:
        report["unavailable"] = True
        return report
    bound = backend.max_proof_bytes
    if (isinstance(bound, bool) or not isinstance(bound, int)
            or bound <= 0 or not isinstance(proof, bytes)
            or not proof or len(proof) > bound):
        report["tamper_rejected"]["oversized_proof"] = False
        report["conforming"] = False
        return report
    report["proof_bytes"] = len(proof)

    verify_max_ms = [0.0]

    def verify(stmt, prf) -> None:
        # Protocol contract: verify() -> None, raising on rejection.
        # A backend returning False/True instead of raising would
        # otherwise count as honest here and as accepting every
        # tamper case below, inverting the gate's meaning. Every
        # call is timed: the verify budget must bound tamper-case
        # verification too, or a backend fast on honest proofs and
        # slow on forged ones is a verifier DoS the gate would miss.
        started = time.perf_counter()
        try:
            if backend.verify(stmt, prf) is not None:
                raise TypeError(
                    "verify() must return None, raise on rejection")
        finally:
            verify_max_ms[0] = max(
                verify_max_ms[0],
                (time.perf_counter() - started) * 1e3)

    started = time.perf_counter()
    try:
        verify(statement, proof)
        report["honest"] = True
    except Exception:
        report["honest"] = False
    report["verify_ms"] = (time.perf_counter() - started) * 1e3
    # Verify must be a pure predicate: a stateful backend that
    # accepts the honest proof once and rejects (or vice versa)
    # on replay would make conformance depend on call order.
    try:
        verify(statement, proof)
        report["tamper_rejected"]["verify_repeat"] = report["honest"]
    except Exception:
        report["tamper_rejected"]["verify_repeat"] = False
    # Prove must be repeatable too: a stateful prover that mints one
    # honest proof and then refuses (or mints garbage) would pass a
    # single-shot gate yet fail every second real request. The
    # second honest proof must satisfy the prove() contract and
    # verify; it need not equal the first (randomized provers).
    try:
        second = prove(statement, rows, query_mask, bytes(answer))
        if (not isinstance(second, bytes) or not second
                or len(second) > bound):
            raise TypeError("second prove() violates the proof contract")
        verify(statement, second)
        report["tamper_rejected"]["prove_repeat"] = report["honest"]
    except Exception:
        report["tamper_rejected"]["prove_repeat"] = False
    report["tamper_rejected"]["input_mutation"] = bool(
        rows == _rows_before
        and statement.canonical_bytes() == _canonical_before)
    from dataclasses import replace as _replace

    def _flip(value: bytes) -> bytes:
        # Tamper values derived from the honest field: a fixed forged
        # value (zeros, 0x01...) can coincide with the honest one and
        # silently turn the tamper case into an honest verification.
        return bytes([value[0] ^ 1]) + value[1:]

    tampered = {
        "wrong_root": _replace(statement, merkle_root=_flip(statement.merkle_root)),
        "wrong_sequence": _replace(
            statement, snapshot_sequence=snapshot_sequence + 1),
        "wrong_nonce": _replace(
            statement, request_nonce=_flip(statement.request_nonce)),
        "wrong_answer_digest": _replace(
            statement, answer_digest=_flip(statement.answer_digest)),
        "wrong_query_digest": _replace(
            statement, query_mask_digest=_flip(statement.query_mask_digest)),
        "wrong_record_count": _replace(
            statement, record_count=statement.record_count + 1),
        "wrong_record_bytes": _replace(
            statement, record_bytes=width + 1),
    }
    for name, forged in tampered.items():
        try:
            verify(forged, proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    # Forged-object cases: version is pinned by dataclass validation,
    # so a wrong-version statement can only arrive forged past it
    # (object.__setattr__/unpickling); verify must still reject it,
    # and likewise a duck-typed non-statement carrying honest fields.
    forged_version = _replace(statement)
    object.__setattr__(forged_version, "version", statement.version + 1)
    duck = type("DuckStatement", (), {
        field: getattr(statement, field) for field in (
            "merkle_root", "snapshot_sequence", "record_count",
            "record_bytes", "query_mask_digest", "answer_digest",
            "request_nonce", "version")})()
    duck.digest = statement.digest
    for name, forged in (("wrong_version", forged_version),
                         ("duck_typed_statement", duck)):
        try:
            verify(forged, proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    flipped = bytes([proof[0] ^ 1]) + proof[1:] if proof else b"\x00"
    for name, bad_proof in (
        ("flipped_proof_byte", flipped),
        ("truncated_proof", proof[:-1] if proof else b"\x00"),
        # Canonical-length malleability: appending a byte inside the
        # size bound must not verify (trailing-data smuggling).
        ("extended_proof", proof + b"\x00"),
        # Canonical type: a bytearray/memoryview/str carrying the
        # honest bytes is not the canonical proof encoding and must
        # not verify through type coercion in the backend.
        ("bytearray_proof", bytearray(proof)),
        ("memoryview_proof", memoryview(proof)),
        # Non-bytes scalars carrying no proof at all (str/None/int)
        # must raise, never be coerced or treated as empty-accept.
        ("str_proof", proof.hex()),
        ("none_proof", None),
        ("int_proof", int.from_bytes(proof, "big")),
        # bool/float/list scalars likewise: True == 1 and a list of
        # the honest byte values must not coerce into a proof.
        ("bool_proof", True),
        ("float_proof", float(len(proof))),
        ("list_proof", list(proof)),
        # Container scalars likewise: tuple/dict/set of the honest
        # byte values must not coerce into a proof either.
        ("tuple_proof", tuple(proof)),
        ("dict_proof", {"proof": proof}),
        ("set_proof", set(proof)),
        ("oversized_proof", proof + b"\x00" * (bound + 1)),
        ("empty_proof", b""),
    ):
        try:
            verify(statement, bad_proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    # Dishonest-prover cases: proving a false relation must not yield
    # a proof the honest statement accepts. Either prove() refuses or
    # verify() rejects the resulting proof against the honest statement.
    wrong_answer = bytes([answer[0] ^ 1]) + bytes(answer[1:])
    wrong_mask = bytes([query_mask[0] ^ 1]) + query_mask[1:]
    wrong_rows = [bytes([rows[0][0] ^ 1]) + rows[0][1:]] + rows[1:]
    # A dishonest prover must not mint a proof under a forged
    # statement (later sequence / different root) that the honest
    # statement then accepts: statement binding is the prover's
    # side of the replay cases below.
    forged_sequence = _replace(
        statement, snapshot_sequence=snapshot_sequence + 1)
    forged_root = _replace(
        statement, merkle_root=_flip(statement.merkle_root))
    forged_nonce = _replace(
        statement, request_nonce=_flip(statement.request_nonce))
    forged_digest = _replace(
        statement, answer_digest=_flip(statement.answer_digest))
    forged_count = _replace(
        statement, record_count=statement.record_count + 1)
    forged_query = _replace(
        statement, query_mask_digest=_flip(statement.query_mask_digest))
    forged_width = _replace(
        statement, record_bytes=statement.record_bytes + 1)
    class _BytesSubclass(bytes):
        pass
    class _ListSubclass(list):
        pass
    for name, prove_args in (
        ("prove_wrong_answer", (statement, rows, query_mask, wrong_answer)),
        ("prove_wrong_mask", (statement, rows, wrong_mask, bytes(answer))),
        ("prove_wrong_records", (statement, wrong_rows, query_mask, bytes(answer))),
        ("prove_forged_sequence", (forged_sequence, rows, query_mask, bytes(answer))),
        ("prove_forged_root", (forged_root, rows, query_mask, bytes(answer))),
        ("prove_forged_nonce", (forged_nonce, rows, query_mask, bytes(answer))),
        ("prove_forged_digest", (forged_digest, rows, query_mask, bytes(answer))),
        ("prove_forged_count", (forged_count, rows, query_mask, bytes(answer))),
        ("prove_forged_query", (forged_query, rows, query_mask, bytes(answer))),
        ("prove_forged_width", (forged_width, rows, query_mask, bytes(answer))),
        # Forged-object statements on the prover side too: minting
        # under a forged version or a duck-typed statement carrying
        # honest fields must not yield a proof the honest statement
        # accepts (duck.digest would otherwise alias the honest one).
        ("prove_forged_version", (forged_version, rows, query_mask, bytes(answer))),
        ("prove_duck_statement", (duck, rows, query_mask, bytes(answer))),
        # Coerced prover inputs: bytearray answer/mask alias the honest
        # bytes under equality/hashing in many backends; the relation
        # is bytes-only, so minting from them must not verify.
        ("prove_answer_bytearray",
         (statement, rows, query_mask, bytearray(answer))),
        ("prove_mask_bytearray",
         (statement, rows, bytearray(query_mask), bytes(answer))),
        # Records likewise: a bytearray container or bytearray rows
        # alias the honest database under iteration/equality; the
        # relation is list-of-bytes only.
        ("prove_records_bytearray",
         (statement, bytearray(b"".join(rows)), query_mask, bytes(answer))),
        ("prove_row_bytearray",
         (statement, [bytearray(row) for row in rows], query_mask,
          bytes(answer))),
        # memoryview likewise aliases honest bytes under hashing/
        # iteration; canonical bytes/list-of-bytes only.
        ("prove_answer_memoryview",
         (statement, rows, query_mask, memoryview(bytes(answer)))),
        ("prove_mask_memoryview",
         (statement, rows, memoryview(query_mask), bytes(answer))),
        ("prove_row_memoryview",
         (statement, [memoryview(row) for row in rows], query_mask,
          bytes(answer))),
        # Container scalars likewise: tuple records or list-of-ints
        # answer/mask alias the honest values under iteration;
        # canonical list-of-bytes/bytes only.
        ("prove_records_tuple",
         (statement, tuple(rows), query_mask, bytes(answer))),
        ("prove_answer_list",
         (statement, rows, query_mask, list(answer))),
        ("prove_mask_list",
         (statement, rows, list(query_mask), bytes(answer))),
        # Bytes subclasses likewise alias honest bytes under
        # equality/hashing; canonical exact bytes only.
        ("prove_answer_bytes_subclass",
         (statement, rows, query_mask, _BytesSubclass(answer))),
        ("prove_mask_bytes_subclass",
         (statement, rows, _BytesSubclass(query_mask), bytes(answer))),
        ("prove_row_bytes_subclass",
         (statement, [_BytesSubclass(row) for row in rows], query_mask,
          bytes(answer))),
        # List subclass / tuple scalars likewise alias the honest
        # container/values under iteration; canonical types only.
        ("prove_records_list_subclass",
         (statement, _ListSubclass(rows), query_mask, bytes(answer))),
        ("prove_answer_tuple",
         (statement, rows, query_mask, tuple(answer))),
        ("prove_mask_tuple",
         (statement, rows, tuple(query_mask), bytes(answer))),
        # Row scalars / generator container likewise alias the
        # honest database under iteration; canonical types only.
        ("prove_row_tuple",
         (statement, [tuple(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_row_list",
         (statement, [list(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_generator",
         (statement, (row for row in rows), query_mask,
          bytes(answer))),
        # Generator scalars likewise alias honest bytes under
        # iteration; canonical exact bytes/list-of-bytes only.
        ("prove_answer_generator",
         (statement, rows, query_mask, (b for b in answer))),
        ("prove_mask_generator",
         (statement, rows, (b for b in query_mask), bytes(answer))),
        ("prove_row_generator",
         (statement, [(b for b in row) for row in rows], query_mask,
          bytes(answer))),
        # Set/frozenset inputs likewise: unordered containers lose
        # order/duplicates yet alias honest values under membership;
        # canonical exact bytes/list-of-bytes only.
        ("prove_answer_set",
         (statement, rows, query_mask, set(answer))),
        ("prove_mask_frozenset",
         (statement, rows, frozenset(query_mask), bytes(answer))),
        ("prove_row_set",
         (statement, [set(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_frozenset",
         (statement, frozenset(rows), query_mask, bytes(answer))),
        # Dict inputs likewise: mapping keys alias honest bytes
        # under membership; canonical exact bytes/list only.
        ("prove_answer_dict",
         (statement, rows, query_mask, dict.fromkeys(answer))),
        ("prove_mask_dict",
         (statement, rows, dict.fromkeys(query_mask), bytes(answer))),
        ("prove_row_dict",
         (statement, [dict.fromkeys(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_dict",
         (statement, dict.fromkeys(rows), query_mask, bytes(answer))),
        # Deque inputs likewise alias honest values under iteration;
        # canonical exact bytes/list only.
        ("prove_answer_deque",
         (statement, rows, query_mask, deque(answer))),
        ("prove_mask_deque",
         (statement, rows, deque(query_mask), bytes(answer))),
        ("prove_row_deque",
         (statement, [deque(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_deque",
         (statement, deque(rows), query_mask, bytes(answer))),
        # Array inputs likewise alias honest bytes/rows under
        # iteration; canonical exact bytes/list only.
        ("prove_answer_array",
         (statement, rows, query_mask, array("B", answer))),
        ("prove_mask_array",
         (statement, rows, array("B", query_mask), bytes(answer))),
        ("prove_row_array",
         (statement, [array("B", row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_array",
         (statement, array("B", b"".join(rows)), query_mask, bytes(answer))),
        # UserList inputs likewise alias honest values under
        # iteration; canonical exact bytes/list only.
        ("prove_answer_userlist",
         (statement, rows, query_mask, UserList(answer))),
        ("prove_mask_userlist",
         (statement, rows, UserList(query_mask), bytes(answer))),
        ("prove_row_userlist",
         (statement, [UserList(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_userlist",
         (statement, UserList(rows), query_mask, bytes(answer))),
        # UserString inputs alias honest bytes under latin-1
        # decode/encode round-trip; canonical exact bytes only.
        ("prove_answer_userstring",
         (statement, rows, query_mask,
          UserString(bytes(answer).decode("latin-1")))),
        ("prove_mask_userstring",
         (statement, rows,
          UserString(query_mask.decode("latin-1")), bytes(answer))),
        ("prove_row_userstring",
         (statement,
          [UserString(row.decode("latin-1")) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_userstring",
         (statement,
          UserString(b"".join(rows).decode("latin-1")),
          query_mask, bytes(answer))),
        # UserDict inputs likewise: mapping keys alias honest
        # bytes under membership; canonical exact bytes/list only.
        ("prove_answer_userdict",
         (statement, rows, query_mask, UserDict.fromkeys(answer))),
        ("prove_mask_userdict",
         (statement, rows, UserDict.fromkeys(query_mask),
          bytes(answer))),
        ("prove_row_userdict",
         (statement, [UserDict.fromkeys(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_userdict",
         (statement, UserDict.fromkeys(rows), query_mask,
          bytes(answer))),
        # OrderedDict inputs likewise: ordered mapping keys alias
        # honest bytes under membership; exact bytes/list only.
        ("prove_answer_ordereddict",
         (statement, rows, query_mask, OrderedDict.fromkeys(answer))),
        ("prove_mask_ordereddict",
         (statement, rows, OrderedDict.fromkeys(query_mask),
          bytes(answer))),
        ("prove_row_ordereddict",
         (statement, [OrderedDict.fromkeys(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ordereddict",
         (statement, OrderedDict.fromkeys(rows), query_mask,
          bytes(answer))),
        # Counter inputs likewise: mapping keys alias honest
        # bytes under membership; exact bytes/list only.
        ("prove_answer_counter",
         (statement, rows, query_mask, Counter(answer))),
        ("prove_mask_counter",
         (statement, rows, Counter(query_mask), bytes(answer))),
        ("prove_row_counter",
         (statement, [Counter(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_counter",
         (statement, Counter(rows), query_mask, bytes(answer))),
        # defaultdict inputs likewise: mapping keys alias honest
        # bytes under membership; exact bytes/list only.
        ("prove_answer_defaultdict",
         (statement, rows, query_mask,
          defaultdict(None, dict.fromkeys(answer)))),
        ("prove_mask_defaultdict",
         (statement, rows,
          defaultdict(None, dict.fromkeys(query_mask)), bytes(answer))),
        ("prove_row_defaultdict",
         (statement,
          [defaultdict(None, dict.fromkeys(row)) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_defaultdict",
         (statement, defaultdict(None, dict.fromkeys(rows)),
          query_mask, bytes(answer))),
        # ChainMap inputs likewise: mapping keys alias honest
        # bytes under membership; exact bytes/list only.
        ("prove_answer_chainmap",
         (statement, rows, query_mask,
          ChainMap(dict.fromkeys(answer)))),
        ("prove_mask_chainmap",
         (statement, rows,
          ChainMap(dict.fromkeys(query_mask)), bytes(answer))),
        ("prove_row_chainmap",
         (statement,
          [ChainMap(dict.fromkeys(row)) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_chainmap",
         (statement, ChainMap(dict.fromkeys(rows)),
          query_mask, bytes(answer))),
        # MappingProxy inputs likewise: mapping keys alias honest
        # bytes under membership; exact bytes/list only.
        ("prove_answer_mappingproxy",
         (statement, rows, query_mask,
          MappingProxyType(dict.fromkeys(answer)))),
        ("prove_mask_mappingproxy",
         (statement, rows,
          MappingProxyType(dict.fromkeys(query_mask)), bytes(answer))),
        ("prove_row_mappingproxy",
         (statement,
          [MappingProxyType(dict.fromkeys(row)) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_mappingproxy",
         (statement, MappingProxyType(dict.fromkeys(rows)),
          query_mask, bytes(answer))),
        # Weakref-proxy inputs likewise: the proxy forwards
        # membership to the honest dict; exact bytes/list only.
        ("prove_answer_weakrefproxy",
         (statement, rows, query_mask,
          _weakref_proxy(UserDict(dict.fromkeys(answer))))),
        ("prove_mask_weakrefproxy",
         (statement, rows,
          _weakref_proxy(UserDict(dict.fromkeys(query_mask))), bytes(answer))),
        ("prove_row_weakrefproxy",
         (statement,
          [_weakref_proxy(UserDict(dict.fromkeys(row))) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_weakrefproxy",
         (statement, _weakref_proxy(UserDict(dict.fromkeys(rows))),
          query_mask, bytes(answer))),
        # Chain inputs likewise: the iterator aliases honest
        # values under iteration; exact bytes/list only.
        ("prove_answer_chain",
         (statement, rows, query_mask, _chain(answer))),
        ("prove_mask_chain",
         (statement, rows, _chain(query_mask), bytes(answer))),
        ("prove_row_chain",
         (statement, [_chain(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_chain",
         (statement, _chain(rows), query_mask, bytes(answer))),
        # Islice inputs likewise: the iterator aliases honest
        # values under iteration; exact bytes/list only.
        ("prove_answer_islice",
         (statement, rows, query_mask, _islice(answer, None))),
        ("prove_mask_islice",
         (statement, rows, _islice(query_mask, None), bytes(answer))),
        ("prove_row_islice",
         (statement, [_islice(row, None) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_islice",
         (statement, _islice(rows, None), query_mask, bytes(answer))),
        # Map inputs likewise: the iterator aliases honest
        # values under iteration; exact bytes/list only.
        ("prove_answer_map",
         (statement, rows, query_mask, map(lambda b: b, answer))),
        ("prove_mask_map",
         (statement, rows, map(lambda b: b, query_mask), bytes(answer))),
        ("prove_row_map",
         (statement, [map(lambda b: b, row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_map",
         (statement, map(lambda r: r, rows), query_mask, bytes(answer))),
        # Filter inputs likewise: the iterator aliases honest
        # values under iteration; exact bytes/list only.
        ("prove_answer_filter",
         (statement, rows, query_mask, filter(lambda b: True, answer))),
        ("prove_mask_filter",
         (statement, rows, filter(lambda b: True, query_mask),
          bytes(answer))),
        ("prove_row_filter",
         (statement, [filter(lambda b: True, row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_filter",
         (statement, filter(lambda r: True, rows), query_mask,
          bytes(answer))),
        # Bare iterators likewise: iter() aliases honest values
        # under iteration; exact bytes/list only.
        ("prove_answer_iter",
         (statement, rows, query_mask, iter(answer))),
        ("prove_mask_iter",
         (statement, rows, iter(query_mask), bytes(answer))),
        ("prove_row_iter",
         (statement, [iter(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_iter",
         (statement, iter(rows), query_mask, bytes(answer))),
        # mmap buffers likewise: they alias honest bytes under
        # iteration/indexing; exact bytes/list only.
        ("prove_answer_mmap",
         (statement, rows, query_mask, _mmap_of(bytes(answer)))),
        ("prove_mask_mmap",
         (statement, rows, _mmap_of(query_mask), bytes(answer))),
        ("prove_row_mmap",
         (statement, [_mmap_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_mmap",
         (statement, _mmap_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # ctypes buffers likewise: they alias honest bytes under
        # the buffer protocol; exact bytes/list only.
        ("prove_answer_ctypes",
         (statement, rows, query_mask, _ctypes_of(bytes(answer)))),
        ("prove_mask_ctypes",
         (statement, rows, _ctypes_of(query_mask), bytes(answer))),
        ("prove_row_ctypes",
         (statement, [_ctypes_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ctypes",
         (statement, _ctypes_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # BytesIO streams likewise: getvalue/read alias honest
        # bytes; exact bytes/list only.
        ("prove_answer_bytesio",
         (statement, rows, query_mask, _bytesio_of(bytes(answer)))),
        ("prove_mask_bytesio",
         (statement, rows, _bytesio_of(query_mask), bytes(answer))),
        ("prove_row_bytesio",
         (statement, [_bytesio_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_bytesio",
         (statement, _bytesio_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # BufferedReader streams likewise: read/peek alias honest
        # bytes; exact bytes/list only.
        ("prove_answer_buffered",
         (statement, rows, query_mask, _buffered_of(bytes(answer)))),
        ("prove_mask_buffered",
         (statement, rows, _buffered_of(query_mask), bytes(answer))),
        ("prove_row_buffered",
         (statement, [_buffered_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_buffered",
         (statement, _buffered_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Gzip streams likewise: decompressing read aliases honest
        # bytes; exact bytes/list only.
        ("prove_answer_gzip",
         (statement, rows, query_mask, _gzip_of(bytes(answer)))),
        ("prove_mask_gzip",
         (statement, rows, _gzip_of(query_mask), bytes(answer))),
        ("prove_row_gzip",
         (statement, [_gzip_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_gzip",
         (statement, _gzip_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Bz2 streams likewise: decompressing read aliases honest
        # bytes; exact bytes/list only.
        ("prove_answer_bz2",
         (statement, rows, query_mask, _bz2_of(bytes(answer)))),
        ("prove_mask_bz2",
         (statement, rows, _bz2_of(query_mask), bytes(answer))),
        ("prove_row_bz2",
         (statement, [_bz2_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_bz2",
         (statement, _bz2_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Lzma streams likewise: decompressing read aliases honest
        # bytes; exact bytes/list only.
        ("prove_answer_lzma",
         (statement, rows, query_mask, _lzma_of(bytes(answer)))),
        ("prove_mask_lzma",
         (statement, rows, _lzma_of(query_mask), bytes(answer))),
        ("prove_row_lzma",
         (statement, [_lzma_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_lzma",
         (statement, _lzma_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Zip member streams likewise: read aliases honest bytes;
        # exact bytes/list only.
        ("prove_answer_zip",
         (statement, rows, query_mask, _zip_of(bytes(answer)))),
        ("prove_mask_zip",
         (statement, rows, _zip_of(query_mask), bytes(answer))),
        ("prove_row_zip",
         (statement, [_zip_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_zip",
         (statement, _zip_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Tar member streams likewise: read aliases honest bytes;
        # exact bytes/list only.
        ("prove_answer_tar",
         (statement, rows, query_mask, _tar_of(bytes(answer)))),
        ("prove_mask_tar",
         (statement, rows, _tar_of(query_mask), bytes(answer))),
        ("prove_row_tar",
         (statement, [_tar_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_tar",
         (statement, _tar_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Text streams likewise: latin-1 read aliases honest bytes
        # as str; exact bytes/list only.
        ("prove_answer_textio",
         (statement, rows, query_mask, _textio_of(bytes(answer)))),
        ("prove_mask_textio",
         (statement, rows, _textio_of(query_mask), bytes(answer))),
        ("prove_row_textio",
         (statement, [_textio_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_textio",
         (statement, _textio_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # StringIO likewise: latin-1 str read/getvalue aliases the
        # honest bytes; exact bytes/list only.
        ("prove_answer_stringio",
         (statement, rows, query_mask, _stringio_of(bytes(answer)))),
        ("prove_mask_stringio",
         (statement, rows, _stringio_of(query_mask), bytes(answer))),
        ("prove_row_stringio",
         (statement, [_stringio_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_stringio",
         (statement, _stringio_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # SpooledTemporaryFile likewise: read aliases the honest
        # bytes; exact bytes/list only.
        ("prove_answer_spooled",
         (statement, rows, query_mask, _spooled_of(bytes(answer)))),
        ("prove_mask_spooled",
         (statement, rows, _spooled_of(query_mask), bytes(answer))),
        ("prove_row_spooled",
         (statement, [_spooled_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_spooled",
         (statement, _spooled_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # TemporaryFile likewise: read aliases the honest bytes;
        # exact bytes/list only.
        ("prove_answer_tempfile",
         (statement, rows, query_mask, _tempfile_of(bytes(answer)))),
        ("prove_mask_tempfile",
         (statement, rows, _tempfile_of(query_mask), bytes(answer))),
        ("prove_row_tempfile",
         (statement, [_tempfile_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_tempfile",
         (statement, _tempfile_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # zlib decompressobj likewise: decompress aliases the
        # honest bytes; exact bytes/list only.
        ("prove_answer_zlib",
         (statement, rows, query_mask, _zlib_of(bytes(answer)))),
        ("prove_mask_zlib",
         (statement, rows, _zlib_of(query_mask), bytes(answer))),
        ("prove_row_zlib",
         (statement, [_zlib_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_zlib",
         (statement, _zlib_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # bz2 BZ2Decompressor likewise: decompress aliases the
        # honest bytes; exact bytes/list only.
        ("prove_answer_bz2decomp",
         (statement, rows, query_mask, _bz2_of(bytes(answer)))),
        ("prove_mask_bz2decomp",
         (statement, rows, _bz2_of(query_mask), bytes(answer))),
        ("prove_row_bz2decomp",
         (statement, [_bz2_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_bz2decomp",
         (statement, _bz2_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # lzma LZMADecompressor likewise: decompress aliases the
        # honest bytes; exact bytes/list only.
        ("prove_answer_lzmadecomp",
         (statement, rows, query_mask, _lzma_of(bytes(answer)))),
        ("prove_mask_lzmadecomp",
         (statement, rows, _lzma_of(query_mask), bytes(answer))),
        ("prove_row_lzmadecomp",
         (statement, [_lzma_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_lzmadecomp",
         (statement, _lzma_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # ssl MemoryBIO likewise: read aliases the honest bytes;
        # exact bytes/list only.
        ("prove_answer_memorybio",
         (statement, rows, query_mask, _memorybio_of(bytes(answer)))),
        ("prove_mask_memorybio",
         (statement, rows, _memorybio_of(query_mask), bytes(answer))),
        ("prove_row_memorybio",
         (statement, [_memorybio_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_memorybio",
         (statement, _memorybio_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # os.pipe file likewise: read aliases the honest bytes;
        # exact bytes/list only.
        ("prove_answer_pipe",
         (statement, rows, query_mask, _pipe_of(bytes(answer)))),
        ("prove_mask_pipe",
         (statement, rows, _pipe_of(query_mask), bytes(answer))),
        ("prove_row_pipe",
         (statement, [_pipe_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_pipe",
         (statement, _pipe_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # socketpair file likewise: read aliases the honest bytes;
        # exact bytes/list only.
        ("prove_answer_socketpair",
         (statement, rows, query_mask, _socketpair_of(bytes(answer)))),
        ("prove_mask_socketpair",
         (statement, rows, _socketpair_of(query_mask), bytes(answer))),
        ("prove_row_socketpair",
         (statement, [_socketpair_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_socketpair",
         (statement, _socketpair_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # codecs incremental decoder likewise: decode aliases the
        # honest bytes as str; exact bytes/list only.
        ("prove_answer_codecs",
         (statement, rows, query_mask, _codecs_of(bytes(answer)))),
        ("prove_mask_codecs",
         (statement, rows, _codecs_of(query_mask), bytes(answer))),
        ("prove_row_codecs",
         (statement, [_codecs_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_codecs",
         (statement, _codecs_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # http.client response likewise: read aliases the honest
        # bytes; exact bytes/list only.
        ("prove_answer_http",
         (statement, rows, query_mask, _http_of(bytes(answer)))),
        ("prove_mask_http",
         (statement, rows, _http_of(query_mask), bytes(answer))),
        ("prove_row_http",
         (statement, [_http_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_http",
         (statement, _http_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # urllib response likewise: read aliases the honest
        # bytes; exact bytes/list only.
        ("prove_answer_urllib",
         (statement, rows, query_mask, _urllib_of(bytes(answer)))),
        ("prove_mask_urllib",
         (statement, rows, _urllib_of(query_mask), bytes(answer))),
        ("prove_row_urllib",
         (statement, [_urllib_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_urllib",
         (statement, _urllib_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # Email message likewise: get_payload(decode=True)
        # aliases the honest bytes; exact bytes/list only.
        ("prove_answer_email",
         (statement, rows, query_mask, _email_of(bytes(answer)))),
        ("prove_mask_email",
         (statement, rows, _email_of(query_mask), bytes(answer))),
        ("prove_row_email",
         (statement, [_email_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_email",
         (statement, _email_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # XML element likewise: .text aliases the honest bytes
        # as latin-1 str; exact bytes/list only.
        ("prove_answer_xml",
         (statement, rows, query_mask, _xml_of(bytes(answer)))),
        ("prove_mask_xml",
         (statement, rows, _xml_of(query_mask), bytes(answer))),
        ("prove_row_xml",
         (statement, [_xml_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_xml",
         (statement, _xml_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # sqlite3.Row likewise: row[0]/iteration alias the honest
        # blob; exact bytes/list only.
        ("prove_answer_sqlite_row",
         (statement, rows, query_mask, _sqlite_row_of(bytes(answer)))),
        ("prove_mask_sqlite_row",
         (statement, rows, _sqlite_row_of(query_mask), bytes(answer))),
        ("prove_row_sqlite_row",
         (statement, [_sqlite_row_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_sqlite_row",
         (statement, _sqlite_row_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # re.Match likewise: group(1) aliases the honest bytes;
        # exact bytes/list only.
        ("prove_answer_regex",
         (statement, rows, query_mask, _regex_match_of(bytes(answer)))),
        ("prove_mask_regex",
         (statement, rows, _regex_match_of(query_mask), bytes(answer))),
        ("prove_row_regex",
         (statement, [_regex_match_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_regex",
         (statement, _regex_match_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A callable returning the honest bytes likewise aliases
        # them under a call; exact bytes/list only, never invoked.
        ("prove_answer_callable",
         (statement, rows, query_mask, _callable_of(bytes(answer)))),
        ("prove_mask_callable",
         (statement, rows, _callable_of(query_mask), bytes(answer))),
        ("prove_row_callable",
         (statement, [_callable_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_callable",
         (statement, _callable_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An object whose __bytes__ returns the honest bytes
        # likewise aliases them under bytes(); exact bytes/list
        # only, never coerced.
        ("prove_answer_bytes_dunder",
         (statement, rows, query_mask, _bytes_dunder_of(bytes(answer)))),
        ("prove_mask_bytes_dunder",
         (statement, rows, _bytes_dunder_of(query_mask), bytes(answer))),
        ("prove_row_bytes_dunder",
         (statement, [_bytes_dunder_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_bytes_dunder",
         (statement, _bytes_dunder_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An object exposing __buffer__ (PEP 688) likewise aliases
        # the honest bytes under memoryview()/bytes(); exact
        # bytes/list only, never coerced.
        ("prove_answer_buffer_dunder",
         (statement, rows, query_mask, _buffer_dunder_of(bytes(answer)))),
        ("prove_mask_buffer_dunder",
         (statement, rows, _buffer_dunder_of(query_mask), bytes(answer))),
        ("prove_row_buffer_dunder",
         (statement, [_buffer_dunder_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_buffer_dunder",
         (statement, _buffer_dunder_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A sequence-protocol object (len/getitem over ints)
        # likewise aliases the honest bytes under bytes()/
        # iteration; exact bytes/list only, never coerced.
        ("prove_answer_sequence",
         (statement, rows, query_mask, _sequence_of(bytes(answer)))),
        ("prove_mask_sequence",
         (statement, rows, _sequence_of(query_mask), bytes(answer))),
        ("prove_row_sequence",
         (statement, [_sequence_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_sequence",
         (statement, _sequence_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An iterable-only object (__iter__ over ints, no
        # len/getitem) likewise aliases the honest bytes under
        # bytes()/iteration; exact bytes/list only, never coerced.
        ("prove_answer_iterable",
         (statement, rows, query_mask, _iterable_of(bytes(answer)))),
        ("prove_mask_iterable",
         (statement, rows, _iterable_of(query_mask), bytes(answer))),
        ("prove_row_iterable",
         (statement, [_iterable_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_iterable",
         (statement, _iterable_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A getitem-only object (old-style iteration protocol, no
        # __iter__) likewise aliases the honest bytes under
        # bytes()/iteration; exact bytes/list only, never coerced.
        ("prove_answer_getitem",
         (statement, rows, query_mask, _getitem_of(bytes(answer)))),
        ("prove_mask_getitem",
         (statement, rows, _getitem_of(query_mask), bytes(answer))),
        ("prove_row_getitem",
         (statement, [_getitem_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getitem",
         (statement, _getitem_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __class__ spoof passes isinstance(x, bytes) while
        # type(x) is not bytes; exact bytes/list only, an
        # isinstance check alone must never accept it.
        ("prove_answer_class_spoof",
         (statement, rows, query_mask, _class_spoof_of(bytes(answer)))),
        ("prove_mask_class_spoof",
         (statement, rows, _class_spoof_of(query_mask), bytes(answer))),
        ("prove_row_class_spoof",
         (statement, [_class_spoof_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_class_spoof",
         (statement, _class_spoof_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __fspath__ object aliases the honest bytes under
        # os.fspath(); exact bytes/list only, never path-coerced.
        ("prove_answer_fspath",
         (statement, rows, query_mask, _fspath_of(bytes(answer)))),
        ("prove_mask_fspath",
         (statement, rows, _fspath_of(query_mask), bytes(answer))),
        ("prove_row_fspath",
         (statement, [_fspath_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_fspath",
         (statement, _fspath_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __reduce__ object rebuilds the honest bytes under a
        # pickle round-trip; exact bytes/list only, never unpickled.
        ("prove_answer_reduce",
         (statement, rows, query_mask, _reduce_of(bytes(answer)))),
        ("prove_mask_reduce",
         (statement, rows, _reduce_of(query_mask), bytes(answer))),
        ("prove_row_reduce",
         (statement, [_reduce_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_reduce",
         (statement, _reduce_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __reduce_ex__ object rebuilds the honest bytes under a
        # pickle round-trip at any protocol; exact bytes/list
        # only, never unpickled.
        ("prove_answer_reduce_ex",
         (statement, rows, query_mask, _reduce_ex_of(bytes(answer)))),
        ("prove_mask_reduce_ex",
         (statement, rows, _reduce_ex_of(query_mask), bytes(answer))),
        ("prove_row_reduce_ex",
         (statement, [_reduce_ex_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_reduce_ex",
         (statement, _reduce_ex_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __copy__/__deepcopy__ object rebuilds the honest bytes
        # under copy.copy/deepcopy; exact bytes/list only, never
        # copied.
        ("prove_answer_copy",
         (statement, rows, query_mask, _copy_of(bytes(answer)))),
        ("prove_mask_copy",
         (statement, rows, _copy_of(query_mask), bytes(answer))),
        ("prove_row_copy",
         (statement, [_copy_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_copy",
         (statement, _copy_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An equality/hash object compares and hashes exactly
        # like the honest bytes; exact bytes/list only, never
        # compared.
        ("prove_answer_equal",
         (statement, rows, query_mask, _equal_of(bytes(answer)))),
        ("prove_mask_equal",
         (statement, rows, _equal_of(query_mask), bytes(answer))),
        ("prove_row_equal",
         (statement, [_equal_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_equal",
         (statement, _equal_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An attribute proxy forwards hex/decode/etc. to the
        # honest bytes; exact bytes/list only, never proxied.
        ("prove_answer_attr_proxy",
         (statement, rows, query_mask, _attr_proxy_of(bytes(answer)))),
        ("prove_mask_attr_proxy",
         (statement, rows, _attr_proxy_of(query_mask), bytes(answer))),
        ("prove_row_attr_proxy",
         (statement, [_attr_proxy_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_attr_proxy",
         (statement, _attr_proxy_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getattribute__ proxy forwards even dunder access to
        # the honest bytes; exact bytes/list only, never proxied.
        ("prove_answer_getattr",
         (statement, rows, query_mask, _getattr_of(bytes(answer)))),
        ("prove_mask_getattr",
         (statement, rows, _getattr_of(query_mask), bytes(answer))),
        ("prove_row_getattr",
         (statement, [_getattr_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getattr",
         (statement, _getattr_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getattribute__ wrapper aliases the honest bytes
        # under the attribute-access protocol; exact type only.
        ("prove_answer_getattribute",
         (statement, rows, query_mask, _getattribute_of(bytes(answer)))),
        ("prove_mask_getattribute",
         (statement, rows, _getattribute_of(query_mask), bytes(answer))),
        ("prove_row_getattribute",
         (statement, [_getattribute_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_getattribute",
         (statement, _getattribute_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __del__ wrapper aliases the honest bytes under
        # the finalizer protocol; exact type only.
        ("prove_answer_del",
         (statement, rows, query_mask, _del_of(bytes(answer)))),
        ("prove_mask_del",
         (statement, rows, _del_of(query_mask), bytes(answer))),
        ("prove_row_del",
         (statement, [_del_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_del",
         (statement, _del_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __init__ wrapper aliases the honest bytes under
        # the initializer protocol; exact type only.
        ("prove_answer_init",
         (statement, rows, query_mask, _init_of(bytes(answer)))),
        ("prove_mask_init",
         (statement, rows, _init_of(query_mask), bytes(answer))),
        ("prove_row_init",
         (statement, [_init_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_init",
         (statement, _init_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __new__ wrapper aliases the honest bytes under
        # the allocator protocol; exact type only.
        ("prove_answer_new",
         (statement, rows, query_mask, _new_of(bytes(answer)))),
        ("prove_mask_new",
         (statement, rows, _new_of(query_mask), bytes(answer))),
        ("prove_row_new",
         (statement, [_new_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_new",
         (statement, _new_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __orig_class__ wrapper aliases the honest bytes
        # under generic-alias origin; exact type only.
        ("prove_answer_orig_class",
         (statement, rows, query_mask, _orig_class_of(bytes(answer)))),
        ("prove_mask_orig_class",
         (statement, rows, _orig_class_of(query_mask), bytes(answer))),
        ("prove_row_orig_class",
         (statement, [_orig_class_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_orig_class",
         (statement, _orig_class_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __wrapped__ wrapper aliases the honest bytes under
        # functools unwrapping; exact type only.
        ("prove_answer_wrapped",
         (statement, rows, query_mask, _wrapped_of(bytes(answer)))),
        ("prove_mask_wrapped",
         (statement, rows, _wrapped_of(query_mask), bytes(answer))),
        ("prove_row_wrapped",
         (statement, [_wrapped_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_wrapped",
         (statement, _wrapped_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __func__ wrapper aliases the honest bytes under
        # bound-method unwrapping; exact type only.
        ("prove_answer_func",
         (statement, rows, query_mask, _func_of(bytes(answer)))),
        ("prove_mask_func",
         (statement, rows, _func_of(query_mask), bytes(answer))),
        ("prove_row_func",
         (statement, [_func_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_func",
         (statement, _func_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __self__ wrapper aliases the honest bytes under
        # bound-method unwrapping; exact type only.
        ("prove_answer_self",
         (statement, rows, query_mask, _self_of(bytes(answer)))),
        ("prove_mask_self",
         (statement, rows, _self_of(query_mask), bytes(answer))),
        ("prove_row_self",
         (statement, [_self_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_self",
         (statement, _self_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __objclass__ wrapper aliases the honest bytes under
        # descriptor owner unwrapping; exact type only.
        ("prove_answer_objclass",
         (statement, rows, query_mask, _objclass_of(bytes(answer)))),
        ("prove_mask_objclass",
         (statement, rows, _objclass_of(query_mask), bytes(answer))),
        ("prove_row_objclass",
         (statement, [_objclass_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_objclass",
         (statement, _objclass_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __qualname__ wrapper aliases the honest bytes under
        # qualified-name unwrapping; exact type only.
        ("prove_answer_qualname",
         (statement, rows, query_mask, _qualname_of(bytes(answer)))),
        ("prove_mask_qualname",
         (statement, rows, _qualname_of(query_mask), bytes(answer))),
        ("prove_row_qualname",
         (statement, [_qualname_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_qualname",
         (statement, _qualname_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __module__ wrapper aliases the honest bytes under
        # module-name unwrapping; exact type only.
        ("prove_answer_module",
         (statement, rows, query_mask, _module_of(bytes(answer)))),
        ("prove_mask_module",
         (statement, rows, _module_of(query_mask), bytes(answer))),
        ("prove_row_module",
         (statement, [_module_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_module",
         (statement, _module_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __doc__ wrapper aliases the honest bytes under
        # docstring unwrapping; exact type only.
        ("prove_answer_doc",
         (statement, rows, query_mask, _doc_of(bytes(answer)))),
        ("prove_mask_doc",
         (statement, rows, _doc_of(query_mask), bytes(answer))),
        ("prove_row_doc",
         (statement, [_doc_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_doc",
         (statement, _doc_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __annotations__ wrapper aliases the honest bytes under
        # annotation unwrapping; exact type only.
        ("prove_answer_annotations",
         (statement, rows, query_mask, _annotations_of(bytes(answer)))),
        ("prove_mask_annotations",
         (statement, rows, _annotations_of(query_mask), bytes(answer))),
        ("prove_row_annotations",
         (statement, [_annotations_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_annotations",
         (statement, _annotations_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __defaults__ wrapper aliases the honest bytes under
        # default-argument unwrapping; exact type only.
        ("prove_answer_defaults",
         (statement, rows, query_mask, _defaults_of(bytes(answer)))),
        ("prove_mask_defaults",
         (statement, rows, _defaults_of(query_mask), bytes(answer))),
        ("prove_row_defaults",
         (statement, [_defaults_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_defaults",
         (statement, _defaults_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __kwdefaults__ wrapper aliases the honest bytes under
        # keyword-default unwrapping; exact type only.
        ("prove_answer_kwdefaults",
         (statement, rows, query_mask, _kwdefaults_of(bytes(answer)))),
        ("prove_mask_kwdefaults",
         (statement, rows, _kwdefaults_of(query_mask), bytes(answer))),
        ("prove_row_kwdefaults",
         (statement, [_kwdefaults_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_kwdefaults",
         (statement, _kwdefaults_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __code__ wrapper aliases the honest bytes under
        # code-object unwrapping; exact type only.
        ("prove_answer_code",
         (statement, rows, query_mask, _code_of(bytes(answer)))),
        ("prove_mask_code",
         (statement, rows, _code_of(query_mask), bytes(answer))),
        ("prove_row_code",
         (statement, [_code_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_code",
         (statement, _code_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __globals__ wrapper aliases the honest bytes under
        # function-globals unwrapping; exact type only.
        ("prove_answer_globals",
         (statement, rows, query_mask, _globals_of(bytes(answer)))),
        ("prove_mask_globals",
         (statement, rows, _globals_of(query_mask), bytes(answer))),
        ("prove_row_globals",
         (statement, [_globals_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_globals",
         (statement, _globals_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __closure__ wrapper aliases the honest bytes under
        # function-closure unwrapping; exact type only.
        ("prove_answer_closure",
         (statement, rows, query_mask, _closure_of(bytes(answer)))),
        ("prove_mask_closure",
         (statement, rows, _closure_of(query_mask), bytes(answer))),
        ("prove_row_closure",
         (statement, [_closure_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_closure",
         (statement, _closure_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __builtins__ wrapper aliases the honest bytes under
        # function-builtins unwrapping; exact type only.
        ("prove_answer_builtins",
         (statement, rows, query_mask, _builtins_of(bytes(answer)))),
        ("prove_mask_builtins",
         (statement, rows, _builtins_of(query_mask), bytes(answer))),
        ("prove_row_builtins",
         (statement, [_builtins_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_builtins",
         (statement, _builtins_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __dict__ wrapper aliases the honest bytes under
        # instance-dict unwrapping; exact type only.
        ("prove_answer_dict",
         (statement, rows, query_mask, _dict_of(bytes(answer)))),
        ("prove_mask_dict",
         (statement, rows, _dict_of(query_mask), bytes(answer))),
        ("prove_row_dict",
         (statement, [_dict_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_dict",
         (statement, _dict_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __weakref__ wrapper aliases the honest bytes under
        # weakref unwrapping; exact type only.
        ("prove_answer_weakref",
         (statement, rows, query_mask, _weakref_of(bytes(answer)))),
        ("prove_mask_weakref",
         (statement, rows, _weakref_of(query_mask), bytes(answer))),
        ("prove_row_weakref",
         (statement, [_weakref_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_weakref",
         (statement, _weakref_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __match_args__ wrapper aliases the honest bytes under
        # match-args introspection; exact type only.
        ("prove_answer_match_args",
         (statement, rows, query_mask, _match_args_of(bytes(answer)))),
        ("prove_mask_match_args",
         (statement, rows, _match_args_of(query_mask), bytes(answer))),
        ("prove_row_match_args",
         (statement, [_match_args_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_match_args",
         (statement, _match_args_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __type_params__ wrapper aliases the honest bytes under
        # type-params introspection; exact type only.
        ("prove_answer_type_params",
         (statement, rows, query_mask, _type_params_of(bytes(answer)))),
        ("prove_mask_type_params",
         (statement, rows, _type_params_of(query_mask), bytes(answer))),
        ("prove_row_type_params",
         (statement, [_type_params_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_type_params",
         (statement, _type_params_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __firstlineno__ wrapper aliases the honest bytes under
        # code introspection; exact type only.
        ("prove_answer_first_lineno",
         (statement, rows, query_mask, _first_lineno_of(bytes(answer)))),
        ("prove_mask_first_lineno",
         (statement, rows, _first_lineno_of(query_mask), bytes(answer))),
        ("prove_row_first_lineno",
         (statement, [_first_lineno_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_first_lineno",
         (statement, _first_lineno_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __static_attributes__ wrapper aliases the honest bytes
        # under class introspection; exact type only.
        ("prove_answer_static_attributes",
         (statement, rows, query_mask, _static_attributes_of(bytes(answer)))),
        ("prove_mask_static_attributes",
         (statement, rows, _static_attributes_of(query_mask), bytes(answer))),
        ("prove_row_static_attributes",
         (statement, [_static_attributes_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_static_attributes",
         (statement, _static_attributes_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __name__ wrapper aliases the honest bytes under naming
        # introspection; exact type only.
        ("prove_answer_name",
         (statement, rows, query_mask, _name_of(bytes(answer)))),
        ("prove_mask_name",
         (statement, rows, _name_of(query_mask), bytes(answer))),
        ("prove_row_name",
         (statement, [_name_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_name",
         (statement, _name_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __base__ wrapper aliases the honest bytes under
        # inheritance introspection; exact type only.
        ("prove_answer_base",
         (statement, rows, query_mask, _base_of(bytes(answer)))),
        ("prove_mask_base",
         (statement, rows, _base_of(query_mask), bytes(answer))),
        ("prove_row_base",
         (statement, [_base_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_base",
         (statement, _base_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __bases__ wrapper aliases the honest bytes under
        # inheritance introspection; exact type only.
        ("prove_answer_bases",
         (statement, rows, query_mask, _bases_of(bytes(answer)))),
        ("prove_mask_bases",
         (statement, rows, _bases_of(query_mask), bytes(answer))),
        ("prove_row_bases",
         (statement, [_bases_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_bases",
         (statement, _bases_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __mro__ wrapper aliases the honest bytes under
        # inheritance introspection; exact type only.
        ("prove_answer_mro",
         (statement, rows, query_mask, _mro_of(bytes(answer)))),
        ("prove_mask_mro",
         (statement, rows, _mro_of(query_mask), bytes(answer))),
        ("prove_row_mro",
         (statement, [_mro_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_mro",
         (statement, _mro_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __subclasses__ wrapper aliases the honest bytes under
        # inheritance introspection; exact type only.
        ("prove_answer_subclasses",
         (statement, rows, query_mask, _subclasses_of(bytes(answer)))),
        ("prove_mask_subclasses",
         (statement, rows, _subclasses_of(query_mask), bytes(answer))),
        ("prove_row_subclasses",
         (statement, [_subclasses_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_subclasses",
         (statement, _subclasses_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __setitem__ wrapper aliases the honest bytes under
        # item assignment; exact type only.
        ("prove_answer_setitem",
         (statement, rows, query_mask, _setitem_of(bytes(answer)))),
        ("prove_mask_setitem",
         (statement, rows, _setitem_of(query_mask), bytes(answer))),
        ("prove_row_setitem",
         (statement, [_setitem_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_setitem",
         (statement, _setitem_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __delitem__ wrapper aliases the honest bytes under
        # item deletion; exact type only.
        ("prove_answer_delitem",
         (statement, rows, query_mask, _delitem_of(bytes(answer)))),
        ("prove_mask_delitem",
         (statement, rows, _delitem_of(query_mask), bytes(answer))),
        ("prove_row_delitem",
         (statement, [_delitem_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_delitem",
         (statement, _delitem_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __missing__ wrapper aliases the honest bytes under
        # dict lookup; exact type only.
        ("prove_answer_missing",
         (statement, rows, query_mask, _missing_of(bytes(answer)))),
        ("prove_mask_missing",
         (statement, rows, _missing_of(query_mask), bytes(answer))),
        ("prove_row_missing",
         (statement, [_missing_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_missing",
         (statement, _missing_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __lt__ wrapper aliases the honest bytes under
        # ordering comparison; exact type only.
        ("prove_answer_lt",
         (statement, rows, query_mask, _lt_of(bytes(answer)))),
        ("prove_mask_lt",
         (statement, rows, _lt_of(query_mask), bytes(answer))),
        ("prove_row_lt",
         (statement, [_lt_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_lt",
         (statement, _lt_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __le__ wrapper aliases the honest bytes under
        # ordering comparison; exact type only.
        ("prove_answer_le",
         (statement, rows, query_mask, _le_of(bytes(answer)))),
        ("prove_mask_le",
         (statement, rows, _le_of(query_mask), bytes(answer))),
        ("prove_row_le",
         (statement, [_le_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_le",
         (statement, _le_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __gt__ wrapper aliases the honest bytes under
        # ordering comparison; exact type only.
        ("prove_answer_gt",
         (statement, rows, query_mask, _gt_of(bytes(answer)))),
        ("prove_mask_gt",
         (statement, rows, _gt_of(query_mask), bytes(answer))),
        ("prove_row_gt",
         (statement, [_gt_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_gt",
         (statement, _gt_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __ge__ wrapper aliases the honest bytes under
        # ordering comparison; exact type only.
        ("prove_answer_ge",
         (statement, rows, query_mask, _ge_of(bytes(answer)))),
        ("prove_mask_ge",
         (statement, rows, _ge_of(query_mask), bytes(answer))),
        ("prove_row_ge",
         (statement, [_ge_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_ge",
         (statement, _ge_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __lshift__ wrapper aliases the honest bytes under
        # shifting; exact type only.
        ("prove_answer_lshift",
         (statement, rows, query_mask, _lshift_of(bytes(answer)))),
        ("prove_mask_lshift",
         (statement, rows, _lshift_of(query_mask), bytes(answer))),
        ("prove_row_lshift",
         (statement, [_lshift_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_lshift",
         (statement, _lshift_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __rshift__ wrapper aliases the honest bytes under
        # shifting; exact type only.
        ("prove_answer_rshift",
         (statement, rows, query_mask, _rshift_of(bytes(answer)))),
        ("prove_mask_rshift",
         (statement, rows, _rshift_of(query_mask), bytes(answer))),
        ("prove_row_rshift",
         (statement, [_rshift_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_rshift",
         (statement, _rshift_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __ilshift__ wrapper aliases the honest bytes under
        # in-place shifting; exact type only.
        ("prove_answer_ilshift",
         (statement, rows, query_mask, _ilshift_of(bytes(answer)))),
        ("prove_mask_ilshift",
         (statement, rows, _ilshift_of(query_mask), bytes(answer))),
        ("prove_row_ilshift",
         (statement, [_ilshift_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_ilshift",
         (statement, _ilshift_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __irshift__ wrapper aliases the honest bytes under
        # in-place shifting; exact type only.
        ("prove_answer_irshift",
         (statement, rows, query_mask, _irshift_of(bytes(answer)))),
        ("prove_mask_irshift",
         (statement, rows, _irshift_of(query_mask), bytes(answer))),
        ("prove_row_irshift",
         (statement, [_irshift_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_irshift",
         (statement, _irshift_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __setstate__ wrapper aliases the honest bytes under
        # unpickling state; exact type only.
        ("prove_answer_setstate",
         (statement, rows, query_mask, _setstate_of(bytes(answer)))),
        ("prove_mask_setstate",
         (statement, rows, _setstate_of(query_mask), bytes(answer))),
        ("prove_row_setstate",
         (statement, [_setstate_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_setstate",
         (statement, _setstate_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __signature__ wrapper aliases the honest bytes under
        # inspect.signature; exact type only.
        ("prove_answer_signature",
         (statement, rows, query_mask, _signature_of(bytes(answer)))),
        ("prove_mask_signature",
         (statement, rows, _signature_of(query_mask), bytes(answer))),
        ("prove_row_signature",
         (statement, [_signature_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_signature",
         (statement, _signature_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __text_signature__ wrapper aliases the honest bytes
        # under inspect text signature; exact type only.
        ("prove_answer_text_signature",
         (statement, rows, query_mask, _text_signature_of(bytes(answer)))),
        ("prove_mask_text_signature",
         (statement, rows, _text_signature_of(query_mask), bytes(answer))),
        ("prove_row_text_signature",
         (statement, [_text_signature_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_text_signature",
         (statement, _text_signature_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __all__ wrapper aliases the honest bytes under
        # module export lists; exact type only.
        ("prove_answer_all",
         (statement, rows, query_mask, _all_of(bytes(answer)))),
        ("prove_mask_all",
         (statement, rows, _all_of(query_mask), bytes(answer))),
        ("prove_row_all",
         (statement, [_all_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_all",
         (statement, _all_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __path__ wrapper aliases the honest bytes under
        # package search paths; exact type only.
        ("prove_answer_path",
         (statement, rows, query_mask, _path_of(bytes(answer)))),
        ("prove_mask_path",
         (statement, rows, _path_of(query_mask), bytes(answer))),
        ("prove_row_path",
         (statement, [_path_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_path",
         (statement, _path_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __loader__ wrapper aliases the honest bytes under
        # module loaders; exact type only.
        ("prove_answer_loader",
         (statement, rows, query_mask, _loader_of(bytes(answer)))),
        ("prove_mask_loader",
         (statement, rows, _loader_of(query_mask), bytes(answer))),
        ("prove_row_loader",
         (statement, [_loader_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_loader",
         (statement, _loader_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __spec__ wrapper aliases the honest bytes under
        # module specs; exact type only.
        ("prove_answer_spec",
         (statement, rows, query_mask, _spec_of(bytes(answer)))),
        ("prove_mask_spec",
         (statement, rows, _spec_of(query_mask), bytes(answer))),
        ("prove_row_spec",
         (statement, [_spec_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_spec",
         (statement, _spec_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __cached__ wrapper aliases the honest bytes under
        # cached bytecode paths; exact type only.
        ("prove_answer_cached",
         (statement, rows, query_mask, _cached_of(bytes(answer)))),
        ("prove_mask_cached",
         (statement, rows, _cached_of(query_mask), bytes(answer))),
        ("prove_row_cached",
         (statement, [_cached_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_cached",
         (statement, _cached_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __file__ wrapper aliases the honest bytes under
        # module file paths; exact type only.
        ("prove_answer_file",
         (statement, rows, query_mask, _file_of(bytes(answer)))),
        ("prove_mask_file",
         (statement, rows, _file_of(query_mask), bytes(answer))),
        ("prove_row_file",
         (statement, [_file_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_file",
         (statement, _file_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __package__ wrapper aliases the honest bytes under
        # module package names; exact type only.
        ("prove_answer_package",
         (statement, rows, query_mask, _package_of(bytes(answer)))),
        ("prove_mask_package",
         (statement, rows, _package_of(query_mask), bytes(answer))),
        ("prove_row_package",
         (statement, [_package_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_package",
         (statement, _package_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __version__ wrapper aliases the honest bytes under
        # module version strings; exact type only.
        ("prove_answer_version",
         (statement, rows, query_mask, _version_of(bytes(answer)))),
        ("prove_mask_version",
         (statement, rows, _version_of(query_mask), bytes(answer))),
        ("prove_row_version",
         (statement, [_version_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_version",
         (statement, _version_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __author__ wrapper aliases the honest bytes under
        # module author strings; exact type only.
        ("prove_answer_author",
         (statement, rows, query_mask, _author_of(bytes(answer)))),
        ("prove_mask_author",
         (statement, rows, _author_of(query_mask), bytes(answer))),
        ("prove_row_author",
         (statement, [_author_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_author",
         (statement, _author_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __copyright__ wrapper aliases the honest bytes under
        # module copyright strings; exact type only.
        ("prove_answer_copyright",
         (statement, rows, query_mask, _copyright_of(bytes(answer)))),
        ("prove_mask_copyright",
         (statement, rows, _copyright_of(query_mask), bytes(answer))),
        ("prove_row_copyright",
         (statement, [_copyright_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_copyright",
         (statement, _copyright_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __license__ wrapper aliases the honest bytes under
        # module license strings; exact type only.
        ("prove_answer_license",
         (statement, rows, query_mask, _license_of(bytes(answer)))),
        ("prove_mask_license",
         (statement, rows, _license_of(query_mask), bytes(answer))),
        ("prove_row_license",
         (statement, [_license_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_license",
         (statement, _license_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __credits__ wrapper aliases the honest bytes under
        # module credits strings; exact type only.
        ("prove_answer_credits",
         (statement, rows, query_mask, _credits_of(bytes(answer)))),
        ("prove_mask_credits",
         (statement, rows, _credits_of(query_mask), bytes(answer))),
        ("prove_row_credits",
         (statement, [_credits_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_credits",
         (statement, _credits_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __maintainer__ wrapper aliases the honest bytes under
        # module maintainer strings; exact type only.
        ("prove_answer_maintainer",
         (statement, rows, query_mask, _maintainer_of(bytes(answer)))),
        ("prove_mask_maintainer",
         (statement, rows, _maintainer_of(query_mask), bytes(answer))),
        ("prove_row_maintainer",
         (statement, [_maintainer_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_maintainer",
         (statement, _maintainer_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __status__ wrapper aliases the honest bytes under
        # module status strings; exact type only.
        ("prove_answer_status",
         (statement, rows, query_mask, _status_of(bytes(answer)))),
        ("prove_mask_status",
         (statement, rows, _status_of(query_mask), bytes(answer))),
        ("prove_row_status",
         (statement, [_status_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_status",
         (statement, _status_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __title__ wrapper aliases the honest bytes under
        # module title strings; exact type only.
        ("prove_answer_title",
         (statement, rows, query_mask, _title_of(bytes(answer)))),
        ("prove_mask_title",
         (statement, rows, _title_of(query_mask), bytes(answer))),
        ("prove_row_title",
         (statement, [_title_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_title",
         (statement, _title_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __summary__ wrapper aliases the honest bytes under
        # module summary strings; exact type only.
        ("prove_answer_summary",
         (statement, rows, query_mask, _summary_of(bytes(answer)))),
        ("prove_mask_summary",
         (statement, rows, _summary_of(query_mask), bytes(answer))),
        ("prove_row_summary",
         (statement, [_summary_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_summary",
         (statement, _summary_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __description__ wrapper aliases the honest bytes under
        # module description strings; exact type only.
        ("prove_answer_description",
         (statement, rows, query_mask, _description_of(bytes(answer)))),
        ("prove_mask_description",
         (statement, rows, _description_of(query_mask), bytes(answer))),
        ("prove_row_description",
         (statement, [_description_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_description",
         (statement, _description_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __keywords__ wrapper aliases the honest bytes under
        # module keyword strings; exact type only.
        ("prove_answer_keywords",
         (statement, rows, query_mask, _keywords_of(bytes(answer)))),
        ("prove_mask_keywords",
         (statement, rows, _keywords_of(query_mask), bytes(answer))),
        ("prove_row_keywords",
         (statement, [_keywords_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_keywords",
         (statement, _keywords_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __homepage__ wrapper aliases the honest bytes under
        # module homepage strings; exact type only.
        ("prove_answer_homepage",
         (statement, rows, query_mask, _homepage_of(bytes(answer)))),
        ("prove_mask_homepage",
         (statement, rows, _homepage_of(query_mask), bytes(answer))),
        ("prove_row_homepage",
         (statement, [_homepage_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_homepage",
         (statement, _homepage_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __repository__ wrapper aliases the honest bytes under
        # module repository strings; exact type only.
        ("prove_answer_repository",
         (statement, rows, query_mask, _repository_of(bytes(answer)))),
        ("prove_mask_repository",
         (statement, rows, _repository_of(query_mask), bytes(answer))),
        ("prove_row_repository",
         (statement, [_repository_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_repository",
         (statement, _repository_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __bugs__ wrapper aliases the honest bytes under
        # module bug-report strings; exact type only.
        ("prove_answer_bugs",
         (statement, rows, query_mask, _bugs_of(bytes(answer)))),
        ("prove_mask_bugs",
         (statement, rows, _bugs_of(query_mask), bytes(answer))),
        ("prove_row_bugs",
         (statement, [_bugs_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_bugs",
         (statement, _bugs_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __funding__ wrapper aliases the honest bytes under
        # module funding strings; exact type only.
        ("prove_answer_funding",
         (statement, rows, query_mask, _funding_of(bytes(answer)))),
        ("prove_mask_funding",
         (statement, rows, _funding_of(query_mask), bytes(answer))),
        ("prove_row_funding",
         (statement, [_funding_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_funding",
         (statement, _funding_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __sponsors__ wrapper aliases the honest bytes under
        # module sponsors strings; exact type only.
        ("prove_answer_sponsors",
         (statement, rows, query_mask, _sponsors_of(bytes(answer)))),
        ("prove_mask_sponsors",
         (statement, rows, _sponsors_of(query_mask), bytes(answer))),
        ("prove_row_sponsors",
         (statement, [_sponsors_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_sponsors",
         (statement, _sponsors_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __donations__ wrapper aliases the honest bytes under
        # module donations strings; exact type only.
        ("prove_answer_donations",
         (statement, rows, query_mask, _donations_of(bytes(answer)))),
        ("prove_mask_donations",
         (statement, rows, _donations_of(query_mask), bytes(answer))),
        ("prove_row_donations",
         (statement, [_donations_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_donations",
         (statement, _donations_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __date__ wrapper aliases the honest bytes under
        # module date strings; exact type only.
        ("prove_answer_date",
         (statement, rows, query_mask, _date_of(bytes(answer)))),
        ("prove_mask_date",
         (statement, rows, _date_of(query_mask), bytes(answer))),
        ("prove_row_date",
         (statement, [_date_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_date",
         (statement, _date_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __address__ wrapper aliases the honest bytes under
        # module address strings; exact type only.
        ("prove_answer_address",
         (statement, rows, query_mask, _address_of(bytes(answer)))),
        ("prove_mask_address",
         (statement, rows, _address_of(query_mask), bytes(answer))),
        ("prove_row_address",
         (statement, [_address_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_address",
         (statement, _address_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __phone__ wrapper aliases the honest bytes under
        # module phone strings; exact type only.
        ("prove_answer_phone",
         (statement, rows, query_mask, _phone_of(bytes(answer)))),
        ("prove_mask_phone",
         (statement, rows, _phone_of(query_mask), bytes(answer))),
        ("prove_row_phone",
         (statement, [_phone_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_phone",
         (statement, _phone_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __website__ wrapper aliases the honest bytes under
        # module website strings; exact type only.
        ("prove_answer_website",
         (statement, rows, query_mask, _website_of(bytes(answer)))),
        ("prove_mask_website",
         (statement, rows, _website_of(query_mask), bytes(answer))),
        ("prove_row_website",
         (statement, [_website_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_website",
         (statement, _website_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __contact__ wrapper aliases the honest bytes under
        # module contact strings; exact type only.
        ("prove_answer_contact",
         (statement, rows, query_mask, _contact_of(bytes(answer)))),
        ("prove_mask_contact",
         (statement, rows, _contact_of(query_mask), bytes(answer))),
        ("prove_row_contact",
         (statement, [_contact_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_contact",
         (statement, _contact_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __location__ wrapper aliases the honest bytes under
        # location strings; exact type only.
        ("prove_answer_location",
         (statement, rows, query_mask, _location_of(bytes(answer)))),
        ("prove_mask_location",
         (statement, rows, _location_of(query_mask), bytes(answer))),
        ("prove_row_location",
         (statement, [_location_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_location",
         (statement, _location_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __city__ wrapper aliases the honest bytes under
        # city strings; exact type only.
        ("prove_answer_city",
         (statement, rows, query_mask, _city_of(bytes(answer)))),
        ("prove_mask_city",
         (statement, rows, _city_of(query_mask), bytes(answer))),
        ("prove_row_city",
         (statement, [_city_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_city",
         (statement, _city_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __country__ wrapper aliases the honest bytes under
        # country strings; exact type only.
        ("prove_answer_country",
         (statement, rows, query_mask, _country_of(bytes(answer)))),
        ("prove_mask_country",
         (statement, rows, _country_of(query_mask), bytes(answer))),
        ("prove_row_country",
         (statement, [_country_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_country",
         (statement, _country_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __language__ wrapper aliases the honest bytes under
        # language strings; exact type only.
        ("prove_answer_language",
         (statement, rows, query_mask, _language_of(bytes(answer)))),
        ("prove_mask_language",
         (statement, rows, _language_of(query_mask), bytes(answer))),
        ("prove_row_language",
         (statement, [_language_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_language",
         (statement, _language_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __timezone__ wrapper aliases the honest bytes under
        # timezone strings; exact type only.
        ("prove_answer_timezone",
         (statement, rows, query_mask, _timezone_of(bytes(answer)))),
        ("prove_mask_timezone",
         (statement, rows, _timezone_of(query_mask), bytes(answer))),
        ("prove_row_timezone",
         (statement, [_timezone_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_timezone",
         (statement, _timezone_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __currency__ wrapper aliases the honest bytes under
        # currency strings; exact type only.
        ("prove_answer_currency",
         (statement, rows, query_mask, _currency_of(bytes(answer)))),
        ("prove_mask_currency",
         (statement, rows, _currency_of(query_mask), bytes(answer))),
        ("prove_row_currency",
         (statement, [_currency_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_currency",
         (statement, _currency_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __locale__ wrapper aliases the honest bytes under
        # locale strings; exact type only.
        ("prove_answer_locale",
         (statement, rows, query_mask, _locale_of(bytes(answer)))),
        ("prove_mask_locale",
         (statement, rows, _locale_of(query_mask), bytes(answer))),
        ("prove_row_locale",
         (statement, [_locale_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_locale",
         (statement, _locale_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __encoding__ wrapper aliases the honest bytes under
        # encoding names; exact type only.
        ("prove_answer_encoding",
         (statement, rows, query_mask, _encoding_of(bytes(answer)))),
        ("prove_mask_encoding",
         (statement, rows, _encoding_of(query_mask), bytes(answer))),
        ("prove_row_encoding",
         (statement, [_encoding_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_encoding",
         (statement, _encoding_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __charset__ wrapper aliases the honest bytes under
        # charset names; exact type only.
        ("prove_answer_charset",
         (statement, rows, query_mask, _charset_of(bytes(answer)))),
        ("prove_mask_charset",
         (statement, rows, _charset_of(query_mask), bytes(answer))),
        ("prove_row_charset",
         (statement, [_charset_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_charset",
         (statement, _charset_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __mime__ wrapper aliases the honest bytes under
        # mime types; exact type only.
        ("prove_answer_mime",
         (statement, rows, query_mask, _mime_of(bytes(answer)))),
        ("prove_mask_mime",
         (statement, rows, _mime_of(query_mask), bytes(answer))),
        ("prove_row_mime",
         (statement, [_mime_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_mime",
         (statement, _mime_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __hash__ wrapper aliases the honest bytes under
        # hashing; exact type only.
        ("prove_answer_hash",
         (statement, rows, query_mask, _hash_of(bytes(answer)))),
        ("prove_mask_hash",
         (statement, rows, _hash_of(query_mask), bytes(answer))),
        ("prove_row_hash",
         (statement, [_hash_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_hash",
         (statement, _hash_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __eq__ wrapper aliases the honest bytes under
        # equality comparison; exact type only.
        ("prove_answer_eq",
         (statement, rows, query_mask, _eq_of(bytes(answer)))),
        ("prove_mask_eq",
         (statement, rows, _eq_of(query_mask), bytes(answer))),
        ("prove_row_eq",
         (statement, [_eq_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_eq",
         (statement, _eq_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __ne__ wrapper aliases the honest bytes under
        # inequality comparison; exact type only.
        ("prove_answer_ne",
         (statement, rows, query_mask, _ne_of(bytes(answer)))),
        ("prove_mask_ne",
         (statement, rows, _ne_of(query_mask), bytes(answer))),
        ("prove_row_ne",
         (statement, [_ne_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_ne",
         (statement, _ne_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A membership wrapper answers `in` exactly as the
        # honest bytes; exact bytes/list only, never coerced.
        ("prove_answer_contains",
         (statement, rows, query_mask, _contains_of(bytes(answer)))),
        ("prove_mask_contains",
         (statement, rows, _contains_of(query_mask), bytes(answer))),
        ("prove_row_contains",
         (statement, [_contains_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_contains",
         (statement, _contains_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A string wrapper formats exactly as the honest bytes
        # decoded latin-1; exact bytes/list only, never coerced.
        ("prove_answer_str",
         (statement, rows, query_mask, _str_of(bytes(answer)))),
        ("prove_mask_str",
         (statement, rows, _str_of(query_mask), bytes(answer))),
        ("prove_row_str",
         (statement, [_str_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_str",
         (statement, _str_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A format wrapper formats exactly as the honest bytes
        # decoded latin-1; exact bytes/list only, never coerced.
        ("prove_answer_format",
         (statement, rows, query_mask, _format_of(bytes(answer)))),
        ("prove_mask_format",
         (statement, rows, _format_of(query_mask), bytes(answer))),
        ("prove_row_format",
         (statement, [_format_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_format",
         (statement, _format_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An int wrapper converts to the honest bytes as a
        # big-endian integer; exact bytes/list only, never coerced.
        ("prove_answer_int",
         (statement, rows, query_mask, _int_of(bytes(answer)))),
        ("prove_mask_int",
         (statement, rows, _int_of(query_mask), bytes(answer))),
        ("prove_row_int",
         (statement, [_int_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_int",
         (statement, _int_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An add wrapper concatenates to the honest bytes;
        # exact bytes/list only, never coerced.
        ("prove_answer_add",
         (statement, rows, query_mask, _add_of(bytes(answer)))),
        ("prove_mask_add",
         (statement, rows, _add_of(query_mask), bytes(answer))),
        ("prove_row_add",
         (statement, [_add_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_add",
         (statement, _add_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A mul wrapper repeats to the honest bytes;
        # exact bytes/list only, never coerced.
        ("prove_answer_mul",
         (statement, rows, query_mask, _mul_of(bytes(answer)))),
        ("prove_mask_mul",
         (statement, rows, _mul_of(query_mask), bytes(answer))),
        ("prove_row_mul",
         (statement, [_mul_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_mul",
         (statement, _mul_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A slice wrapper slices to the honest bytes;
        # exact bytes/list only, never coerced.
        ("prove_answer_slice",
         (statement, rows, query_mask, _slice_of(bytes(answer)))),
        ("prove_mask_slice",
         (statement, rows, _slice_of(query_mask), bytes(answer))),
        ("prove_row_slice",
         (statement, [_slice_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_slice",
         (statement, _slice_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __array__ wrapper rebuilds the honest bytes
        # under array coercion; exact bytes/list only.
        ("prove_answer_array_wrapper",
         (statement, rows, query_mask, _array_of(bytes(answer)))),
        ("prove_mask_array_wrapper",
         (statement, rows, _array_of(query_mask), bytes(answer))),
        ("prove_row_array_wrapper",
         (statement, [_array_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_array_wrapper",
         (statement, _array_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __or__ wrapper returns the honest bytes under
        # or-coercion; exact bytes/list only.
        ("prove_answer_or",
         (statement, rows, query_mask, _or_of(bytes(answer)))),
        ("prove_mask_or",
         (statement, rows, _or_of(query_mask), bytes(answer))),
        ("prove_row_or",
         (statement, [_or_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_or",
         (statement, _or_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __and__ wrapper returns the honest bytes under
        # and-coercion; exact bytes/list only.
        ("prove_answer_and",
         (statement, rows, query_mask, _and_of(bytes(answer)))),
        ("prove_mask_and",
         (statement, rows, _and_of(query_mask), bytes(answer))),
        ("prove_row_and",
         (statement, [_and_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_and",
         (statement, _and_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __xor__ wrapper returns the honest bytes under
        # xor-coercion; exact bytes/list only.
        ("prove_answer_xor",
         (statement, rows, query_mask, _xor_of(bytes(answer)))),
        ("prove_mask_xor",
         (statement, rows, _xor_of(query_mask), bytes(answer))),
        ("prove_row_xor",
         (statement, [_xor_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_xor",
         (statement, _xor_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __sub__ wrapper returns the honest bytes under
        # sub-coercion; exact bytes/list only.
        ("prove_answer_sub",
         (statement, rows, query_mask, _sub_of(bytes(answer)))),
        ("prove_mask_sub",
         (statement, rows, _sub_of(query_mask), bytes(answer))),
        ("prove_row_sub",
         (statement, [_sub_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_sub",
         (statement, _sub_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __truediv__ wrapper returns the honest bytes under
        # div-coercion; exact bytes/list only.
        ("prove_answer_truediv",
         (statement, rows, query_mask, _truediv_of(bytes(answer)))),
        ("prove_mask_truediv",
         (statement, rows, _truediv_of(query_mask), bytes(answer))),
        ("prove_row_truediv",
         (statement, [_truediv_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_truediv",
         (statement, _truediv_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __floordiv__ wrapper returns the honest bytes under
        # div-coercion; exact bytes/list only.
        ("prove_answer_floordiv",
         (statement, rows, query_mask, _floordiv_of(bytes(answer)))),
        ("prove_mask_floordiv",
         (statement, rows, _floordiv_of(query_mask), bytes(answer))),
        ("prove_row_floordiv",
         (statement, [_floordiv_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_floordiv",
         (statement, _floordiv_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __mod__ wrapper returns the honest bytes under
        # mod-coercion; exact bytes/list only.
        ("prove_answer_mod",
         (statement, rows, query_mask, _mod_of(bytes(answer)))),
        ("prove_mask_mod",
         (statement, rows, _mod_of(query_mask), bytes(answer))),
        ("prove_row_mod",
         (statement, [_mod_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_mod",
         (statement, _mod_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __pow__ wrapper returns the honest bytes under
        # pow-coercion; exact bytes/list only.
        ("prove_answer_pow",
         (statement, rows, query_mask, _pow_of(bytes(answer)))),
        ("prove_mask_pow",
         (statement, rows, _pow_of(query_mask), bytes(answer))),
        ("prove_row_pow",
         (statement, [_pow_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_pow",
         (statement, _pow_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __neg__ wrapper returns the honest bytes under
        # unary coercion; exact bytes/list only.
        ("prove_answer_neg",
         (statement, rows, query_mask, _neg_of(bytes(answer)))),
        ("prove_mask_neg",
         (statement, rows, _neg_of(query_mask), bytes(answer))),
        ("prove_row_neg",
         (statement, [_neg_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_neg",
         (statement, _neg_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __len__/__bool__ wrapper matches the honest bytes
        # under sizing/truthiness coercion; exact bytes/list only.
        ("prove_answer_len_bool",
         (statement, rows, query_mask, _len_bool_of(bytes(answer)))),
        ("prove_mask_len_bool",
         (statement, rows, _len_bool_of(query_mask), bytes(answer))),
        ("prove_row_len_bool",
         (statement, [_len_bool_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_len_bool",
         (statement, _len_bool_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __float__ wrapper matches the honest bytes under
        # numeric coercion; exact bytes/list only.
        ("prove_answer_float",
         (statement, rows, query_mask, _float_of(bytes(answer)))),
        ("prove_mask_float",
         (statement, rows, _float_of(query_mask), bytes(answer))),
        ("prove_row_float",
         (statement, [_float_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_float",
         (statement, _float_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __complex__ wrapper matches the honest bytes under
        # numeric coercion; exact bytes/list only.
        ("prove_answer_complex",
         (statement, rows, query_mask, _complex_of(bytes(answer)))),
        ("prove_mask_complex",
         (statement, rows, _complex_of(query_mask), bytes(answer))),
        ("prove_row_complex",
         (statement, [_complex_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_complex",
         (statement, _complex_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __reversed__ wrapper matches the honest bytes under
        # reversed() coercion; exact bytes/list only.
        ("prove_answer_reversed",
         (statement, rows, query_mask, _reversed_of(bytes(answer)))),
        ("prove_mask_reversed",
         (statement, rows, _reversed_of(query_mask), bytes(answer))),
        ("prove_row_reversed",
         (statement, [_reversed_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_reversed",
         (statement, _reversed_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __round__/__trunc__/__floor__/__ceil__ wrapper matches
        # the honest bytes under rounding coercion; exact only.
        ("prove_answer_round",
         (statement, rows, query_mask, _round_of(bytes(answer)))),
        ("prove_mask_round",
         (statement, rows, _round_of(query_mask), bytes(answer))),
        ("prove_row_round",
         (statement, [_round_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_round",
         (statement, _round_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __matmul__/__rmatmul__ wrapper returns the honest
        # bytes under matmul coercion; exact only.
        ("prove_answer_matmul",
         (statement, rows, query_mask, _matmul_of(bytes(answer)))),
        ("prove_mask_matmul",
         (statement, rows, _matmul_of(query_mask), bytes(answer))),
        ("prove_row_matmul",
         (statement, [_matmul_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_matmul",
         (statement, _matmul_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __divmod__/__rdivmod__ wrapper returns the honest
        # bytes as quotient under divmod coercion; exact only.
        ("prove_answer_divmod",
         (statement, rows, query_mask, _divmod_of(bytes(answer)))),
        ("prove_mask_divmod",
         (statement, rows, _divmod_of(query_mask), bytes(answer))),
        ("prove_row_divmod",
         (statement, [_divmod_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_divmod",
         (statement, _divmod_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __iadd__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_iadd",
         (statement, rows, query_mask, _iadd_of(bytes(answer)))),
        ("prove_mask_iadd",
         (statement, rows, _iadd_of(query_mask), bytes(answer))),
        ("prove_row_iadd",
         (statement, [_iadd_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_iadd",
         (statement, _iadd_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __isub__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_isub",
         (statement, rows, query_mask, _isub_of(bytes(answer)))),
        ("prove_mask_isub",
         (statement, rows, _isub_of(query_mask), bytes(answer))),
        ("prove_row_isub",
         (statement, [_isub_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_isub",
         (statement, _isub_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __imul__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_imul",
         (statement, rows, query_mask, _imul_of(bytes(answer)))),
        ("prove_mask_imul",
         (statement, rows, _imul_of(query_mask), bytes(answer))),
        ("prove_row_imul",
         (statement, [_imul_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_imul",
         (statement, _imul_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __itruediv__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_itruediv",
         (statement, rows, query_mask, _itruediv_of(bytes(answer)))),
        ("prove_mask_itruediv",
         (statement, rows, _itruediv_of(query_mask), bytes(answer))),
        ("prove_row_itruediv",
         (statement, [_itruediv_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_itruediv",
         (statement, _itruediv_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __ifloordiv__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_ifloordiv",
         (statement, rows, query_mask, _ifloordiv_of(bytes(answer)))),
        ("prove_mask_ifloordiv",
         (statement, rows, _ifloordiv_of(query_mask), bytes(answer))),
        ("prove_row_ifloordiv",
         (statement, [_ifloordiv_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ifloordiv",
         (statement, _ifloordiv_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __imod__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_imod",
         (statement, rows, query_mask, _imod_of(bytes(answer)))),
        ("prove_mask_imod",
         (statement, rows, _imod_of(query_mask), bytes(answer))),
        ("prove_row_imod",
         (statement, [_imod_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_imod",
         (statement, _imod_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __ipow__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_ipow",
         (statement, rows, query_mask, _ipow_of(bytes(answer)))),
        ("prove_mask_ipow",
         (statement, rows, _ipow_of(query_mask), bytes(answer))),
        ("prove_row_ipow",
         (statement, [_ipow_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ipow",
         (statement, _ipow_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __iand__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_iand",
         (statement, rows, query_mask, _iand_of(bytes(answer)))),
        ("prove_mask_iand",
         (statement, rows, _iand_of(query_mask), bytes(answer))),
        ("prove_row_iand",
         (statement, [_iand_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_iand",
         (statement, _iand_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __ior__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_ior",
         (statement, rows, query_mask, _ior_of(bytes(answer)))),
        ("prove_mask_ior",
         (statement, rows, _ior_of(query_mask), bytes(answer))),
        ("prove_row_ior",
         (statement, [_ior_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ior",
         (statement, _ior_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __ixor__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_ixor",
         (statement, rows, query_mask, _ixor_of(bytes(answer)))),
        ("prove_mask_ixor",
         (statement, rows, _ixor_of(query_mask), bytes(answer))),
        ("prove_row_ixor",
         (statement, [_ixor_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_ixor",
         (statement, _ixor_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __imatmul__ wrapper returns the honest bytes under
        # augmented-assignment coercion; exact type only.
        ("prove_answer_imatmul",
         (statement, rows, query_mask, _imatmul_of(bytes(answer)))),
        ("prove_mask_imatmul",
         (statement, rows, _imatmul_of(query_mask), bytes(answer))),
        ("prove_row_imatmul",
         (statement, [_imatmul_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_imatmul",
         (statement, _imatmul_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __call__ wrapper returns the honest bytes under
        # call coercion; exact type only.
        ("prove_answer_call",
         (statement, rows, query_mask, _call_of(bytes(answer)))),
        ("prove_mask_call",
         (statement, rows, _call_of(query_mask), bytes(answer))),
        ("prove_row_call",
         (statement, [_call_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_call",
         (statement, _call_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __enter__ wrapper binds the honest bytes under
        # context-manager coercion; exact type only.
        ("prove_answer_enter",
         (statement, rows, query_mask, _enter_of(bytes(answer)))),
        ("prove_mask_enter",
         (statement, rows, _enter_of(query_mask), bytes(answer))),
        ("prove_row_enter",
         (statement, [_enter_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_enter",
         (statement, _enter_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __aenter__ wrapper binds the honest bytes under
        # async context-manager coercion; exact type only.
        ("prove_answer_aenter",
         (statement, rows, query_mask, _aenter_of(bytes(answer)))),
        ("prove_mask_aenter",
         (statement, rows, _aenter_of(query_mask), bytes(answer))),
        ("prove_row_aenter",
         (statement, [_aenter_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_aenter",
         (statement, _aenter_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __aiter__ wrapper yields the honest bytes under
        # async-iteration coercion; exact type only.
        ("prove_answer_aiter",
         (statement, rows, query_mask, _aiter_of(bytes(answer)))),
        ("prove_mask_aiter",
         (statement, rows, _aiter_of(query_mask), bytes(answer))),
        ("prove_row_aiter",
         (statement, [_aiter_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_aiter",
         (statement, _aiter_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __await__ wrapper returns the honest bytes under
        # await coercion; exact type only.
        ("prove_answer_await",
         (statement, rows, query_mask, _await_of(bytes(answer)))),
        ("prove_mask_await",
         (statement, rows, _await_of(query_mask), bytes(answer))),
        ("prove_row_await",
         (statement, [_await_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_await",
         (statement, _await_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __next__ wrapper returns the honest bytes under
        # next() coercion; exact type only.
        ("prove_answer_next",
         (statement, rows, query_mask, _next_of(bytes(answer)))),
        ("prove_mask_next",
         (statement, rows, _next_of(query_mask), bytes(answer))),
        ("prove_row_next",
         (statement, [_next_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_next",
         (statement, _next_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __anext__ wrapper returns the honest bytes under
        # anext() coercion; exact type only.
        ("prove_answer_anext",
         (statement, rows, query_mask, _anext_of(bytes(answer)))),
        ("prove_mask_anext",
         (statement, rows, _anext_of(query_mask), bytes(answer))),
        ("prove_row_anext",
         (statement, [_anext_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_anext",
         (statement, _anext_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getstate__ wrapper returns the honest bytes under
        # pickle-state coercion; exact type only.
        ("prove_answer_getstate",
         (statement, rows, query_mask, _getstate_of(bytes(answer)))),
        ("prove_mask_getstate",
         (statement, rows, _getstate_of(query_mask), bytes(answer))),
        ("prove_row_getstate",
         (statement, [_getstate_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getstate",
         (statement, _getstate_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getinitargs__ wrapper carries the honest bytes in
        # its pickle init-args tuple; exact type only.
        ("prove_answer_getinitargs",
         (statement, rows, query_mask, _getinitargs_of(bytes(answer)))),
        ("prove_mask_getinitargs",
         (statement, rows, _getinitargs_of(query_mask), bytes(answer))),
        ("prove_row_getinitargs",
         (statement, [_getinitargs_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getinitargs",
         (statement, _getinitargs_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getnewargs__ wrapper carries the honest bytes in
        # its pickle new-args tuple; exact type only.
        ("prove_answer_getnewargs",
         (statement, rows, query_mask, _getnewargs_of(bytes(answer)))),
        ("prove_mask_getnewargs",
         (statement, rows, _getnewargs_of(query_mask), bytes(answer))),
        ("prove_row_getnewargs",
         (statement, [_getnewargs_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getnewargs",
         (statement, _getnewargs_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getnewargs_ex__ wrapper carries the honest bytes
        # in its pickle new-args-ex pair; exact type only.
        ("prove_answer_getnewargs_ex",
         (statement, rows, query_mask, _getnewargs_ex_of(bytes(answer)))),
        ("prove_mask_getnewargs_ex",
         (statement, rows, _getnewargs_ex_of(query_mask), bytes(answer))),
        ("prove_row_getnewargs_ex",
         (statement, [_getnewargs_ex_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getnewargs_ex",
         (statement, _getnewargs_ex_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __dir__ wrapper carries the honest bytes in its
        # attribute listing; exact type only.
        ("prove_answer_dir",
         (statement, rows, query_mask, _dir_of(bytes(answer)))),
        ("prove_mask_dir",
         (statement, rows, _dir_of(query_mask), bytes(answer))),
        ("prove_row_dir",
         (statement, [_dir_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_dir",
         (statement, _dir_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getinitargs_ex__ wrapper carries the honest bytes in
        # its (args, kwargs) pair; exact type only.
        ("prove_answer_getinitargs_ex",
         (statement, rows, query_mask,
          _getinitargs_ex_of(bytes(answer)))),
        ("prove_mask_getinitargs_ex",
         (statement, rows, _getinitargs_ex_of(query_mask),
          bytes(answer))),
        ("prove_row_getinitargs_ex",
         (statement, [_getinitargs_ex_of(row) for row in rows],
          query_mask, bytes(answer))),
        ("prove_records_getinitargs_ex",
         (statement, _getinitargs_ex_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __sizeof__ wrapper aliases the honest bytes as a
        # big-endian integer size; exact type only.
        ("prove_answer_sizeof",
         (statement, rows, query_mask, _sizeof_of(bytes(answer)))),
        ("prove_mask_sizeof",
         (statement, rows, _sizeof_of(query_mask), bytes(answer))),
        ("prove_row_sizeof",
         (statement, [_sizeof_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_sizeof",
         (statement, _sizeof_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __length_hint__ wrapper aliases the honest bytes as a
        # big-endian integer hint; exact type only.
        ("prove_answer_length_hint",
         (statement, rows, query_mask, _length_hint_of(bytes(answer)))),
        ("prove_mask_length_hint",
         (statement, rows, _length_hint_of(query_mask), bytes(answer))),
        ("prove_row_length_hint",
         (statement, [_length_hint_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_length_hint",
         (statement, _length_hint_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __get__ descriptor wrapper aliases the honest bytes
        # under descriptor access; exact type only.
        ("prove_answer_descriptor",
         (statement, rows, query_mask, _descriptor_of(bytes(answer)))),
        ("prove_mask_descriptor",
         (statement, rows, _descriptor_of(query_mask), bytes(answer))),
        ("prove_row_descriptor",
         (statement, [_descriptor_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_descriptor",
         (statement, _descriptor_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __set_name__ hook wrapper aliases the honest bytes
        # under descriptor naming; exact type only.
        ("prove_answer_set_name",
         (statement, rows, query_mask, _set_name_of(bytes(answer)))),
        ("prove_mask_set_name",
         (statement, rows, _set_name_of(query_mask), bytes(answer))),
        ("prove_row_set_name",
         (statement, [_set_name_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_set_name",
         (statement, _set_name_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __init_subclass__ hook wrapper aliases the honest
        # bytes under subclass initialization; exact type only.
        ("prove_answer_init_subclass",
         (statement, rows, query_mask, _init_subclass_of(bytes(answer)))),
        ("prove_mask_init_subclass",
         (statement, rows, _init_subclass_of(query_mask), bytes(answer))),
        ("prove_row_init_subclass",
         (statement, [_init_subclass_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_init_subclass",
         (statement, _init_subclass_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __class_getitem__ hook wrapper aliases the honest
        # bytes under generic aliasing; exact type only.
        ("prove_answer_class_getitem",
         (statement, rows, query_mask, _class_getitem_of(bytes(answer)))),
        ("prove_mask_class_getitem",
         (statement, rows, _class_getitem_of(query_mask), bytes(answer))),
        ("prove_row_class_getitem",
         (statement, [_class_getitem_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_class_getitem",
         (statement, _class_getitem_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __mro_entries__ hook wrapper aliases the honest
        # bytes under class creation; exact type only.
        ("prove_answer_mro_entries",
         (statement, rows, query_mask, _mro_entries_of(bytes(answer)))),
        ("prove_mask_mro_entries",
         (statement, rows, _mro_entries_of(query_mask), bytes(answer))),
        ("prove_row_mro_entries",
         (statement, [_mro_entries_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_mro_entries",
         (statement, _mro_entries_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A descriptor __set__/__delete__ wrapper aliases the
        # honest bytes under the descriptor protocol; exact
        # type only.
        ("prove_answer_descriptor_set",
         (statement, rows, query_mask, _descriptor_set_of(bytes(answer)))),
        ("prove_mask_descriptor_set",
         (statement, rows, _descriptor_set_of(query_mask), bytes(answer))),
        ("prove_row_descriptor_set",
         (statement, [_descriptor_set_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_descriptor_set",
         (statement, _descriptor_set_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # An __instancecheck__/__subclasscheck__ wrapper aliases
        # the honest bytes under the isinstance protocol; exact
        # type only.
        ("prove_answer_instance_check",
         (statement, rows, query_mask, _instance_check_of(bytes(answer)))),
        ("prove_mask_instance_check",
         (statement, rows, _instance_check_of(query_mask), bytes(answer))),
        ("prove_row_instance_check",
         (statement, [_instance_check_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_instance_check",
         (statement, _instance_check_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __subclasshook__ wrapper aliases the honest bytes
        # under the subclass protocol; exact type only.
        ("prove_answer_subclass_hook",
         (statement, rows, query_mask, _subclass_hook_of(bytes(answer)))),
        ("prove_mask_subclass_hook",
         (statement, rows, _subclass_hook_of(query_mask), bytes(answer))),
        ("prove_row_subclass_hook",
         (statement, [_subclass_hook_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_subclass_hook",
         (statement, _subclass_hook_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __prepare__ wrapper aliases the honest bytes
        # under the metaclass prepare protocol; exact type only.
        ("prove_answer_prepare",
         (statement, rows, query_mask, _prepare_of(bytes(answer)))),
        ("prove_mask_prepare",
         (statement, rows, _prepare_of(query_mask), bytes(answer))),
        ("prove_row_prepare",
         (statement, [_prepare_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_prepare",
         (statement, _prepare_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __setattr__ wrapper aliases the honest bytes
        # under the attribute-assignment protocol; exact type only.
        ("prove_answer_setattr",
         (statement, rows, query_mask, _setattr_of(bytes(answer)))),
        ("prove_mask_setattr",
         (statement, rows, _setattr_of(query_mask), bytes(answer))),
        ("prove_row_setattr",
         (statement, [_setattr_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_setattr",
         (statement, _setattr_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __delattr__ wrapper aliases the honest bytes
        # under the attribute-deletion protocol; exact type only.
        ("prove_answer_delattr",
         (statement, rows, query_mask, _delattr_of(bytes(answer)))),
        ("prove_mask_delattr",
         (statement, rows, _delattr_of(query_mask), bytes(answer))),
        ("prove_row_delattr",
         (statement, [_delattr_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_delattr",
         (statement, _delattr_of(b"".join(rows)), query_mask,
          bytes(answer))),
        # A __getattr__ wrapper aliases the honest bytes
        # under the attribute-access protocol; exact type only.
        ("prove_answer_getattr",
         (statement, rows, query_mask, _getattr_of(bytes(answer)))),
        ("prove_mask_getattr",
         (statement, rows, _getattr_of(query_mask), bytes(answer))),
        ("prove_row_getattr",
         (statement, [_getattr_of(row) for row in rows], query_mask,
          bytes(answer))),
        ("prove_records_getattr",
         (statement, _getattr_of(b"".join(rows)), query_mask,
          bytes(answer))),
    ):
        try:
            bad_proof = prove(*prove_args)
        except Exception:
            report["tamper_rejected"][name] = True
            continue
        # prove() contract holds on every call, not only the honest
        # one: a non-bytes/empty/oversized proof from a dishonest
        # prove is a contract violation even if verify rejects it --
        # a real verifier downstream may coerce or allocate on it.
        if (not isinstance(bad_proof, bytes) or not bad_proof
                or len(bad_proof) > bound):
            report["tamper_rejected"][name] = False
            continue
        try:
            verify(statement, bad_proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    # Cross-request / cross-snapshot replay: an honest proof for this
    # statement must not verify against a fresh statement over the
    # same database and mask with a new nonce or a later snapshot
    # sequence. The nonce/sequence tamper cases above forge fields;
    # these replay the proof against independently built statements,
    # which is the actual attack a replica mounting an old answer
    # would run.
    for name, replay_statement in (
        ("replay_fresh_nonce", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence, record_count=statement.record_count,
            record_bytes=width, query_mask=query_mask,
            answer=bytes(answer),
            request_nonce=_flip(statement.request_nonce))),
        ("replay_later_snapshot", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence + 1,
            record_count=statement.record_count, record_bytes=width,
            query_mask=query_mask, answer=bytes(answer),
            request_nonce=request_nonce)),
        # Same nonce/snapshot but a different answer or query: the
        # proof is bound to the exact answer/mask digests, so a
        # replica cannot re-present it for another result set.
        # Earlier snapshot too: a proof for sequence N must not
        # verify as sequence N-1 (rollback replay), when N >= 1.
        *(() if snapshot_sequence < 1 else
          (("replay_earlier_snapshot", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence - 1,
            record_count=statement.record_count, record_bytes=width,
            query_mask=query_mask, answer=bytes(answer),
            request_nonce=request_nonce)),)),
        ("replay_different_answer", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence,
            record_count=statement.record_count, record_bytes=width,
            query_mask=query_mask,
            answer=bytes([answer[0] ^ 1]) + bytes(answer[1:]),
            request_nonce=request_nonce)),
        ("replay_different_mask", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence,
            record_count=statement.record_count, record_bytes=width,
            query_mask=bytes([query_mask[0] ^ 1]) + query_mask[1:],
            answer=bytes(answer),
            request_nonce=request_nonce)),
        # Independently built statements over a different snapshot
        # root or record width: the proof binds the exact root and
        # width, so a replica cannot re-present it for another
        # snapshot or a padded record layout.
        ("replay_different_root", build_answer_statement(
            merkle_root=_flip(statement.merkle_root),
            snapshot_sequence=snapshot_sequence,
            record_count=statement.record_count, record_bytes=width,
            query_mask=query_mask, answer=bytes(answer),
            request_nonce=request_nonce)),
        ("replay_different_count", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence,
            record_count=statement.record_count + 1,
            record_bytes=width, query_mask=query_mask,
            answer=bytes(answer),
            request_nonce=request_nonce)),
        ("replay_different_width", build_answer_statement(
            merkle_root=statement.merkle_root,
            snapshot_sequence=snapshot_sequence,
            record_count=statement.record_count,
            record_bytes=width + 1,
            query_mask=query_mask, answer=bytes(answer) + b"\x00",
            request_nonce=request_nonce)),
    ):
        try:
            verify(replay_statement, proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    # Replay under a forged statement version: the honest proof must
    # not verify when the version field is past validation.
    try:
        verify(forged_version, proof)
        report["tamper_rejected"]["replay_forged_version"] = False
    except Exception:
        report["tamper_rejected"]["replay_forged_version"] = True
    # Cross-backend replay: a proof minted under one construction /
    # key / domain must not verify under another. A replica could
    # otherwise replay proofs across deployments that share a
    # statement format but not a trust domain. Both directions are
    # checked; an unavailable cross backend does not satisfy the
    # case (reported not-rejected, never faked).
    if cross_backend is not None:
        if cross_backend is backend:
            raise ValueError("cross_backend must be a distinct backend")
        rejected = True
        try:
            if cross_backend.verify(statement, proof) is not None:
                raise TypeError("verify() must return None")
            rejected = False
        except Exception:
            pass
        try:
            cross_proof = cross_backend.prove(
                statement, rows, query_mask, bytes(answer))
        except Exception:
            rejected = False
        else:
            # Same prove() contract on the cross backend: malformed
            # or oversized cross proof is not a rejected replay, it
            # is a non-conforming prover.
            cross_bound = cross_backend.max_proof_bytes
            if (isinstance(cross_bound, bool)
                    or not isinstance(cross_bound, int)
                    or cross_bound <= 0
                    or not isinstance(cross_proof, bytes)
                    or not cross_proof
                    or len(cross_proof) > cross_bound):
                rejected = False
            try:
                verify(statement, cross_proof)
                rejected = False
            except Exception:
                pass
        report["tamper_rejected"]["cross_backend_proof"] = rejected
    # Final input-mutation recheck: the honest-run snapshot above
    # cannot see a backend that only mutates records/statement
    # during the tamper/dishonest-prover calls below it.
    report["tamper_rejected"]["input_mutation"] = bool(
        report["tamper_rejected"]["input_mutation"]
        and rows == _rows_before
        and statement.canonical_bytes() == _canonical_before)
    # The declared proof bound must be stable for the whole matrix:
    # a backend that shrinks/grows max_proof_bytes mid-evaluation
    # could pass the captured-bound checks while a downstream
    # verifier allocates against a different bound.
    try:
        report["tamper_rejected"]["bound_stable"] = bool(
            backend.max_proof_bytes == bound
            and not isinstance(backend.max_proof_bytes, bool))
    except Exception:
        report["tamper_rejected"]["bound_stable"] = False
    report["within_budget"] = bool(
        (proof_byte_budget is None
         or report["proof_bytes"] <= proof_byte_budget)
        and (max_prove_ms is None or prove_max_ms[0] <= max_prove_ms)
        and (max_verify_ms is None
             or verify_max_ms[0] <= max_verify_ms))
    report["verify_max_ms"] = verify_max_ms[0]
    report["prove_max_ms"] = prove_max_ms[0]
    report["conforming"] = bool(
        report["honest"] and report["within_budget"]
        and all(report["tamper_rejected"].values()))
    return report
