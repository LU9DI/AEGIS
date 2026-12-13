"""Experimental authenticated-database commitments for AEGIS PIR research.

This module provides Merkle inclusion proofs as a building block only. A proof
reveals the record index and therefore MUST NOT be attached to the private PIR
query path. It authenticates a record against a root; it does not prove that a
replica computed a PIR answer correctly.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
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
        validate_query_mask(statement.record_count, query_mask)
        if not isinstance(answer, bytes) or len(answer) != statement.record_bytes:
            return False
        if not hmac.compare_digest(
            _HASH(_QUERY_DOMAIN + query_mask).digest(), statement.query_mask_digest
        ):
            return False
        if not hmac.compare_digest(
            _HASH(_ANSWER_DOMAIN + answer).digest(), statement.answer_digest
        ):
            return False
        rows = list(records) if not isinstance(records, (bytes, bytearray, str)) else None
        if rows is None or len(rows) != statement.record_count:
            return False
        if any(not isinstance(row, bytes) or len(row) != statement.record_bytes for row in rows):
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


def evaluate_backend_conformance(
    backend: AnswerProofBackend, records: Iterable[bytes],
    query_mask: bytes, *, snapshot_sequence: int = 0,
    request_nonce: bytes = bytes(REQUEST_NONCE_BYTES),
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
    }
    try:
        started = time.perf_counter()
        proof = backend.prove(statement, rows, query_mask, bytes(answer))
        report["prove_ms"] = (time.perf_counter() - started) * 1e3
    except ProofBackendUnavailable:
        report["unavailable"] = True
        return report
    if not isinstance(proof, bytes) or len(proof) > backend.max_proof_bytes:
        report["tamper_rejected"]["oversized_proof"] = False
        return report
    report["proof_bytes"] = len(proof)
    started = time.perf_counter()
    try:
        backend.verify(statement, proof)
        report["honest"] = True
    except Exception:
        report["honest"] = False
    report["verify_ms"] = (time.perf_counter() - started) * 1e3
    from dataclasses import replace as _replace
    tampered = {
        "wrong_root": _replace(statement, merkle_root=bytes(32)),
        "wrong_sequence": _replace(
            statement, snapshot_sequence=snapshot_sequence + 1),
        "wrong_nonce": _replace(statement, request_nonce=bytes([1]) * REQUEST_NONCE_BYTES),
        "wrong_answer_digest": _replace(statement, answer_digest=bytes(32)),
        "wrong_query_digest": _replace(
            statement, query_mask_digest=bytes(32)),
        "wrong_record_count": _replace(
            statement, record_count=len(rows) + 1),
        "wrong_record_bytes": _replace(
            statement, record_bytes=width + 1),
    }
    for name, forged in tampered.items():
        try:
            backend.verify(forged, proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    for name, bad_proof in (
        ("truncated_proof", proof[:-1] if proof else b"\x00"),
        ("oversized_proof", proof + b"\x00" * (backend.max_proof_bytes + 1)),
        ("empty_proof", b""),
    ):
        try:
            backend.verify(statement, bad_proof)
            report["tamper_rejected"][name] = False
        except Exception:
            report["tamper_rejected"][name] = True
    report["conforming"] = bool(
        report["honest"] and all(report["tamper_rejected"].values()))
    return report
