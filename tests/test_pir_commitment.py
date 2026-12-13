from dataclasses import replace

import pytest

from anonlab.pir_commitment import AuthenticatedSnapshot, InclusionProof, verify_inclusion


def test_inclusion_proofs_verify_for_varied_tree_sizes():
    for count in range(1, 18):
        snapshot = AuthenticatedSnapshot.build([f"record-{i}".encode() for i in range(count)])
        assert len(snapshot.root) == 32
        for index in range(count):
            proof = snapshot.proof(index)
            assert verify_inclusion(snapshot.root, proof)


def test_tampered_record_and_root_are_rejected():
    snapshot = AuthenticatedSnapshot.build([b"alpha", b"beta", b"gamma"])
    proof = snapshot.proof(1)
    assert not verify_inclusion(snapshot.root, replace(proof, record=b"evil"))
    assert not verify_inclusion(bytes([snapshot.root[0] ^ 1]) + snapshot.root[1:], proof)


def test_wrong_index_path_and_malformed_proofs_are_rejected():
    snapshot = AuthenticatedSnapshot.build([b"a", b"b", b"c", b"d"])
    proof = snapshot.proof(2)
    assert not verify_inclusion(snapshot.root, replace(proof, index=1))
    assert not verify_inclusion(snapshot.root, replace(proof, siblings=proof.siblings[:-1]))
    assert not verify_inclusion(snapshot.root, replace(proof, siblings=(("sideways", b"x" * 32),) + proof.siblings[1:]))


def test_empty_snapshot_has_stable_root_but_no_proofs():
    empty = AuthenticatedSnapshot.build([])
    assert empty.record_count == 0
    assert len(empty.root) == 32
    with pytest.raises(IndexError):
        empty.proof(0)
    assert not verify_inclusion(empty.root, InclusionProof(0, 0, b"", ()))


def test_snapshot_is_bound_to_record_order_and_position():
    first = AuthenticatedSnapshot.build([b"a", b"b"])
    reordered = AuthenticatedSnapshot.build([b"b", b"a"])
    assert first.root != reordered.root
    assert not verify_inclusion(reordered.root, first.proof(0))


def test_wrong_side_sibling_does_not_verify():
    from anonlab.pir_commitment import _leaf, _node
    snapshot = AuthenticatedSnapshot.build([b"A", b"B"])
    proof = snapshot.proof(0)
    crafted_root = _node(proof.siblings[0][1], _leaf(0, b"A"))
    wrong_side = InclusionProof(0, 2, b"A", (("left", proof.siblings[0][1]),))
    assert not verify_inclusion(crafted_root, wrong_side)
    assert not verify_inclusion(snapshot.root, InclusionProof(True, 2, b"A", proof.siblings))


def test_build_rejects_coerced_and_oversized_records():
    # bytes(5) / iterating a bytes object would silently commit to fabricated
    # zero-filled records instead of the caller's data.
    for bad in (b"abc", [5], ["record"], [bytearray(b"a")], None):
        with pytest.raises(ValueError):
            AuthenticatedSnapshot.build(bad)
    with pytest.raises(ValueError):
        AuthenticatedSnapshot.build([b"x" * (1024 * 1024 + 1)])
    consumed = 0
    def endless():
        nonlocal consumed
        while True:
            consumed += 1
            yield b"r"
    with pytest.raises(ValueError):
        AuthenticatedSnapshot.build(endless())
    assert consumed <= 65_537


def test_proof_and_verify_reject_out_of_bounds_claims():
    snapshot = AuthenticatedSnapshot.build([b"a", b"b"])
    with pytest.raises((IndexError, ValueError)):
        snapshot.proof(True)
    proof = snapshot.proof(0)
    assert not verify_inclusion(snapshot.root, replace(proof, record=b"x" * (1024 * 1024 + 1)))
    assert not verify_inclusion(snapshot.root, replace(proof, record_count=65_537))


def test_huge_record_count_proof_is_rejected_without_iterative_halving():
    # record_count is untrusted proof metadata: a compact huge integer
    # (1 << 120_000) must fail closed immediately (bounded record_count),
    # never burn CPU in depth computation before rejection.
    import time

    proof = InclusionProof(0, 1 << 120_000, b"x", ())
    started = time.perf_counter()
    assert not verify_inclusion(bytes(32), proof)
    assert time.perf_counter() - started < 1.0


def _statement_fixture():
    from anonlab.pir_commitment import build_answer_statement

    records = [b"alpha\x00\x00\x00", b"beta\x00\x00\x00\x00", b"gamma\x00\x00\x00"]
    snapshot = AuthenticatedSnapshot.build(records)
    answer = bytes(a ^ b for a, b in zip(records[0], records[2]))
    statement = build_answer_statement(
        merkle_root=snapshot.root, snapshot_sequence=7, record_count=3,
        record_bytes=8, query_mask=bytes([0b101]), answer=answer,
        request_nonce=bytes(range(32)),
    )
    return records, snapshot, answer, statement


def test_answer_statement_matches_fixed_vector():
    # Characterization vector for the draft statement encoding (issues
    # #2/#9 preparation): a future proof backend must reproduce this exact
    # binding, or bump STATEMENT_VERSION deliberately. This is not a proof.
    _, snapshot, answer, statement = _statement_fixture()
    assert snapshot.root.hex() == (
        "707ac3e247843619ebab8312fde32131bee6da650b0d1d82b6793cb75f764937"
    )
    assert answer.hex() == "060d1d0500000000"
    assert len(statement.canonical_bytes()) == 184
    assert statement.digest().hex() == (
        "0fb958161e9b3ab01f3aa6571bfd5ce195f8ea2d2e7fdf77f95714a0ce037c7a"
    )


def test_answer_statement_digest_binds_every_field():
    _, _, _, statement = _statement_fixture()
    variants = [
        replace(statement, snapshot_sequence=8),
        replace(statement, record_count=4),
        replace(statement, record_bytes=9),
        replace(statement, merkle_root=bytes(32)),
        replace(statement, query_mask_digest=bytes(32)),
        replace(statement, answer_digest=bytes(32)),
        replace(statement, request_nonce=bytes(32)),
    ]
    digests = {statement.digest()} | {variant.digest() for variant in variants}
    assert len(digests) == len(variants) + 1


def test_answer_statement_rejects_malformed_inputs():
    from anonlab.pir_commitment import PirAnswerStatement, build_answer_statement

    _, snapshot, answer, statement = _statement_fixture()
    base = dict(
        merkle_root=snapshot.root, snapshot_sequence=7, record_count=3,
        record_bytes=8, query_mask=bytes([0b101]), answer=answer,
        request_nonce=bytes(range(32)),
    )
    bad = [
        {**base, "query_mask": bytes([0b1000])},       # padding bit set
        {**base, "query_mask": b"\x05\x00"},           # wrong mask length
        {**base, "query_mask": bytearray([0b101])},    # coerced type
        {**base, "answer": answer[:-1]},               # wrong answer width
        {**base, "record_count": 0},
        {**base, "record_count": True},
        {**base, "record_count": 65_537},
        {**base, "record_bytes": 0},
        {**base, "snapshot_sequence": -1},
        {**base, "snapshot_sequence": 1 << 63},
        {**base, "request_nonce": bytes(31)},
        {**base, "merkle_root": bytes(31)},
    ]
    for kwargs in bad:
        with pytest.raises(ValueError):
            build_answer_statement(**kwargs)
    with pytest.raises(ValueError):
        replace(statement, version=2)
    with pytest.raises(ValueError):
        PirAnswerStatement(
            merkle_root=snapshot.root, snapshot_sequence=7, record_count=3,
            record_bytes=8, query_mask_digest=b"short",
            answer_digest=statement.answer_digest,
            request_nonce=bytes(range(32)),
        )


def test_answer_relation_reference_red_team_matrix():
    # Design doc section 7 cases, at relation level: honest passes, every
    # single-field tamper fails. This checker needs the full database and
    # is a specification oracle, not a client verifier or a ZK proof.
    from anonlab.pir_commitment import build_answer_statement, check_answer_relation_reference

    records, snapshot, answer, statement = _statement_fixture()
    mask = bytes([0b101])
    assert check_answer_relation_reference(statement, records, mask, answer)
    flipped = bytes([answer[0] ^ 1]) + answer[1:]
    assert not check_answer_relation_reference(statement, records, mask, flipped)
    # Proof/statement for a different mask, root, epoch or nonce.
    other_mask = bytes([0b010])
    assert not check_answer_relation_reference(statement, records, other_mask, answer)
    # Sequence/nonce are bound by the statement digest (a proof must cover
    # them); the relation oracle alone cannot authenticate the epoch --
    # that is the signed manifest/checkpoint's job, checked separately.
    assert replace(statement, snapshot_sequence=8).digest() != statement.digest()
    assert replace(statement, request_nonce=bytes(32)).digest() != statement.digest()
    stale = build_answer_statement(
        merkle_root=AuthenticatedSnapshot.build(records[::-1]).root,
        snapshot_sequence=7, record_count=3, record_bytes=8,
        query_mask=mask, answer=answer, request_nonce=bytes(range(32)),
    )
    assert not check_answer_relation_reference(stale, records, mask, answer)
    assert stale.digest() != statement.digest()
    # Malformed shapes fail closed without exceptions.
    assert not check_answer_relation_reference(statement, records, bytes([0b1000]), answer)
    assert not check_answer_relation_reference(statement, records[:2], mask, answer)
    assert not check_answer_relation_reference(statement, [b"short"] * 3, mask, answer)
    assert not check_answer_relation_reference(statement, b"not-records", mask, answer)
    assert not check_answer_relation_reference("statement", records, mask, answer)
    assert not check_answer_relation_reference(statement, records, mask, answer[:-1])
    # A statement whose digests were forged after construction.
    forged = replace(statement, answer_digest=bytes(32))
    assert not check_answer_relation_reference(forged, records, mask, answer)


def test_no_proof_backend_accepts_anything_yet():
    # Fail-closed placeholder: until a reviewed construction is selected,
    # proving and verifying must raise, never silently succeed (design s.6).
    from anonlab.pir_commitment import AnswerProofBackend, ProofBackendUnavailable

    records, _, answer, statement = _statement_fixture()
    backend = AnswerProofBackend()
    with pytest.raises(ProofBackendUnavailable):
        backend.prove(statement, records, bytes([0b101]), answer)
    with pytest.raises(ProofBackendUnavailable):
        backend.verify(statement, b"")
    with pytest.raises(ProofBackendUnavailable):
        backend.verify(statement, b"\x00" * 64)


def test_statement_canonical_roundtrip_and_strict_parse():
    from anonlab.pir_commitment import PirAnswerStatement

    _, _, _, statement = _statement_fixture()
    raw = statement.canonical_bytes()
    assert PirAnswerStatement.from_canonical_bytes(raw) == statement
    for bad in (raw[:-1], raw + b"\x00", b"X" + raw[1:], "statement", None):
        with pytest.raises(ValueError):
            PirAnswerStatement.from_canonical_bytes(bad)
    # A forged field inside otherwise canonical bytes is re-validated.
    forged = bytearray(raw)
    forged[-104:-96] = (0).to_bytes(8, "big")  # record_bytes = 0
    with pytest.raises(ValueError):
        PirAnswerStatement.from_canonical_bytes(bytes(forged))


def test_backend_conformance_reports_unavailable_honestly():
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        AnswerProofBackend(), records, bytes([0b101]))
    assert report["unavailable"] is True
    assert report["honest"] is False
    assert report.get("conforming") is not True


def test_backend_conformance_harness_catches_tampering():
    # Test-only HMAC backend (NOT a proof system, never in production
    # code): it exists to prove the harness itself detects tampering,
    # so a future real candidate is measured by a working gate.
    import hashlib
    import hmac as hmac_module

    from anonlab.pir_commitment import (
        AnswerProofBackend, check_answer_relation_reference,
        evaluate_backend_conformance,
    )

    class HmacTestBackend(AnswerProofBackend):
        max_proof_bytes = 64
        _key = b"test-only-key"

        def prove(self, statement, records, query_mask, answer):
            if not check_answer_relation_reference(
                    statement, records, query_mask, answer):
                raise ValueError("relation does not hold")
            return hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()

        def verify(self, statement, proof):
            if not isinstance(proof, bytes) or len(proof) > self.max_proof_bytes:
                raise ValueError("proof size")
            expected = hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()
            if not hmac_module.compare_digest(proof, expected):
                raise ValueError("proof mismatch")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        HmacTestBackend(), records, bytes([0b101]))
    assert report["honest"] is True
    assert report["proof_bytes"] == 32
    assert all(report["tamper_rejected"].values()), report
    assert report["conforming"] is True
