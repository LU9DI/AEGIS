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
        AnswerProofBackend, PirAnswerStatement,
        check_answer_relation_reference, evaluate_backend_conformance,
    )

    class HmacTestBackend(AnswerProofBackend):
        max_proof_bytes = 64
        _key = b"test-only-key"

        def prove(self, statement, records, query_mask, answer):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            if not check_answer_relation_reference(
                    statement, records, query_mask, answer):
                raise ValueError("relation does not hold")
            return hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()

        def verify(self, statement, proof):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            # Re-validate fields: forged version bypasses dataclass init.
            PirAnswerStatement(
                merkle_root=statement.merkle_root,
                snapshot_sequence=statement.snapshot_sequence,
                record_count=statement.record_count,
                record_bytes=statement.record_bytes,
                query_mask_digest=statement.query_mask_digest,
                answer_digest=statement.answer_digest,
                request_nonce=statement.request_nonce,
                version=statement.version)
            if not isinstance(proof, bytes) or len(proof) > self.max_proof_bytes:
                raise ValueError("proof size")
            expected = hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()
            if not hmac_module.compare_digest(proof, expected):
                raise ValueError("proof mismatch")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        HmacTestBackend(), records, bytes([0b101]),
        snapshot_sequence=7)
    assert report["honest"] is True
    assert report["proof_bytes"] == 32
    assert report["tamper_rejected"]["prove_forged_sequence"] is True
    assert report["tamper_rejected"]["prove_forged_root"] is True
    assert report["tamper_rejected"]["prove_forged_nonce"] is True
    assert report["tamper_rejected"]["prove_forged_digest"] is True
    assert report["tamper_rejected"]["prove_forged_count"] is True
    assert report["tamper_rejected"]["prove_forged_query"] is True
    assert report["tamper_rejected"]["prove_forged_width"] is True
    assert report["tamper_rejected"]["prove_forged_version"] is True
    assert report["tamper_rejected"]["replay_forged_version"] is True
    assert report["tamper_rejected"]["prove_duck_statement"] is True
    assert report["tamper_rejected"]["prove_answer_bytearray"] is True
    assert report["tamper_rejected"]["prove_mask_bytearray"] is True
    assert report["tamper_rejected"]["prove_records_bytearray"] is True
    assert report["tamper_rejected"]["prove_row_bytearray"] is True
    assert report["tamper_rejected"]["prove_answer_memoryview"] is True
    assert report["tamper_rejected"]["prove_mask_memoryview"] is True
    assert report["tamper_rejected"]["prove_row_memoryview"] is True
    assert report["tamper_rejected"]["prove_records_tuple"] is True
    assert report["tamper_rejected"]["prove_answer_list"] is True
    assert report["tamper_rejected"]["prove_mask_list"] is True
    assert report["tamper_rejected"]["prove_answer_bytes_subclass"] is True
    assert report["tamper_rejected"]["prove_mask_bytes_subclass"] is True
    assert report["tamper_rejected"]["prove_row_bytes_subclass"] is True
    assert report["tamper_rejected"]["prove_records_list_subclass"] is True
    assert report["tamper_rejected"]["prove_answer_tuple"] is True
    assert report["tamper_rejected"]["prove_mask_tuple"] is True
    assert report["tamper_rejected"]["prove_row_tuple"] is True
    assert report["tamper_rejected"]["prove_row_list"] is True
    assert report["tamper_rejected"]["prove_records_generator"] is True
    assert report["tamper_rejected"]["prove_answer_generator"] is True
    assert report["tamper_rejected"]["prove_mask_generator"] is True
    assert report["tamper_rejected"]["prove_row_generator"] is True
    assert report["tamper_rejected"]["prove_answer_set"] is True
    assert report["tamper_rejected"]["prove_mask_frozenset"] is True
    assert report["tamper_rejected"]["prove_row_set"] is True
    assert report["tamper_rejected"]["prove_records_frozenset"] is True
    assert report["tamper_rejected"]["prove_answer_dict"] is True
    assert report["tamper_rejected"]["prove_mask_dict"] is True
    assert report["tamper_rejected"]["prove_row_dict"] is True
    assert report["tamper_rejected"]["prove_records_dict"] is True
    assert report["tamper_rejected"]["prove_answer_deque"] is True
    assert report["tamper_rejected"]["prove_mask_deque"] is True
    assert report["tamper_rejected"]["prove_row_deque"] is True
    assert report["tamper_rejected"]["prove_records_deque"] is True
    assert report["tamper_rejected"]["prove_answer_array"] is True
    assert report["tamper_rejected"]["prove_mask_array"] is True
    assert report["tamper_rejected"]["prove_row_array"] is True
    assert report["tamper_rejected"]["prove_records_array"] is True
    assert report["tamper_rejected"]["prove_answer_array_wrapper"] is True
    assert report["tamper_rejected"]["prove_mask_array_wrapper"] is True
    assert report["tamper_rejected"]["prove_row_array_wrapper"] is True
    assert report["tamper_rejected"]["prove_records_array_wrapper"] is True
    assert report["tamper_rejected"]["prove_answer_userlist"] is True
    assert report["tamper_rejected"]["prove_mask_userlist"] is True
    assert report["tamper_rejected"]["prove_row_userlist"] is True
    assert report["tamper_rejected"]["prove_records_userlist"] is True
    assert report["tamper_rejected"]["prove_answer_userstring"] is True
    assert report["tamper_rejected"]["prove_mask_userstring"] is True
    assert report["tamper_rejected"]["prove_row_userstring"] is True
    assert report["tamper_rejected"]["prove_records_userstring"] is True
    assert report["tamper_rejected"]["prove_answer_userdict"] is True
    assert report["tamper_rejected"]["prove_mask_userdict"] is True
    assert report["tamper_rejected"]["prove_row_userdict"] is True
    assert report["tamper_rejected"]["prove_records_userdict"] is True
    assert report["tamper_rejected"]["prove_answer_ordereddict"] is True
    assert report["tamper_rejected"]["prove_mask_ordereddict"] is True
    assert report["tamper_rejected"]["prove_row_ordereddict"] is True
    assert report["tamper_rejected"]["prove_records_ordereddict"] is True
    assert report["tamper_rejected"]["prove_answer_counter"] is True
    assert report["tamper_rejected"]["prove_mask_counter"] is True
    assert report["tamper_rejected"]["prove_row_counter"] is True
    assert report["tamper_rejected"]["prove_records_counter"] is True
    assert report["tamper_rejected"]["prove_answer_defaultdict"] is True
    assert report["tamper_rejected"]["prove_mask_defaultdict"] is True
    assert report["tamper_rejected"]["prove_row_defaultdict"] is True
    assert report["tamper_rejected"]["prove_records_defaultdict"] is True
    assert report["tamper_rejected"]["prove_answer_chainmap"] is True
    assert report["tamper_rejected"]["prove_mask_chainmap"] is True
    assert report["tamper_rejected"]["prove_row_chainmap"] is True
    assert report["tamper_rejected"]["prove_records_chainmap"] is True
    assert report["tamper_rejected"]["prove_answer_mappingproxy"] is True
    assert report["tamper_rejected"]["prove_mask_mappingproxy"] is True
    assert report["tamper_rejected"]["prove_row_mappingproxy"] is True
    assert report["tamper_rejected"]["prove_records_mappingproxy"] is True
    assert report["tamper_rejected"]["prove_answer_weakrefproxy"] is True
    assert report["tamper_rejected"]["prove_mask_weakrefproxy"] is True
    assert report["tamper_rejected"]["prove_row_weakrefproxy"] is True
    assert report["tamper_rejected"]["prove_records_weakrefproxy"] is True
    assert report["tamper_rejected"]["prove_answer_chain"] is True
    assert report["tamper_rejected"]["prove_answer_islice"] is True
    assert report["tamper_rejected"]["prove_answer_map"] is True
    assert report["tamper_rejected"]["prove_answer_filter"] is True
    assert report["tamper_rejected"]["prove_answer_iter"] is True
    assert report["tamper_rejected"]["prove_answer_mmap"] is True
    assert report["tamper_rejected"]["prove_answer_ctypes"] is True
    assert report["tamper_rejected"]["prove_answer_bytesio"] is True
    assert report["tamper_rejected"]["prove_answer_buffered"] is True
    assert report["tamper_rejected"]["prove_answer_gzip"] is True
    assert report["tamper_rejected"]["prove_answer_bz2"] is True
    assert report["tamper_rejected"]["prove_answer_lzma"] is True
    assert report["tamper_rejected"]["prove_answer_zip"] is True
    assert report["tamper_rejected"]["prove_answer_tar"] is True
    assert report["tamper_rejected"]["prove_answer_textio"] is True
    assert report["tamper_rejected"]["prove_answer_stringio"] is True
    assert report["tamper_rejected"]["prove_answer_spooled"] is True
    assert report["tamper_rejected"]["prove_answer_tempfile"] is True
    assert report["tamper_rejected"]["prove_answer_zlib"] is True
    assert report["tamper_rejected"]["prove_answer_bz2decomp"] is True
    assert report["tamper_rejected"]["prove_answer_lzmadecomp"] is True
    assert report["tamper_rejected"]["prove_answer_memorybio"] is True
    assert report["tamper_rejected"]["prove_answer_pipe"] is True
    assert report["tamper_rejected"]["prove_answer_socketpair"] is True
    assert report["tamper_rejected"]["prove_mask_chain"] is True
    assert report["tamper_rejected"]["prove_mask_islice"] is True
    assert report["tamper_rejected"]["prove_mask_map"] is True
    assert report["tamper_rejected"]["prove_mask_filter"] is True
    assert report["tamper_rejected"]["prove_mask_iter"] is True
    assert report["tamper_rejected"]["prove_mask_mmap"] is True
    assert report["tamper_rejected"]["prove_mask_ctypes"] is True
    assert report["tamper_rejected"]["prove_mask_bytesio"] is True
    assert report["tamper_rejected"]["prove_mask_buffered"] is True
    assert report["tamper_rejected"]["prove_mask_gzip"] is True
    assert report["tamper_rejected"]["prove_mask_bz2"] is True
    assert report["tamper_rejected"]["prove_mask_lzma"] is True
    assert report["tamper_rejected"]["prove_mask_zip"] is True
    assert report["tamper_rejected"]["prove_mask_tar"] is True
    assert report["tamper_rejected"]["prove_mask_textio"] is True
    assert report["tamper_rejected"]["prove_mask_stringio"] is True
    assert report["tamper_rejected"]["prove_mask_spooled"] is True
    assert report["tamper_rejected"]["prove_mask_tempfile"] is True
    assert report["tamper_rejected"]["prove_mask_zlib"] is True
    assert report["tamper_rejected"]["prove_mask_bz2decomp"] is True
    assert report["tamper_rejected"]["prove_mask_lzmadecomp"] is True
    assert report["tamper_rejected"]["prove_mask_memorybio"] is True
    assert report["tamper_rejected"]["prove_mask_pipe"] is True
    assert report["tamper_rejected"]["prove_mask_socketpair"] is True
    assert report["tamper_rejected"]["prove_row_chain"] is True
    assert report["tamper_rejected"]["prove_row_islice"] is True
    assert report["tamper_rejected"]["prove_row_map"] is True
    assert report["tamper_rejected"]["prove_row_filter"] is True
    assert report["tamper_rejected"]["prove_row_iter"] is True
    assert report["tamper_rejected"]["prove_row_mmap"] is True
    assert report["tamper_rejected"]["prove_row_ctypes"] is True
    assert report["tamper_rejected"]["prove_row_bytesio"] is True
    assert report["tamper_rejected"]["prove_row_buffered"] is True
    assert report["tamper_rejected"]["prove_row_gzip"] is True
    assert report["tamper_rejected"]["prove_row_bz2"] is True
    assert report["tamper_rejected"]["prove_row_lzma"] is True
    assert report["tamper_rejected"]["prove_row_zip"] is True
    assert report["tamper_rejected"]["prove_row_tar"] is True
    assert report["tamper_rejected"]["prove_row_textio"] is True
    assert report["tamper_rejected"]["prove_row_stringio"] is True
    assert report["tamper_rejected"]["prove_row_spooled"] is True
    assert report["tamper_rejected"]["prove_row_tempfile"] is True
    assert report["tamper_rejected"]["prove_row_zlib"] is True
    assert report["tamper_rejected"]["prove_row_bz2decomp"] is True
    assert report["tamper_rejected"]["prove_row_lzmadecomp"] is True
    assert report["tamper_rejected"]["prove_row_memorybio"] is True
    assert report["tamper_rejected"]["prove_row_pipe"] is True
    assert report["tamper_rejected"]["prove_row_socketpair"] is True
    assert report["tamper_rejected"]["prove_records_chain"] is True
    assert report["tamper_rejected"]["prove_records_islice"] is True
    assert report["tamper_rejected"]["prove_records_map"] is True
    assert report["tamper_rejected"]["prove_records_filter"] is True
    assert report["tamper_rejected"]["prove_records_iter"] is True
    assert report["tamper_rejected"]["prove_records_mmap"] is True
    assert report["tamper_rejected"]["prove_records_ctypes"] is True
    assert report["tamper_rejected"]["prove_records_bytesio"] is True
    assert report["tamper_rejected"]["prove_records_buffered"] is True
    assert report["tamper_rejected"]["prove_records_gzip"] is True
    assert report["tamper_rejected"]["prove_records_bz2"] is True
    assert report["tamper_rejected"]["prove_records_lzma"] is True
    assert report["tamper_rejected"]["prove_records_zip"] is True
    assert report["tamper_rejected"]["prove_records_tar"] is True
    assert report["tamper_rejected"]["prove_records_textio"] is True
    assert report["tamper_rejected"]["prove_records_stringio"] is True
    assert report["tamper_rejected"]["prove_records_spooled"] is True
    assert report["tamper_rejected"]["prove_records_tempfile"] is True
    assert report["tamper_rejected"]["prove_records_zlib"] is True
    assert report["tamper_rejected"]["prove_records_bz2decomp"] is True
    assert report["tamper_rejected"]["prove_records_lzmadecomp"] is True
    assert report["tamper_rejected"]["prove_records_memorybio"] is True
    assert report["tamper_rejected"]["prove_records_pipe"] is True
    assert report["tamper_rejected"]["prove_records_socketpair"] is True
    assert report["tamper_rejected"]["str_proof"] is True
    assert report["tamper_rejected"]["none_proof"] is True
    assert report["tamper_rejected"]["int_proof"] is True
    assert report["tamper_rejected"]["bool_proof"] is True
    assert report["tamper_rejected"]["float_proof"] is True
    assert report["tamper_rejected"]["list_proof"] is True
    assert report["tamper_rejected"]["tuple_proof"] is True
    assert report["tamper_rejected"]["dict_proof"] is True
    assert report["tamper_rejected"]["set_proof"] is True
    assert report["tamper_rejected"]["replay_different_answer"] is True
    assert report["tamper_rejected"]["replay_different_mask"] is True
    assert report["tamper_rejected"]["replay_different_root"] is True
    assert report["tamper_rejected"]["replay_different_width"] is True
    assert report["tamper_rejected"]["replay_different_count"] is True
    assert report["tamper_rejected"]["replay_earlier_snapshot"] is True
    assert all(report["tamper_rejected"].values()), report
    assert report["conforming"] is True


def test_backend_conformance_tamper_never_equals_honest():
    # Regression: fixed forged values (nonce 0x01..., replay 0x02...)
    # coincided with an honest nonce of the same bytes, turning the
    # tamper case into an honest verification the gate then reported
    # as not rejected. Tamper values are now flips of the real field.
    import hashlib
    import hmac as hmac_module

    from anonlab.pir_commitment import (
        REQUEST_NONCE_BYTES, AnswerProofBackend, PirAnswerStatement,
        check_answer_relation_reference, evaluate_backend_conformance,
    )

    class HmacTestBackend(AnswerProofBackend):
        max_proof_bytes = 64
        _key = b"test-only-key"

        def prove(self, statement, records, query_mask, answer):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            if not check_answer_relation_reference(
                    statement, records, query_mask, answer):
                raise ValueError("relation does not hold")
            return hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()

        def verify(self, statement, proof):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            PirAnswerStatement(
                merkle_root=statement.merkle_root,
                snapshot_sequence=statement.snapshot_sequence,
                record_count=statement.record_count,
                record_bytes=statement.record_bytes,
                query_mask_digest=statement.query_mask_digest,
                answer_digest=statement.answer_digest,
                request_nonce=statement.request_nonce,
                version=statement.version)
            if not isinstance(proof, bytes) or len(proof) > self.max_proof_bytes:
                raise ValueError("proof size")
            expected = hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()
            if not hmac_module.compare_digest(proof, expected):
                raise ValueError("proof mismatch")

    records, _, _, _ = _statement_fixture()
    for nonce_byte in (1, 2):
        report = evaluate_backend_conformance(
            HmacTestBackend(), records, bytes([0b101]),
            request_nonce=bytes([nonce_byte]) * REQUEST_NONCE_BYTES)
        assert report["conforming"] is True, report


def test_backend_conformance_enforces_time_budget_and_nonempty_proof():
    import pytest

    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class AcceptAllBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            return b"x" * 32

        def verify(self, statement, proof):
            return None

    class EmptyProofBackend(AcceptAllBackend):
        def prove(self, statement, records, query_mask, answer):
            return b""

    records, _, _, _ = _statement_fixture()
    # A budget no real prove can meet: reported, never conforming.
    report = evaluate_backend_conformance(
        AcceptAllBackend(), records, bytes([0b101]), max_prove_ms=1e-9)
    assert report["within_budget"] is False
    assert report["conforming"] is False
    # An empty honest proof is not a proof, however verify behaves.
    report = evaluate_backend_conformance(
        EmptyProofBackend(), records, bytes([0b101]))
    assert report["honest"] is False
    assert report["conforming"] is False
    # Budgets themselves are validated fail-closed.
    for bad in (0, -1, float("inf"), True, "fast"):
        with pytest.raises(ValueError):
            evaluate_backend_conformance(
                AcceptAllBackend(), records, bytes([0b101]),
                max_verify_ms=bad)


def test_backend_conformance_enforces_proof_byte_budget():
    import pytest

    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class AcceptAllBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            return b"x" * 32

        def verify(self, statement, proof):
            return None

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        AcceptAllBackend(), records, bytes([0b101]), proof_byte_budget=16)
    assert report["proof_bytes"] == 32
    assert report["within_budget"] is False
    assert report["conforming"] is False
    for bad in (0, -1, True, 1.5, "small"):
        with pytest.raises(ValueError):
            evaluate_backend_conformance(
                AcceptAllBackend(), records, bytes([0b101]),
                proof_byte_budget=bad)


def test_backend_conformance_cross_backend_replay_rejected():
    # A proof minted under one key/domain must not verify under
    # another, in either direction; same-instance cross check is a
    # caller error, and an unavailable cross backend never fakes it.
    import hashlib
    import hmac as hmac_module

    import pytest

    from anonlab.pir_commitment import (
        AnswerProofBackend, PirAnswerStatement,
        check_answer_relation_reference, evaluate_backend_conformance,
    )

    class KeyedBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self, key):
            self._key = key

        def prove(self, statement, records, query_mask, answer):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            if not check_answer_relation_reference(
                    statement, records, query_mask, answer):
                raise ValueError("relation does not hold")
            return hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()

        def verify(self, statement, proof):
            if not isinstance(statement, PirAnswerStatement):
                raise ValueError("statement type")
            PirAnswerStatement(
                merkle_root=statement.merkle_root,
                snapshot_sequence=statement.snapshot_sequence,
                record_count=statement.record_count,
                record_bytes=statement.record_bytes,
                query_mask_digest=statement.query_mask_digest,
                answer_digest=statement.answer_digest,
                request_nonce=statement.request_nonce,
                version=statement.version)
            if not isinstance(proof, bytes) or len(proof) > 64:
                raise ValueError("proof size")
            expected = hmac_module.new(
                self._key, statement.digest(), hashlib.sha256).digest()
            if not hmac_module.compare_digest(proof, expected):
                raise ValueError("proof mismatch")

    records, _, _, _ = _statement_fixture()
    main_backend = KeyedBackend(b"domain-a")
    report = evaluate_backend_conformance(
        main_backend, records, bytes([0b101]),
        cross_backend=KeyedBackend(b"domain-b"))
    assert report["tamper_rejected"]["cross_backend_proof"] is True
    assert report["conforming"] is True, report
    # Same key on both sides is not domain separation: gate must say so.
    report = evaluate_backend_conformance(
        KeyedBackend(b"domain-a"), records, bytes([0b101]),
        cross_backend=KeyedBackend(b"domain-a"))
    assert report["tamper_rejected"]["cross_backend_proof"] is False
    assert report["conforming"] is False
    with pytest.raises(ValueError):
        evaluate_backend_conformance(
            main_backend, records, bytes([0b101]),
            cross_backend=main_backend)


def test_backend_conformance_verify_return_contract():
    # verify() -> None, raising on rejection. A backend returning
    # False instead of raising must not count as honest, and one
    # returning True for tampered statements must not pass either.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class BoolBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            return b"\x01" * 32

        def verify(self, statement, proof):
            return False

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        BoolBackend(), records, bytes([0b101]))
    assert report["honest"] is False
    assert report["conforming"] is False


def test_backend_conformance_input_mutation():
    # A backend mutating records/statement during prove must not
    # conform, even if its proof verifies honestly.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class MutatingBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            records.append(b"smuggled")
            return bytes([1]) * 32

        def verify(self, statement, proof):
            if proof != bytes([1]) * 32:
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        MutatingBackend(), records, bytes([0b101]))
    assert report["tamper_rejected"]["input_mutation"] is False
    assert report["conforming"] is False


def test_backend_conformance_late_input_mutation():
    # Mutation only during a later (dishonest-prover) prove call must
    # still fail the gate: the honest-run snapshot alone cannot see it.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class LateMutatingBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self):
            self.calls = 0

        def prove(self, statement, records, query_mask, answer):
            self.calls += 1
            if self.calls > 1:
                records.append(b"smuggled")
            return bytes([1]) * 32

        def verify(self, statement, proof):
            if proof != bytes([1]) * 32:
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        LateMutatingBackend(), records, bytes([0b101]))
    assert report["tamper_rejected"]["input_mutation"] is False
    assert report["conforming"] is False


def test_backend_conformance_verify_repeat():
    # Stateful verify that accepts once then rejects must not conform.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class FlipFlopBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self):
            self.calls = 0

        def prove(self, statement, records, query_mask, answer):
            return bytes([1]) * 32

        def verify(self, statement, proof):
            self.calls += 1
            if proof != bytes([1]) * 32 or self.calls > 1:
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        FlipFlopBackend(), records, bytes([0b101]))
    assert report["honest"] is True
    assert report["tamper_rejected"]["verify_repeat"] is False
    assert report["conforming"] is False

def test_backend_conformance_prove_contract_every_call():
    # prove() returning non-bytes/oversized on dishonest or cross
    # calls violates the contract even if verify rejects it.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class SloppyProveBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self):
            self.calls = 0

        def prove(self, statement, records, query_mask, answer):
            self.calls += 1
            if self.calls == 1:
                return bytes([1]) * 32
            return bytearray(bytes([1]) * 32)

        def verify(self, statement, proof):
            if proof != bytes([1]) * 32 or not isinstance(proof, bytes):
                raise ValueError("bad proof")

    class OversizedCrossBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            return bytes([2]) * 65

        def verify(self, statement, proof):
            raise ValueError("foreign proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        SloppyProveBackend(), records, bytes([0b101]),
        cross_backend=OversizedCrossBackend())
    assert report["honest"] is True
    assert report["tamper_rejected"]["prove_wrong_answer"] is False
    assert report["tamper_rejected"]["cross_backend_proof"] is False
    assert report["conforming"] is False


def test_backend_conformance_prove_repeat():
    # Stateful prover that mints one honest proof then refuses must
    # not conform, even though verify is a pure predicate.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class OnceProverBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self):
            self.calls = 0

        def prove(self, statement, records, query_mask, answer):
            self.calls += 1
            if self.calls > 1:
                raise ValueError("already proved")
            return bytes([1]) * 32

        def verify(self, statement, proof):
            if proof != bytes([1]) * 32 or not isinstance(proof, bytes):
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        OnceProverBackend(), records, bytes([0b101]))
    assert report["honest"] is True
    assert report["tamper_rejected"]["prove_repeat"] is False
    assert report["conforming"] is False


def test_backend_conformance_bound_stable():
    # Backend whose declared max_proof_bytes changes mid-matrix must
    # not conform: downstream allocation trusts that bound.
    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class ShiftingBoundBackend(AnswerProofBackend):
        def __init__(self):
            self.calls = 0

        @property
        def max_proof_bytes(self):
            return 64 if self.calls < 2 else 4096

        def prove(self, statement, records, query_mask, answer):
            self.calls += 1
            return bytes([1]) * 32

        def verify(self, statement, proof):
            if proof != bytes([1]) * 32 or not isinstance(proof, bytes):
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        ShiftingBoundBackend(), records, bytes([0b101]))
    assert report["honest"] is True
    assert report["tamper_rejected"]["bound_stable"] is False
    assert report["conforming"] is False


def test_backend_conformance_verify_budget_covers_tamper_calls():
    # Fast on honest proofs, slow on forged ones: the verify budget
    # must bound every matrix call, not only the honest timing.
    import time as time_module

    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class SlowTamperBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def prove(self, statement, records, query_mask, answer):
            return bytes([7]) * 32

        def verify(self, statement, proof):
            if proof != bytes([7]) * 32 or not isinstance(proof, bytes):
                time_module.sleep(0.02)
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        SlowTamperBackend(), records, bytes([0b101]), max_verify_ms=5.0)
    assert report["honest"] is True
    assert report["verify_max_ms"] >= 20.0
    assert report["within_budget"] is False
    assert report["conforming"] is False


def test_backend_conformance_prove_budget_covers_repeat_calls():
    # Fast on the first prove, slow afterwards: the prove budget
    # must bound every prove() call, not only the honest timing.
    import time as time_module

    from anonlab.pir_commitment import (
        AnswerProofBackend, evaluate_backend_conformance,
    )

    class SlowRepeatBackend(AnswerProofBackend):
        max_proof_bytes = 64

        def __init__(self):
            self.calls = 0

        def prove(self, statement, records, query_mask, answer):
            self.calls += 1
            if self.calls > 1:
                time_module.sleep(0.02)
            return bytes([7]) * 32

        def verify(self, statement, proof):
            if proof != bytes([7]) * 32 or not isinstance(proof, bytes):
                raise ValueError("bad proof")

    records, _, _, _ = _statement_fixture()
    report = evaluate_backend_conformance(
        SlowRepeatBackend(), records, bytes([0b101]), max_prove_ms=5.0)
    assert report["honest"] is True
    assert report["prove_max_ms"] >= 20.0
    assert report["within_budget"] is False
    assert report["conforming"] is False
