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
