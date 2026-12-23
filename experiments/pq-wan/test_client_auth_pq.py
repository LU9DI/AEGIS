"""Offline tests: hybrid Ed25519+ML-DSA-65 client auth (CA2). No sockets."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import hybrid_handshake as hh


def _pub(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _session():
    relay = Ed25519PrivateKey.generate()
    state = hh.client_start()
    result = hh.server_respond(state.hello.encode(), relay)
    return relay, state, result


def _client():
    ed, pq = Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
    return ed, pq, {(_pub(ed), _pub(pq))}


def test_ca2_happy_path_both_signatures():
    relay, state, result = _session()
    ed, pq, pinned = _client()
    key, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    assert len(proof) == hh.CLIENT_PROOF_PQ_LEN == 5360
    assert key == result.session_key
    assert hh.server_accept_authenticated_pq(
        result, _pub(relay), confirm, proof, pinned) == (_pub(ed), _pub(pq))


def test_ca1_classical_proof_rejected_no_downgrade():
    relay, state, result = _session()
    ed, pq, pinned = _client()
    _, confirm, ca1 = hh.client_finish_authenticated(
        state, result.hello.encode(), _pub(relay), ed)
    with pytest.raises(hh.HandshakeError):
        hh.server_accept_authenticated_pq(
            result, _pub(relay), confirm, ca1, pinned)


def test_mix_and_match_pair_rejected():
    relay, state, result = _session()
    ed_a, pq_a, pinned_a = _client()
    ed_b, pq_b, pinned_b = _client()
    # Valid signatures from ed_a + pq_b, both individually pinned (in
    # different pairs): pair pinning must still reject.
    _, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed_a, pq_b)
    with pytest.raises(hh.HandshakeError):
        hh.server_accept_authenticated_pq(
            result, _pub(relay), confirm, proof, pinned_a | pinned_b)


def test_either_signature_tampered_rejected():
    relay, state, result = _session()
    ed, pq, pinned = _client()
    _, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    for offset in (35 + hh.MLDSA65_PK_LEN, len(proof) - 1):  # ed sig, pq sig
        bad = bytearray(proof); bad[offset] ^= 1
        with pytest.raises(hh.HandshakeError):
            hh.server_accept_authenticated_pq(
                result, _pub(relay), confirm, bytes(bad), pinned)


def test_replay_other_session_and_other_relay_rejected():
    relay, state, result = _session()
    ed, pq, pinned = _client()
    _, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    relay2, state2, result2 = _session()
    with pytest.raises(hh.HandshakeError):  # other session transcript
        hh.server_verify_client_auth_pq(
            result2.transcript, _pub(relay), proof, pinned)
    with pytest.raises(hh.HandshakeError):  # other relay identity
        hh.server_verify_client_auth_pq(
            result.transcript, _pub(relay2), proof, pinned)


def test_empty_or_malformed_pinned_and_proof_fail_closed():
    relay, state, result = _session()
    ed, pq, pinned = _client()
    _, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    for bad_pinned in (set(), None, {(_pub(ed), b"short")}, {_pub(ed)}):
        with pytest.raises(hh.HandshakeError):
            hh.server_accept_authenticated_pq(
                result, _pub(relay), confirm, proof, bad_pinned)
    for bad_proof in (b"", proof[:-1], proof + b"x", b"CA1" + proof[3:]):
        with pytest.raises(hh.HandshakeError):
            hh.server_accept_authenticated_pq(
                result, _pub(relay), confirm, bad_proof, pinned)


def test_missing_either_key_type_no_fallback():
    relay, state, result = _session()
    ed, pq, _ = _client()
    for args in ((ed, None), (None, pq), (ed, ed), (pq, pq)):
        with pytest.raises(hh.HandshakeError):
            hh.client_finish_authenticated_pq(
                state, result.hello.encode(), _pub(relay), *args)


def test_unpinned_client_rejected_and_bad_confirm_rejected():
    relay, state, result = _session()
    ed, pq, _ = _client()
    _, _, other_pinned = _client()
    _, confirm, proof = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    with pytest.raises(hh.HandshakeError):
        hh.server_accept_authenticated_pq(
            result, _pub(relay), confirm, proof, other_pinned)
    with pytest.raises(hh.HandshakeError):
        hh.server_accept_authenticated_pq(
            result, _pub(relay), b"\x00" * 32, proof,
            {(_pub(ed), _pub(pq))})


def test_ca2_proof_not_cross_accepted_by_v2_hybrid_path():
    # Reconciliation #262 x main #261: both CA2/5360B, but v1-PQ binds a
    # 32B relay key + split client keys, v2 binds 1984B hybrid keys and
    # a v2 transcript. Neither verifier may accept the other's proof,
    # even with the same client key material pinned in both shapes.
    relay, state, result = _session()
    ed, pq, pinned_pairs = _client()
    _, confirm, proof_v1 = hh.client_finish_authenticated_pq(
        state, result.hello.encode(), _pub(relay), ed, pq)
    hybrid_client = hh.HybridIdentityPrivate(ed, pq)
    hybrid_relay = hh.HybridIdentityPrivate.generate()
    with pytest.raises(hh.HandshakeError):
        hh.server_verify_hybrid_client_auth(
            result.transcript, hybrid_relay.public_raw, proof_v1,
            {hybrid_client.public_raw})

    state2 = hh.client_start((hh.SUITE_V2,))
    result2 = hh.server_respond_hybrid_identity(
        state2.hello.encode(), hybrid_relay)
    _, confirm2, proof_v2 = hh.client_finish_hybrid_authenticated(
        state2, result2.hello.encode(), hybrid_relay.public_raw,
        hybrid_client)
    assert hh.server_accept_hybrid_authenticated(
        result2, hybrid_relay.public_raw, confirm2, proof_v2,
        {hybrid_client.public_raw}) == hybrid_client.public_raw
    with pytest.raises(hh.HandshakeError):
        hh.server_verify_client_auth_pq(
            result2.transcript, _pub(relay), proof_v2, pinned_pairs)
