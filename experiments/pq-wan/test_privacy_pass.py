"""Privacy Pass blind tokens: issuance, unlinkability shape, replay.

Research only; see CRITERIO-PRIVACY-PASS.md. No WAN/ZK claim.
"""

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import privacy_pass as pp

EPOCH = 20261222


@pytest.fixture(scope="module")
def issuer_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def other_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def issue(issuer_key, epoch=EPOCH, nonce=None):
    request = pp.BlindedRequest(issuer_key.public_key(), epoch, nonce)
    signature = request.unblind(pp.Issuer(issuer_key).blind_sign(request.blinded))
    return request, signature


def redeemer(issuer_key, capacity=100, epochs=(EPOCH,)):
    return pp.Redeemer(issuer_key.public_key(), set(epochs), capacity)


def test_issue_and_redeem_once(issuer_key):
    request, signature = issue(issuer_key)
    store = redeemer(issuer_key)
    spent = store.redeem(EPOCH, request.nonce, signature)
    assert spent == pp.nullifier(pp.key_id(issuer_key.public_key()),
                                  EPOCH, request.nonce)
    assert store.spent_count == 1
    with pytest.raises(ValueError, match="already spent"):
        store.redeem(EPOCH, request.nonce, signature)


def test_signature_is_standard_pss(issuer_key):
    # Interop check: the unblinded signature verifies as an ordinary
    # RSASSA-PSS signature under cryptography, not just our own code.
    request, signature = issue(issuer_key)
    message = pp.prepared_message(pp.key_id(issuer_key.public_key()),
                                   EPOCH, request.nonce)
    issuer_key.public_key().verify(
        signature, message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48),
        hashes.SHA384(),
    )


def test_issuer_never_sees_nonce_and_blinding_is_randomized(issuer_key):
    nonce = b"\x07" * 32
    first, sig_first = issue(issuer_key, nonce=nonce)
    second, sig_second = issue(issuer_key, nonce=nonce)
    assert nonce not in first.blinded
    assert first.blinded != second.blinded  # same token, unlinkable views
    # Both signatures are valid, but the nullifier makes it single-use.
    store = redeemer(issuer_key)
    store.redeem(EPOCH, nonce, sig_first)
    with pytest.raises(ValueError, match="already spent"):
        store.redeem(EPOCH, nonce, sig_second)


def test_tampering_rejected(issuer_key):
    request, signature = issue(issuer_key)
    store = redeemer(issuer_key)
    bad_sig = bytes([signature[0] ^ 1]) + signature[1:]
    with pytest.raises(ValueError):
        store.redeem(EPOCH, request.nonce, bad_sig)
    with pytest.raises(ValueError):
        store.redeem(EPOCH, b"\x09" * 32, signature)
    with pytest.raises(ValueError):
        store.redeem(EPOCH + 1, request.nonce, signature)  # epoch not accepted
    with pytest.raises(ValueError):
        store.redeem(EPOCH, request.nonce, signature[:-1])
    with pytest.raises(ValueError):
        store.redeem(EPOCH, request.nonce[:-1], signature)
    assert store.spent_count == 0  # failures never burn the token
    store.redeem(EPOCH, request.nonce, signature)


def test_cross_key_and_cross_epoch_signature_rejected(issuer_key, other_key):
    request, signature = issue(other_key)
    with pytest.raises(ValueError):
        redeemer(issuer_key).redeem(EPOCH, request.nonce, signature)
    request, signature = issue(issuer_key, epoch=EPOCH + 1)
    with pytest.raises(ValueError):  # valid sig, wrong epoch window
        redeemer(issuer_key).redeem(EPOCH + 1, request.nonce, signature)


def test_issuer_rejects_malformed_blinded(issuer_key):
    issuer = pp.Issuer(issuer_key)
    n = issuer_key.public_key().public_numbers().n
    for bad in (b"", b"\x01" * 255, (0).to_bytes(256, "big"),
                (1).to_bytes(256, "big"), (n - 1).to_bytes(256, "big"),
                n.to_bytes(256, "big")):
        with pytest.raises(ValueError):
            issuer.blind_sign(bad)


def test_client_rejects_garbage_blind_signature(issuer_key):
    request = pp.BlindedRequest(issuer_key.public_key(), EPOCH)
    with pytest.raises(ValueError):
        request.unblind(b"\x02" * 256)
    with pytest.raises(ValueError):
        request.unblind(b"\x02" * 255)


def test_small_or_odd_exponent_key_rejected():
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(ValueError):
        pp.Issuer(small)
    odd = rsa.generate_private_key(public_exponent=3, key_size=2048)
    with pytest.raises(ValueError):
        pp.BlindedRequest(odd.public_key(), EPOCH)


def test_nullifier_store_full_fails_closed_and_prunes(issuer_key):
    store = redeemer(issuer_key, capacity=2)
    tokens = [issue(issuer_key) for _ in range(3)]
    for request, signature in tokens[:2]:
        store.redeem(EPOCH, request.nonce, signature)
    request, signature = tokens[2]
    with pytest.raises(ValueError, match="full"):
        store.redeem(EPOCH, request.nonce, signature)
    # Replay still rejected while full; pruning a live epoch refused.
    with pytest.raises(ValueError, match="already spent"):
        store.redeem(EPOCH, tokens[0][0].nonce, tokens[0][1])
    with pytest.raises(ValueError, match="still accepted"):
        store.prune_expired(EPOCH + 1)
    # Epoch rolls over: prune expired, new epoch tokens redeem.
    store.accepted_epochs = {EPOCH + 1}
    assert store.prune_expired(EPOCH + 1) == 2
    request, signature = issue(issuer_key, epoch=EPOCH + 1)
    store.redeem(EPOCH + 1, request.nonce, signature)
    assert store.spent_count == 1
