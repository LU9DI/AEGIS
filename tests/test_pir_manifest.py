import time
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from anonlab.pir_commitment import AuthenticatedSnapshot
from anonlab.pir_manifest import (
    ManifestError, SnapshotCheckpoint, sign_snapshot_manifest,
    verify_snapshot_manifest,
)


def _manifest(key, sequence=1, created_at=None, rows=(b"a", b"b")):
    snapshot = AuthenticatedSnapshot.build(rows)
    return sign_snapshot_manifest(
        private_key=key, snapshot_id=f"snapshot-{sequence}", sequence=sequence,
        created_at=int(time.time()) if created_at is None else created_at,
        record_count=snapshot.record_count, merkle_root=snapshot.root,
    )


def test_signed_manifest_round_trip_and_wrong_key_rejection():
    key = Ed25519PrivateKey.generate()
    manifest = _manifest(key)
    verify_snapshot_manifest(manifest, key.public_key())
    with pytest.raises(ManifestError, match="signature"):
        verify_snapshot_manifest(manifest, Ed25519PrivateKey.generate().public_key())


def test_manifest_tampering_and_invalid_fields_are_rejected():
    key = Ed25519PrivateKey.generate()
    manifest = _manifest(key)
    with pytest.raises(ManifestError, match="signature"):
        verify_snapshot_manifest(replace(manifest, sequence=manifest.sequence + 1), key.public_key())
    with pytest.raises(ManifestError, match="sequence"):
        _manifest(key, sequence=-1)


def test_freshness_and_future_timestamp_policy():
    key = Ed25519PrivateKey.generate()
    now = 2_000_000_000
    fresh = _manifest(key, created_at=now - 30)
    verify_snapshot_manifest(fresh, key.public_key(), now=now, max_age_seconds=60)
    with pytest.raises(ManifestError, match="stale"):
        verify_snapshot_manifest(fresh, key.public_key(), now=now, max_age_seconds=10)
    future = _manifest(key, created_at=now + 500)
    with pytest.raises(ManifestError, match="future"):
        verify_snapshot_manifest(future, key.public_key(), now=now)


def test_checkpoint_rejects_rollback_and_same_sequence_equivocation():
    key = Ed25519PrivateKey.generate()
    checkpoint = SnapshotCheckpoint()
    first = _manifest(key, sequence=4)
    checkpoint.verify_and_advance(first, key.public_key())
    checkpoint.verify_and_advance(first, key.public_key())
    older = _manifest(key, sequence=3)
    with pytest.raises(ManifestError, match="rollback"):
        checkpoint.verify_and_advance(older, key.public_key())
    conflicting = _manifest(key, sequence=4, rows=(b"evil",))
    with pytest.raises(ManifestError, match="equivocation"):
        checkpoint.verify_and_advance(conflicting, key.public_key())


def test_checkpoint_advances_only_after_verification():
    key = Ed25519PrivateKey.generate()
    checkpoint = SnapshotCheckpoint()
    bad = _manifest(Ed25519PrivateKey.generate(), sequence=9)
    with pytest.raises(ManifestError):
        checkpoint.verify_and_advance(bad, key.public_key())
    assert checkpoint.sequence == -1


def test_checkpoint_atomic_persistence_round_trip(tmp_path):
    from anonlab.pir_manifest import load_checkpoint, save_checkpoint
    key = Ed25519PrivateKey.generate()
    checkpoint = SnapshotCheckpoint()
    checkpoint.verify_and_advance(_manifest(key, sequence=12), key.public_key())
    path = tmp_path / "state" / "checkpoint.json"
    path.parent.mkdir(mode=0o700)
    save_checkpoint(path, checkpoint)
    restored = load_checkpoint(path)
    assert restored.sequence == checkpoint.sequence
    assert restored.manifest_digest == checkpoint.manifest_digest


def test_checkpoint_loader_rejects_malformed_or_unknown_schema(tmp_path):
    from anonlab.pir_manifest import load_checkpoint
    import os
    path = tmp_path / "checkpoint.json"
    path.write_text('{"schema_version":99,"sequence":1,"manifest_digest":"' + '00' * 32 + '"}')
    os.chmod(path, 0o600)
    with pytest.raises(ManifestError, match="schema"):
        load_checkpoint(path)
    path.write_text('{broken json')
    os.chmod(path, 0o600)
    with pytest.raises(ManifestError, match="load checkpoint"):
        load_checkpoint(path)


def test_checkpoint_save_rejects_inconsistent_state(tmp_path):
    from anonlab.pir_manifest import save_checkpoint
    path = tmp_path / "checkpoint.json"
    with pytest.raises(ManifestError, match="digest"):
        save_checkpoint(path, SnapshotCheckpoint(sequence=3, manifest_digest=b"short"))


def test_checkpoint_loader_rejects_duplicate_keys_and_noncanonical_digest(tmp_path):
    from anonlab.pir_manifest import load_checkpoint
    import os
    path = tmp_path / "checkpoint.json"
    path.write_text('{"schema_version":1,"sequence":5,"sequence":9,"manifest_digest":"' + "ab" * 32 + '"}')
    os.chmod(path, 0o600)
    with pytest.raises(ManifestError):
        load_checkpoint(path)
    path.write_text('{"schema_version":1,"sequence":5,"manifest_digest":"' + "AB" * 32 + '"}')
    os.chmod(path, 0o600)
    with pytest.raises(ManifestError):
        load_checkpoint(path)


def test_checkpoint_save_rejects_bool_sequence(tmp_path):
    from anonlab.pir_manifest import save_checkpoint
    with pytest.raises(ManifestError):
        save_checkpoint(tmp_path / "c.json", SnapshotCheckpoint(sequence=True, manifest_digest=b"\x00" * 32))


def test_checkpoint_stale_writer_cannot_roll_back_persisted_state(tmp_path):
    from anonlab.pir_manifest import load_checkpoint, save_checkpoint
    path = tmp_path / "checkpoint.json"
    save_checkpoint(path, SnapshotCheckpoint(sequence=12, manifest_digest=b"\x0c" * 32))
    # A stale process holding an older checkpoint must not overwrite the
    # newer persisted state and reopen the rollback window after restart.
    with pytest.raises(ManifestError, match="rollback"):
        save_checkpoint(path, SnapshotCheckpoint(sequence=5, manifest_digest=b"\x05" * 32))
    assert load_checkpoint(path).sequence == 12
    # Same sequence with a different digest is equivocation, not an update.
    with pytest.raises(ManifestError, match="equivocation"):
        save_checkpoint(path, SnapshotCheckpoint(sequence=12, manifest_digest=b"\xff" * 32))
    assert load_checkpoint(path).manifest_digest == b"\x0c" * 32
    # Re-saving the identical state is idempotent; advancing still works.
    save_checkpoint(path, SnapshotCheckpoint(sequence=12, manifest_digest=b"\x0c" * 32))
    save_checkpoint(path, SnapshotCheckpoint(sequence=13, manifest_digest=b"\x0d" * 32))
    assert load_checkpoint(path).sequence == 13


def test_checkpoint_save_refuses_to_overwrite_malformed_state(tmp_path):
    import os
    from anonlab.pir_manifest import save_checkpoint
    path = tmp_path / "checkpoint.json"
    path.write_text("{broken json")
    os.chmod(path, 0o600)
    with pytest.raises(ManifestError):
        save_checkpoint(path, SnapshotCheckpoint(sequence=1, manifest_digest=b"\x01" * 32))
    assert path.read_text() == "{broken json"


def test_checkpoint_symlink_target_rejected_on_save_and_load(tmp_path):
    from anonlab.pir_manifest import load_checkpoint, save_checkpoint
    real = tmp_path / "real.json"
    save_checkpoint(real, SnapshotCheckpoint(sequence=3, manifest_digest=b"\x03" * 32))
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ManifestError):
        load_checkpoint(link)
    with pytest.raises(ManifestError):
        save_checkpoint(link, SnapshotCheckpoint(sequence=4, manifest_digest=b"\x04" * 32))
    assert load_checkpoint(real).sequence == 3


def test_checkpoint_load_rejects_broad_permissions_and_hard_links(tmp_path):
    import os
    from anonlab.pir_manifest import load_checkpoint, save_checkpoint
    path = tmp_path / "checkpoint.json"
    save_checkpoint(path, SnapshotCheckpoint(sequence=3, manifest_digest=b"\x03" * 32))
    os.chmod(path, 0o644)
    with pytest.raises(ManifestError):
        load_checkpoint(path)
    os.chmod(path, 0o600)
    alias = tmp_path / "alias.json"
    os.link(path, alias)
    with pytest.raises(ManifestError):
        load_checkpoint(path)


def test_checkpoint_concurrent_writers_never_regress(tmp_path):
    import threading
    from anonlab.pir_manifest import load_checkpoint, save_checkpoint
    path = tmp_path / "checkpoint.json"
    save_checkpoint(path, SnapshotCheckpoint(sequence=1, manifest_digest=b"\x01" * 32))
    errors = []

    def writer(sequence):
        try:
            save_checkpoint(
                path,
                SnapshotCheckpoint(sequence=sequence, manifest_digest=bytes([sequence]) * 32),
            )
        except ManifestError as exc:  # losing writer fails closed
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(seq,)) for seq in (9, 10, 8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)
    assert load_checkpoint(path).sequence == 10


def test_small_order_authority_key_cannot_forge_manifest():
    # Cofactored Ed25519 verification accepts R=[S]B for arbitrary S under a
    # small-order public key ([k]A vanishes), so a manifest "signed" with no
    # private key at all must be rejected before signature verification --
    # otherwise anyone could forge a high-sequence manifest, poison the
    # anti-rollback checkpoint, and pin clients to an attacker snapshot.
    honest = _manifest(Ed25519PrivateKey.generate(), sequence=999)
    base_point = bytes.fromhex(
        "5866666666666666666666666666666666666666666666666666666666666666"
    )
    forged = replace(honest, signature=base_point + (1).to_bytes(32, "little"))
    small_order_keys = [
        bytes([1]) + bytes(31),          # identity point
        bytes(32),                       # y = 0
        bytes([0xEC]) + bytes([0xFF]) * 30 + bytes([0x7F]),  # y = -1
    ]
    for raw in small_order_keys:
        public_key = Ed25519PublicKey.from_public_bytes(raw)
        with pytest.raises(ManifestError, match="small-order"):
            verify_snapshot_manifest(forged, public_key)
        checkpoint = SnapshotCheckpoint()
        with pytest.raises(ManifestError, match="small-order"):
            checkpoint.verify_and_advance(forged, public_key)
        assert checkpoint.sequence == -1
