from __future__ import annotations

import copy
import json
import threading
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from anonlab.directory import (
        MAX_REVOKED_RELAY_IDS,
        MAX_STATE_BYTES,
        DirectoryAuthority,
        DirectoryVerifier,
        create_relay_descriptor,
        descriptor_from_json,
        descriptor_to_json,
        relay_identity_digest,
    )
except (ImportError, RuntimeError):  # optional research dependency
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]


def raw_x25519_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


@unittest.skipIf(Ed25519PrivateKey is None, "install aegis-anon-lab[onion-lab] for directory tests")
class SignedDirectoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_800_000_000
        self.authority = DirectoryAuthority.generate()
        self.identity_private = Ed25519PrivateKey.generate()
        self.onion_private = X25519PrivateKey.generate()
        self.verifier = DirectoryVerifier(self.authority.public_key_bytes)
        self.descriptor = self.issue_descriptor()
        self.empty_revocations = self.authority.sign_revocations([], epoch=1, now=self.now)
        self.verifier.apply_revocations(self.empty_revocations, now=self.now)

    def issue_descriptor(self, *, sequence: int = 1, now: int | None = None, valid_for: int = 3600, host: str = "127.0.0.1", port: int = 9001, onion_key: bytes | None = None, serial: str | None = None, authority: DirectoryAuthority | None = None) -> dict:
        current = self.now if now is None else now
        unsigned = create_relay_descriptor(
            self.identity_private,
            onion_key if onion_key is not None else raw_x25519_public(self.onion_private),
            host,
            port,
            now=current,
            valid_for_seconds=valid_for,
            sequence=sequence,
            serial=serial,
        )
        return (authority or self.authority).certify(unsigned, now=current)

    def test_valid_descriptor_round_trips_and_verifies(self) -> None:
        encoded = descriptor_to_json(self.descriptor)
        parsed = descriptor_from_json(encoded)
        verified = self.verifier.verify_descriptor(parsed, now=self.now + 1)
        identity_public = self.identity_private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.assertEqual(verified.identity_public_key, identity_public)
        self.assertEqual(verified.identity_digest, relay_identity_digest(identity_public))
        self.assertEqual(verified.host, "127.0.0.1")
        self.assertEqual(verified.port, 9001)
        self.assertEqual(verified.sequence, 1)

    def test_endpoint_tampering_fails_relay_signature(self) -> None:
        altered = copy.deepcopy(self.descriptor)
        altered["port"] = 9002
        with self.assertRaisesRegex(ValueError, "relay signature verification failed"):
            self.verifier.verify_descriptor(altered, now=self.now + 1)

    def test_onion_key_tampering_fails_signatures(self) -> None:
        altered = copy.deepcopy(self.descriptor)
        altered["onion_public_key"] = raw_x25519_public(X25519PrivateKey.generate()).hex()
        with self.assertRaisesRegex(ValueError, "relay signature verification failed"):
            self.verifier.verify_descriptor(altered, now=self.now + 1)

    def test_wrong_trust_anchor_fails_authority_signature(self) -> None:
        wrong = DirectoryVerifier(DirectoryAuthority.generate().public_key_bytes)
        with self.assertRaisesRegex(ValueError, "authority signature verification failed"):
            wrong.verify_descriptor(self.descriptor, now=self.now + 1)

    def test_expired_and_not_yet_valid_descriptors_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "expired"):
            self.verifier.verify_descriptor(self.descriptor, now=self.now + 3600)
        future = self.issue_descriptor(sequence=2, now=self.now + 600)
        with self.assertRaisesRegex(ValueError, "not valid yet"):
            self.verifier.verify_descriptor(future, now=self.now)

    def test_descriptor_lifetime_cap_is_enforced(self) -> None:
        with self.assertRaisesRegex(ValueError, "within 1 second and 24 hours"):
            create_relay_descriptor(
                self.identity_private, raw_x25519_public(self.onion_private),
                "127.0.0.1", 9001, now=self.now, valid_for_seconds=86401,
            )

    def test_non_loopback_endpoint_and_dns_are_rejected(self) -> None:
        for host in ("example.com", "192.0.2.1", "::1", "0.0.0.0"):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    create_relay_descriptor(
                        self.identity_private, raw_x25519_public(self.onion_private),
                        host, 9001, now=self.now,
                    )

    def test_descriptor_sequence_rotation_and_rollback(self) -> None:
        self.verifier.verify_descriptor(self.descriptor, now=self.now + 1)
        rotated = self.issue_descriptor(sequence=2, onion_key=raw_x25519_public(X25519PrivateKey.generate()))
        verified = self.verifier.verify_descriptor(rotated, now=self.now + 1)
        self.assertEqual(verified.sequence, 2)
        with self.assertRaisesRegex(ValueError, "sequence rollback"):
            self.verifier.verify_descriptor(self.descriptor, now=self.now + 1)

    def test_conflicting_descriptors_same_sequence_rejected(self) -> None:
        self.verifier.verify_descriptor(self.descriptor, now=self.now + 1)
        # The issuing authority now refuses the conflict itself (issue #7);
        # a restarted authority instance with the same key has no registry
        # yet, so the verifier must still reject the conflicting descriptor.
        with self.assertRaisesRegex(ValueError, "conflicting descriptor"):
            self.issue_descriptor(sequence=1, port=9002)
        restarted = DirectoryAuthority(self.authority.private_key)
        conflict = self.issue_descriptor(sequence=1, port=9002, authority=restarted)
        with self.assertRaisesRegex(ValueError, "conflicting descriptors"):
            self.verifier.verify_descriptor(conflict, now=self.now + 1)

    def test_authority_issuance_registry_rejects_rollback_and_serial_reuse(self) -> None:
        # Identical re-certification is idempotent and returns the same bytes.
        again = self.authority.certify(
            {k: v for k, v in self.descriptor.items() if k != "authority_signature"},
            now=self.now,
        )
        self.assertEqual(again, self.descriptor)
        rotated = self.issue_descriptor(sequence=2)
        self.assertEqual(rotated["sequence"], 2)
        with self.assertRaisesRegex(ValueError, "sequence rollback"):
            self.issue_descriptor(sequence=1, port=9003)
        with self.assertRaisesRegex(ValueError, "serial"):
            self.issue_descriptor(sequence=3, serial=self.descriptor["serial"])
        # A rejected attempt must not advance the registry: sequence 3 with a
        # fresh serial still succeeds afterwards.
        self.assertEqual(self.issue_descriptor(sequence=3)["sequence"], 3)

    def test_authority_revocation_registry_is_monotonic_and_cumulative(self) -> None:
        # Identical re-signing of the current epoch is idempotent.
        self.assertEqual(
            self.authority.sign_revocations([], epoch=1, now=self.now),
            self.empty_revocations,
        )
        with self.assertRaisesRegex(ValueError, "conflicting revocation"):
            self.authority.sign_revocations(["a" * 40], epoch=1, now=self.now)
        self.authority.sign_revocations(["a" * 40], epoch=2, now=self.now + 1)
        with self.assertRaisesRegex(ValueError, "epoch rollback"):
            self.authority.sign_revocations(["a" * 40], epoch=1, now=self.now + 2)
        with self.assertRaisesRegex(ValueError, "cannot be un-revoked"):
            self.authority.sign_revocations([], epoch=3, now=self.now + 2)
        # Rejected attempts do not advance the epoch.
        snapshot = self.authority.sign_revocations(["a" * 40], epoch=3, now=self.now + 2)
        self.assertEqual(snapshot["epoch"], 3)

    def test_authority_refuses_to_certify_revoked_relay(self) -> None:
        # Issue #7 consistency: once the authority revokes a relay, it must
        # not issue fresh descriptors for it (clients without the latest
        # revocation snapshot would otherwise accept the new descriptor),
        # nor re-certify the pre-revocation one idempotently.
        relay_id = self.descriptor["relay_id"]
        self.authority.sign_revocations([relay_id], epoch=2, now=self.now + 1)
        refused_serial = "ab" * 16
        with self.assertRaisesRegex(ValueError, "revoked relay"):
            self.issue_descriptor(sequence=2, serial=refused_serial)
        with self.assertRaisesRegex(ValueError, "revoked relay"):
            self.authority.certify(
                {k: v for k, v in self.descriptor.items() if k != "authority_signature"},
                now=self.now,
            )
        # The refusal is per-relay and records nothing: another relay can
        # still be certified, reusing the refused attempt's serial.
        other_unsigned = create_relay_descriptor(
            Ed25519PrivateKey.generate(),
            raw_x25519_public(X25519PrivateKey.generate()),
            "127.0.0.1",
            9002,
            now=self.now,
            sequence=1,
            serial=refused_serial,
        )
        certified = self.authority.certify(other_unsigned, now=self.now)
        self.assertNotEqual(certified["relay_id"], relay_id)

    def test_durable_authority_refuses_revoked_relay_across_instances(self) -> None:
        # A stale instance sharing key + state_path must see a revocation
        # recorded by another instance before certifying (reload under lock).
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "authority-state.json"
            first = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            stale = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            issued = self.issue_descriptor(sequence=2, authority=first)
            first.sign_revocations([issued["relay_id"]], epoch=2, now=self.now)
            with self.assertRaisesRegex(ValueError, "revoked relay"):
                self.issue_descriptor(sequence=3, authority=stale)
            restarted = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            with self.assertRaisesRegex(ValueError, "revoked relay"):
                self.issue_descriptor(sequence=3, authority=restarted)

    def test_authority_registry_serializes_concurrent_conflicting_certification(self) -> None:
        authority = DirectoryAuthority.generate()
        outcomes: list[str] = []

        def attempt(port: int) -> None:
            try:
                self.issue_descriptor(sequence=1, port=port, authority=authority)
                outcomes.append("issued")
            except ValueError:
                outcomes.append("refused")

        threads = [threading.Thread(target=attempt, args=(port,)) for port in (9101, 9102)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(outcomes), ["issued", "refused"])

    def test_durable_authority_registry_survives_restart(self) -> None:
        # Issue #7: with state_path, a restarted authority (same key) must
        # refuse the conflicts the process-local registry already refused.
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "authority-state.json"
            authority = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            issued = self.issue_descriptor(sequence=2, authority=authority)
            authority.sign_revocations(["a" * 40], epoch=2, now=self.now)
            self.assertTrue(state_path.exists())
            if os.name == "posix":
                self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

            restarted = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            # Identical re-certification stays idempotent across restart.
            again = restarted.certify(
                {k: v for k, v in issued.items() if k != "authority_signature"},
                now=self.now,
            )
            self.assertEqual(again, issued)
            with self.assertRaisesRegex(ValueError, "conflicting descriptor"):
                self.issue_descriptor(sequence=2, port=9002, authority=restarted)
            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                self.issue_descriptor(sequence=1, authority=restarted)
            with self.assertRaisesRegex(ValueError, "serial"):
                self.issue_descriptor(sequence=3, serial=issued["serial"], authority=restarted)
            with self.assertRaisesRegex(ValueError, "epoch rollback"):
                restarted.sign_revocations(["a" * 40], epoch=1, now=self.now)
            with self.assertRaisesRegex(ValueError, "cannot be un-revoked"):
                restarted.sign_revocations([], epoch=3, now=self.now)
            # Rejected attempts did not advance the durable registry.
            self.assertEqual(
                self.issue_descriptor(sequence=3, authority=restarted)["sequence"], 3
            )

    def test_durable_authority_registry_serializes_across_instances(self) -> None:
        # Two instances sharing key + state_path model two processes: the
        # stale instance must revalidate under the file lock, and concurrent
        # conflicting certification yields exactly one issuance.
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "authority-state.json"
            first = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            stale = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            self.issue_descriptor(sequence=1, authority=first)
            with self.assertRaisesRegex(ValueError, "conflicting descriptor"):
                self.issue_descriptor(sequence=1, port=9002, authority=stale)

            outcomes: list[str] = []

            def attempt(authority: DirectoryAuthority, port: int) -> None:
                try:
                    self.issue_descriptor(sequence=2, port=port, authority=authority)
                    outcomes.append("issued")
                except ValueError:
                    outcomes.append("refused")

            threads = [
                threading.Thread(target=attempt, args=(first, 9101)),
                threading.Thread(target=attempt, args=(stale, 9102)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(sorted(outcomes), ["issued", "refused"])

    def test_durable_authority_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "authority-state.json"
            authority = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            self.issue_descriptor(sequence=1, authority=authority)
            # Bound to the authority key fingerprint.
            with self.assertRaisesRegex(ValueError, "different authority key"):
                DirectoryAuthority(DirectoryAuthority.generate().private_key, state_path=state_path)
            # Tampered/malformed state fails closed instead of resetting.
            state = json.loads(state_path.read_text(encoding="ascii"))
            state["issued_serials"] = []
            state_path.write_text(
                json.dumps(state, sort_keys=True, separators=(",", ":")), encoding="ascii"
            )
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                DirectoryAuthority(self.authority.private_key, state_path=state_path)
            state_path.write_text('{"schema_version":1,', encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "malformed"):
                DirectoryAuthority(self.authority.private_key, state_path=state_path)
            # require_persistent_state refuses a process-local-only signer.
            with self.assertRaisesRegex(ValueError, "persistent"):
                DirectoryAuthority(self.authority.private_key, require_persistent_state=True)

    def test_authority_state_write_failure_does_not_advance_registry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "authority-state.json"
            authority = DirectoryAuthority(self.authority.private_key, state_path=state_path)
            with patch.object(DirectoryAuthority, "_persist_candidate", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    self.issue_descriptor(sequence=1, authority=authority)
            # Nothing was issued or recorded: the same descriptor succeeds now.
            self.assertEqual(self.issue_descriptor(sequence=1, authority=authority)["sequence"], 1)
            with patch.object(DirectoryAuthority, "_persist_candidate", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    authority.sign_revocations([], epoch=1, now=self.now)
            self.assertEqual(authority.sign_revocations([], epoch=1, now=self.now)["epoch"], 1)

    def test_revoked_relay_is_rejected(self) -> None:
        relay_id = self.descriptor["relay_id"]
        snapshot = self.authority.sign_revocations([relay_id], epoch=2, now=self.now + 10)
        self.verifier.apply_revocations(snapshot, now=self.now + 10)
        with self.assertRaisesRegex(ValueError, "identity is revoked"):
            self.verifier.verify_descriptor(self.descriptor, now=self.now + 11)

    def test_revocation_snapshot_tampering_rejected(self) -> None:
        altered = copy.deepcopy(self.empty_revocations)
        altered["revoked_relay_ids"] = ["a" * 40]
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            self.verifier.apply_revocations(altered, now=self.now + 1)

    def test_revocation_expiry_and_rollback_rejected(self) -> None:
        expired = self.authority.sign_revocations([], epoch=2, now=self.now, valid_for_seconds=10)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.verifier.apply_revocations(expired, now=self.now + 10)
        newer = self.authority.sign_revocations([], epoch=3, now=self.now + 1)
        self.verifier.apply_revocations(newer, now=self.now + 1)
        with self.assertRaisesRegex(ValueError, "rollback detected"):
            self.verifier.apply_revocations(self.empty_revocations, now=self.now + 2)

    def test_revocation_snapshots_are_cumulative(self) -> None:
        revoked_id = "a" * 40
        one = self.authority.sign_revocations([revoked_id], epoch=2, now=self.now + 1)
        self.verifier.apply_revocations(one, now=self.now + 1)
        # The authority refuses un-revoking itself now; a restarted instance
        # with the same key can still sign it, so the verifier must reject.
        with self.assertRaisesRegex(ValueError, "cannot be un-revoked"):
            self.authority.sign_revocations([], epoch=3, now=self.now + 2)
        restarted = DirectoryAuthority(self.authority.private_key)
        removal = restarted.sign_revocations([], epoch=3, now=self.now + 2)
        with self.assertRaisesRegex(ValueError, "cannot be un-revoked"):
            self.verifier.apply_revocations(removal, now=self.now + 2)

    def test_duplicate_and_unsorted_revocations_rejected(self) -> None:
        body = {
            "schema_version": 1, "epoch": 2, "issued_at": self.now + 1,
            "expires_at": self.now + 100, "revoked_relay_ids": ["b" * 40, "a" * 40],
        }
        sig = self.authority.private_key.sign(
            b"MALEBOLGE/revocations/v1\x00" + __import__("json").dumps(
                body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii")
        ).hex()
        snapshot = {**body, "authority_signature": sig}
        with self.assertRaisesRegex(ValueError, "sorted list"):
            self.verifier.apply_revocations(snapshot, now=self.now + 1)

    def test_revocation_snapshot_size_bound_is_coherent(self) -> None:
        # At the bound: the authority signs it and a persistent verifier
        # can store and reload it within the durable-state size limit.
        authority = DirectoryAuthority.generate()
        ids = [f"{index:040x}" for index in range(MAX_REVOKED_RELAY_IDS)]
        snapshot = authority.sign_revocations(ids, epoch=1, now=self.now)
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            verifier = DirectoryVerifier(authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(snapshot, now=self.now)
            self.assertEqual(len(verifier.revoked_relay_ids), MAX_REVOKED_RELAY_IDS)
            self.assertLessEqual(state_path.stat().st_size, MAX_STATE_BYTES)
            restarted = DirectoryVerifier(authority.public_key_bytes, state_path=state_path)
            self.assertEqual(len(restarted.revoked_relay_ids), MAX_REVOKED_RELAY_IDS)
            # A persisted snapshot edited past the bound fails closed on
            # size, before signature verification of the tampered body.
            state = json.loads(state_path.read_text(encoding="ascii"))
            state["revocation_snapshot"]["revoked_relay_ids"] = ids + ["f" * 40]
            state_path.write_text(
                json.dumps(state, sort_keys=True, separators=(",", ":")), encoding="ascii"
            )
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "exceeds the maximum size"):
                DirectoryVerifier(authority.public_key_bytes, state_path=state_path)

    def test_oversized_revocation_snapshot_rejected_before_signing_or_trust(self) -> None:
        oversized = [f"{index:040x}" for index in range(MAX_REVOKED_RELAY_IDS + 1)]
        authority = DirectoryAuthority.generate()
        with self.assertRaisesRegex(ValueError, "exceeds the maximum"):
            authority.sign_revocations(oversized, epoch=1, now=self.now)
        # The refused snapshot did not advance the authority registry.
        self.assertEqual(authority.sign_revocations([], epoch=1, now=self.now)["epoch"], 1)
        # An unauthenticated oversized snapshot is rejected on size,
        # before sorting/canonicalizing it or checking its signature,
        # and leaves the verifier's revocation state untouched.
        forged = {
            "schema_version": 1, "epoch": 2, "issued_at": self.now + 1,
            "expires_at": self.now + 100, "revoked_relay_ids": oversized,
            "authority_signature": "00" * 64,
        }
        with self.assertRaisesRegex(ValueError, "exceeds the maximum"):
            self.verifier.apply_revocations(forged, now=self.now + 1)
        self.assertEqual(self.verifier.revocation_epoch, 1)
        self.assertEqual(self.verifier.revoked_relay_ids, frozenset())

    def test_strict_schema_rejects_unknown_fields(self) -> None:
        altered = copy.deepcopy(self.descriptor)
        altered["extra"] = "untrusted"
        with self.assertRaisesRegex(ValueError, "exactly"):
            self.verifier.verify_descriptor(altered, now=self.now + 1)

    def test_json_parser_rejects_malformed_non_object_and_oversized(self) -> None:
        for value in ("{", "[]", " " * 16385):
            with self.subTest(value=value[:10]):
                with self.assertRaises(ValueError):
                    descriptor_from_json(value)

    def test_json_parser_rejects_duplicate_fields(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            descriptor_from_json('{"relay_id":"a","relay_id":"b"}')

    def test_schema_version_requires_integer_not_boolean_or_float(self) -> None:
        altered = copy.deepcopy(self.descriptor)
        altered["schema_version"] = 1.0
        with self.assertRaisesRegex(ValueError, "schema version"):
            self.verifier.verify_descriptor(altered, now=self.now + 1)
        altered["schema_version"] = True
        with self.assertRaisesRegex(ValueError, "schema version"):
            self.verifier.verify_descriptor(altered, now=self.now + 1)

    def test_verified_descriptor_can_convert_to_loopback_circuit_descriptor(self) -> None:
        verified = self.verifier.verify_descriptor(self.descriptor, now=self.now + 1)
        circuit_descriptor = verified.to_telescoping_descriptor()
        self.assertEqual(circuit_descriptor.host, "127.0.0.1")
        self.assertEqual(circuit_descriptor.port, 9001)
        self.assertEqual(circuit_descriptor.identity_digest, verified.identity_digest)
        self.assertEqual(circuit_descriptor.onion_public_key, verified.onion_public_key)

    def test_persistent_state_survives_restart_and_rejects_descriptor_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "trust-state.json"
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            verifier.verify_descriptor(self.descriptor, now=self.now + 1)
            rotated = self.issue_descriptor(sequence=2, onion_key=raw_x25519_public(X25519PrivateKey.generate()))
            verifier.verify_descriptor(rotated, now=self.now + 1)
            self.assertTrue(state_path.exists())
            if os.name == "posix":
                self.assertEqual(state_path.stat().st_mode & 0o777, 0o600)

            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            self.assertEqual(restarted.revocation_epoch, 1)
            restarted.apply_revocations(self.empty_revocations, now=self.now + 2)
            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                restarted.verify_descriptor(self.descriptor, now=self.now + 2)
            self.assertEqual(restarted.verify_descriptor(rotated, now=self.now + 2).sequence, 2)

    def test_persistent_state_is_bound_to_trust_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "trust-state.json"
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            verifier.verify_descriptor(self.descriptor, now=self.now + 1)
            with self.assertRaisesRegex(ValueError, "different authority key"):
                DirectoryVerifier(DirectoryAuthority.generate().public_key_bytes, state_path=state_path)

    def test_malformed_or_permissive_persistent_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "trust-state.json"
            state_path.write_text('{"schema_version":1,', encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "malformed"):
                DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            state_path.write_text("{}", encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "permissions are too broad"):
                    DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)

    def test_deeply_nested_persistent_state_fails_closed_not_recursion_error(self) -> None:
        # The 4 MiB state limit admits nesting far beyond the JSON parser's
        # recursion limit; a hostile/corrupt state file must be reported as
        # malformed (fail closed), not crash the loader with RecursionError.
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "trust-state.json"
            depth = 100_000
            state_path.write_text(
                '{"a":' + "[" * depth + "1" + "]" * depth + "}", encoding="ascii"
            )
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "malformed"):
                DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)

    def test_non_ascii_authority_fingerprint_fails_closed_not_type_error(self) -> None:
        # hmac.compare_digest rejects non-ASCII str with TypeError; a
        # hostile/corrupt state fingerprint must be the loader's usual
        # ValueError, not a crash escaping the fail-closed contract.
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "trust-state.json"
            state = {
                "schema_version": 1,
                "authority_key_fingerprint": "\u00e9" * 64,
                "revocation_epoch": 0,
                "revocation_digest": None,
                "revocation_expires_at": None,
                "revocation_snapshot": None,
                "revoked_relay_ids": [],
                "latest_descriptors": [],
            }
            state_path.write_text(json.dumps(state), encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "different authority key"):
                DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)

    def test_persisted_revocation_snapshot_cannot_be_edited_without_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            relay_id = self.descriptor["relay_id"]
            snapshot = DirectoryAuthority(self.authority.private_key).sign_revocations([relay_id], epoch=1, now=self.now)
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(snapshot, now=self.now)
            state = json.loads(state_path.read_text(encoding="ascii"))
            state["revoked_relay_ids"] = []
            state["revocation_snapshot"]["revoked_relay_ids"] = []
            state_path.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")), encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "signed revocation snapshot signature is invalid"):
                DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)

    def test_persistent_state_rejects_non_string_revocation_ids_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            relay_id = self.descriptor["relay_id"]
            snapshot = DirectoryAuthority(self.authority.private_key).sign_revocations([relay_id], epoch=1, now=self.now)
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(snapshot, now=self.now)
            state = json.loads(state_path.read_text(encoding="ascii"))
            state["revoked_relay_ids"] = [{}]
            state["revocation_snapshot"]["revoked_relay_ids"] = [{}]
            state_path.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")), encoding="ascii")
            if os.name == "posix":
                state_path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "signed revocation IDs are invalid"):
                DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)

    def test_state_write_failure_does_not_advance_revocation_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=Path(directory) / "state.json"
            )
            with patch.object(verifier, "_persist_candidate", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    verifier.apply_revocations(self.empty_revocations, now=self.now)
            self.assertEqual(verifier.revocation_epoch, 0)
            self.assertEqual(verifier.revoked_relay_ids, frozenset())

    def test_stale_verifier_cannot_overwrite_newer_descriptor_sequence(self) -> None:
        # Issue #12: two independently initialized verifiers share one
        # state_path. The stale instance must revalidate against the newer
        # persisted sequence instead of last-writer-wins overwriting it.
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            first = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            stale = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            first.apply_revocations(self.empty_revocations, now=self.now)
            rotated = self.issue_descriptor(sequence=2, onion_key=raw_x25519_public(X25519PrivateKey.generate()))
            first.verify_descriptor(rotated, now=self.now + 1)

            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                stale.verify_descriptor(self.descriptor, now=self.now + 2)
            # Re-applying the already-persisted snapshot must not erase seq 2.
            stale.apply_revocations(self.empty_revocations, now=self.now + 2)

            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                restarted.verify_descriptor(self.descriptor, now=self.now + 3)
            self.assertEqual(restarted.verify_descriptor(rotated, now=self.now + 3).sequence, 2)

    def test_stale_verifier_cannot_overwrite_newer_revocation_epoch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            first = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            stale = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            first.apply_revocations(self.empty_revocations, now=self.now)
            stale.apply_revocations(self.empty_revocations, now=self.now)
            relay_id = self.descriptor["relay_id"]
            newer = self.authority.sign_revocations([relay_id], epoch=2, now=self.now + 1)
            first.apply_revocations(newer, now=self.now + 1)

            with self.assertRaisesRegex(ValueError, "revocation snapshot rollback"):
                stale.apply_revocations(self.empty_revocations, now=self.now + 2)
            with self.assertRaisesRegex(ValueError, "identity is revoked"):
                stale.verify_descriptor(self.descriptor, now=self.now + 2)

            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            self.assertEqual(restarted.revocation_epoch, 2)
            self.assertIn(relay_id, restarted.revoked_relay_ids)

    def test_deleted_state_file_fails_closed_instead_of_resetting_rollback_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            verifier.verify_descriptor(self.descriptor, now=self.now + 1)
            state_path.unlink()
            rotated = self.issue_descriptor(sequence=2, onion_key=raw_x25519_public(X25519PrivateKey.generate()))
            with self.assertRaisesRegex(ValueError, "state file disappeared"):
                verifier.verify_descriptor(rotated, now=self.now + 2)

    def test_concurrent_verifiers_do_not_lose_each_others_updates(self) -> None:
        import threading

        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            first = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            second = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            first.apply_revocations(self.empty_revocations, now=self.now)
            other_identity = Ed25519PrivateKey.generate()
            rounds = 20
            mine = [self.issue_descriptor(sequence=seq) for seq in range(2, rounds + 2)]
            theirs = []
            for seq in range(1, rounds + 1):
                unsigned = create_relay_descriptor(
                    other_identity, raw_x25519_public(X25519PrivateKey.generate()),
                    "127.0.0.1", 9002, now=self.now, sequence=seq,
                )
                theirs.append(self.authority.certify(unsigned, now=self.now))
            errors: list[BaseException] = []

            def advance(verifier: DirectoryVerifier, descriptors: list[dict]) -> None:
                try:
                    for descriptor in descriptors:
                        verifier.verify_descriptor(descriptor, now=self.now + 1)
                except BaseException as exc:  # collected and asserted below
                    errors.append(exc)

            threads = [
                threading.Thread(target=advance, args=(first, mine)),
                threading.Thread(target=advance, args=(second, theirs)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])

            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            self.assertEqual(restarted.verify_descriptor(mine[-1], now=self.now + 2).sequence, rounds + 1)
            self.assertEqual(restarted.verify_descriptor(theirs[-1], now=self.now + 2).sequence, rounds)
            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                restarted.verify_descriptor(mine[-2], now=self.now + 2)
            with self.assertRaisesRegex(ValueError, "sequence rollback"):
                restarted.verify_descriptor(theirs[-2], now=self.now + 2)

    @unittest.skipUnless(os.name == "posix", "symlink lock check is POSIX-specific")
    def test_symlinked_state_lock_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            (Path(directory) / "elsewhere").write_text("x", encoding="ascii")
            (Path(directory) / "state.json.lock").symlink_to(Path(directory) / "elsewhere")
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            with self.assertRaisesRegex(ValueError, "lock"):
                verifier.apply_revocations(self.empty_revocations, now=self.now)
            self.assertEqual(verifier.revocation_epoch, 0)

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_parent_symlink_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            real = Path(directory) / "real"
            real.mkdir()
            real.chmod(0o700)
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=real / "state.json"
            )
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            alias = Path(directory) / "alias"
            alias.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "parent"):
                DirectoryVerifier(
                    self.authority.public_key_bytes, state_path=alias / "state.json"
                )

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_parent_writable_by_others_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory) / "shared"
            shared.mkdir()
            shared.chmod(0o777)
            with self.assertRaisesRegex(ValueError, "parent"):
                DirectoryVerifier(
                    self.authority.public_key_bytes, state_path=shared / "state.json"
                )
            self.assertFalse((shared / "state.json").exists())

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_parent_sticky_shared_directory_is_allowed(self) -> None:
        # A sticky-bit shared directory (like /tmp) prevents other users from
        # deleting or replacing our files, so it is not treated like a plain
        # group/world-writable parent.
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory) / "shared"
            shared.mkdir()
            shared.chmod(0o1777)
            state_path = shared / "state.json"
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            restarted = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            self.assertEqual(restarted.revocation_epoch, verifier.revocation_epoch)

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_ancestor_writable_by_others_fails_closed(self) -> None:
        # Issue #10: a private immediate parent is not enough when a
        # grandparent is group/world-writable without the sticky bit --
        # another local user could rename the parent away and substitute
        # their own state directory.
        with tempfile.TemporaryDirectory() as directory:
            grandparent = Path(directory) / "shared"
            parent = grandparent / "private"
            parent.mkdir(parents=True)
            parent.chmod(0o700)
            grandparent.chmod(0o777)
            with self.assertRaisesRegex(ValueError, "ancestor"):
                DirectoryVerifier(
                    self.authority.public_key_bytes,
                    state_path=parent / "state.json",
                )
            self.assertFalse((parent / "state.json").exists())

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_ancestor_sticky_shared_directory_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            grandparent = Path(directory) / "shared"
            parent = grandparent / "private"
            parent.mkdir(parents=True)
            parent.chmod(0o700)
            grandparent.chmod(0o1777)
            state_path = parent / "state.json"
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            restarted = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            self.assertEqual(restarted.revocation_epoch, verifier.revocation_epoch)

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_state_ancestor_symlink_to_writable_directory_fails_closed(self) -> None:
        # A symlinked ancestor above the immediate parent is tolerated
        # only when its target cannot be rewritten by other local users.
        with tempfile.TemporaryDirectory() as directory:
            shared = Path(directory) / "shared"
            parent = shared / "private"
            parent.mkdir(parents=True)
            parent.chmod(0o700)
            shared.chmod(0o777)
            alias = Path(directory) / "alias"
            alias.symlink_to(shared, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "ancestor"):
                DirectoryVerifier(
                    self.authority.public_key_bytes,
                    state_path=alias / "private" / "state.json",
                )
            self.assertFalse((parent / "state.json").exists())

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_created_state_parent_is_private_despite_permissive_umask(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "nested" / "state.json"
            previous_umask = os.umask(0o007)
            try:
                verifier = DirectoryVerifier(
                    self.authority.public_key_bytes, state_path=state_path
                )
                verifier.apply_revocations(self.empty_revocations, now=self.now)
            finally:
                os.umask(previous_umask)
            self.assertEqual(state_path.parent.stat().st_mode & 0o077, 0)
            restarted = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            self.assertEqual(restarted.revocation_epoch, verifier.revocation_epoch)

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_hard_linked_state_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=state_path
            )
            verifier.apply_revocations(self.empty_revocations, now=self.now)
            os.link(state_path, Path(directory) / "state-alias.json")
            with self.assertRaisesRegex(ValueError, "hard link"):
                DirectoryVerifier(
                    self.authority.public_key_bytes, state_path=state_path
                )

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_dangling_symlink_state_path_fails_at_construction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            state_path.symlink_to(Path(directory) / "missing.json")
            with self.assertRaisesRegex(ValueError, "symbolic link|regular"):
                DirectoryVerifier(
                    self.authority.public_key_bytes, state_path=state_path
                )

    @unittest.skipUnless(os.name == "posix", "path hardening checks are POSIX-specific")
    def test_hard_linked_state_lock_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            elsewhere = Path(directory) / "elsewhere"
            elsewhere.write_text("x", encoding="ascii")
            os.link(elsewhere, Path(directory) / "state.json.lock")
            verifier = DirectoryVerifier(
                self.authority.public_key_bytes,
                state_path=Path(directory) / "state.json",
            )
            with self.assertRaisesRegex(ValueError, "lock"):
                verifier.apply_revocations(self.empty_revocations, now=self.now)
            self.assertEqual(verifier.revocation_epoch, 0)

    def test_route_materialization_requires_fresh_revocations(self) -> None:
        verifier = DirectoryVerifier(self.authority.public_key_bytes)
        with self.assertRaisesRegex(ValueError, "no verified revocation snapshot"):
            verifier.verify_circuit_descriptors([self.descriptor], now=self.now + 1)

    def test_verified_route_requires_persistent_state(self) -> None:
        with self.assertRaisesRegex(ValueError, "persistent directory state is required"):
            self.verifier.verify_circuit_route([self.descriptor], now=self.now + 1)

    def test_new_revocation_snapshot_invalidates_existing_verified_route(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            persistent = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=Path(directory) / "state.json"
            )
            persistent.apply_revocations(self.empty_revocations, now=self.now)
            route = persistent.verify_circuit_route([self.descriptor], now=self.now + 1)
            newer_snapshot = self.authority.sign_revocations([], epoch=2, now=self.now + 2)
            persistent.apply_revocations(newer_snapshot, now=self.now + 2)
            with self.assertRaisesRegex(ValueError, "invalidated by a newer revocation snapshot"):
                route.assert_usable(now=self.now + 2)

    def test_newer_descriptor_invalidates_existing_verified_route(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            persistent = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=Path(directory) / "state.json"
            )
            persistent.apply_revocations(self.empty_revocations, now=self.now)
            route = persistent.verify_circuit_route([self.descriptor], now=self.now + 1)
            rotated = self.issue_descriptor(sequence=2, onion_key=raw_x25519_public(X25519PrivateKey.generate()))
            persistent.verify_descriptor(rotated, now=self.now + 2)
            with self.assertRaisesRegex(ValueError, "superseded by a newer relay descriptor"):
                route.assert_usable(now=self.now + 2)

    def test_expired_persisted_revocation_feed_fails_closed_after_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            short_feed = DirectoryAuthority(self.authority.private_key).sign_revocations([], epoch=1, now=self.now, valid_for_seconds=5)
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(short_feed, now=self.now)
            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            with self.assertRaisesRegex(ValueError, "revocation snapshot expired"):
                restarted.verify_circuit_descriptors([self.descriptor], now=self.now + 5)

    def test_revoked_id_persists_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            relay_id = self.descriptor["relay_id"]
            snapshot = DirectoryAuthority(self.authority.private_key).sign_revocations([relay_id], epoch=1, now=self.now)
            verifier = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            verifier.apply_revocations(snapshot, now=self.now)
            restarted = DirectoryVerifier(self.authority.public_key_bytes, state_path=state_path)
            self.assertIn(relay_id, restarted.revoked_relay_ids)
            with self.assertRaisesRegex(ValueError, "identity is revoked"):
                restarted.verify_descriptor(self.descriptor, now=self.now + 1)

    def test_verified_route_is_expiry_bound_and_not_manually_constructible(self) -> None:
        from anonlab.directory import VerifiedCircuitRoute

        with tempfile.TemporaryDirectory() as directory:
            persistent = DirectoryVerifier(
                self.authority.public_key_bytes, state_path=Path(directory) / "state.json"
            )
            persistent.apply_revocations(self.empty_revocations, now=self.now)
            route = persistent.verify_circuit_route([self.descriptor], now=self.now + 1)
        self.assertEqual(len(route.descriptors), 1)
        with self.assertRaisesRegex(ValueError, "has expired"):
            route.assert_usable(now=route.expires_at)
        with self.assertRaisesRegex(ValueError, "created by DirectoryVerifier"):
            VerifiedCircuitRoute(
                _descriptors=(), authority_key_fingerprint="0" * 64,
                revocation_epoch=1, expires_at=self.now + 10,
                _relay_sequences=(), _verifier=persistent, _token=object(),
            )

    def test_directory_demo_exercises_rotation_and_revocation(self) -> None:
        from anonlab.directory_demo import run_demo

        result = run_demo()
        self.assertFalse(result["is_live_network_test"])
        self.assertTrue(result["descriptor_v1_verified"])
        self.assertTrue(result["descriptor_v2_onion_key_rotation_verified"])
        self.assertTrue(result["persistent_state_reloaded"])
        self.assertTrue(result["descriptor_rollback_rejected_after_restart"])
        self.assertTrue(result["revoked_descriptor_rejected"])
        self.assertTrue(result["verified_route_invalidated_after_revocation_update"])

    def test_circuit_verification_rejects_duplicates_and_excess_hops(self) -> None:
        verified = self.verifier.verify_circuit_descriptors([self.descriptor], now=self.now + 1)
        self.assertEqual(len(verified), 1)
        with self.assertRaisesRegex(ValueError, "duplicate relay identities"):
            self.verifier.verify_circuit_descriptors(
                [self.descriptor, self.descriptor], now=self.now + 1
            )
        descriptors = [self.descriptor]
        with self.assertRaisesRegex(ValueError, "maximum hop count"):
            self.verifier.verify_circuit_descriptors(descriptors * 2, now=self.now + 1, max_hops=1)

    def test_circuit_rejects_distinct_relays_sharing_onion_key(self) -> None:
        # Two distinct relay identities advertising the same onion key means
        # one private-key holder can decrypt two hops and correlate them,
        # defeating hop independence even though relay IDs/endpoints differ.
        other_identity = Ed25519PrivateKey.generate()
        unsigned = create_relay_descriptor(
            other_identity,
            raw_x25519_public(self.onion_private),
            "127.0.0.1",
            9002,
            now=self.now,
            valid_for_seconds=3600,
            sequence=1,
        )
        other = self.authority.certify(unsigned, now=self.now)
        with self.assertRaisesRegex(ValueError, "duplicate relay onion keys"):
            self.verifier.verify_circuit_descriptors(
                [self.descriptor, other], now=self.now + 1
            )

    def test_circuit_rejects_identity_key_reused_as_other_hops_onion_key(self) -> None:
        # Residual from descriptor key-role separation: relay A's identity
        # key advertised as relay B's onion key ties both hops to the same
        # key material/operator. Each descriptor alone is valid; only the
        # circuit as a whole must refuse, in either hop order.
        def raw_identity(key: Ed25519PrivateKey) -> bytes:
            return key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )

        # A's identity bytes must also be a canonical X25519 public key
        # (top bit clear, u < p) for B's descriptor to be well-formed.
        while True:
            identity_a = Ed25519PrivateKey.generate()
            identity_a_public = raw_identity(identity_a)
            if identity_a_public[31] < 0x80 and int.from_bytes(
                identity_a_public, "little"
            ) < 2**255 - 19:
                break
        descriptor_a = self.authority.certify(
            create_relay_descriptor(
                identity_a,
                raw_x25519_public(X25519PrivateKey.generate()),
                "127.0.0.1",
                9003,
                now=self.now,
                valid_for_seconds=3600,
                sequence=1,
            ),
            now=self.now,
        )
        descriptor_b = self.authority.certify(
            create_relay_descriptor(
                Ed25519PrivateKey.generate(),
                identity_a_public,
                "127.0.0.1",
                9004,
                now=self.now,
                valid_for_seconds=3600,
                sequence=1,
            ),
            now=self.now,
        )
        # Individually valid descriptors.
        self.verifier.verify_descriptor(descriptor_a, now=self.now + 1)
        self.verifier.verify_descriptor(descriptor_b, now=self.now + 1)
        for route in ([descriptor_a, descriptor_b], [descriptor_b, descriptor_a]):
            with self.assertRaisesRegex(
                ValueError, "reuses a relay identity key as an onion key"
            ):
                self.verifier.verify_circuit_descriptors(route, now=self.now + 1)

    def _forged_small_order_descriptor(self, identity_public: bytes) -> dict:
        # For a small-order identity key A, [k]A vanishes (identity A) or is
        # attacker-computable, so R=[S]B with arbitrary S forges a relay
        # signature without any private key. Build that forgery honestly.
        prime = 2**255 - 19
        d = -121665 * pow(121666, prime - 2, prime) % prime
        by = 4 * pow(5, prime - 2, prime) % prime
        xx = (by * by - 1) * pow(d * by * by + 1, prime - 2, prime) % prime
        bx = pow(xx, (prime + 3) // 8, prime)
        if (bx * bx - xx) % prime:
            bx = bx * pow(2, (prime - 1) // 4, prime) % prime
        if bx % 2:
            bx = prime - bx

        def add(point, other):
            x1, y1 = point; x2, y2 = other
            t = d * x1 * x2 * y1 * y2 % prime
            return ((x1 * y2 + x2 * y1) * pow(1 + t, prime - 2, prime) % prime,
                    (y1 * y2 + x1 * x2) * pow(1 - t, prime - 2, prime) % prime)

        def encode(point):
            x, y = point
            raw = bytearray(y.to_bytes(32, "little")); raw[31] |= (x & 1) << 7
            return bytes(raw)

        scalar, result, base = 123456789, (0, 1), (bx, by)
        while scalar:
            if scalar & 1:
                result = add(result, base)
            base = add(base, base); scalar >>= 1
        body = {
            "schema_version": 1,
            "relay_id": relay_identity_digest(identity_public).hex(),
            "identity_public_key": identity_public.hex(),
            "onion_public_key": raw_x25519_public(self.onion_private).hex(),
            "host": "127.0.0.1", "port": 9001,
            "not_before": self.now, "expires_at": self.now + 3600,
            "sequence": 1, "serial": "ab" * 16,
            "protocol": "malebolge-lab-ntor-v1",
        }
        signature = encode(result) + (123456789).to_bytes(32, "little")
        return {**body, "relay_signature": signature.hex()}

    def test_small_order_identity_key_cannot_be_certified_or_verified(self) -> None:
        for identity_public in (bytes([1]) + bytes(31), bytes(32)):
            with self.subTest(identity_public=identity_public.hex()):
                forged = self._forged_small_order_descriptor(identity_public)
                with self.assertRaisesRegex(ValueError, "small-order|non-canonical"):
                    self.authority.certify(forged, now=self.now)
                # Even with a (hypothetical) authority signature attached,
                # client verification must refuse the identity key itself.
                signed = {**forged, "authority_signature": "00" * 64}
                with self.assertRaisesRegex(ValueError, "small-order|non-canonical"):
                    self.verifier.verify_descriptor(signed, now=self.now + 1)

    def test_low_order_or_noncanonical_onion_key_rejected(self) -> None:
        # A low-order X25519 onion key yields a known/all-zero shared
        # secret (or a handshake that can only fail), so a certified
        # descriptor carrying one is at best circuit DoS. A non-canonical
        # alias with the masked top bit set computes the *same* shared
        # secret as the honest key while comparing unequal as bytes,
        # evading the duplicate-onion-key circuit check. Both must be
        # refused at creation and verification.
        prime = 2**255 - 19
        honest = raw_x25519_public(self.onion_private)
        aliases = [honest[:31] + bytes([honest[31] | 0x80])]
        bad_keys = [
            bytes(32),
            bytes([1]) + bytes(31),
            (prime - 1).to_bytes(32, "little"),
            bytes.fromhex(
                "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
            ),
            *aliases,
        ]
        for onion_key in bad_keys:
            with self.subTest(onion_key=onion_key.hex()):
                with self.assertRaisesRegex(ValueError, "onion_public_key.*(low-order|non-canonical)"):
                    create_relay_descriptor(
                        self.identity_private, onion_key, "127.0.0.1", 9001,
                        now=self.now, valid_for_seconds=3600, sequence=2,
                    )
                tampered = copy.deepcopy(self.descriptor)
                tampered["onion_public_key"] = onion_key.hex()
                with self.assertRaisesRegex(ValueError, "onion_public_key.*(low-order|non-canonical)"):
                    self.verifier.verify_descriptor(tampered, now=self.now + 1)

    def test_small_order_or_noncanonical_authority_key_rejected(self) -> None:
        prime = 2**255 - 19
        noncanonical = (prime + 1).to_bytes(32, "little")  # y = p+1 aliases y=1
        for key in (bytes([1]) + bytes(31), bytes(32), noncanonical):
            with self.subTest(key=key.hex()):
                with self.assertRaisesRegex(ValueError, "small-order|non-canonical"):
                    DirectoryVerifier(key)

    def _manually_certify(self, authority, unsigned: dict) -> dict:
        # Sign as the authority would, bypassing certify()'s own checks,
        # to prove client verification refuses the descriptor on its own
        # (e.g. certified before the check existed, or by other tooling).
        from anonlab.directory import _AUTHORITY_DOMAIN, _canonical

        signature = authority.private_key.sign(
            _AUTHORITY_DOMAIN + _canonical(unsigned)
        ).hex()
        return {**unsigned, "authority_signature": signature}

    def test_onion_key_equal_to_identity_key_rejected(self) -> None:
        # Cross-protocol Curve25519 reuse: the same key material must
        # not serve as Ed25519 identity (signing) and X25519 onion key
        # (agreement). Refused at creation, certification, verification.
        # Only about half of random Ed25519 keys are canonical X25519
        # encodings; draw identities until the reuse check is the one
        # that fires (bounded, as in the authority-onion test below).
        for _ in range(64):
            identity = Ed25519PrivateKey.generate()
            identity_public = identity.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            try:
                create_relay_descriptor(
                    identity, identity_public, "127.0.0.1", 9001,
                    now=self.now,
                )
            except ValueError as exc:
                if "cross-protocol key reuse" in str(exc):
                    break
                if "non-canonical" in str(exc) or "low-order" in str(exc):
                    continue
                raise
            self.fail("descriptor with onion key == identity key was created")
        else:
            self.fail("no canonical-X25519 identity key drawn in 64 tries")
        unsigned = create_relay_descriptor(
            identity, raw_x25519_public(self.onion_private),
            "127.0.0.1", 9001, now=self.now,
        )
        signed = self.authority.certify(unsigned, now=self.now)
        tampered = copy.deepcopy(signed)
        tampered["onion_public_key"] = identity_public.hex()
        with self.assertRaisesRegex(ValueError, "cross-protocol key reuse"):
            self.verifier.verify_descriptor(tampered, now=self.now + 1)

    def test_identity_key_equal_to_authority_key_rejected(self) -> None:
        # A relay whose identity is the authority key holds the trust
        # anchor's private key and could forge certifications and
        # revocations for any relay. Issuance and verification refuse.
        unsigned = create_relay_descriptor(
            self.authority.private_key,
            raw_x25519_public(self.onion_private),
            "127.0.0.1", 9001, now=self.now,
        )
        with self.assertRaisesRegex(ValueError, "key-role separation"):
            self.authority.certify(unsigned, now=self.now)
        signed = self._manually_certify(self.authority, unsigned)
        with self.assertRaisesRegex(ValueError, "key-role separation"):
            self.verifier.verify_descriptor(signed, now=self.now + 1)

    def test_onion_key_equal_to_authority_key_rejected(self) -> None:
        # Same separation for the onion role. Only about half of random
        # Ed25519 keys are canonical X25519 encodings, so draw fresh
        # authorities until one is (bounded; failure to draw is a test
        # failure, not a silent skip).
        for _ in range(64):
            authority = DirectoryAuthority.generate()
            try:
                unsigned = create_relay_descriptor(
                    self.identity_private, authority.public_key_bytes,
                    "127.0.0.1", 9001, now=self.now,
                )
            except ValueError as exc:
                if "non-canonical" in str(exc) or "low-order" in str(exc):
                    continue
                raise
            break
        else:
            self.fail("no canonical-X25519 authority key drawn in 64 tries")
        with self.assertRaisesRegex(ValueError, "key-role separation"):
            authority.certify(unsigned, now=self.now)
        signed = self._manually_certify(authority, unsigned)
        verifier = DirectoryVerifier(authority.public_key_bytes)
        with self.assertRaisesRegex(ValueError, "key-role separation"):
            verifier.verify_descriptor(signed, now=self.now + 1)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "dir_fd pinning is POSIX")
class StateParentPinningTests(unittest.TestCase):
    """Issue #10: dir_fd-pinned state parent chain."""

    def test_pinned_fd_survives_parent_rename(self):
        from anonlab.directory import _open_state_parent_fd, _persist_state_file, _read_state_file
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "state"
            parent.mkdir(mode=0o700)
            _persist_state_file(parent / "s.json", {"v": 1}, "state")
            fd = _open_state_parent_fd(parent, "state")
            try:
                parent.rename(Path(tmp) / "moved")
                (Path(tmp) / "state").mkdir(mode=0o700)
                # Pinned descriptor still names the original inode.
                raw = os.read(os.open("s.json", os.O_RDONLY, dir_fd=fd), 100)
                self.assertIn(b'"v":1', raw.replace(b" ", b""))
            finally:
                os.close(fd)
            # Pathname now points at the substitute: no state there.
            with self.assertRaises(ValueError):
                _read_state_file(parent / "s.json", "state")

    def test_symlinked_immediate_parent_refused(self):
        from anonlab.directory import _open_state_parent_fd
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real"; real.mkdir(mode=0o700)
            link = Path(tmp) / "link"; link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ValueError):
                _open_state_parent_fd(link, "state")

    def test_world_writable_ancestor_refused(self):
        from anonlab.directory import _open_state_parent_fd
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "state"; parent.mkdir(mode=0o700)
            os.chmod(tmp, 0o777)
            try:
                with self.assertRaises(ValueError):
                    _open_state_parent_fd(parent, "state")
            finally:
                os.chmod(tmp, 0o700)
