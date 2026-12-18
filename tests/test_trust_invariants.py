from __future__ import annotations

import copy
import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path

from anonlab.trust_invariants import (
    ESSENCE_INVARIANTS,
    EssenceDescriptor,
    IndependenceEvidence,
    PirAssumption,
    QuorumDeclaration,
    TrafficDefense,
    LicenseDeclaration,
    NodeDeclaration,
    ReleaseDeclaration,
    TrustInvariantError,
    evaluate_evidence_manifest,
    validate_essence_transition,
    validate_negotiation,
    validate_path,
    validate_pir_replicas,
)


def digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def node(node_id, role, operator, jurisdiction, asn, family):
    return NodeDeclaration(node_id, role, operator, jurisdiction, asn, family,
                           digest(f"identity-{node_id}"))


def good_path():
    return [
        node("g1", "guard", "op-a", "BR", "asn-a", "fam-a"),
        node("m1", "middle", "op-b", "UY", "asn-b", "fam-b"),
        node("e1", "exit", "op-c", "CH", "asn-c", "fam-c"),
    ]


def good_pir():
    return [
        node("p1", "pir", "op-d", "IS", "asn-d", "fam-d"),
        node("p2", "pir", "op-e", "NZ", "asn-e", "fam-e"),
    ]


def good_release(**overrides):
    fields = dict(
        source_digest=digest("src"), artifact_digest=digest("art"),
        build_recipe_digest=digest("recipe"), reproducible_build=True,
        signer_fingerprints=(digest("signer-1"), digest("signer-2"), digest("signer-3")),
        signature_threshold=2, master_key_present=False, forced_update=False,
        update_requires_user_consent=True, toolchain_digest=digest("toolchain"),
        toolchain_pinned=True, zero_day_update_policy="consent-required-expedited",
        silent_update=False, signer_rotation_interval_days=90,
        revocation_list_digest=digest("revocations"), revoked_signer_fingerprints=())
    fields.update(overrides)
    return ReleaseDeclaration(**fields)


def essence(**overrides):
    fields = dict(protocol_name="aegis", essence_version=1,
                  wire_format_id="wire-v1", trust_model_id="trust-v1",
                  invariants=ESSENCE_INVARIANTS)
    fields.update(overrides)
    return EssenceDescriptor(**fields)


def manifest():
    def as_dict(n):
        return {f: getattr(n, f) for f in (
            "node_id", "role", "operator_id", "jurisdiction", "asn_group",
            "family_id", "identity_fingerprint")}
    return {
        "schema_version": 1, "purpose": "research", "synthetic": True,
        "path": [as_dict(n) for n in good_path()],
        "pir_replicas": [as_dict(n) for n in good_pir()],
        "pir_snapshot_digests": [digest("snapshot")] * 2,
        "release": {
            "source_digest": digest("src"), "artifact_digest": digest("art"),
            "build_recipe_digest": digest("recipe"), "reproducible_build": True,
            "signer_fingerprints": [digest("signer-1"), digest("signer-2"), digest("signer-3")],
            "signature_threshold": 2, "master_key_present": False,
            "forced_update": False, "update_requires_user_consent": True,
            "toolchain_digest": digest("toolchain"), "toolchain_pinned": True,
            "zero_day_update_policy": "consent-required-expedited",
            "silent_update": False, "signer_rotation_interval_days": 90,
            "revocation_list_digest": digest("revocations"),
            "revoked_signer_fingerprints": []},
        "independence_evidence": {"method": "heuristic-audit",
            "local_snapshot_digest": digest("snapshot-local"), "snapshot_age_days": 1,
            "auditable_local_snapshot": True, "guarantee_claimed": False},
        "traffic_defense": {"mixing_enabled": True, "padding_enabled": True,
            "entry_cost_enabled": True, "temporal_correlation_mitigation": True},
        "quorum": {"required": 2, "available": 3, "fail_closed_without_quorum": True},
        "pir_assumption": {"non_collusion_assumption_declared": True,
            "guarantee_claimed": False},
        "essence": {"protocol_name": "aegis", "essence_version": 1,
                    "wire_format_id": "wire-v1", "trust_model_id": "trust-v1",
                    "invariants": sorted(ESSENCE_INVARIANTS)},
        "license": {"brand_policy_declared": True,
                    "trademark_granted_by_code_license": False,
                    "public_restrictive_license": True,
                    "commercial_paid_license": True,
                    "external_code_contributions_closed": True,
                    "license_text_finalized": False},
        "claims": [{"kind": "declarations_validated", "evidence_kinds": ["unit_tests"]}],
    }


class PathAndPirTests(unittest.TestCase):
    def test_separated_multi_hop_path_passes(self):
        validate_path(good_path())

    def test_many_nodes_one_operator_is_not_decentralization(self):
        # Sybil-shaped: distinct nodes/jurisdictions, single operator.
        path = [replace(n, operator_id="op-same") for n in good_path()]
        with self.assertRaisesRegex(TrustInvariantError, "operator_id must be distinct"):
            validate_path(path)

    def test_same_jurisdiction_asn_or_key_fails_closed_family_is_preference(self):
        path = good_path(); path[1] = replace(path[1], family_id="fam-a")
        warnings = validate_path(path)  # preference only, not a hard gate
        self.assertTrue(any("preference" in w for w in warnings))
        for field, value in (("jurisdiction", "BR"), ("asn_group", "asn-a"),
                             ("identity_fingerprint", digest("identity-g1"))):
            path = good_path()
            path[1] = replace(path[1], **{field: value})
            with self.assertRaisesRegex(TrustInvariantError, "must be distinct"):
                validate_path(path)

    def test_short_or_misroled_path_fails_closed(self):
        with self.assertRaisesRegex(TrustInvariantError, "at least 3 hops"):
            validate_path(good_path()[:2])
        path = good_path()
        path[0], path[2] = path[2], path[0]
        with self.assertRaisesRegex(TrustInvariantError, "guard, middle"):
            validate_path(path)

    def test_pir_collusion_shape_and_snapshot_divergence_fail_closed(self):
        validate_pir_replicas(good_pir(), [digest("snapshot")] * 2)
        colluding = [good_pir()[0], replace(good_pir()[1], operator_id="op-d")]
        with self.assertRaisesRegex(TrustInvariantError, "operator_id must be distinct"):
            validate_pir_replicas(colluding, [digest("snapshot")] * 2)
        with self.assertRaisesRegex(TrustInvariantError, "identical snapshot"):
            validate_pir_replicas(good_pir(), [digest("a"), digest("b")])
        with self.assertRaisesRegex(TrustInvariantError, "at least 2"):
            validate_pir_replicas(good_pir()[:1], [digest("snapshot")])

    def test_malformed_declarations_fail_closed(self):
        with self.assertRaises(TrustInvariantError):
            node("g1", "guard", "op-a", "br", "asn-a", "fam-a")  # lowercase jurisdiction
        with self.assertRaises(TrustInvariantError):
            NodeDeclaration.from_dict({"node_id": "g1"})  # missing fields
        extra = {f: getattr(good_path()[0], f) for f in (
            "node_id", "role", "operator_id", "jurisdiction", "asn_group",
            "family_id", "identity_fingerprint")}
        extra["trusted"] = True  # unknown field must not be silently accepted
        with self.assertRaisesRegex(TrustInvariantError, "unknown"):
            NodeDeclaration.from_dict(extra)


class ReleaseEssenceLicenseTests(unittest.TestCase):
    def test_threshold_signed_reproducible_release_passes(self):
        good_release()

    def test_master_key_single_signer_and_forced_update_fail_closed(self):
        cases = [
            ({"master_key_present": True}, "master key"),
            ({"signature_threshold": 1}, "no master key"),
            ({"signer_fingerprints": (digest("only"),), "signature_threshold": 1},
             "no master key"),
            ({"forced_update": True}, "forced"),
            ({"update_requires_user_consent": False}, "forced"),
            ({"reproducible_build": False}, "reproducible"),
            ({"signature_threshold": True}, "must be an int"),
            ({"toolchain_pinned": False}, "pinned toolchain"),
            ({"silent_update": True}, "forced"),
            ({"zero_day_update_policy": "silent-install"}, "0-day"),
            ({"signer_rotation_interval_days": 9999}, "rotation"),
            ({"revoked_signer_fingerprints": (digest("signer-1"),)}, "revoked"),
            ({"signature_threshold": 3}, "spare signer"),
        ]
        for overrides, pattern in cases:
            with self.assertRaisesRegex(TrustInvariantError, pattern):
                good_release(**overrides)

    def test_essence_weakening_is_another_protocol(self):
        with self.assertRaisesRegex(TrustInvariantError, "different protocol"):
            essence(invariants=ESSENCE_INVARIANTS - {"no_master_key"})
        validate_essence_transition(essence(), essence())
        validate_essence_transition(essence(), essence(essence_version=2,
                                                       wire_format_id="wire-v2"))
        validate_essence_transition(essence(), essence(protocol_name="aegis-next",
                                                       wire_format_id="wire-v2"))
        with self.assertRaisesRegex(TrustInvariantError, "higher essence_version"):
            validate_essence_transition(essence(), essence(wire_format_id="wire-v2"))
        with self.assertRaisesRegex(TrustInvariantError, "no silent downgrade"):
            validate_negotiation(essence(), essence(essence_version=2))
        validate_negotiation(essence(), essence())

    def test_brand_and_dual_license_invariants(self):
        LicenseDeclaration(True, False, True, True, True, False)
        for args in [(True, True, True, True, True, False),    # brand granted by code
                     (True, False, True, False, True, False),  # no commercial leg
                     (True, False, False, True, True, False),  # no public leg
                     (True, False, True, True, False, False)]:  # contributions open
            with self.assertRaises(TrustInvariantError):
                LicenseDeclaration(*args)


class GeminiCorrectionTests(unittest.TestCase):
    def test_independence_heuristic_not_guarantee(self):
        IndependenceEvidence("heuristic-audit", digest("snap"), 1, True, False)
        for args in [("heuristic-audit", digest("snap"), 31, True, False),
                     ("heuristic-audit", digest("snap"), 1, False, False),
                     ("heuristic-audit", digest("snap"), 1, True, True),
                     ("proof", digest("snap"), 1, True, False)]:
            with self.assertRaises(TrustInvariantError):
                IndependenceEvidence(*args)

    def test_traffic_quorum_pir_assumption_fail_closed(self):
        TrafficDefense(True, True, True, True)
        with self.assertRaises(TrustInvariantError):
            TrafficDefense(True, False, True, True)
        QuorumDeclaration(2, 3, True)
        with self.assertRaisesRegex(TrustInvariantError, "quorum not met"):
            QuorumDeclaration(3, 2, True)
        with self.assertRaises(TrustInvariantError):
            QuorumDeclaration(2, 3, False)
        PirAssumption(True, False)
        with self.assertRaises(TrustInvariantError):
            PirAssumption(True, True)


class EvidenceGateTests(unittest.TestCase):
    def test_synthetic_research_manifest_passes_with_restrictions(self):
        result = evaluate_evidence_manifest(manifest())
        self.assertEqual(result.status, "PASS_WITH_RESTRICTIONS")
        self.assertTrue(any("synthetic" in r for r in result.restrictions))
        self.assertTrue(any("license text" in r for r in result.restrictions))
        self.assertIn("not a privacy", result.to_dict()["claim_scope"])

    def test_unproven_privacy_zk_and_surface_claims_are_blocked(self):
        for kind in ("privacy_guarantee", "zero_knowledge", "surface_95"):
            data = manifest()
            data["claims"] = [{"kind": kind, "evidence_kinds": ["unit_tests"]}]
            result = evaluate_evidence_manifest(data)
            self.assertEqual(result.status, "BLOCKED", kind)
            self.assertTrue(any(kind in r for r in result.reasons))

    def test_distribution_blocked_until_license_text_finalized(self):
        data = manifest()
        data["purpose"] = "distribution"
        self.assertEqual(evaluate_evidence_manifest(data).status, "BLOCKED")
        data["license"]["license_text_finalized"] = True
        data["synthetic"] = False
        self.assertEqual(evaluate_evidence_manifest(data).status, "PASS_WITH_RESTRICTIONS")

    def test_unknown_missing_and_hostile_manifest_shapes_blocked(self):
        for mutate in (
                lambda d: d.update(extra=True),
                lambda d: d.pop("release"),
                lambda d: d["release"].update(master_key_present=True),
                lambda d: d["path"][1].update(operator_id="op-a"),
                lambda d: d.update(schema_version=True),
                lambda d: d.update(claims="privacy_guarantee")):
            data = copy.deepcopy(manifest())
            mutate(data)
            self.assertEqual(evaluate_evidence_manifest(data).status, "BLOCKED")
        self.assertEqual(evaluate_evidence_manifest(None).status, "BLOCKED")
        self.assertEqual(evaluate_evidence_manifest("x").status, "BLOCKED")

    def test_shipped_synthetic_example_matches_gate(self):
        path = Path(__file__).resolve().parents[1] / "examples" / \
            "trust-evidence-manifest.example.json"
        result = evaluate_evidence_manifest(json.loads(path.read_text()))
        self.assertEqual(result.status, "PASS_WITH_RESTRICTIONS")


if __name__ == "__main__":
    unittest.main()
