"""Fail-closed trust-separation invariants (design gate, not a privacy proof).

Principle: decentralization alone does not guarantee privacy. A large node
count controlled by one operator, one jurisdiction, or one signing key is a
centralized trust point with extra machines. This module therefore validates
*declared* separation -- independent operators, distinct jurisdictions,
multi-hop paths, non-colluding PIR replicas, threshold-signed reproducible
builds, no master key, no forced update, and essence versioning -- and
rejects anything missing, unknown, or ambiguous.

It validates declarations and evidence manifests only. It cannot verify that
operators are truly independent in the real world, and a PASS here is not a
privacy, anonymity, zero-knowledge, or performance claim.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

MAX_NODES = 64
MAX_CLAIMS = 64
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_JURISDICTION = re.compile(r"^[A-Z]{2,3}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_ROLES = frozenset({"guard", "middle", "exit", "pir"})
# Invariants that define the protocol essence. Removing or weakening one is
# an essence change: it requires a new protocol name or essence version and
# must never be negotiated silently downwards.
ESSENCE_INVARIANTS = frozenset({
    "independent_operators", "distinct_jurisdictions", "multi_hop",
    "pir_non_colluding_replicas", "fail_closed", "no_master_key",
    "no_forced_update", "reproducible_signed_builds",
    "heuristic_independence_evidence", "traffic_mixing_padding_entry_cost",
    "quorum_fail_closed", "pir_non_collusion_assumption",
    "consented_zero_day_updates", "threshold_rotation_revocation",
    "pinned_toolchain_reproducible_build",
})
# Claim kinds that may never be asserted on declaration/test evidence alone.
_PROOF_REQUIRED_CLAIMS = frozenset(
    {"privacy_guarantee", "anonymity_guarantee", "zero_knowledge", "surface_95"})
_PROOF_EVIDENCE = frozenset({"formal_proof", "independent_audit"})


class TrustInvariantError(ValueError):
    """Raised when a declaration violates a fail-closed invariant."""


def _id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise TrustInvariantError(f"{name} must be a bounded identifier string")
    return value


def _digest(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _DIGEST.match(value):
        raise TrustInvariantError(f"{name} must be a lowercase sha256 hex digest")
    return value


def _bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise TrustInvariantError(f"{name} must be a bool")
    return value


def _strict_keys(obj: Any, required: frozenset[str], name: str) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise TrustInvariantError(f"{name} must be an object")
    keys = frozenset(obj)
    if keys != required:
        missing = sorted(required - keys)
        unknown = sorted(str(k) for k in keys - required)
        raise TrustInvariantError(
            f"{name} fields must match exactly (missing={missing}, unknown={unknown})")
    return obj


@dataclass(frozen=True, slots=True)
class NodeDeclaration:
    node_id: str
    role: str
    operator_id: str
    jurisdiction: str
    asn_group: str
    family_id: str
    identity_fingerprint: str

    def __post_init__(self) -> None:
        _id(self.node_id, "node_id")
        if self.role not in _ROLES:
            raise TrustInvariantError(f"role must be one of {sorted(_ROLES)}")
        _id(self.operator_id, "operator_id")
        if not isinstance(self.jurisdiction, str) or not _JURISDICTION.match(self.jurisdiction):
            raise TrustInvariantError("jurisdiction must be a 2-3 letter uppercase code")
        _id(self.asn_group, "asn_group")
        _id(self.family_id, "family_id")
        _digest(self.identity_fingerprint, "identity_fingerprint")

    @classmethod
    def from_dict(cls, obj: Any) -> "NodeDeclaration":
        data = _strict_keys(obj, frozenset({
            "node_id", "role", "operator_id", "jurisdiction", "asn_group",
            "family_id", "identity_fingerprint"}), "node")
        return cls(**dict(data))


def _check_separation(nodes: Sequence[NodeDeclaration], label: str) -> None:
    if isinstance(nodes, (str, bytes)) or not isinstance(nodes, Sequence):
        raise TrustInvariantError(f"{label} must be a sequence of node declarations")
    if not nodes or len(nodes) > MAX_NODES:
        raise TrustInvariantError(f"{label} must contain 1..{MAX_NODES} nodes")
    for node in nodes:
        if not isinstance(node, NodeDeclaration):
            raise TrustInvariantError(f"{label} entries must be NodeDeclaration")
    # Decentralization is not a node count: every trust dimension must be
    # distinct, so one operator cannot Sybil its way to a PASS.
    # IP family is a routing preference, not a hard trust gate: shared
    # family alone neither proves common control nor blocks an otherwise
    # separated path (see family_preference_warnings).
    for field in ("node_id", "operator_id", "jurisdiction", "asn_group",
                  "identity_fingerprint"):
        values = [getattr(n, field) for n in nodes]
        if len(set(values)) != len(values):
            raise TrustInvariantError(
                f"{label}: {field} must be distinct for every node (fail closed)")


def family_preference_warnings(nodes: Sequence[NodeDeclaration]) -> tuple[str, ...]:
    """Shared IP family is a preference warning, never a hard gate."""
    _check_separation(nodes, "nodes")
    families = [n.family_id for n in nodes]
    if len(set(families)) != len(families):
        return ("shared IP family: preference not met (not a hard gate)",)
    return ()


def validate_path(nodes: Sequence[NodeDeclaration]) -> tuple[str, ...]:
    """Multi-hop path: >=3 hops, guard first, exit last, full separation."""
    _check_separation(nodes, "path")
    if len(nodes) < 3:
        raise TrustInvariantError("path must have at least 3 hops (multi-hop)")
    if nodes[0].role != "guard" or nodes[-1].role != "exit" or any(
            n.role != "middle" for n in nodes[1:-1]):
        raise TrustInvariantError("path roles must be guard, middle..., exit")
    return family_preference_warnings(nodes)


def validate_pir_replicas(
        nodes: Sequence[NodeDeclaration], snapshot_digests: Sequence[str]) -> tuple[str, ...]:
    """PIR replicas: >=2, fully separated, identical database snapshot.

    Colluding replicas recover the requested index, so shared operator,
    jurisdiction, ASN, or identity key fails closed. Non-collusion is an
    explicit assumption, never a proven guarantee. Divergent
    snapshots also fail closed: answers would not be comparable.
    """
    _check_separation(nodes, "pir_replicas")
    if len(nodes) < 2:
        raise TrustInvariantError("pir_replicas must contain at least 2 replicas")
    if any(n.role != "pir" for n in nodes):
        raise TrustInvariantError("pir_replicas entries must have role 'pir'")
    if isinstance(snapshot_digests, (str, bytes)) or not isinstance(snapshot_digests, Sequence):
        raise TrustInvariantError("snapshot_digests must be a sequence")
    digests = [_digest(d, "snapshot_digest") for d in snapshot_digests]
    if len(digests) != len(nodes) or len(set(digests)) != 1:
        raise TrustInvariantError(
            "pir_replicas must share exactly one identical snapshot digest")
    return family_preference_warnings(nodes)


@dataclass(frozen=True, slots=True)
class IndependenceEvidence:
    """Operator independence is a heuristic over an auditable local snapshot.

    It is evidence to audit, never a guarantee of real-world independence.
    """
    method: str
    local_snapshot_digest: str
    snapshot_age_days: int
    auditable_local_snapshot: bool
    guarantee_claimed: bool

    def __post_init__(self) -> None:
        if self.method != "heuristic-audit":
            raise TrustInvariantError("independence method must be 'heuristic-audit'")
        _digest(self.local_snapshot_digest, "local_snapshot_digest")
        if isinstance(self.snapshot_age_days, bool) or not isinstance(self.snapshot_age_days, int) or not 0 <= self.snapshot_age_days <= 30:
            raise TrustInvariantError("snapshot_age_days must be an int in 0..30 (stale snapshot fails closed)")
        _bool(self.auditable_local_snapshot, "auditable_local_snapshot")
        _bool(self.guarantee_claimed, "guarantee_claimed")
        if not self.auditable_local_snapshot:
            raise TrustInvariantError("independence evidence requires an auditable local snapshot")
        if self.guarantee_claimed:
            raise TrustInvariantError("operator independence is heuristic, never a guarantee")

    @classmethod
    def from_dict(cls, obj: Any) -> "IndependenceEvidence":
        data = _strict_keys(obj, frozenset({"method", "local_snapshot_digest", "snapshot_age_days", "auditable_local_snapshot", "guarantee_claimed"}), "independence_evidence")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class TrafficDefense:
    """Temporal-correlation / Sybil defenses; costs are declared, not hidden."""
    mixing_enabled: bool
    padding_enabled: bool
    entry_cost_enabled: bool
    temporal_correlation_mitigation: bool

    def __post_init__(self) -> None:
        for name in ("mixing_enabled", "padding_enabled", "entry_cost_enabled", "temporal_correlation_mitigation"):
            _bool(getattr(self, name), name)
            if not getattr(self, name):
                raise TrustInvariantError(f"{name} is required (mixing/padding/entry cost fail closed)")

    @classmethod
    def from_dict(cls, obj: Any) -> "TrafficDefense":
        data = _strict_keys(obj, frozenset({"mixing_enabled", "padding_enabled", "entry_cost_enabled", "temporal_correlation_mitigation"}), "traffic_defense")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class QuorumDeclaration:
    required: int
    available: int
    fail_closed_without_quorum: bool

    def __post_init__(self) -> None:
        for name in ("required", "available"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise TrustInvariantError(f"quorum {name} must be an int >= 1")
        _bool(self.fail_closed_without_quorum, "fail_closed_without_quorum")
        if not self.fail_closed_without_quorum:
            raise TrustInvariantError("without quorum the system must fail closed")
        if self.available < self.required:
            raise TrustInvariantError("quorum not met: fail closed, no degraded operation")

    @classmethod
    def from_dict(cls, obj: Any) -> "QuorumDeclaration":
        data = _strict_keys(obj, frozenset({"required", "available", "fail_closed_without_quorum"}), "quorum")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class PirAssumption:
    """PIR privacy rests on non-collusion: an assumption, not a proof."""
    non_collusion_assumption_declared: bool
    guarantee_claimed: bool

    def __post_init__(self) -> None:
        _bool(self.non_collusion_assumption_declared, "non_collusion_assumption_declared")
        _bool(self.guarantee_claimed, "guarantee_claimed")
        if not self.non_collusion_assumption_declared:
            raise TrustInvariantError("PIR non-collusion assumption must be declared honestly")
        if self.guarantee_claimed:
            raise TrustInvariantError("PIR non-collusion is an assumption, never a guarantee")

    @classmethod
    def from_dict(cls, obj: Any) -> "PirAssumption":
        data = _strict_keys(obj, frozenset({"non_collusion_assumption_declared", "guarantee_claimed"}), "pir_assumption")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class ReleaseDeclaration:
    """Reproducible, threshold-signed build with no master key/forced update."""
    source_digest: str
    artifact_digest: str
    build_recipe_digest: str
    reproducible_build: bool
    signer_fingerprints: tuple[str, ...]
    signature_threshold: int
    master_key_present: bool
    forced_update: bool
    update_requires_user_consent: bool
    toolchain_digest: str
    toolchain_pinned: bool
    zero_day_update_policy: str
    silent_update: bool
    signer_rotation_interval_days: int
    revocation_list_digest: str
    revoked_signer_fingerprints: tuple[str, ...]

    def __post_init__(self) -> None:
        for name in ("source_digest", "artifact_digest", "build_recipe_digest", "toolchain_digest", "revocation_list_digest"):
            _digest(getattr(self, name), name)
        for name in ("reproducible_build", "master_key_present", "forced_update",
                     "update_requires_user_consent", "toolchain_pinned", "silent_update"):
            _bool(getattr(self, name), name)
        if isinstance(self.signer_fingerprints, (str, bytes)) or not isinstance(
                self.signer_fingerprints, Sequence):
            raise TrustInvariantError("signer_fingerprints must be a sequence")
        signers = tuple(_digest(s, "signer_fingerprint") for s in self.signer_fingerprints)
        object.__setattr__(self, "signer_fingerprints", signers)
        if len(set(signers)) != len(signers):
            raise TrustInvariantError("signer_fingerprints must be distinct")
        if isinstance(self.signature_threshold, bool) or not isinstance(
                self.signature_threshold, int):
            raise TrustInvariantError("signature_threshold must be an int")
        # A single signer is a master key by another name.
        if self.signature_threshold < 2 or self.signature_threshold > len(signers):
            raise TrustInvariantError(
                "signature_threshold must be >=2 and <= number of signers (no master key)")
        if not self.reproducible_build:
            raise TrustInvariantError("build must be reproducible (fail closed)")
        if self.master_key_present:
            raise TrustInvariantError("master key is forbidden (fail closed)")
        if self.forced_update or not self.update_requires_user_consent or self.silent_update:
            raise TrustInvariantError(
                "forced/silent update is forbidden; updates require user consent, including 0-day")
        if not self.toolchain_pinned:
            raise TrustInvariantError("reproducible build requires a pinned toolchain digest")
        if self.zero_day_update_policy not in ("consent-required-expedited", "consent-required-standard"):
            raise TrustInvariantError("0-day policy must still require user consent (expedited prompt allowed, silent install is not)")
        if isinstance(self.signer_rotation_interval_days, bool) or not isinstance(self.signer_rotation_interval_days, int) or not 1 <= self.signer_rotation_interval_days <= 365:
            raise TrustInvariantError("signer_rotation_interval_days must be an int in 1..365")
        if isinstance(self.revoked_signer_fingerprints, (str, bytes)) or not isinstance(self.revoked_signer_fingerprints, Sequence):
            raise TrustInvariantError("revoked_signer_fingerprints must be a sequence")
        revoked = tuple(_digest(x, "revoked_signer_fingerprint") for x in self.revoked_signer_fingerprints)
        object.__setattr__(self, "revoked_signer_fingerprints", revoked)
        if len(set(revoked)) != len(revoked) or set(revoked) & set(signers):
            raise TrustInvariantError("revoked signers must be distinct and disjoint from active signers")
        # M-of-N with loss tolerance: losing one signer must not brick releases.
        if self.signature_threshold >= len(signers):
            raise TrustInvariantError("threshold M-of-N requires at least one spare signer (loss tolerance)")

    @classmethod
    def from_dict(cls, obj: Any) -> "ReleaseDeclaration":
        data = _strict_keys(obj, frozenset({
            "source_digest", "artifact_digest", "build_recipe_digest",
            "reproducible_build", "signer_fingerprints", "signature_threshold",
            "master_key_present", "forced_update",
            "update_requires_user_consent", "toolchain_digest", "toolchain_pinned",
            "zero_day_update_policy", "silent_update",
            "signer_rotation_interval_days", "revocation_list_digest",
            "revoked_signer_fingerprints"}), "release")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class EssenceDescriptor:
    """The protocol essence: changing it means another protocol/version."""
    protocol_name: str
    essence_version: int
    wire_format_id: str
    trust_model_id: str
    invariants: frozenset[str]

    def __post_init__(self) -> None:
        _id(self.protocol_name, "protocol_name")
        _id(self.wire_format_id, "wire_format_id")
        _id(self.trust_model_id, "trust_model_id")
        if isinstance(self.essence_version, bool) or not isinstance(
                self.essence_version, int) or self.essence_version < 1:
            raise TrustInvariantError("essence_version must be an int >= 1")
        if isinstance(self.invariants, (str, bytes)):
            raise TrustInvariantError("invariants must be a collection of names")
        try:
            invariants = frozenset(self.invariants)
        except TypeError as exc:
            raise TrustInvariantError("invariants must be a collection of names") from exc
        if invariants != ESSENCE_INVARIANTS:
            raise TrustInvariantError(
                "invariants must be exactly the essence invariant set; "
                "weakening one is a different protocol, not a configuration")
        object.__setattr__(self, "invariants", invariants)

    @property
    def fingerprint(self) -> str:
        canonical = json.dumps({
            "protocol_name": self.protocol_name,
            "essence_version": self.essence_version,
            "wire_format_id": self.wire_format_id,
            "trust_model_id": self.trust_model_id,
            "invariants": sorted(self.invariants),
        }, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def from_dict(cls, obj: Any) -> "EssenceDescriptor":
        data = _strict_keys(obj, frozenset({
            "protocol_name", "essence_version", "wire_format_id",
            "trust_model_id", "invariants"}), "essence")
        return cls(**dict(data))


def validate_essence_transition(old: EssenceDescriptor, new: EssenceDescriptor) -> None:
    """Essence change requires a new name or a strictly higher version."""
    if not isinstance(old, EssenceDescriptor) or not isinstance(new, EssenceDescriptor):
        raise TrustInvariantError("essence transition requires EssenceDescriptor values")
    if old.fingerprint == new.fingerprint:
        return
    if new.protocol_name == old.protocol_name and new.essence_version <= old.essence_version:
        raise TrustInvariantError(
            "essence change under the same name requires a higher essence_version; "
            "otherwise it is a different protocol and must be named as one")


def validate_negotiation(local: EssenceDescriptor, remote: EssenceDescriptor) -> None:
    """No silent downgrade/fallback: essences must match exactly."""
    if not isinstance(local, EssenceDescriptor) or not isinstance(remote, EssenceDescriptor):
        raise TrustInvariantError("negotiation requires EssenceDescriptor values")
    if local.fingerprint != remote.fingerprint:
        raise TrustInvariantError(
            "essence mismatch: fail closed, no silent downgrade or fallback")


@dataclass(frozen=True, slots=True)
class LicenseDeclaration:
    """Brand + dual licensing intent; code rights never grant the brand."""
    brand_policy_declared: bool
    trademark_granted_by_code_license: bool
    public_restrictive_license: bool
    commercial_paid_license: bool
    external_code_contributions_closed: bool
    license_text_finalized: bool

    def __post_init__(self) -> None:
        for name in ("brand_policy_declared", "trademark_granted_by_code_license",
                     "public_restrictive_license", "commercial_paid_license",
                     "external_code_contributions_closed", "license_text_finalized"):
            _bool(getattr(self, name), name)
        if not self.brand_policy_declared or self.trademark_granted_by_code_license:
            raise TrustInvariantError(
                "brand policy must be declared and the code license must not grant the trademark")
        if not (self.public_restrictive_license and self.commercial_paid_license):
            raise TrustInvariantError(
                "dual licensing requires both restrictive public and paid commercial terms")
        if not self.external_code_contributions_closed:
            raise TrustInvariantError(
                "external code contributions must stay closed while dual licensing is unfinalized")

    @classmethod
    def from_dict(cls, obj: Any) -> "LicenseDeclaration":
        data = _strict_keys(obj, frozenset({
            "brand_policy_declared", "trademark_granted_by_code_license",
            "public_restrictive_license", "commercial_paid_license",
            "external_code_contributions_closed", "license_text_finalized"}), "license")
        return cls(**dict(data))


@dataclass(frozen=True, slots=True)
class GateResult:
    status: str  # "PASS" | "PASS_WITH_RESTRICTIONS" | "BLOCKED"
    reasons: tuple[str, ...] = ()
    restrictions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "reasons": list(self.reasons),
                "restrictions": list(self.restrictions),
                "claim_scope": "declarations/evidence only; not a privacy, "
                               "anonymity, zero-knowledge, or performance claim"}


def evaluate_evidence_manifest(manifest: Any) -> GateResult:
    """Gate an evidence manifest: PASS, PASS_WITH_RESTRICTIONS, or BLOCKED.

    Strict and fail-closed: unknown/missing fields, invalid declarations, or
    proof-required claims without proof/audit evidence block the gate.
    Unfinalized license text restricts research use and blocks distribution.
    """
    reasons: list[str] = []
    restrictions: list[str] = []
    try:
        data = _strict_keys(manifest, frozenset({
            "schema_version", "purpose", "synthetic", "path", "pir_replicas",
            "pir_snapshot_digests", "independence_evidence", "traffic_defense",
            "quorum", "pir_assumption", "release", "essence", "license", "claims"}),
            "evidence_manifest")
    except TrustInvariantError as exc:
        return GateResult("BLOCKED", (str(exc),))
    if data["schema_version"] != 1 or isinstance(data["schema_version"], bool):
        reasons.append("schema_version must be 1")
    if data["purpose"] not in ("research", "distribution"):
        reasons.append("purpose must be 'research' or 'distribution'")
    if not isinstance(data["synthetic"], bool):
        reasons.append("synthetic must be a bool")
    elif data["synthetic"]:
        restrictions.append("synthetic declarations: not a live multi-operator network")

    def section(name: str, fn: Any) -> Any:
        try:
            return fn()
        except TrustInvariantError as exc:
            reasons.append(f"{name}: {exc}")
            return None

    def nodes(key: str) -> list[NodeDeclaration]:
        raw = data[key]
        if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
            raise TrustInvariantError(f"{key} must be a list")
        return [NodeDeclaration.from_dict(item) for item in raw]

    for warning in section("path", lambda: validate_path(nodes("path"))) or ():
        restrictions.append(warning)
    for warning in section("pir", lambda: validate_pir_replicas(
            nodes("pir_replicas"), data["pir_snapshot_digests"])) or ():
        restrictions.append(warning)
    if section("independence_evidence", lambda: IndependenceEvidence.from_dict(data["independence_evidence"])) is not None:
        restrictions.append("operator independence is heuristic over a local snapshot, not a guarantee")
    section("traffic_defense", lambda: TrafficDefense.from_dict(data["traffic_defense"]))
    section("quorum", lambda: QuorumDeclaration.from_dict(data["quorum"]))
    if section("pir_assumption", lambda: PirAssumption.from_dict(data["pir_assumption"])) is not None:
        restrictions.append("PIR privacy assumes replica non-collusion; not proven")
    section("release", lambda: ReleaseDeclaration.from_dict(data["release"]))
    section("essence", lambda: EssenceDescriptor.from_dict(data["essence"]))
    license_decl = section("license", lambda: LicenseDeclaration.from_dict(data["license"]))
    if license_decl is not None and not license_decl.license_text_finalized:
        if data["purpose"] == "distribution":
            reasons.append("license: text not finalized; distribution blocked")
        else:
            restrictions.append("license text not finalized (legal validation pending)")

    claims = data["claims"]
    if isinstance(claims, (str, bytes)) or not isinstance(claims, Sequence) \
            or len(claims) > MAX_CLAIMS:
        reasons.append(f"claims must be a list of at most {MAX_CLAIMS}")
    else:
        for claim in claims:
            try:
                entry = _strict_keys(claim, frozenset({"kind", "evidence_kinds"}), "claim")
                kind = _id(entry["kind"], "claim kind")
                evidence = entry["evidence_kinds"]
                if isinstance(evidence, (str, bytes)) or not isinstance(evidence, Sequence):
                    raise TrustInvariantError("evidence_kinds must be a list")
                evidence_set = frozenset(_id(e, "evidence kind") for e in evidence)
            except TrustInvariantError as exc:
                reasons.append(f"claims: {exc}")
                continue
            if kind in _PROOF_REQUIRED_CLAIMS and not (evidence_set & _PROOF_EVIDENCE):
                reasons.append(
                    f"claims: '{kind}' requires formal_proof or independent_audit "
                    "evidence; declarations/tests do not establish it")
            elif kind in _PROOF_REQUIRED_CLAIMS:
                restrictions.append(
                    f"claim '{kind}' rests on cited proof/audit evidence, "
                    "which this gate does not itself verify")

    if reasons:
        return GateResult("BLOCKED", tuple(reasons), tuple(restrictions))
    if restrictions:
        return GateResult("PASS_WITH_RESTRICTIONS", (), tuple(restrictions))
    return GateResult("PASS")
