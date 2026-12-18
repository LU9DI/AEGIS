"""Opt-in capability audience/scope guard (confused-deputy defence).

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller has already
verified the token's signature and expiry (and, separately, its freshness --
night65) and passes the *claims* plus the authenticated peer identity; this
module only decides whether those claims authorise this operation at this
service for this presenter.

Problem: a valid signature proves a token was issued, not that it was issued
*for this service, for this operation, to this presenter*. A token minted for
discovery presented to a PIR replica, a read token presented for a refresh /
admin operation, a stolen bearer token presented by another peer, or a broad
wildcard token from a legacy issuer all pass a signature+expiry check. That
is the confused-deputy / cross-service replay gap: quota (token bucket),
idempotency (night56), anti-downgrade (night61) and freshness (night65) bound
rate, re-execution, version and clock drag -- none of them binds a token to
its intended audience, scope and subject. Grep of the night1-65 manifests for
audience/scope/issuer/wildcard/confused-deputy = 0 slices.

Decision, when enabled (fail-closed; a deny drops only that presentation):
- Construction requires ``authenticated_control=True``; the audience, issuer
  allowlist and scope registry are a security knob, so enabling them is an
  authenticated control decision. Config is validated strictly: non-empty
  issuer allowlist, non-empty scope registry, every identifier canonical,
  sensitive scopes a subset of the registry.
- ``check`` requires ``authenticated_peer=True`` and the token subject must
  equal the authenticated presenter (sender-constrained, not bearer): a
  stolen token presented by anyone else is ``deny_subject_mismatch``.
- Issuer must be allowlisted; this service's audience must be present
  exactly; audiences/scopes are capped in count and duplicates are denied
  (two parsers disagreeing on duplicates is a differential, not a detail).
- Scopes match *exactly* against a registry: no wildcards, no prefix
  implication in either direction (``pir:read`` does not satisfy
  ``pir:read:bulk`` and vice versa), unknown scopes denied, and a required
  scope outside the registry is denied rather than improvised.
- Identifiers must be canonical (lowercase ASCII ``[a-z0-9._-]``, colon-
  separated scope segments, no whitespace/unicode/empty segment): case or
  separator variants are denied, never normalised into an admission, so a
  second parser cannot read the same token differently.
- Optional least-privilege rule: if ``sensitive_scopes`` is configured, a
  token carrying a sensitive scope other than the one required is
  ``deny_overprivileged_token`` -- the presenter must use a narrow token, so
  a deputy path cannot silently wield bundled admin power.
- Malformed types (non-string claims, non-collection audiences/scopes)
  raise ValueError when enabled; attacker-controlled *content* violations
  return deny decisions instead of raising.

Default ``enabled=False`` is exact legacy: every presentation is admitted
exactly as the caller does today, every input is ignored, and no counters
are kept. The module is stateless per peer by design.

Known costs, modelled below: legit tokens minted with an audience alias,
uppercase/non-canonical scopes, legacy wildcards or bundled sensitive scopes
are denied until reissued narrowly (migration breakage is the price, and it
is quantified, not hidden); and an attacker holding a correctly-scoped token
for this audience and subject (insider / compromised legit credential) still
passes -- this guard bounds *misuse of tokens outside their intent*, it does
not judge intent inside it. Revocation (main epoch) and freshness (night65)
remain separate slices.
"""

from __future__ import annotations

import random
import re
from dataclasses import dataclass

__all__ = ["CapabilityAudienceGuard", "CapabilityDecision", "run_paired_model"]

_ADMIT = "admit"
_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class CapabilityDecision:
    action: str             # admit / deny_*
    subject: str
    required_scope: str = ""
    reason: str = ""


def _is_canonical_id(value: object) -> bool:
    return isinstance(value, str) and bool(_SEGMENT.match(value))


def _is_canonical_scope(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    segments = value.split(":")
    return 1 <= len(segments) <= 4 and all(
        _SEGMENT.match(seg) for seg in segments)


def _claim_list(name: str, value: object) -> list:
    if isinstance(value, (str, bytes)) or not hasattr(value, "__iter__"):
        raise ValueError(f"{name} must be a collection of strings")
    items = list(value)
    if any(not isinstance(item, str) for item in items):
        raise ValueError(f"{name} must be a collection of strings")
    return items


class CapabilityAudienceGuard:
    """Decision-only audience/scope guard; see module docstring."""

    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        service_audience: str = "aegis-pir-replica",
        allowed_issuers: object = ("aegis-issuer",),
        scope_registry: object = (
            "pir:read", "pir:read:bulk", "share:refresh", "pir:admin"),
        sensitive_scopes: object = (),
        max_audiences: int = 4,
        max_scopes: int = 16,
    ) -> None:
        self.enabled = enabled
        self.counters: dict[str, int] = {}
        if not enabled:
            # Exact legacy: config is not even validated, nothing is kept.
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the capability guard requires authenticated control")
        if not _is_canonical_id(service_audience):
            raise ValueError("service_audience must be a canonical identifier")
        issuers = _claim_list("allowed_issuers", allowed_issuers)
        registry = _claim_list("scope_registry", scope_registry)
        sensitive = _claim_list("sensitive_scopes", sensitive_scopes)
        if not issuers or any(not _is_canonical_id(i) for i in issuers):
            raise ValueError(
                "allowed_issuers must be non-empty canonical identifiers")
        if not registry or any(not _is_canonical_scope(s) for s in registry):
            raise ValueError(
                "scope_registry must be non-empty canonical scopes")
        if any(not _is_canonical_scope(s) for s in sensitive):
            raise ValueError("sensitive_scopes must be canonical scopes")
        if not set(sensitive) <= set(registry):
            raise ValueError("sensitive_scopes must be a subset of the registry")
        for name, value in (("max_audiences", max_audiences),
                            ("max_scopes", max_scopes)):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        self.service_audience = service_audience
        self.allowed_issuers = frozenset(issuers)
        self.scope_registry = frozenset(registry)
        self.sensitive_scopes = frozenset(sensitive)
        self.max_audiences = max_audiences
        self.max_scopes = max_scopes

    def _count(self, action: str) -> None:
        self.counters[action] = self.counters.get(action, 0) + 1

    def check(
        self,
        authenticated_subject: str,
        token_subject: str,
        issuer: str,
        audiences: object,
        scopes: object,
        required_scope: str,
        authenticated_peer: bool = False,
    ) -> CapabilityDecision:
        if not self.enabled:
            return CapabilityDecision(
                _ADMIT,
                authenticated_subject
                if isinstance(authenticated_subject, str) else "",
                required_scope if isinstance(required_scope, str) else "",
                "legacy: guard off")
        for name, value in (
                ("authenticated_subject", authenticated_subject),
                ("token_subject", token_subject),
                ("issuer", issuer),
                ("required_scope", required_scope)):
            if not isinstance(value, str):
                raise ValueError(f"{name} must be a string")
        audience_list = _claim_list("audiences", audiences)
        scope_list = _claim_list("scopes", scopes)

        def deny(action: str, reason: str) -> CapabilityDecision:
            self._count(action)
            return CapabilityDecision(action, authenticated_subject,
                                      required_scope, reason)

        if authenticated_peer is not True:
            return deny("deny_unauthenticated",
                        "claims from an unauthenticated peer admit nothing")
        if not _is_canonical_id(authenticated_subject) \
                or not _is_canonical_id(token_subject):
            return deny("deny_noncanonical",
                        "subject is not a canonical identifier")
        if token_subject != authenticated_subject:
            return deny("deny_subject_mismatch",
                        "token was issued to a different presenter")
        if not _is_canonical_id(issuer):
            return deny("deny_noncanonical",
                        "issuer is not a canonical identifier")
        if issuer not in self.allowed_issuers:
            return deny("deny_unknown_issuer", "issuer is not allowlisted")
        if len(audience_list) > self.max_audiences:
            return deny("deny_too_many_audiences", "audience count over cap")
        if len(set(audience_list)) != len(audience_list) \
                or len(set(scope_list)) != len(scope_list):
            return deny("deny_duplicate_claim",
                        "duplicate audience/scope claim")
        if any("*" in aud for aud in audience_list):
            return deny("deny_wildcard_audience", "wildcard audience")
        if any(not _is_canonical_id(aud) for aud in audience_list):
            return deny("deny_noncanonical",
                        "audience is not a canonical identifier")
        if self.service_audience not in audience_list:
            return deny("deny_wrong_audience",
                        "token was not issued for this service")
        if len(scope_list) > self.max_scopes:
            return deny("deny_too_many_scopes", "scope count over cap")
        if any("*" in scope for scope in scope_list):
            return deny("deny_wildcard_scope", "wildcard scope")
        if any(not _is_canonical_scope(scope) for scope in scope_list):
            return deny("deny_noncanonical",
                        "scope is not in canonical form")
        if not _is_canonical_scope(required_scope) \
                or required_scope not in self.scope_registry:
            return deny("deny_unregistered_required_scope",
                        "required scope is outside the registry")
        unknown = [s for s in scope_list if s not in self.scope_registry]
        if unknown:
            return deny("deny_unknown_scope",
                        "token carries a scope outside the registry")
        if required_scope not in scope_list:
            return deny("deny_missing_scope",
                        "exact required scope not present "
                        "(no prefix implication)")
        excess_sensitive = (set(scope_list) & self.sensitive_scopes) \
            - {required_scope}
        if excess_sensitive:
            return deny("deny_overprivileged_token",
                        "token bundles a sensitive scope beyond the "
                        "operation; present a narrow token")
        self._count(_ADMIT)
        return CapabilityDecision(_ADMIT, authenticated_subject,
                                  required_scope,
                                  "audience/scope/subject bound to intent")


def run_paired_model(seed: int = 20261218, presentations: int = 20000) -> dict:
    """Seeded paired emulation of the *policy*, not a WAN measurement.

    Same presentation stream in both arms. Every token is genuinely issued
    and unexpired (signature/expiry already verified by the caller), so the
    legacy arm -- which checks nothing beyond that -- admits all of them,
    including misuse. Attacker presentations misuse a real token outside its
    intent (cross-audience, cross-scope, stolen subject, prefix trick,
    wildcard, unknown federated issuer) plus a residual slice holding a
    correctly-scoped token (insider/compromised credential), which no
    audience/scope guard can see. Legit presentations include migration
    debt: audience aliases, non-canonical scopes, legacy wildcards and
    overprivileged bundles, which the guard denies until reissued.
    Proportions are invented and declared; numbers are policy evidence.
    """
    rng = random.Random(seed)
    guard = CapabilityAudienceGuard(
        enabled=True, authenticated_control=True,
        sensitive_scopes=("pir:admin",))
    base = dict(authenticated_subject="peer-a", token_subject="peer-a",
                issuer="aegis-issuer", audiences=("aegis-pir-replica",),
                scopes=("pir:read",), required_scope="pir:read",
                authenticated_peer=True)

    def legit() -> tuple[str, dict]:
        roll = rng.random()
        case = dict(base)
        if roll < 0.88:
            return "clean", case
        if roll < 0.92:
            case["audiences"] = ("aegis-pir",)          # audience alias
            return "audience_alias", case
        if roll < 0.95:
            case["scopes"] = ("PIR:READ",)              # non-canonical
            return "noncanonical_scope", case
        if roll < 0.98:
            case["scopes"] = ("pir:*",)                 # legacy wildcard
            return "legacy_wildcard", case
        case["scopes"] = ("pir:read", "pir:admin")      # bundled admin
        return "overprivileged_bundle", case

    def attacker() -> tuple[str, dict]:
        roll = rng.random()
        case = dict(base)
        if roll < 0.25:
            case["audiences"] = ("aegis-discovery",)    # cross-service
            return "cross_audience", case
        if roll < 0.50:
            case["required_scope"] = "share:refresh"    # read -> refresh
            return "cross_scope", case
        if roll < 0.65:
            case["authenticated_subject"] = "peer-b"     # stolen token
            return "stolen_subject", case
        if roll < 0.75:
            case["scopes"] = ("pir:read:bulk",)         # prefix trick
            return "prefix_trick", case
        if roll < 0.85:
            case["scopes"] = ("*",)                     # wildcard token
            return "wildcard", case
        if roll < 0.90:
            case["issuer"] = "federated-issuer"         # not allowlisted
            return "unknown_issuer", case
        return "insider_correct_scope", case            # residual

    stats = {"legit_total": 0, "legit_guard_admit": 0,
             "attacker_total": 0, "attacker_guard_admit": 0,
             "deny_breakdown": {}}
    for _ in range(presentations):
        if rng.random() < 0.80:
            _kind, case = legit()
            stats["legit_total"] += 1
            decision = guard.check(**case)
            stats["legit_guard_admit"] += decision.action == _ADMIT
        else:
            _kind, case = attacker()
            stats["attacker_total"] += 1
            decision = guard.check(**case)
            stats["attacker_guard_admit"] += decision.action == _ADMIT
        if decision.action != _ADMIT:
            breakdown = stats["deny_breakdown"]
            breakdown[decision.action] = breakdown.get(decision.action, 0) + 1
    # Legacy admits everything in this model (signature+expiry already ok).
    stats["legit_legacy_admit"] = stats["legit_total"]
    stats["attacker_legacy_admit"] = stats["attacker_total"]
    stats["seed"] = seed
    stats["presentations"] = presentations
    stats["label"] = "seeded policy emulation, not WAN, not a measurement"
    return stats


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
