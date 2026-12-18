# Capability audience/scope guard (opt-in, experiment)

Status: local experiment slice (night66). Default **off** = exact legacy.
No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no
cryptography. Hosts/cost/ZK remain Lucas gates. No WAN/95%/ZK/anonymity claim.

## Problem

Signature + expiry prove a token was issued and is fresh — not that it was
issued *for this service, for this operation, to this presenter*. Cross-service
presentation (discovery token at a PIR replica), cross-scope presentation
(read token for refresh/admin), a stolen bearer token presented by another
peer, prefix tricks (`pir:read:bulk` vs `pir:read`), legacy wildcards and
non-allowlisted federated issuers all pass signature+expiry. This is the
confused-deputy gap. Neighbours bound other things: token-bucket quota (rate),
idempotency (re-execution), anti-downgrade/GREASE (version), timestamp
freshness (clock drag), revocation epoch (invalidation). None binds a token
to audience + scope + subject.

## Decision (only when enabled)

- Enabling requires `authenticated_control=True` (fail-closed); audience,
  issuer allowlist and scope registry are validated strictly at construction.
- Each presentation requires `authenticated_peer=True` and token subject ==
  authenticated presenter (sender-constrained, not bearer).
- Issuer allowlisted; this service's audience present exactly; audience/scope
  counts capped; duplicate claims denied.
- Scopes are registry-bound and match exactly: no wildcards, no prefix
  implication in either direction, unknown scopes denied, unregistered
  required scope denied.
- Identifiers must be canonical (lowercase ASCII, colon-separated scope
  segments); variants are denied, never normalised, so a second parser cannot
  read the same token differently.
- Optional `sensitive_scopes`: a token bundling a sensitive scope beyond the
  operation is denied — present a narrow token instead.

## Costs and limits (honest negatives)

- Legit migration debt breaks until reissued narrowly: audience aliases,
  uppercase/non-canonical scopes, legacy wildcards, overprivileged bundles.
  The seeded model quantifies this instead of hiding it.
- An attacker with a correctly-scoped token for this audience and subject
  (insider / compromised legit credential) still passes. The guard bounds
  misuse *outside* a token's intent; it does not judge intent inside it.
- Stateless by design: no replay/freshness/revocation judgement here (other
  slices). Caller still verifies signature, expiry and freshness first.
- Registry/audience values in the experiment are placeholders; promotion
  needs an inventory of real issuers, audiences and scopes, a reissue plan
  for legacy broad tokens, and measurement on real hosts (Lucas gate).

## Evidence

Seeded paired policy emulation in `run_paired_model` (same stream both arms,
all tokens genuinely issued/unexpired; legacy = signature+expiry only).
Labelled emulation, **not WAN, not a measurement**; proportions invented and
declared in the docstring. See the night66 manifest for numbers.
