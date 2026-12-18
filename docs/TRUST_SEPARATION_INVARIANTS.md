# Trust separation invariants

## Principle

**Decentralization alone does not guarantee privacy.** A thousand nodes run
by one operator, in one jurisdiction, signed by one key, are a centralized
trust point with extra machines. What matters is *separation of trust*:
independent operators, distinct jurisdictions, and no single party — including
the project's own release process — able to observe, correlate, or silently
change the system.

This document records the design; `src/anonlab/trust_invariants.py` enforces
the machine-checkable part as fail-closed validators, and
`tests/test_trust_invariants.py` proves the negative cases. The validators
check *declarations and evidence manifests*. They cannot verify that two
operators are truly independent in the real world, and a PASS is **not** a
privacy, anonymity, zero-knowledge, or performance claim.

## Adversary and trust assumptions

- Relays/PIR replicas may collude, be Sybil identities of one operator, or be
  compelled within their jurisdiction; traffic timing/size correlation and
  metadata leakage are in scope, not only payload confidentiality.
- Directory, manifest, snapshot, and release inputs are untrusted until
  authenticated and validated; malformed or unknown fields fail closed.
- Residual risk: declared independence can be false (hidden common control,
  shared hosting, covert collusion). Separation reduces single-party power;
  it does not prove its absence.

## Invariants (fail-closed)

1. **Multi-hop, separated path** — at least 3 hops (guard, middle…, exit);
   operator, jurisdiction, ASN group, family, and identity fingerprint must
   all be distinct per hop. Same-operator "decentralization" is rejected.
2. **PIR replica separation** — at least 2 replicas with the same full
   separation and one identical database snapshot digest. Colluding replicas
   recover the requested index, so any shared trust dimension fails closed.
   (Existing remote-PIR refusal by default is unchanged.)
3. **No master key** — releases are reproducible builds (source, recipe, and
   artifact digests declared) signed under a threshold of at least 2 distinct
   signers. A single signer is a master key by another name and is rejected.
4. **No forced update** — updates require explicit user consent; a forced or
   consent-free update path fails the gate.
5. **Essence versioning** — the essence is the invariant set plus wire format
   and trust model, fingerprinted canonically. Weakening an invariant is not
   a configuration option: it is a different protocol and needs a new name or
   a strictly higher essence version. Negotiation requires an exact essence
   match; there is no silent downgrade or fallback.
6. **Brand + dual license** — the intended model is a restrictive public
   license plus a paid commercial license; the code license does not grant
   the AEGIS brand/trademark. External code contributions stay closed while
   the license text is unfinalized, to keep dual licensing clean. Final text
   requires legal validation; until then distribution is blocked by the gate
   and research use carries the restriction explicitly.

## Evidence-manifest gate

`evaluate_evidence_manifest` is the porteira (gate) for release/research
evidence. It returns exactly one of:

- `PASS` — declarations valid, no restrictions;
- `PASS_WITH_RESTRICTIONS` — valid, with explicit restrictions (e.g.
  synthetic declarations, license text pending);
- `BLOCKED` — any invariant violation, unknown/missing field, or a
  proof-required claim (`privacy_guarantee`, `anonymity_guarantee`,
  `zero_knowledge`, `surface_95`) without `formal_proof` or
  `independent_audit` evidence. Unit tests and declarations never establish
  those claims; even with cited proof/audit evidence, the gate records a
  restriction because it does not itself verify that evidence.

`examples/trust-evidence-manifest.example.json` is a synthetic example; its
expected verdict is `PASS_WITH_RESTRICTIONS` (synthetic + license pending).

## What already existed vs. what this adds

Already in the code before this change: remote PIR refused by default
(fail-closed), route selection diversity over ASN/family/subnet/country,
directory key-reuse and revocation fail-closed checks. Missing and added
here: operator/jurisdiction separation as a hard invariant (not a scoring
preference), PIR replica separation + snapshot identity as one gate,
threshold-signing/no-master-key/no-forced-update release rules, essence
fingerprinting with anti-downgrade negotiation, brand/dual-license gate, and
the evidence-manifest verdict.

## Non-claims

Nothing here establishes production readiness, live multi-operator
independence, anonymity against a global observer, zero-knowledge properties,
or any fraction of surface-web speed. Those require deployment evidence,
independent audit, and measurement under their own gates.

## Gemini adversarial corrections (2026-12-18)

- Operator independence is a **heuristic** over an auditable local snapshot
  (≤30 days), never a guarantee; claiming a guarantee blocks the gate.
- IP family is a **preference warning**, not a hard gate.
- Temporal correlation/Sybil: mixing, padding, entry cost and temporal
  mitigation must all be declared; absence fails closed. Their latency/bandwidth
  cost is real and must be measured under the surface gate, not hidden.
- **No quorum, no operation**: available < required fails closed.
- PIR non-collusion is an explicit **assumption**, recorded as a restriction
  on every PASS; it is not proven by separation declarations.
- Updates, including 0-day, require user consent; expedited prompt is allowed,
  silent/forced install is not.
- Threshold signing is M-of-N with rotation (≤365d), revocation list, revoked
  signers disjoint from active, and ≥1 spare signer so losing one key does not
  brick releases.
- Reproducible build requires a **pinned toolchain digest**.
