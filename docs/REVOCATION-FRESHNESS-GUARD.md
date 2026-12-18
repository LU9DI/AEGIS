# Revocation-freshness guard (opt-in experiment)

Decision-only guard for stapled certificate-status assertions
(OCSP-style) presented by a PIR replica / 1-hop relay identity.
No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format,
no signature verification here: the caller verifies the assertion
signature against the expected issuer/responder first — that
authenticated feedback is the precondition for enabling
(`authenticated_control=True`, fail-closed at construction).

Default `enabled=False` is exact legacy: every check accepted,
inputs unvalidated, no state.

Enabled, all fail-closed (never soft-fail, never legacy fallback):

- Missing staple refused — omitting the staple must not bypass
  revocation.
- Issuer/responder/serial mismatch refused.
- `revoked` refused and latched terminally per serial; a later
  `good` cannot resurrect the identity.
- `unknown` refused, not latched.
- Freshness: age over `max_age_s` (default 24 h) refused even
  before `next_update` — this bounds replay of a pre-revocation
  `good` staple; expired, future-dated (beyond `clock_skew_s`),
  malformed or overlong (`max_window_s`) windows refused.
- Per-serial monotonicity: an assertion older than the newest seen
  is refused as replay.
- Optional `require_nonce` binds the assertion to the handshake.
- Tracked-serial cap refuses new serials rather than evicting a
  revoked latch.

Honest limits: hard-fail trades availability for revocation
strength (responder outage refuses honest peers once the last
staple ages past `max_age_s`); the guard cannot verify signatures,
run a responder, or fix an attacker-controlled clock. Parameters
are declared knobs, not validated production values. Seeded model
results are emulation, not WAN evidence; no WAN/95%/ZK/anonymity
claim. 1-hop bulk and PIR-only-discovery rules unchanged.
