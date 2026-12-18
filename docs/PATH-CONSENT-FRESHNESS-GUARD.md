# Path-consent freshness guard (opt-in, decision only)

`experiments/native-dataplane/path_consent_freshness_guard.py` — clean-room,
no I/O, no cryptography, no wire format, no wiring into
sender/RACK/TLP/framing/`pir_rpc`. Default `off` is exact legacy behaviour:
sending always allowed, nothing validated, no state kept.

## Idea

Consent to receive traffic at a peer transport address is a lease, not a
fact (consent-freshness class, cf. RFC 8445 sec. 11, re-derived). The peer
may leave, revoke, or lose its NAT mapping to an innocent third party;
sending forever to the stale address is an abuse vector against whoever
now owns it. When on, the caller runs periodic authenticated consent
checks (default every 5 s, caller-jittered ±20% against synchronisation)
and may send application data only while the last authenticated,
transaction-matching success is younger than the expiry (default 30 s).
Never consented or expired ⇒ `must_stop` (fail-closed) until a fresh
authenticated success re-consents.

## Rules

- Enabling requires `authenticated_control=True` (fail-closed construction).
- Unauthenticated responses are refused with no state change: a spoofer can
  neither extend nor kill the lease.
- Responses not matching the outstanding transaction id are ignored as
  stale/replayed; a replayed old success never refreshes the lease. A new
  check supersedes the previous id; only one check outstanding.
- An authenticated matching error counts a consecutive failure but neither
  expires the lease early nor extends it — expiry is purely time since
  last success.
- `consent_expiry_ms` must exceed `check_interval_ms`. Malformed numbers
  (NaN/inf/negative/bool/str), out-of-range jitter and clock regression
  raise `ValueError` with state intact; nothing is clamped or repaired.
- Not thread-safe; the caller serialises and owns authentication of the
  response (e.g. message-integrity already verified) and of the address
  binding.

## Non-claims

Seeded emulation only (see slice manifest); no WAN measurement, no
95%-of-surface claim, no ZK/anonymity claim. Any wiring (real check
transport, interval/expiry for production, what stops when the lease
expires) is a separate decision; hosts/cost remain Lucas's gate.
