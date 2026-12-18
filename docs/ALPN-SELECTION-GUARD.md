# ALPN selection guard (opt-in, decision only)

Clean-room experiment; not wired into sender/RACK/TLP/framing/`pir_rpc` or
any handshake. Default `off` = exact legacy behaviour (accept everything,
validate nothing, keep no state). Enabling requires authenticated control
(fail-closed at construction); each decision requires the caller's assertion
that offered/selected come from the authenticated handshake transcript.
The guard does no I/O and no cryptography.

## What it refuses when on

- `missing_alpn` — no protocol selected while ALPN is required: the
  stripping attack that silently falls back to a default/legacy protocol.
  With `required=False` this becomes an explicit, counted
  `fallback_no_alpn` acceptance instead of an invisible one.
- `not_offered` — selected protocol was never offered (cross-protocol /
  ALPACA class: bytes steered into another service sharing the endpoint).
- `not_allowed` — offered but outside the operator allowlist.
- `preference_downgrade` — with `strict_preference`, a weaker mutual
  protocol was selected although a stronger mutual one exists under the
  operator's `server_preference` order.
- `unauthenticated_selection` — selection not bound to the authenticated
  transcript.
- Malformed tokens (empty, >255 bytes, space/control/non-ASCII, duplicate
  offers) raise `ValueError`; tokens are never normalised, because ALPN ids
  are case-sensitive opaque values and repairing them invites parser
  differentials.

## Non-claims and limits

Seeded emulation only; no WAN/95%/ZK/anonymity claim. The guard consumes
caller assertions — without a real authenticated transcript wired in, it is
policy, not proof. `required` + strict preference is an interop cost:
legacy peers without ALPN and servers that legitimately pick a weaker
mutual protocol are refused. Choosing `required`, the allowlist and the
preference order for production, and any wiring, are separate decisions
(hosts/cost remain Lucas's gates). PIR stays discovery/metadata only; the
mandatory one-hop rule is unchanged.
