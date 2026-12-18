# Parser-differential guard (opt-in, experiment)

Status: local experiment slice (night67). Default **off** = exact legacy.
No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no
cryptography, no serialisation parsing. Hosts/cost/ZK remain Lucas gates.
No WAN/95%/ZK/anonymity claim.

## Problem

Authentication proves who sent the bytes, not that every reader reads them
the same way. A lenient decoder collapses duplicate fields (first-wins in
one stack, last-wins in another), drops unknown fields a second reader
honours, coerces type-confused values (`True`/`1.0`/`"1"` as `1`), accepts
integers that overflow a fixed-width reader, and treats case/unicode
variants of a field name as the same field in one layer and a different
field in another. Wherever a validator and an executor read the same
authenticated message differently — proxy, audit log, replica, migration
shim — the checked message is not the executed message.

Neighbours bound other things: control-frame policer (rate), capability
audience/scope guard (token intent), timestamp freshness (clock drag),
compression/decompression guards (size), anti-downgrade (version). None
bounds ambiguity of reading.

## Decision (only when enabled)

- Enabling requires `authenticated_control=True` (fail-closed); the schema
  is validated strictly at construction.
- The caller passes an ordered `(name, value)` pair list that preserves
  duplicates, plus `authenticated_peer=True` per message.
- Duplicate fields denied even when values agree; unknown fields denied,
  never ignored (extensions enter via authenticated schema change first).
- Field names match byte-for-byte; case/unicode/whitespace variants denied,
  never normalised.
- Values match their declared kind exactly: `bool` is not `int`, float/str
  are not `int`, ints range-bounded, strings length-bounded/NFC/no control
  characters, enums exact, nested containers denied (flat messages only).
- Field count capped; required fields present exactly once.
- Malformed API types raise `ValueError`; attacker content returns deny.

## Costs and limits (modelled, seeded emulation — not WAN, not measurement)

Legit senders with migration debt (benign extension field, agreeing
duplicate, float/string-encoded int, uppercase name from an old encoder)
are denied until sender or schema is fixed. An attacker sending a fully
schema-conformant message with malicious intent still passes: this guard
removes ambiguity of reading, it does not judge intent. Authentication,
freshness, audience/scope and rate remain separate slices. Promotion
requires an inventory of real control-message schemas and senders, a
migration plan for lenient encoders, and measurement on real hosts
(Lucas gate).
