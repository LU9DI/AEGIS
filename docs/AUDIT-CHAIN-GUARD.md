# Audit hash-chain guard (opt-in, experiment)

Decision/record-only guard in
`experiments/native-dataplane/audit_chain_guard.py`. No wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O. It stores only
caller-supplied payload **digests**, an entry class and a timestamp,
hash-chained by sequence number.

## Why

Nothing in the queue makes a local audit/control log tamper-evident:
anti-rollback guards replica-manifest freshness, secret-lifetime bounds
secret handles, DP telemetry noises aggregates. None detects that an
audit log was edited, reordered, truncated or forked after the fact.

## Semantics

- Default `enabled=False` is exact legacy: appends always allowed, inputs
  not validated, no state kept.
- Enabling requires `authenticated_control=True` (fail-closed); every
  append/checkpoint while enabled requires an authenticated caller,
  otherwise denied — never a silent legacy fallback.
- Timestamps are non-decreasing; clock regression denies the append.
- At `max_entries` the guard denies (fail-closed) instead of silently
  rotating or dropping history — availability is traded for evidence.
- Malformed input while enabled raises `ValueError`, state untouched.
- Not thread-safe: the caller serializes appends.

## Honest limit (the point of the model)

A plain hash chain is **not a MAC**. Anyone who can rewrite the whole log
can recompute a self-consistent chain. Tamper evidence exists only
against an **anchored checkpoint** `(seq, head)` recorded where the
attacker cannot rewrite it (another host, signed note, transparency log —
outside this module; real hosts are a Lucas gate). Without an anchor only
partial/lazy edits (modify, middle deletion, reorder) are caught; tail
truncation, full rewrite and forks are undetectable. The seeded paired
model in the module quantifies that split; it is an emulation, not WAN,
and makes no WAN/95%/ZK/anonymity claim.

## Promotion requirements

Authenticated wiring at every audit append site, an external anchor for
checkpoints (host/cost decision), capacity/retention policy, and a
monotonic clock source. Until then this stays default-off.
