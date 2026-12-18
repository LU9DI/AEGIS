# Idempotency-key deduplication gate (opt-in, experiment)

Status: local experiment slice, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no transport or
storage defined. Evidence is a paired seeded model (labelled
emulation, not WAN, not a deployment). No claim about WAN speed,
privacy percentage, ZK, or anonymity is made or implied.

## Gap

The retry budget (night48) bounds how often a client retries and
trusts the caller's assertion that an operation is idempotent.
Nothing on the receiving side makes a retry safe: if the response
is lost after execution, the retry executes again — a second
allocation, quota debit, or manifest publish. At-least-once
delivery plus a non-idempotent handler produces duplicate side
effects; budgeting retries only makes them rarer.

## Mechanism

`experiments/native-dataplane/idempotency_dedup_gate.py`, decision
only:

- `begin(principal, operation, key, fingerprint)` claims the scoped
  key. First claim → `EXECUTE`; duplicate while executing →
  `IN_FLIGHT` (do not execute again); duplicate after completion →
  `REPLAY` with the stored result reference.
- Same key with a different payload fingerprint → `CONFLICT`,
  fail-closed. Neither silent replay of a result for a different
  payload nor silent execution under a reused key is acceptable.
- Completed entries are retained for `ttl_s` (default 600 s), then
  expire; a later retry is a new execution.
- `abort()` releases an in-flight claim that failed *before* any
  side effect. Aborting after a side effect reopens the duplicate
  window; the module cannot detect that.
- An in-flight claim older than `in_flight_ttl_s` may be taken
  over (executor presumed dead), counted: if the original is merely
  slow, takeover is a duplicate execution.
- Capacity is a hard bound, global and per-principal. When full,
  new keys get `REJECTED_CAPACITY`; completed entries are never
  silently evicted, because eviction silently reopens the
  duplicate window for the evicted key.

## Legacy behaviour (default off)

Exact legacy: every `begin()` returns `EXECUTE`, `complete()` /
`abort()` are no-ops, no state, auth/policy inputs ignored. That
duplicate-execution behaviour is what the model prices.

## Fail-closed / authenticated control

Enabling requires `authenticated_control=True`; every call
requires an authenticated caller, refused and counted otherwise
with state intact. Unauthenticated `begin()` is a key-squatting
primitive (pre-claim a victim's key → victim gets
IN_FLIGHT/CONFLICT); unauthenticated `complete()` is result
poisoning (the stored result is replayed to the victim). Keys are
scoped by principal and operation. Invalid config/inputs and clock
regression raise `ValueError`.

## Paired seeded model (seed 20261218, 20,000 trials/scenario)

- Response lost after execution (p=0.2/attempt, ≤3 attempts):
  legacy **1.2414 executions/op** (duplicate rate 0.2414) vs gate
  **1.0** (0 duplicates); client success identical (0.9913 both) —
  the gate removes duplicates, it does not add success.
- Negative, TTL expiry: retry delay lognormal (median 120 s,
  σ=1.2), TTL 600 s → **8.8%** of late retries land after expiry
  and re-execute despite the gate. TTL is a bet on the retry-delay
  distribution, not a guarantee.
- Negative, key flooding: table 1,000, per-principal cap 50; 19
  Sybil principals fill 950 slots within their caps → **75%** of
  200 legitimate new operations rejected fail-closed (legacy
  rejects 0%). The per-principal cap bounds one flooder, not a
  Sybil set; fail-closed trades availability for at-most-once.
- Negative, in-flight latency: execution 100 ms, duplicate
  mid-flight → legacy parallel duplicate answers in 100 ms mean
  (with a duplicate side effect); gate IN_FLIGHT + 250 ms backoff
  → **≈300 ms** mean. Safety costs ~3× latency in this scenario.
- Negative, restart: in-memory table wiped between execution and
  retry with probability 0.05 → gate duplicate rate **0.0508**.
  This is at-most-once within one process's retention window, not
  exactly-once.

## Non-claims and promotion requirements

Emulation of the decision rule only; parameters (loss rate, retry
delay, TTL, caps, backoff) are invented, not measured. Promotion
would require: a durability decision (persisted dedup table vs
accepting restart duplicates), cross-replica coordination if more
than one receiver can see a retry, measured retry-delay
distribution to set TTL, a key-issuance/retention policy, and
interaction accounting with the retry budget (a REPLAY/IN_FLIGHT
answer must not burn retry budget the way a failure does). Hosts,
cost, and any ZK backend remain Lucas's gates, untouched. The
1-hop bulk path, threshold k-of-N fan-out, guard pinning, and PIR
discovery/metadata-only scope are unchanged.
