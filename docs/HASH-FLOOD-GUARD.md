# Hash-flooding guard (opt-in, experiment)

Decision-only guard in
`experiments/native-dataplane/hash_flood_guard.py`. No wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O. The caller
owns the real table; the guard decides admission of a new key into a
bucketed table keyed by attacker-influenced identifiers (replica /
stream / directory IDs — never capability secrets or PIR query
material; it stores only keyed digests of keys, never the keys).

## Why

With a deterministic unkeyed bucket hash, an attacker precomputes
offline a large set of IDs that all land in one bucket. Every insert
and lookup in that bucket degrades from O(1) to an O(n) chain scan —
CPU exhaustion with perfectly well-formed requests. Rate/volume
slices (token bucket, credits, control policer) bound how *much*
arrives, bounded-load hashing balances placement assuming honest
keys, and input-shape guards bound malformed frames; none makes
bucket placement unpredictable to an offline attacker or bounds
chain length when placement is nevertheless adversarial.

## Semantics

- Default `enabled=False` is exact legacy: every admission allowed,
  inputs not validated, no state kept.
- Enabling requires `authenticated_control=True` and a secret key of
  ≥ 16 bytes (fail-closed construction); every admit/remove while
  enabled requires an authenticated caller, otherwise denied — never
  a silent legacy fallback.
- Bucket = keyed BLAKE2b(secret, key) mod `num_buckets` (power of
  two), so a collision set precomputed against the unkeyed hash
  spreads uniformly.
- Hard per-bucket chain cap (`max_chain`, default 16): admission
  past the cap is denied fail-closed. This is the second line if the
  secret leaks or an adaptive attacker probes collisions online.
- The decision never returns bucket index or chain length — that
  would be a free collision oracle for the requester.
- Duplicate admission is idempotent (`already_present`, no chain
  growth); `remove` frees the slot; a total-entry cap denies
  fail-closed at capacity; malformed input raises `ValueError`,
  state untouched. Not thread-safe: caller serializes.

## Honest limits (quantified by the seeded paired model)

Emulation only, not WAN, no host measured: 200 trials, 1024 buckets,
4096 benign + 512 precomputed-colliding attacker keys + 4096 fresh
benign keys, cap 16, same key sets per arm.

- Legacy unkeyed: max chain ≈ 516, attacker mean scan position
  ≈ 260 — the pile-up is real.
- Guard, secret kept: attacker set spreads, **0 denied** through the
  benign+attacker phase.
- Guard, secret leaked (attacker precomputes against the keyed
  hash): chain still bounded at the cap 16, only ≈ 12 of 512
  attacker keys admitted — but legitimate keys landing in the full
  bucket are denied too (collateral is the price of the cap).
- Sizing matters: the fresh phase doubles load to ≈ 8.5/bucket
  with no resize, and ≈ 12/4096 fresh benign keys (0.29%) hit the
  cap even with the secret kept. The cap is a DoS bound, not a
  capacity plan — promotion requires a resize/rehash policy driven
  by load factor, sized so the cap binds attackers, not growth.
- Denial is still a 1-bit oracle and timing still leaks; an adaptive
  online attacker can search for collisions at online cost. The cap
  bounds the damage; key rotation is the recovery path, and because
  the guard stores only keyed digests it cannot rehash in place —
  the caller rebuilds from its source-of-truth table.
- Secret provisioning/rotation and any wiring into a real table are
  separate decisions; real hosts/cost remain Lucas gates. No
  WAN/95%/ZK/anonymity claim.
