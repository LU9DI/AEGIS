# Nullifier double-signal guard (opt-in, decision only)

Status: experiment, default **off**, no wiring. Enabling, wiring into
any signalling/broadcast path, membership-proof verification, identity
registration/slashing policy and any host/cost decision are separate
decisions (hosts/cost = Lucas). No WAN, speed, ZK or anonymity claim
is made here; this is a clean-room decision guard plus a seeded
emulation model, not a proof system.

## Problem

An anonymous channel cannot rate-limit by identity without naming the
sender, so one registered member can flood it. Blind quota (queued
separately) caps a *known* account's PIR usage; client puzzles price
each identity/signal in work; idempotency dedup only collapses exact
retries. None of them gives "one anonymous signal per member per
epoch, with cheating self-revealing".

## Design

`experiments/native-dataplane/nullifier_double_signal_guard.py`,
clean-room, decision/accounting only: no wire format, no I/O, no
clock, no proof system. A signal carries a share
`y = s + r*x (mod p)` of the member secret `s` (`x` = message hash,
`r` = epoch-bound slope only the member derives) under a `nullifier`
label binding same-member same-epoch shares. One share is consistent
with every `s`; two shares with distinct `x` determine the line and
hence `s`.

- Default `enabled=False` is exact legacy: every signal admitted,
  inputs unvalidated, epoch control a no-op, no state kept.
- Enabling requires `authenticated_control=True` (fail-closed), and
  each signal requires the caller's `proof_verified=True` attestation
  that membership/nullifier derivation was checked. Unverified
  signals are refused *and not stored*, so a planted share cannot
  frame an honest member or burn their slot. The guard itself
  verifies no proofs and derives no nullifiers.
- First share per nullifier per epoch: admitted and stored. Exact
  duplicate: refused as `duplicate` (retry not redelivered, not
  punished). Second distinct-`x` share: refused as `double_signal`,
  secret recovered and returned exactly once for caller
  slashing/blocklisting; later signals refused as `slashed`. Same
  `x`, different `y`: `share_conflict`, no recovery, original stands.
- Epoch advance is authenticated and strictly monotonic, and purges
  stored shares. Cross-epoch enforcement is the caller's blocklist
  of recovered secrets; the guard deliberately forgets.
- Storage is capped (`max_nullifiers`, default 100,000) and never
  evicts — eviction would reopen double-signalling. When full, new
  nullifiers fail closed as `storage_full`; known nullifiers still
  process. `x == 0` is malformed (`y` would be the secret itself);
  malformed input raises `ValueError` with state intact.
- Field is restricted to known Mersenne primes (default `2**127-1`)
  so no operator-supplied modulus needs a primality oracle. Not
  thread-safe; caller serializes.

## Seeded paired model (emulation, not WAN)

See the night88 manifest for the table. Same seeded event stream in
all arms (legacy / guard / guard + caller blocklist of recovered
secrets), 100 trials × 10 epochs, 500 honest members. Headline:
registered spammers attempting 50 signals/epoch each drop from all
admitted under legacy to one per identity per epoch under the guard,
and to zero after the first epoch if the caller blocklists recovered
secrets. The negatives below are measured, not hypothetical.

## Honest limits

- **Free identities defeat it.** If registration is Sybil-cheap, each
  fresh identity gets its one signal and nothing is ever slashed;
  the model shows spam admitted unchanged, and a Sybil flood instead
  fills the storage cap and honest signals fail closed.
- **One-per-epoch is a cap, not elimination.** A spammer who stays at
  the limit is admitted exactly as under legacy; the epoch length is
  the real rate knob and is not validated here.
- **Honest second signals are punished identically.** A member who
  sends two distinct signals in an epoch (bug, second device, urgent
  correction) is slashed, and with a permanent caller blocklist that
  one mistake excludes them in later epochs too. The model counts
  this; any grace/appeal policy is a separate, unmade decision.
- **Linkability and proof trust.** Nullifiers link a member's shares
  within an epoch by design, and everything rests on the caller's
  proof verification and nullifier/slope derivation, which this
  slice does not implement or measure. A recovered secret is only as
  useful as the registration binding behind it.
- Parameters (epoch count/length, storage cap, population mixes) are
  invented and declared in the model. No host or WAN was measured.
