# AEAD nonce-counter block lease (opt-in experiment)

Status: experiment, decision/accounting only. **Default off = legacy exact**
(random nonce per envelope, as `onion_protocol.py` does today with a fresh
96-bit `os.urandom` nonce). No wiring into sender/RACK/TLP/framing/`pir_rpc`,
no wire format, no I/O, no crypto in this slice. No WAN/95%/ZK/anonymity
claim; hosts/cost and any real key-management change remain Lucas's gates.

## Problem

A random 96-bit nonce has a birthday bound: collision probability grows with
the square of messages under one key, which is why AEAD guidance caps random-IV
invocations per key (e.g. NIST's 2^32 limit for AES-GCM random IVs). A
deterministic counter nonce (fixed salt ‖ counter) removes that bound, but
introduces a state hazard the random scheme does not have: if the counter is
kept in memory and persisted only periodically or on shutdown, a crash resumes
from a stale value and **reuses (key, nonce) pairs**. For ChaCha20-Poly1305
that leaks plaintext XOR; for AES-GCM it additionally enables auth-key
recovery. Persisting on every message avoids reuse but puts a durable write
(fsync) in the hot path.

Neighbouring slices do not cover this: AEAD key-update (night29) rotates keys
by usage/epoch, fork/snapshot reseed (night77) protects RNG state, secret
lifetime (night78) bounds handle age/uses, entropy health (night75) tests the
random source. None makes a *counter* safe across crashes.

## Rule (enabled)

Enabling requires `authenticated_control=True` at construction (fail-closed):
the persisted high-water mark decides which counter values are safe, so it must
come from the sender's own authenticated durable store, never peer feedback —
a peer presenting a rolled-back mark manufactures nonce reuse on demand.

1. `recover(persisted_high_water)` exactly once per instance (restart = new
   instance). No allocation before recovery: a sender that lost its store
   cannot guess a starting point. If the caller supplies an independent anchor
   (`expected_minimum`, e.g. from an authenticated epoch record held outside
   the store), a presented mark below it is a detected rollback: allocation
   latches off and `rekey_required` is set.
2. Values are usable only inside a **confirmed block**. `reserve_block()`
   returns the new high-water mark; the caller durably persists it *before*
   use and calls `confirm_persisted(hw, authenticated=True)` with the exact
   pending value. An unconfirmed block allocates nothing.
3. `allocate()` returns strictly increasing values inside the confirmed block,
   `None` at the block boundary (reserve/persist/confirm the next block) and
   `None` at counter exhaustion (`rekey_required` latches; never wraps).

A crash therefore skips the unused tail of the current block (waste bounded by
`block_size`) and reuses zero values — provided the durable store itself does
not roll back.

## Limits / negatives

- **Whole-disk snapshot rollback defeats it.** If the store is restored to an
  older snapshot, the presented high-water is stale and reuse returns (see the
  paired model). The anchor check only helps if the anchor lives outside the
  snapshot; otherwise the mitigation is rekeying on any suspected rollback,
  which this slice can only latch, not perform.
- **Availability cost of detection:** with an anchor, a rolled-back store
  refuses *all* allocation until rekey — safety is bought with a hard stop,
  not graceful degradation.
- **Persist cadence is the knob:** small blocks mean a durable write every
  `block_size` messages (lease_64 in the model persists ~16× more often than
  lease_1024); large blocks waste up to `block_size` counter values per crash
  and reach exhaustion/rekey sooner. No block size is recommended here; that
  needs real fsync costs and crash rates from real hosts (gate).
- **Single writer only.** Two writers sharing one key must be partitioned into
  disjoint counter ranges by the caller; this guard does not coordinate them,
  and concurrent instances over one store would reuse values.
- **Counter nonces are observable:** they reveal message count/order under a
  key to anyone who sees envelopes, unlike random nonces. Whether that
  metadata leak is acceptable is a design decision this slice does not make.
- Malformed input while enabled raises `ValueError` and leaves state intact.
  Not thread-safe; the caller serializes.

## Paired model

Seeded emulation (not WAN, not measurement): same crash/message stream in
every arm, naive periodic-checkpoint counter vs block lease at several block
sizes, plus snapshot-rollback arms with and without an external anchor.
Numbers and honest negatives live in the slice manifest / `paired-results.json`
kept with the experiment.
