# Manifest anti-rollback guard (experiment, opt-in, default off)

## Problem

A signed replica manifest can be replayed after it is superseded. Signature
validity is not freshness: a stale mirror, captive portal, compromised CDN
edge, or on-path attacker can serve an old-but-validly-signed manifest that
lists a since-removed replica, an old key, or a revoked endpoint. Certificate
rotation and guard pinning do not address replay of the manifest itself, and
defining a 4-replica manifest does not say how a client refuses yesterday's
copy of it.

## Slice

`experiments/native-dataplane/manifest_anti_rollback.py` is a standalone
policy object: no wire format, no I/O, no signature verification of its own,
no wiring into sender/RACK/TLP/framing/`pir_rpc`. The caller verifies the
manifest signature over `(epoch, digest, prev_digest)` first; enabling the
guard requires `authenticated_control=True` and construction fails closed
without it.

- Default off = legacy exact: everything accepted, no state kept.
- Enabled: first record is TOFU (flagged); `epoch < highest` rejected
  (rollback); same epoch + same digest accepted (idempotent re-fetch); same
  epoch + different digest rejected (fork, if this client sees both);
  `epoch = highest+1` accepted only with matching `prev_digest` (hash
  chain); larger jumps rejected by default, or accepted-and-flagged with
  `allow_epoch_gap=True`. Rejection never mutates state.
- Anchor export/import for persistence across restarts; corrupt state is
  rejected, empty state is visibly TOFU again.

## Paired seeded model (emulation, not WAN)

Seed 20261218, 20,000 trials, 52 weekly epochs, same draws per arm. Client
syncs w.p. 0.8/week; a sync offers a replay of `epoch-4` w.p. 0.10. Breach =
accepting a stale manifest at least once after epoch 4. Rates are invented
parameters of the emulation, not measurements.

| Arm | Breach |
|---|---|
| legacy (off) | 97.95% |
| guard, strict chain, persistent anchor | 13.69% |
| guard + allow epoch gap | 6.98% |
| guard + anchor wiped w.p. 0.02/week | 25.20% |
| guard, anchor never persisted (TOFU every sync) | 97.95% (= legacy, exact) |

Strict-chain availability cost: 34.0 stuck legit syncs/trial (once a gap
occurs the model never backfills intermediates, so the anchor freezes);
allow-gap removes that cost entirely in the model.

## Honest negatives

1. **Anti-rollback is not freshness.** A stale manifest that is old relative
   to the world but still ahead of a lagging anchor is accepted — that is
   the entire residual 6.98–13.69% above, and strict-gap lag makes it
   *worse* than allow-gap. Closing it needs manifest expiry / trusted time,
   a separate mechanism not claimed here.
2. **No persisted anchor = no benefit, exact.** TOFU-every-sync equals
   legacy (97.95%); state loss at 2%/week already costs 25.20%. The guard
   is a storage discipline as much as a protocol. Anchor storage must also
   be tamper-evident; this slice does not provide that.
3. **Fresh clients are unprotected** until first honest contact; a first
   manifest served by an attacker is accepted as TOFU. Bootstrapping
   (pinned genesis epoch/digest shipped with the client) is out of scope.
4. **Equivocation is only detected locally.** A signer issuing two
   same-epoch manifests to different clients is caught only by a client
   that sees both; cross-client detection needs gossip/transparency, not
   modeled or claimed.
5. **Strict chain can freeze a client** that misses an epoch and cannot
   fetch intermediates (34 stuck syncs/trial in-model). Allow-gap trades
   chain auditability for availability; under an authentic signature a
   forward jump is not itself a rollback, but the gap must stay flagged.
6. **Parameters invented**: sync/stale/wipe rates, 52 epochs, replay lag 4.
   Real manifest cadence, client sync behavior, and replay prevalence are
   unmeasured; do not size policy from these numbers.

## Non-claims / promotion gates

Seeded emulation of the acceptance rule only. No WAN, 95%, ZK, or anonymity
claim; no privacy percentage. 1 mandatory hop, PIR for discovery/metadata
with bulk encrypted on the data plane, threshold k-of-N, and guard pinning
are untouched. Promotion requires: a real manifest epoch/digest/prev field
definition, signature coverage of those fields, durable tamper-evident
anchor storage, a genesis/bootstrap decision, an expiry/freshness decision
(negative 1), and measured cadence/sync rates. WAN hosts/cost and the ZK
backend remain Lucas's gates.
