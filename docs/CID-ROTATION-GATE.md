# Connection-ID rotation gate (opt-in, default off)

## Problem

Path migration changes the client address; PIR timing cover hides query
emission. Neither helps if the 1-hop bulk path carries a **static**
flow/connection identifier: a passive observer or a logging relay links
the flow across migrations and across time with certainty, and the
address change buys nothing against that observer.

## Mechanism (`experiments/native-dataplane/cid_rotation.py`)

Pure decision/state machine, spirit of QUIC NEW_CONNECTION_ID /
RETIRE_CONNECTION_ID (RFC 9000 §5.1), clean-room, not QUIC, sends nothing,
no wiring in sender/`pir_rpc`.

- Peer pre-issues a pool of opaque IDs (8–20 B) over the authenticated
  control channel. Sender rotates to a fresh never-used ID on migration,
  every `rotate_interval_ms` (default 60 s), or after
  `rotate_after_bytes` (default 16 MiB), first trigger wins.
- Retired ID stays acceptable for `grace_ms` (default 3 s) for in-flight
  packets, then is dead forever. IDs are never reused; a peer re-issuing
  a seen ID is rejected (reuse re-links epochs).
- Pool exhaustion refuses rotation instead of reusing an ID. With the
  default `require_rotation_on_migration=True`, an empty pool yields
  `do_not_migrate` — privacy vs availability is an explicit verdict,
  never a silent static-ID migration. `refill_needed` fires at the low
  watermark (default ≤2) so refill happens before exhaustion.
- Default `enabled=False` = exact legacy: static ID forever, pool never
  consumed, rotation calls are no-ops.
- Fail-closed: enabling requires `authenticated_control=True`.
  Unauthenticated ID issuance is a linking oracle (issue a known ID,
  watch for it on the wire) and forced retirement is a DoS lever.
  Intended source: the already-merged authenticated channel
  (ACK HMAC / TLS). Invalid config/IDs/clock regression raise
  `ValueError`; no silent clamping.

## Evidence (seeded paired emulation, labelled — not WAN)

Seed 20261218, 4,000 trials/regime, same draws both arms. Observer links
pre/post-migration epochs: static ID = exact; rotating ID = nearest
log-rate fingerprint match among concurrent flows (noise σ=0.30).

| Regime | Static | Rotating | Guess floor |
|---|---|---|---|
| 99 others, identical rates | 1.000 | 0.011 | 0.010 |
| 99 others, distinctive (σ=1) | 1.000 | 0.056 | 0.010 |
| 3 others, identical | 1.000 | 0.250 | 0.250 |
| 3 others, distinctive | 1.000 | 0.612 | 0.250 |
| alone | 1.000 | 1.000 | 1.000 |

Cost (labelled assumptions): 24 B control frame per issued ID, 60
rotations/hour at default interval → 1,440 B/hour; one grace-state entry.
Grace loss bound: fraction of the last-RTT flight dropped if grace <
RTT is `max(0, 1 − grace/RTT)` (grace 0 → 1.0, 0.5×RTT → 0.5, ≥1×RTT → 0),
so `grace_ms` must be set from measured RTT, not guessed.

## Honest negatives / non-claims

- Rotation removes only the **identifier** link. Timing/volume
  correlation still links: distinctive flow among 3 others links at
  0.612 (vs 0.25 guessing); a lone flow links at 1.000 regardless.
  Anonymity set size and fingerprint distinctiveness dominate — this is
  not an anonymity mechanism and makes no anonymity claim.
- The relay itself, if it issues the IDs, can link epochs trivially;
  rotation protects against passive observers and post-hoc log joins on
  the ID, not against the issuing peer. (Unlinkable issuance would need
  blinded tokens — quota tokens night-queue are a different purpose.)
- `do_not_migrate` trades availability for unlinkability; an attacker
  who can drain the pool (e.g. forcing migrations) can stall migration.
  Refill rate-limiting and migration-trigger authentication are
  promotion prerequisites, not modelled here.
- Fingerprint model is a single log-rate feature; real observers have
  packet sizes/timing/burst structure, so residual linkage in practice
  is likely worse than the table.
- No claim WAN real / 95% / ZK / anonymity. Hosts/cost WAN and ZK
  backend remain Lucas's gates. Promotion requires: verified static-ID
  behaviour on the real wire, authenticated issuance channel, grace
  sized from RTT estimator, and arbitration with path migration
  (night20) so rotation and validation happen atomically.
