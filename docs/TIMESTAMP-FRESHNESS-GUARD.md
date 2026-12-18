# Timestamp-freshness / clock-skew guard (opt-in, default off)

Standalone decision module:
`experiments/native-dataplane/timestamp_freshness_guard.py`.
No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no clock
reading, no cryptography. The caller passes the already-authenticated
`issued_at`/`expires_at` of a control/discovery message (manifest, quota
token, share-refresh notice) plus its local `now`; the guard decides whether
those timestamps are fresh enough to act on.

## Problem

Authentication proves who issued a message, not that the issuer's clock was
right. A peer running ahead (broken NTP, VM snapshot restore, deliberate
future-dating) issues messages whose `expires_at` sits far in the receiver's
future, silently extending validity; a peer running behind replays messages
that should already be stale. An expiry-only check (`expires_at > now`)
accepts both. Anti-rollback bounds version regression and proactive share
refresh bounds share age; neither bounds how far an issuer's clock may drag
validity.

## Policy (enabled only; default off is exact legacy)

- Enabling requires `authenticated_control=True`; each `check` requires
  `authenticated_peer=True`, otherwise `deny_unauthenticated` and nothing
  is learned (per-peer state needs a non-mintable identity).
- Hard bounds, independent of learned state: lifetime
  `expires_at - issued_at > max_lifetime_s` (default 3600 s) is
  `deny_lifetime_too_long`; `issued_at` more than `max_future_skew_s`
  (default 120 s) ahead of local `now` is `deny_future_dated`.
- Per-peer skew estimate: EWMA of `issued_at - now` over admitted messages
  only, bounded learn rate (0.1), clamped to ±`max_learned_skew_s`
  (default 90 s, never above the future bound), decaying toward zero with
  a 3600 s half-life so an NTP step correction is eventually forgiven.
  Both timestamps are shifted by the estimate into local time before the
  expiry (`deny_expired`) and age (`deny_stale`, `max_age_s` default
  3600 s) checks, so a consistently-ahead peer stops gaining validity once
  its skew is learned. The most an attacker can ever drag the estimate is
  the clamp, earned slowly from admitted messages only.
- Malformed input (non-finite/bool timestamps, empty peer id,
  `expires_at <= issued_at`) raises `ValueError` when enabled.

## Evidence (seeded emulation, not WAN, not a clock measurement)

`run_paired_model`, seed 20261218, 200 waves × (32 legit + 4 attacker),
same stream both arms; legacy = expiry-only check. Legit skew ~N(0, 30 s)
truncated ±150 s plus two fixed broken-clock peers (+600 s / −600 s);
legit lifetime 600 s. Attackers are authenticated future-daters: 40%
shift both timestamps +600–3600 s, 40% stretch lifetime to
7200–86400 s, 20% stay inside the bounds (+100 s or just-under-cap
lifetime) to expose residual extension.

- Attacker admitted: legacy **100%** → guard **18.25%** (only the
  inside-the-bounds share). Extension granted: legacy median
  **3706 s**, max **86067 s** → guard median **700 s**, max **3580 s**
  (the lifetime cap is the binding limit).
- Legit admitted: legacy **96.88%** → guard **93.75%**. The 3.1 pp cost is
  the +600 s broken-clock peer legacy admits and the guard denies (the
  −600 s peer is denied by both). Availability is traded for bounded
  validity; that is the honest price.

## Limits / non-claims

- The guard cannot tell whose clock is wrong: if the local clock is the
  broken one, it mass-denies good peers. Promotion needs an authenticated
  time source for the local clock; this module provides none.
- Extension inside the bounds still succeeds (max 3580 s above against a
  600 s legit lifetime): bounds must be calibrated to the real lifetime
  inventory, or the cap is decorative.
- Replay inside the freshness window is untouched; replay/idempotency are
  separate slices. A peer that fixes its clock is denied until the learned
  estimate decays or its timestamps re-enter the bounds.
- No WAN, 95%-surface, ZK, or anonymity claim. Hosts/cost/ZK remain
  Lucas's gates. PIR stays control/discovery only; bulk stays 1 hop.
