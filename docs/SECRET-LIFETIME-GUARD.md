# Secret-lifetime / zeroization-lease guard (experiment, opt-in, default off)

Decision-only guard bounding how long and how often a registered secret
handle (ephemeral private key, threshold share, ticket/capability key) may
be used, and whether its slot may be reused after retirement.

## Why

Main already records that Python cannot guarantee zeroization of ephemeral
private-key objects and that secure key erasure is not proven
(`ntor_benchmark.py`, `NTOR_HANDSHAKE_EXPERIMENT.md`). Nothing bounded the
exposure window of an individual secret handle: a handle registered once
stayed usable forever, and a retired slot could be reused with no wipe
attestation at all. Neighbours do not cover this: AEAD key-update rotates
traffic keys by volume, fork/snapshot reseed detects duplicated RNG state,
entropy health judges source quality.

## Semantics

- `enabled=False` (default): exact legacy — everything allowed, inputs not
  validated, no state, no counters.
- Enabling requires `authenticated_control=True`; every register /
  authorize / retire / confirm-wipe call while enabled requires an
  authenticated caller, else denied (fail-closed, never legacy fallback).
- Per-class policy `(max_age_s, max_uses)`. Exceeding either latches the
  handle expired; further use is denied until retirement.
- `retire(..., wipe_attested=True)` frees the slot. Retirement without a
  wipe attestation quarantines it: re-registering the same id and any use
  are denied until an authenticated `confirm_wipe`.
- Clock regression (`now` before the last seen time) denies use; a stepped
  clock must never extend a lifetime.
- Malformed input while enabled raises `ValueError`, state untouched.
- No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O,
  no cryptography, and no actual memory wiping — the caller owns the secret
  bytes and attests the wipe. Not thread-safe: serialize authorize+use.

## Honest limits

- This is policy, not erasure: an attested wipe is trusted, and Python
  object copies (interning, GC, swap, core dumps) are outside the model.
  It does not upgrade the "zeroization not proven" status in main.
- A caller that never asks bypasses it completely; promotion requires
  wiring that gates every secret use under one lock.
- Age is computed from caller-supplied `now`: a clock stepped back before
  first use can make a stale handle look young (the seeded model leaks a
  small number of stale uses under 1% clock steps). A monotonic clock
  source is a promotion requirement.
- Quarantine trades availability for hygiene: if wipe attestation fails
  systematically, slots accumulate blocked until confirmed.
- Too-tight policies deny benign demand; caps must come from measured
  per-class demand, not guesses.

## Seeded paired model (emulation, not WAN)

`paired_model()` in the experiment module replays identical pre-generated
demand in every arm (seed 20261218). It measures stale uses allowed,
benign denials, and blocked slots under policy / tight-policy / wipe-failure
/ clock-step / bypass arms. Parameters are invented and declared; no host,
WAN, anonymity, ZK, or 95%-of-surface claim follows from it. The 95% goal
remains speed vs. surface via private discovery + one-hop bulk; this slice
is key hygiene on the control/discovery side and does not touch that path.
