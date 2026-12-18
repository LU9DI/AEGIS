# Compression-oracle guard (opt-in, decision only)

Status: experiment, default off, no wiring into sender/RACK/TLP/framing/
`pir_rpc`, no wire format, no compressor, no cryptography. Clean-room policy
module: `experiments/native-dataplane/compression_oracle_guard.py`.

## Problem

Compressing a secret together with attacker-influenced bytes in one context
(same message, shared dictionary, or a dictionary carried across a session)
turns compressed length into an oracle (CRIME/BREACH class): a guess matching
the secret prefix compresses shorter, so the secret is recoverable byte by
byte from lengths alone. Bucket padding does **not** fix this — an attacker
who controls filler length aligns the message to a bucket boundary and
recovers the same signal with more probes. Control/discovery metadata (the
PIR plane; bulk stays one encrypted hop) is exactly the small, repetitive,
secret-adjacent traffic where compression is tempting for speed and where a
length oracle would leak what must stay private.

## Policy (enabled only; default off = exact legacy)

Enabling requires `authenticated_control=True`; every decision requires
`authenticated_labels=True` (the field classifications are the security
knob — mislabelling a secret as public defeats the guard). Unauthenticated
labels fail closed to `store` + bucket padding. Malformed input raises.

| Fields | Decision |
|---|---|
| secret + attacker-influenced | `store` + pad (unconditional) |
| secret, shared/per-session dictionary or shared context | `compress_isolated` + pad if isolation is possible, else `store` + pad |
| secret alone, per-message context | `compress_isolated` + pad |
| internal + attacker-influenced | isolated + pad, else `store` + pad |
| no secret/internal target | `compress_shared`, no pad (speed win kept) |

A `store` decision never blocks the message; it only forgoes compression.

## Seeded paired model (emulation, NOT WAN, abstract oracle)

Seed 20261218, 2000 secrets (16 hex chars), same secrets in every arm,
query budget 4000; legit mix n=20000 (70% public 2048 B @0.25, 20%
secret+attacker 512 B @0.60, 10% secret-alone 384 B @0.70/0.75 isolated):

- Legacy shared compression: full recovery **100%**, mean **136.7** probes.
- Padding only (64 B bucket, filler alignment = 10 extra probes/probe,
  declared assumption): full recovery still **100%**, mean **1503.5**
  probes — an 11x delay, not a prevention.
- Guard: recovered fraction **0.0651** (chance = 1/16 = 0.0625), full
  recovery **0%**.
- Legit wire bytes/message: legacy 447.4, guard 493.8 (**+10.4%** honest
  cost), store-everything 1579.0 (guard keeps ~69% of the compression win).

## Limits / non-claims

- Abstract length oracle, not a real compressor: real savings per matched
  byte, dictionary behaviour and noise differ; numbers are policy evidence,
  not measurements. No WAN/95%/ZK/anonymity claim.
- The guard cannot verify classifications; a secret labelled `public`, or
  attacker bytes labelled `public` beside a secret, reopens the oracle.
  Promotion needs a real authenticated labelling path in the control plane.
- Bucket padding still leaks length at bucket granularity; timing and other
  side channels are out of scope (see jitter/timing-cover slices).
- If the control plane never compresses, this slice is defence-in-depth for
  the day it does; it must land **before** any metadata compression is
  enabled, not after.
- Hosts/cost for WAN measurement and the ZK backend remain Lucas's gates.
