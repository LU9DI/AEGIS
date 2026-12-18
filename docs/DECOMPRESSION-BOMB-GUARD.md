# Decompression-bomb (expansion) guard — opt-in experiment

Status: local experiment slice (night64), default **off** = exact legacy.
No wiring into sender/RACK/TLP/framing/`pir_rpc`, no wire format, no
decompressor, no cryptography. The caller feeds byte counts from its
streaming decompressor; `experiments/native-dataplane/decompression_bomb_guard.py`
only decides whether expansion may continue.

## Problem

A tiny compressed control payload (manifest, discovery response, PIR answer
metadata) can expand orders of magnitude beyond its wire size. Checking the
expanded size *after* decompressing pays exactly the memory/CPU the attacker
wanted, and a declared expanded size in a header is attacker-controlled.
This is the availability dual of the compression-oracle guard (night63,
confidentiality): deciding what may be compressed together does not bound
how much a receiver will materialise, and vice versa.

## Policy (enabled only; fail-closed per message)

- Construction requires `authenticated_control=True` (caps are a security
  knob). `begin` requires `authenticated_peer=True`; unauthenticated peers
  get no expansion budget, since per-peer budgets need an identity that
  cannot be minted for free.
- Declared expanded size is never trusted as a bound: a declaration above
  the absolute cap (default 1 MiB) is denied up front, and actual expansion
  beyond the declaration aborts (`abort_declared_lie`).
- `feed` charges expanded chunk bytes against three simultaneous bounds:
  absolute cap, ratio cap (default 16× compressed bytes actually received
  + 64 KiB slack so small legit messages are not ratio-starved; streaming
  compressed input grows the allowance), and nesting depth (default ≤2,
  since ratio caps alone do not bound recursive expansion).
- Per-peer (default 4 MiB) and global (default 32 MiB) in-flight
  expanded-byte budgets bound what concurrent messages can pin; the global
  budget is the backstop against identity multiplication. First bound
  crossed aborts only that message and frees its reservation.
- Malformed input raises `ValueError`; it is never normalised into an
  admission. Default off ignores all inputs/config and keeps no state.

## Seeded paired model (emulation, NOT WAN, NOT a real decompressor)

Same stream both arms (seed 20261218, 200 waves × 32 concurrent messages,
5% bombs: 2–100 KB compressed at ratio 100–1000; legit ~8 KiB median
compressed, ratio 2–5 with a 3% sparse-manifest tail to 40). Legacy
materialises full expansion; guard aborts at its bounds in 64 KiB chunks.

- Peak pinned expanded memory, median wave: legacy 30,707,048 B →
  guard 1,415,484 B (~21.7× lower); max wave 178,541,507 B → 2,491,677 B.
- Bombs aborted: 308/308 (100%). Expanded bytes processed: guard/legacy
  = 0.0676.
- Legit completion: 6003/6092 = 98.54% — the 1.46% false aborts are the
  sparse high-ratio tail hitting the ratio/absolute caps. Honest cost.

## Limits / non-claims

- Abstract byte-count model, not a real compressor/decompressor or trace;
  numbers are policy evidence, not measurement. No WAN/95%/ZK/anonymity
  claim; hosts/cost and ZK backend remain Lucas's gates.
- Bounds memory, not total work: many small sequential bombs each burn CPU
  up to the cap before aborting (rate limiting / client puzzle are other
  slices). Chunk size bounds overshoot: one chunk past a cap is produced
  before the abort, so callers must chunk small.
- If control payloads are never compressed today, this is defence in
  depth that must land *before* any metadata decompression is enabled,
  paired with the night63 oracle guard on the compression side.
- Promotion requires an inventory of where decompression happens/will
  happen, authenticated peer identity on that path, real-codec validation
  on traces, and measurement on real hosts (Lucas's gate).
