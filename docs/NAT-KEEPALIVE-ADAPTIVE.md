# Adaptive NAT keepalive interval (opt-in experiment)

Status: local experiment, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no I/O. Decision and
accounting only: the caller owns the timer and the probe.

## Problem

A fixed keepalive interval compromises badly in both directions.
Shorter than the NAT mapping lifetime, it burns radio wakeups,
bandwidth, and a perfectly periodic beacon on the wire for nothing.
Longer than the lifetime (short UDP timeouts, aggressive carrier NAT),
the mapping dies between probes and the peer is unreachable until the
next probe re-creates it. The existing fixed NAT keepalive neither
learns the lifetime nor reacts when it changes.

## Rule

- `enabled=False` (default) is exact legacy: interval is always
  `legacy_interval_s` (25 s), observations and resets are no-ops,
  inputs are not validated, nothing is recorded.
- Enabling requires `authenticated_feedback=True` at construction
  (fail-closed). The feedback decides how long the sender may go
  silent, so an unauthenticated "same mapping" is exactly the spoof
  that stretches the interval until the mapping is long dead.
  Unauthenticated observations/resets are counted and ignored — never a
  fallback to legacy, never a state change.
- A gap only counts as evidence if it tested the current interval
  (`gap >= 0.9 * interval`); short gaps where ordinary traffic kept the
  mapping warm prove nothing about idle lifetime.
- `successes_to_grow` (3) consecutive authenticated same-mapping
  replies grow the interval by `grow_factor` (1.5×), clamped to
  `max_interval_s` (240 s) and to any learned ceiling.
  `proven_gap_s` tracks the largest gap survived intact.
- Failure shrinks the interval by `shrink_factor` (0.5×, floor
  `min_interval_s` = 10 s). Evidence differs by outcome:
  `mapping_changed` proves the lifetime is below the failed gap, so it
  lowers the ceiling to `0.9 * min(proven, failed_gap)` and ratchets
  `proven_gap_s` down — a lifetime that shrinks mid-path re-learns in
  a few losses instead of re-paying one per regrowth cycle.
  `no_reply` is ambiguous (ack loss looks identical), so it caps the
  ceiling at `0.9 * proven_gap_s` and never ratchets below it.
  Before anything is proven, either outcome caps at
  `0.9 * failed_gap`, so learning from below (lifetime shorter than
  legacy) still works.
- `reset(authenticated=True)` forgets learned state on path/network
  change. Malformed input while enabled raises `ValueError` and
  leaves state intact. Not thread-safe; the caller serializes.

## Seeded paired model (emulation, not WAN)

Idle connection, 6 h horizon, 500 trials/scenario, seed 20261218.
Mapping lifetime lognormal (σ=0.25) around the scenario median, same
draw and same per-probe ack-loss uniforms (p=0.01) in every arm. A
probe after a gap ≥ lifetime finds the mapping dead: one loss,
unreachable for gap − lifetime. Parameters invented and declared; no
host or WAN measured. Means per trial:

| scenario (median lifetime) | arm | probes | losses | unreachable s | final interval |
|---|---|---:|---:|---:|---:|
| long 300 s | legacy 25 s | 864 | 0 | 0 | 25 |
| | adaptive | 183 | 0.152 | 3.42 | 185 |
| typical 60 s | legacy | 864 | 0 | 0 | 25 |
| | adaptive | 558 | 0.938 | 12.58 | 42.9 |
| short 20 s | legacy | 864 | 722 | 4,672 | 25 |
| | adaptive | 1,525 | 1.69 | 8.40 | 15.4 |
| | naive grow-on-any-ack + spoof | 101 | 100 | 19,428 | 240 |
| shift 300→40 s mid-horizon | legacy | 864 | 10.4 | 17.4 | 25 |
| | adaptive | 415 | 4.07 | 225.7 | 37.1 |

Injecting unauthenticated "same mapping" acks after every probe left
the adaptive arm bit-identical in all scenarios (asserted in the
model); the naive arm that trusts them is the short-scenario row
above.

## Honest negatives

- Learning is paid for in mapping losses: where legacy is already
  safe (60 s lifetime), adaptive buys 35% fewer probes with ~0.94
  losses and 12.6 s unreachable per 6 h. That trade is only worth it
  if probes are actually expensive (radio/battery/beacon surface).
- Regime shift is the worst case: lifetime dropping 300→40 s leaves
  adaptive unreachable 225.7 s vs legacy 17.4 s, because the learned
  240 s interval must fail its way down. A path-change `reset` only
  helps if the caller can detect the change.
- Short lifetime costs more probes, not fewer: 1,525 vs 864 (+76%)
  to hold a 20 s mapping. The guard trades probe volume for
  reachability there, the opposite direction from the long case.
- `no_reply` ambiguity is unresolved by construction: ack loss and
  mapping death look the same, so spurious shrinks happen (visible as
  final intervals below the ceiling). Distinguishing them needs a
  retransmitted probe policy this slice does not define.
- Idle-only model: if ordinary traffic keeps the mapping warm, the
  guard must never fire, and its evidence rule already ignores short
  gaps — but interaction with real traffic patterns, multiple NAT
  layers, and IPv6 (no NAT, firewall state instead) is unmodelled.

## Non-claims

Seeded emulation of a decision rule. No claim about WAN behaviour,
the 95% goal, ZK, anonymity, or privacy. WAN/hosts/cost remain
separate gates. Promotion would need measured mapping-lifetime
distributions on real paths and a probe/ack authentication story in
the framing — neither exists in this slice.
