# Blocked-signal guard (opt-in, experiment)

Clean-room decision logic only — no wire format, no I/O, no crypto, no
wiring into sender/RACK/TLP/framing/`pir_rpc`. Default `off` = exact legacy
(emit a flow-control blocked signal on every send attempt with pending
data, no state, no authentication requirement).

## Why

A sender blocked by the peer's credit limit that signals on every retry
floods the peer with control frames at the application's retry rate and
leaks its demand pattern. But the first blocked signal is how the receiver
learns to grant more credit, and a lost first signal needs a retry. This
guard (DATA_BLOCKED / STREAM_DATA_BLOCKED in spirit, QUIC-style) emits:

- the **first** signal of each credit epoch immediately;
- **re-signals** with exponential backoff (`min_resignal_ms` doubling to
  `max_resignal_ms`, default 200 ms → 5 s), capped per epoch
  (`max_signals_per_epoch`, default 32) — a lost signal is retried at a
  bounded rate;
- an **immediate** signal when an authenticated limit increase arrives and
  the sender is still blocked at the new limit (new information, new epoch).

Scopes are per connection (`("conn",)`) or per stream (`("stream", id)`),
independent, bounded by `max_tracked_scopes` (default 1024); `forget()`
frees a scope. Pending dropping to zero suppresses emission but does not
reset the coalescing clock, so flapping demand cannot reset the rate limit.

## Fail-closed rules

Enabling requires `authenticated_control=True` at construction; every
report requires `authenticated_feedback=True` (the limit is peer feedback —
a forged limit could manufacture or suppress signals). Unauthenticated
reports, credit-limit regressions (credit never shrinks), per-scope clock
regressions, scope-cap overflow and malformed input all raise, are counted
where applicable, and leave state intact. Nothing is clamped or repaired;
a new scope beyond the cap is refused rather than evicting an active scope
(eviction would let scope churn reset coalescing).

## Non-claims

Seeded emulation of the decision rule only; no WAN/host measurement, no
95%/ZK/anonymity claim. Wiring (real sender, production intervals/caps,
whether the receiver reacts to blocked signals at all) is a separate
decision; hosts/cost remain Lucas's gate. 1 mandatory hop and PIR
discovery/metadata-only are unchanged.
