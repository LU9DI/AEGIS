# Fork/VM-snapshot RNG reseed guard (opt-in, decision only)

Status: experiment, default **off**, not wired into sender, RACK, TLP,
framing, or `pir_rpc`. No I/O, no RNG, no OS calls, no wire format.
Clean-room decision module:
`experiments/native-dataplane/fork_snapshot_reseed_guard.py`.

## Problem

Fork and VM snapshot restore/clone duplicate userspace RNG state.
Every clone then emits the same stream of keys/nonces: identical AEAD
nonces, identical session keys, identical PIR query randomness.
Entropy-source health tests (night75) cannot see it — the source was
healthy; the state was copied. AEAD key-update epochs (night29) cannot
see it — clones rotate in lockstep from the same state. Manifest
anti-rollback (night59) guards a signed epoch chain, not process
memory. Nothing in the queue detects state duplication itself.

## Decision rule

The caller presents OS signals it read itself before each sensitive
generation: its pid, and when the platform exposes one, a generation
identifier that changes across snapshot restore/clone (VMGenID-style
value or OS RNG generation counter), as an opaque equality token.

- First call installs the baseline `(pid, generation_id)`.
- pid changed → `reseed_required` (`fork_pid_change`).
- generation changed → `reseed_required`
  (`snapshot_generation_change`).
- generation signal lost after being present → `reseed_required`
  (`generation_signal_lost`): absence cannot prove no restore.
- generation signal appears after a signal-less baseline →
  `reseed_required` once (`generation_signal_appeared`), so the
  trusted baseline is established with the signal.
- While a reseed is pending, every op is `refuse`
  (`reseed_pending`) — a fail-closed latch, including for the
  original pid.
- `confirm_reseed(..., authenticated=True)` installs the new
  baseline, clears the latch, bumps the epoch. Unauthenticated
  confirmation is refused and the latch stays: a forged confirmation
  would clear the guard while duplicated state is still live.
  Proactive confirmation (nothing pending) is allowed on the same
  terms.
- Invalid signals/config when enabled raise `ValueError` with state
  intact. Generation tokens compare by equality in the caller's
  canonical encoding; `5` vs `"5"` forces a reseed (fail-closed).

Default off is exact legacy: everything allowed (including malformed
signals/config), no state, no counters. Enabling requires
`authenticated_control=True`, refused otherwise, so an unauthenticated
peer cannot switch the guard on to deny service.

## The blind spot, and the two modes

The guard's own memory is part of the snapshot. Without an external
signal that changes across restore, rollback is undetectable in
principle: the restored guard sees exactly its expected baseline, and
the restored process keeps its pid. Pid alone catches fork, never
snapshot restore.

- `generation_signal_required=False` (default): pid-only mode keeps
  availability; every decision carries `snapshot_protected=False` so
  the caller cannot mistake it for snapshot protection.
- `generation_signal_required=True`: no signal → refuse everything,
  including the baseline. A fleet whose hypervisor/OS exposes no
  generation id cannot generate at all in this mode. That is the
  honest price of closing the blind spot without the signal.

## Paired seeded emulation (not WAN, not a hypervisor measurement)

`run_paired_model(seed=20261218)`: 64 clones inheriting one RNG/guard
baseline, 50 sensitive ops each, 40 seeded trials per scenario.
Undetected clones emit one shared sequence; reseeded clones emit a
unique sequence; refused clones emit nothing. Metric: colliding
clone pairs (identical nonce/key stream), availability, reseeds.
Parameters (signal coverage, failure/flap rates, reseed cost) are
invented and declared; nothing here measures a real OS/hypervisor.

| scenario | legacy pairs | guard pairs | guard availability | reseeds/clone |
|---|---:|---:|---:|---:|
| fork, pid signal | 2016 | 0 | 100% | 1.0 |
| snapshot, generation signal | 2016 | 0 | 100% | 1.0 |
| snapshot, no signal, not required | 2016 | **2016** | 100% | 0 |
| snapshot, no signal, required | 2016 | 0 | **0%** | 0 |
| snapshot, mixed fleet (signal p=0.9) | 2016 | 20.9 | 100% | 0.895 |
| snapshot, reseed source fails p=0.05 | 2016 | 0 | 95.7% | 0.957 |
| benign, signal flap p=0.01/op | 0 | 0 | 99.0% | 0.5 |

Fork-heavy benign arithmetic (assumed 500 forks/100k ops, 2 ms
reseed): +1.0 s per 100k ops, 10 µs/op amortised.

## Negatives and limits

1. **No signal = no snapshot protection, exactly.** Guard pairs equal
   legacy (2016) when the generation signal is absent and not
   required. This is a property of snapshot semantics, not tuning.
2. **Required mode without signal is a total outage** (0%
   availability). Choosing the mode is a fleet-capability decision,
   not a default this module can make.
3. **Mixed fleets keep residual collisions**: 10% signal-less clones
   still produce ~21 colliding pairs among themselves. Coverage, not
   the rule, is the binding constraint.
4. **Fail-closed latch converts reseed-source failure into refusal**
   (p=0.05 → 95.7% availability, 0 collisions). Safety is bought
   with availability, deliberately.
5. **Signal flapping is a false-positive tax**: p=0.01/op loss costs
   0.5 reseeds/clone per 50 ops and 1% availability in a benign run.
   A flaky signal source can also be induced by an attacker who can
   disturb it — denial-of-generation, bounded by reseed cost.
6. **Lazy, caller-mediated detection.** The guard only decides when
   asked; generating without asking, or racing authorize vs generate
   across threads (object is not thread-safe), bypasses it. Pid reuse
   after wraparound can mask a fork; an `atfork`-style fork epoch
   from the caller would close that and is not modelled. Signals are
   trusted as presented — a caller lying about its pid/generation is
   outside the model, as is reseeding from a still-duplicated entropy
   pool (composition with night75 health tests is a promotion item).

## Non-claims and promotion requirements

Seeded emulation of the decision rule only. No WAN, 95%, ZK, or
anonymity claim; PIR remains control/discovery only, bulk stays
1-hop, and 1-hop remains mandatory where policy requires IP
anonymity. Promotion requires: a real signal source per deployment
target (VMGenID/getrandom generation/atfork) with measured coverage,
wiring that gates *every* sensitive generation under one lock,
composition with entropy health (night75) so reseeds draw from a
tested source, a chosen required/not-required policy per fleet, and
measured reseed cost. Hosts/cost and any ZK backend remain Lucas's
gates.
