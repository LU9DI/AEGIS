# Receive-window autotune gate (opt-in, default off)

Status: experiment, standalone decision function in
`experiments/native-dataplane/receive_window_autotune.py`. No wiring
into the duplex stream credit path, `pir_rpc`, or any sender. Default
`enabled=False` is exact legacy pass-through (fixed 64 KiB window, no
state kept).

## Gap

Sender-side bounds are well covered (cwnd controllers, in-flight BDP
cap, pacing, zero-window persist probes). Receiver credit is not: the
duplex profile fixes 64 KiB initial / 256 KiB max per stream
(`docs/FULL_DUPLEX_STREAMS_V0.14.0.md`) and the WAN profile already
notes credit stalls when the 64 KiB window is below path BDP
(`docs/WAN_DEPLOY_PROFILE.md`). A fixed window caps throughput at
window/RTT when below BDP regardless of cwnd, and parks receiver
memory — multiplied by stream count — when above what a slow
application drains. This is the dynamic receive-buffer sizing role
(Linux DRS) re-derived clean-room for stream credit; not a port.

## Semantics

- Target `clamp(2.0 * app_consumption_rate * rtt, 16 KiB, fair_cap)`.
  Rate is application consumption, not arrivals: a fast sender into
  a slow app must not grow the window.
- `fair_cap = clamp(16 MiB // active_streams, 16 KiB, 4 MiB)` bounds
  total parked memory across streams. If `streams * 16 KiB` exceeds
  the budget, the floor wins and `over_budget` is flagged, not hidden.
- Growth needs window-limited evidence (`sender_stalled`, or the app
  consumed >= half the window in the interval) and is capped at 2x
  per observation, so a spiky/forged rate sample cannot jump to max.
- Shrink needs app-bound evidence (buffered occupancy >= 50%) and is
  capped at halving per observation. Idle (low occupancy, low
  consumption) holds: no traffic is not evidence about the next burst.
- Shrinking/clamping the target never revokes credit already granted;
  buffered excess drains while sender allowance
  `max(0, target - buffered - inflight)` is zero. A fair-cap drop
  (more active streams) clamps immediately — memory bound beats
  shrink smoothing.
- Fail-closed: invalid config/inputs, non-positive/non-finite RTT,
  buffered above max window (inconsistent local accounting), and
  clock regression raise `ValueError`. Consumption/buffered are local
  trusted accounting; RTT only scales a clamped target, so a lying
  peer can at most reach `fair_cap`, which the budget already bounds.

## Evidence (seeded paired fluid emulation, not WAN)

Seed 20261218, 400 trials, same lognormal RTT draw (sigma 0.25) in
every arm, per-RTT fluid rounds, no loss/cwnd, link share split
evenly, credit-update delay folded into the RTT. Arms: legacy fixed
64 KiB, fixed 256 KiB (current duplex max), adaptive as above.

| Scenario | legacy64k mean/p95 | fixed256k mean/p95 | adaptive mean/p95 | adaptive peak total |
|---|---|---|---|---|
| High BDP (100 Mbit/s, RTT 80 ms, 16 MiB, 1 stream) | 20.71/29.88 s | 5.18/7.47 s | **1.63/1.84 s** | 1.93 MiB |
| Low RTT (5 ms, else same) | 1.46/1.93 s | 1.35/1.35 s | 1.35/1.35 s | 0.12 MiB |
| Slow app (1 Mbit/s app, 32 streams, 2 MiB each) | 16.82/16.86 s | 16.82/16.86 s | 16.82/16.86 s | 2.0 MiB peak, **0.63 MiB final** (vs 2.0/8.0 fixed) |
| Many streams (800 Mbit/s, 32 streams, 4 MiB each) | 5.31/7.77 s | 1.48/1.94 s | 1.50/1.62 s | 14.39 MiB (budget 16) |

Honest negatives, in the model itself:

- **Many-stream mean does not beat fixed 256 KiB** (1.50 vs 1.48 s)
  despite spending 14.4 MiB peak vs 8.0: per-stream BDP there is
  ~250 KiB, so fixed 256 KiB is already right-sized and adaptive
  pays growth lag plus `target_factor=2` headroom for only a p95
  gain. Autotuning wins when BDP is far from the fixed constant,
  not everywhere.
- High-BDP peak window is 1.93 MiB for a ~1 MiB BDP — the 2x target
  factor is real memory headroom, chosen for RTT jitter; factor 1
  would halve it and stall on jitter. Operator tradeoff, not free.
- Low RTT: adaptive only matches fixed 256 KiB (legacy is nearly
  enough; jitter makes it occasionally window-limited) at 2x the
  legacy window.
- Slow app: completion is app-bound and identical in all arms;
  shrink only reclaims parked memory (final 0.63 vs 2.0/8.0 MiB),
  and peak still includes the 64 KiB starting window.
- Adaptation lag is RTT-scale (2x growth / halving shrink per
  observation); rate collapse or RTT spikes mid-transfer are
  tracked, not anticipated. Consumption-rate measurement needs a
  sane observe cadence (~1/RTT); much faster polling dilutes the
  consumed>=half-window evidence and relies on `sender_stalled`.

## Non-claims and promotion gate

No WAN, 95%-of-surface, ZK, or anonymity claim. Window size and its
adaptation are visible to the peer (size/timing signal, not modeled);
PIR remains discovery/control only and bulk stays one hop. Promotion
requires: wiring behind the existing window-update coalescing path
(credit updates must actually reach the sender), a declared global
budget per relay, observe cadence tied to RTT estimation already in
the tree, and two-host measurement — hosts/cost remain Lucas's gate,
as does any ZK backend.
