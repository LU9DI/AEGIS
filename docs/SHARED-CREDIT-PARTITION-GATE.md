# Shared receiver-credit partition gate (experiment, opt-in, not WAN)

Status: local experiment slice (night46). Default off, no wiring in
sender/RACK/TLP/framing/`pir_rpc`. Seeded emulation only; no
WAN/95%/ZK/anonymity claim. Hosts/WAN cost and the ZK backend remain
Lucas's gates. PIR stays discovery/metadata; bulk stays on the
encrypted one-hop data plane.

## Gap

Receiver credit is per-stream. The legacy window is fixed per stream,
and the queued receive-window autotuning slice (night28) caps each
stream at a *static* equal share of a total receiver-memory budget
(`fair_cap = budget // streams`). Under skewed demand that static
share wastes the budget: 16 registered streams, 15 idle, and the one
bulk stream is capped at 1/16 of the memory the receiver already
budgeted — its throughput ceiling (window/RTT) is capped with it.
DRR (night34) and the urgency scheduler (night44) schedule egress
frames; window-update coalescing in main batches grants. Nobody
decides how a shared receiver-memory budget is partitioned as credit
among streams when demand is skewed, nor what happens when idle
streams wake and borrowed credit must be reclaimed without revoking
grants.

## Policy (decision only)

`experiments/native-dataplane/shared_credit_partition.py`:

- `enabled=False` (default) is the exact legacy, labelled: fixed
  per-stream window for every registered stream, demand/evidence/
  budget ignored, no authentication required, total may exceed the
  budget.
- Enabling requires `authenticated_control=True` at construction and
  authenticated register/unregister/demand signals; otherwise raise +
  count, state intact. Demand is what a peer inflates to hoard
  receiver memory, and authentication proves origin, not honesty —
  so effective demand is also capped by receiver-observed consumption
  evidence (local state, never a peer claim):
  `effective_demand <= floor + 4 * observed_consumed_last_epoch`,
  and at `max_stream_bytes` (excess demand clipped + counted).
- Allocation: guaranteed floor per registered stream
  (`min(floor, budget // n)`, shrunk + flagged when floors alone
  exceed the budget) up to effective demand; remaining budget
  water-filled proportionally to excess effective demand. Idle
  shares are borrowed by streams that can use them.
- Credit is never revoked: outstanding above a stream's new target
  is reported as over-allocation and drains as the application
  consumes. New grants are hard-capped by budget headroom
  (`budget - total_outstanding`), floor deficits first, so total
  outstanding never exceeds the budget through new grants. A waking
  stream's floor allocation is guaranteed; its floor grant can wait
  for borrowed credit to drain.
- Fail-closed: invalid config/inputs, duplicate or over-cap
  registration, unregister with outstanding credit, and consumption
  beyond outstanding all raise + count. `allocate()` is a pure
  preview; `issue_grants()` applies.

## Paired seeded model (emulation, labelled, not WAN)

Seed 20261218, 40 trials, identical pre-generated workloads in every
arm (legacy fixed window / static equal share / dynamic partition /
oracle with instant reclaim as upper bound only). 1 epoch = 1 RTT;
per epoch a backlogged stream delivers `min(outstanding_credit,
app_cap_epoch)`. Medians, MiB delivered:

- Skew (16 streams, 1 bulk at 2 MiB/epoch, 15 near-idle, budget
  16 MiB, 40 epochs): bulk dynamic **75.9** vs static 40.0 (1.90x),
  oracle 80.3; total 85.2 vs 49.4. Borrowing idle shares nearly
  reaches the oracle for sustained skew.
- Wake/reclaim (budget 4 MiB, bulk borrows alone 10 epochs, then all
  16 want 512 KiB/epoch): waking streams' first-5-epoch delivery
  dynamic **13.9** vs static 18.75 (-26%); phase-2 total 76.3 vs
  80.0 (-4.6%). Max total outstanding = budget exactly (hard cap
  holds), but reclaim is drain-limited because granted credit cannot
  be revoked.
- Demand inflation (1 slow inflater demanding 8 MiB, 7 legit,
  budget 8 MiB): legit delivery dynamic **101.5** vs 64.5 for the
  no-evidence-cap ablation, vs 105.9 static/oracle. The evidence cap
  recovers most of the loss; the residual -4.2% is ramp cost.
- Churn (8 streams, 2 hot at 2 MiB/epoch, budget 8 MiB): hot set
  rotating every 1 epoch — dynamic **4.0**, identical to legacy,
  static 64.0 (16x better), oracle 127.8. The evidence ramp never
  opens for bursts shorter than the ramp. Rotating every 8 epochs:
  dynamic 79.2 vs static 64.0 (+24%), still far from oracle 128.0.
- Equal demand (8 x 512 KiB/epoch, budget 8 MiB): dynamic 115.4 vs
  static 120.4 (-4.2%): pure ramp cost, zero gain when there is no
  skew to exploit.

## Honest negatives / promotion criteria

1. Fast demand churn is the failure mode: bursts shorter than the
   evidence ramp get only the floor. Promotion needs a demand-
   persistence/hysteresis rule or a larger floor, measured against
   real stream-demand traces — and any burst allowance reopens the
   inflation hole the evidence cap closes.
2. Reclaim latency is structural: borrowed credit drains at the
   borrower's consumption rate. A waking stream can wait epochs for
   its floor grant. Capping borrowable share (e.g. reserve fraction)
   trades skew gain for wake latency; not modelled here.
3. Equal demand pays -4.2% ramp for nothing; the policy only earns
   its keep under sustained skew.
4. Demand/evidence parameters (floor 64 KiB, multiplier 4, budget,
   max stream) are invented, not measured from a deployed relay.
   Interaction with night28 autotuning (who owns the target window),
   night15 ACK decimation and window-update coalescing is unmodelled.
5. One receiver, epoch model: no loss, reordering, cwnd, pacing, or
   multi-connection budget sharing. Two-host measurement is Lucas's
   hosts/cost gate.
