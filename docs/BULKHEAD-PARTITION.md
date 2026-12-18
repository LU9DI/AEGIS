# Bulkhead partition (opt-in experiment, night71)

Status: local experiment slice, not wired into sender/RACK/TLP/framing/
`pir_rpc`, no wire format, default **off = exact legacy** (shared first-come
admission, everything admitted, no counters). No WAN/95%/ZK/anonymity claim.
WAN-real/hosts/cost and the ZK backend remain Lucas's gates.

## Problem

One shared in-flight budget with first-come admission lets a single
noisy/slow pool occupy every slot. A latency-sensitive pool is then shed not
because the downstream is dead, but because a neighbour arrived first and
holds slots for a long time. Existing queue slices bound other things:
adaptive concurrency caps the *total* in-flight, the circuit breaker ejects
a dead replica, dynamic credit partition splits receiver stream credit, DRR
shares a queue once work is queued, the error-budget gate sheds optional
classes while the service budget burns. None partitions *admission* into
per-pool guaranteed reserves plus bounded borrowing, so none can promise a
pool can always start its first `g` units immediately.

## Design (`experiments/native-dataplane/bulkhead_partition.py`)

- Config: total capacity `C`, pools `name -> (guarantee g, hard cap h)` with
  `0 <= g <= h <= C` and `sum(g) <= C`. An over-subscribed guarantee is
  rejected at construction.
- Acquire admits iff (a) `in_flight_i < g_i` (guaranteed reserve), or
  (b) `in_flight_i < h_i` and borrowing leaves room for every other pool's
  unused guarantee: `total < C - sum_{j != i} max(0, g_j - in_flight_j)`.
- Invariant `total + sum_j max(0, g_j - in_flight_j) <= C` after every
  operation, so `total <= C` always and a pool below its guarantee admits
  immediately — never waiting for a borrower to drain.
- Fail-closed: enabling requires `authenticated_control=True`; every
  acquire/release requires `authenticated=True` (a forged acquire could
  squat a reserve; a forged release could break the total bound).
  Unauthenticated ops are refused, counted, state intact. Unknown pool,
  double-release, malformed config raise `ValueError` when enabled.

## Evidence (seeded paired model, labelled emulation, not WAN)

Seed 20261218, identical pre-generated arrivals/service in both arms,
C=32 slots, no queueing (cannot start = shed), A guarantee/cap 12/20,
B 8/24, 300 s per scenario. Full output: `paired-results.json` beside the
manifest (not in the patch).

| scenario | arm | A admit | B admit | utilisation |
|---|---|---:|---:|---:|
| noisy neighbour (B flood, long service) | legacy | 0.636 | 0.641 | 0.952 |
| | bulkhead | **0.964** | 0.480 | 0.837 |
| idle neighbour (A quiet, B flood) | legacy | 0.734 | 0.734 | 0.931 |
| | bulkhead | 1.000 | 0.481 | 0.615 |
| own burst (A flood, B quiet) | legacy | 0.866 | 0.853 | 0.874 |
| | bulkhead | 0.623 | 1.000 | 0.654 |
| both quiet | legacy = bulkhead | 1.000 | 1.000 | 0.290 |

## Negatives / limits

1. **Stranded capacity is the price of immediacy.** With A idle, B still
   cannot borrow A's unused guarantee: B admit 0.481 vs 0.734 legacy,
   utilisation 0.615 vs 0.931. Soft borrowing (use idle guarantees, reclaim
   on demand) would recover utilisation but the guarantee would no longer
   be instant — that trade-off is deliberately not hidden.
2. **Hard cap sheds own burst with free slots.** A flooding alone is capped
   at 20: admit 0.623 vs 0.866 legacy, utilisation 0.654 vs 0.874.
3. **Protection is not total.** Even in the noisy scenario A reaches 0.964,
   not 1.000: bursts above guarantee+borrowable slack still shed.
4. **Sizing is invented here.** g/h/C, rates and service times are declared
   parameters, not measurements. A guarantee sized for yesterday's mix
   protects the wrong pool tomorrow; promotion needs measured per-pool
   offered load/service and an audited pool classification (PIR
   control/discovery vs. bulk vs. prefetch — never let bulk borrow the
   control reserve by misclassification).
5. Admission concurrency only: no queue priority, no preemption, no
   byte/CPU bound per unit; interaction with adaptive concurrency, circuit
   breaker, retry budget and the error-budget gate is not modelled.

## Promotion path

Re-dedupe against live main, branch, apply patch (3 new files only), repo
suite + these 18 tests green in CI, PR, merge only with CI green. Enabling
in production additionally needs the measured sizing/classification above
and Lucas's approval; hosts/cost/ZK gates unchanged. PIR stays
control/discovery, bulk stays 1-hop.
