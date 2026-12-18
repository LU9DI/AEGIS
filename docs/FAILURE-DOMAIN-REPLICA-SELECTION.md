# Failure/trust-domain-aware replica selection (opt-in, experiment)

Status: local experiment slice, default **off**, no wiring into
sender/RACK/TLP/framing/`pir_rpc`, no wire format, no label issuance
defined. Evidence is a paired seeded model (labelled emulation, not
WAN, not a deployment). No claim about WAN speed, privacy
percentage, ZK, or anonymity is made or implied.

## Gap

Threshold k-of-N PIR buys privacy/availability only if the N
selected replicas are independent. Distinct replica identities and
distinct TLS endpoints do not imply distinct operators, ASes, hosts,
or regions. Latency-greedy selection clusters shares in the nearest
domain — geography makes the fastest replicas the most correlated —
so one operator compromise can collect ≥ k shares and one domain
outage can remove > N−k replicas. Load-based dispatch (P2C),
bounded-load placement, circuit-breaker ejection, and phi-accrual
suspicion none of them constrain shares-per-domain at selection
time.

## Mechanism

`experiments/native-dataplane/failure_domain_replica_selection.py`,
decision only. Candidates carry a score (lower is better) and a
domain label. Selection is greedy by score (ties by replica id)
subject to a per-domain cap derived from the threshold:

- privacy cap `k − 1` — one compromised domain stays below the
  reconstruction threshold;
- availability cap `n_select − k` — one domain outage leaves ≥ k
  survivors.

Binding cap = minimum of the enabled caps and an optional operator
hard cap. Cap < 1 (e.g. `k == n_select` with the availability
guarantee on) or too few authenticated domains → fail-closed
rejection, no partial set. Returning a silently clustered set would
claim a guarantee it does not have.

## Legacy behaviour (default off)

Exact legacy: the `n_select` lowest-score candidates (fewer if the
pool is smaller), domain labels and label authentication ignored.
That clustering is what the model prices.

## Fail-closed / authenticated control

Enabling requires `authenticated_control=True`; labels must come
from authenticated control (e.g. the signed replica manifest).
Unauthenticated or empty labels are excluded and counted, never
trusted. Enabling with no cap at all is refused. Invalid inputs
(duplicate ids, non-finite/negative scores, `k` outside
`[1, n_select]`) raise `ValueError` in both modes.

Label authenticity is **not** independence: an operator holding
several legitimately authenticated labels (shell operators, resold
AS space) satisfies the cap on paper while remaining one actor.
The model prices that negative explicitly; real independence needs
an issuance/audit policy outside this module.

## Evidence (paired seeded model, emulation, not WAN)

Seed 20261218, 20,000 trials, same pool and same domain
compromise/outage draws in both arms. Pool 6 domains × 4 replicas,
domain base latencies 20–150 ms, replica latency base + Exp(5 ms);
`n_select=4`, `k=3` (gate cap 1); domain compromise p=0.02, outage
p=0.05, independent across domains.

- Threshold breach (≥ k shares in compromised domains): legacy
  **2.09%** (≈ nearest-domain compromise alone) vs gate **0.005%**
  (needs ≥ 3 of 4 selected domains compromised).
- Quorum loss (< k survivors): legacy **5.16%** vs gate **1.32%**.
- Distinct domains selected: legacy 1.02 vs gate 4.0.
- Cost: mean k-th-fastest selected latency 25.4 ms → **71.3 ms**
  (2.8×). Diversity is bought with distance.

## Honest negatives

1. **Small domain pool = no service.** With 3 domains, cap 1,
   `n_select=4`, the gate rejects 100% of selections legacy serves.
   Fail-closed trades availability for the guarantee; deployments
   with few real domains cannot enable both caps as-is.
2. **Fake-but-authenticated labels restore the breach.** One
   operator behind 4 distinct authenticated labels, compromise
   p=0.05: gate breach **5.0%**, ~1000× the honest-diversity rate
   and worse than legacy in the main scenario. The cap is only as
   real as the label-issuance policy.
3. **Global correlation floors both arms.** A shared-upstream /
   shared-bug event at p=0.01 breaches regardless of diversity
   (measured floor 0.87%); domain selection cannot go below it.
4. **Latency cost is structural**, not tuning: the k-th share now
   comes from a farther domain. Score could trade latency against
   load, but any diversity constraint moves selection off the
   nearest cluster.
5. **Parameters are invented** (domain count, latency geography,
   compromise/outage rates, granularity of "domain"). Operator vs
   AS vs region vs host granularity, label issuance/audit, and
   interaction with P2C load signals and circuit-breaker ejection
   are unmodelled operator policy.

## Promotion requirements

A domain-label source bound to the signed replica manifest with an
issuance policy that makes shell labels expensive, a chosen domain
granularity, measured domain latency/compromise/outage data, a
decision on small-pool behaviour (reject vs explicitly degraded
mode), and composition rules with P2C/circuit-breaker/phi signals.
Hosts/cost for any WAN validation and the ZK backend remain
separate gates; nothing here claims the 95% velocity target.
