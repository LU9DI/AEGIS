# Differential-privacy telemetry release gate (opt-in, decision only)

Status: experiment, not wired into sender/RACK/TLP/framing/`pir_rpc`.
Default `off` is exact legacy behaviour. No WAN, anonymity, ZK, or
privacy-percentage claim is made; the numbers below are a seeded
emulation of the release rule, not a formal privacy audit.

## Gap

Padding buckets, timing cover, blind quota, CID rotation, and
anti-watermark jitter protect individual requests and their
metadata. Nothing protects the aggregate statistics an operator
would publish or share (queries per replica per epoch, errors per
version, cohort sizes). Exact aggregates leak individual
contributions by differencing: an exact count for epoch E and an
exact count for E minus one known participant reveal that
participant's activity exactly, and an exact count of 1 in a rare
bucket identifies its sole contributor to anyone who knows the
bucket definition.

## Mechanism

Clean-room Laplace mechanism (Dwork et al.), release decision only:

- A release takes one contribution per principal and clips each to
  `[0, contribution_cap]`, so one principal moves the clipped sum by
  at most `contribution_cap` (the sensitivity; adjacency is
  add/remove-one-principal).
- Laplace noise with scale `sensitivity / epsilon` is added from a
  CSPRNG uniform source, and the result is clamped at zero
  (post-processing). Optional suppression below a threshold also
  operates on the noisy value only, and still spends budget.
- `epsilon` is debited from a finite total budget under basic
  sequential composition, accounted in integer micro-epsilon units
  rounded up. The budget never resets inside an instance: resetting
  it for the same population would void composition. A new budget
  for a genuinely new population is an operator policy decision
  outside this module.
- Fail-closed: enabling and every release require authenticated
  control (epsilon/budget are two-sided abuse knobs: raising epsilon
  or resetting deletes the protection; draining the budget denies
  all future statistics). Unauthenticated or over-budget releases
  are refused and counted, spend nothing, and never fall back to
  exact values or silently shrink epsilon.

Legacy mode (`enabled=False`) returns the exact unclipped sum,
ignores policy inputs, and keeps no state — precisely the leak
priced below, retained as default until an operator opts in. The
1-hop bulk path, threshold k-of-N fan-out, guard pinning, and PIR
discovery/metadata-only scope are untouched.

## Seeded paired model (emulation, not WAN)

Seed 20261218, 20,000 trials per scenario, sensitivity 1,
epsilon 0.1/release unless noted; legacy arm is exact (MAE 0):

- Large count 10,000: DP MAE 9.93 (0.10% relative), p95 abs error
  29.89. Capacity-planning grade.
- Differencing adjacent datasets 100 vs 101, one release, midpoint
  guess: legacy accuracy 100% -> DP 52.36% (chance is 50%).
- Averaging the same count: MAE 10.09 (1 release) -> 3.36
  (10 releases, the cap at epsilon_total 1.0 / 0.1 per release)
  -> 1.13 (100 releases). Without a budget cap, repetition averages
  the noise away; the cap is load-bearing, not bookkeeping.
- Epsilon sweep at count 1,000: MAE 99.16 (eps 0.01), 10.06
  (eps 0.1), 1.00 (eps 1.0) — utility is bought with epsilon, and
  this module cannot validate the price an operator should pay.

## Honest negatives

1. **Small counts are destroyed.** True count 5 at eps 0.1: MAE
   6.97 (139% relative), p95 abs error 23.09, and the zero clamp
   biases the mean up to 8.04. Rare-bucket statistics — often the
   operationally interesting ones — are unusable, not just noisy.
2. **Clipping flattens heavy tails.** 100 principals x 1 plus one
   whale x 10,000: legacy total 10,100, DP releases average 101.04.
   Any metric where one principal legitimately dominates (bytes,
   retries from a broken client) is silently rewritten.
3. **The budget is a hard lifetime cap.** Epsilon_total 1.0 at
   0.1/release allows 10 releases, ever, for that population; the
   11th is refused. Dashboards that refresh hourly exhaust it in
   half a day, and the pressure to "just reset the budget" is
   exactly the failure mode composition forbids.
4. **Adjacency is only as real as the principal definition.** If
   one user appears as many principals (Sybil, rotating IDs), their
   true sensitivity is multiplied and the guarantee degrades
   silently; the module cannot detect it.
5. **No formal audit.** Float Laplace sampling, CSPRNG quality,
   timing of refusals, and epsilon policy choice are un-audited;
   suppression/refusal patterns themselves are observable signals.

## Promotion requirements

Operator decision on epsilon policy and population/epoch definition,
principal definition review (Sybil multiplicity), telemetry pipeline
design (what is aggregated, retention of raw contributions), float
sampling audit, and interaction with quota/blind-token accounting.
Hosts/cost and any external publication remain operator gates.
