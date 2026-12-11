# AEGIS v0.27 research note — route-scoring stress over generated topologies

## Purpose and source

Implements item 1 of "Next work, in order" in `docs/ROADMAP.md`:

> Stress/benchmark route scoring over generated topologies: stale or
> falsified relay metrics, guard loss, topology churn, speed/privacy
> trade-offs, and concentration of selected relays.

The harness is `experiments/route_selection_stress.py` (research tooling;
nothing in `src/anonlab` imports it and no selection behavior changed).
Raw artifact: `experiments/route-selection-stress-v0.27.json`.
Regression tests: `RouteSelectionStressTests` in `tests/test_route_selection.py`
(kept in the existing file because CI pins the test-file inventory at 26
and the GitHub app lacks Workflows permission to update that count).

## Method (pre-registered in the harness docstring before the first run)

- Base revision: `489a7e1` (main, PR #39). Seed `20261211`.
- 20 generated topologies × 25 clients = 500 selections per scenario.
  Each topology: 60 relays (15 guard / 25 middle / 20 exit) placed at
  jittered public city centroids, ASN/family/subnet drawn from pools
  smaller than the relay count so diversity collisions occur, 20% of link
  measurements missing (unknown-link path).
- Honest measurement model: measured RTT = geometric propagation floor ×
  U(1.3, 2.2) + U(0.5, 5) ms, i.e. never below the physical floor.
- Concentration is computed per topology (relay IDs repeat across
  topologies) and reported as medians: distinct relays chosen, top-1
  share, Herfindahl index.
- Hypotheses H1–H5 and acceptance criteria are stated in the harness
  docstring; H3 (falsified-metric capture) is a finding to quantify, not
  a pass/fail gate.

Reproduce:

```bash
PYTHONPATH=src python experiments/route_selection_stress.py \
    --output experiments/route-selection-stress-v0.27.json
```

## Results

| Scenario | Result |
| --- | --- |
| Baseline | 500/500 selections, 0 diversity violations, median score 307.74 ms |
| Concentration (middle) | distinct median 12.0 of 25, top-1 share median 0.20, Herfindahl median 0.112 |
| Concentration (exit) | distinct median 12.5 of 20, top-1 share median 0.20, Herfindahl median 0.1104 |
| Guard loss (H1) | 500/500 fail closed; no silent guard rotation |
| Falsified metrics (H3) | attacker pair baseline share median 0.04 → capture median 1.00 (middle 0.80, exit 0.94); 4,357 advertised links below the geometric floor were accepted as measurements |
| Stale metrics (H4) | median regret 0.749%, p90 regret 106.418%, 52.4% of selections had some regret |
| Churn (30% of non-guard relays removed) | 500/500 selections, median score 316.541 ms (+2.9% vs baseline) |
| Policy: `max_same_country=1` | median score 346.598 ms (+12.6% vs default), exit concentration unchanged (Herfindahl 0.1104) |
| Policy: unknown-link penalty 60 ms | median score 317.412 ms, exit Herfindahl 0.1072 |
| Policy: no load/failure penalties | median score 300.963 ms, exit Herfindahl 0.104 |

Hypothesis verdicts: H1 confirmed (100% fail-closed). H2 confirmed
(0 diversity violations in every scenario, including falsified metrics —
diversity constraints still bind even when RTTs are forged). H3 confirmed
and quantified: capture is effectively total. H4 confirmed at the median
but small (0.749%); the tail is the story (p90 106.418%) because a stale
long-haul link can hide a 4× degradation. H5 measured: fastest-path
selection uses about half the middle/exit pool per topology, with the
single most-chosen relay taking a median 20% of selections.

## Security reading

- **Unverified measurements are the dominant weakness.** A middle/exit
  pair advertising 0.1 ms on every link — physically impossible for
  almost all pairs, and detectable as such against the geometric floor
  the selector already computes — captures a median 100% of selections
  (at least one attacker hop), up from a 4% baseline share. Diversity
  limits do not mitigate this; they only decide which attacker hop wins
  when both cannot be taken together.
- Guard pinning behaves as specified under guard loss: fail closed, no
  rotation. Availability cost of that choice is total for affected
  clients until a new guard is confirmed out of band.
- Concentration at top-1 ≈ 20% per topology is a property of
  deterministic fastest-path choice on these synthetic topologies, not a
  measured anonymity set. It bounds how much a single fast relay can
  observe if clients share a topology view.
- Strict country diversity (`max_same_country=1`) costs +12.6% median
  score on this data without reducing exit concentration; that is a
  synthetic-data observation, not a policy recommendation.

## Recommended next step (not implemented here)

Validate caller-supplied measurements against the geometric floor in
`select_route` — reject, clamp, or penalize measured RTTs below the
propagation floor (with an explicit tolerance for coordinate error) —
then re-run this harness: the falsified-capture assertion in
`tests/test_route_selection.py` is written to move when that
lands. Whether to reject vs clamp, and the tolerance, is a policy
decision; this report only bounds the damage of doing nothing. Signed/
authenticated relay metrics from a directory remain the stronger fix and
are out of scope here.

## Limitations

Synthetic topologies and measurement model; random global client/
destination pairs inflate absolute scores (median ~308 ms) and say
nothing about live-network latency. One seed, 20 topologies; medians are
reported without confidence intervals. Attacker model is a single
middle/exit pair forging all incident links; subtler forgery (plausible
but false RTTs above the floor) is not measured and would not be caught
by floor validation. No anonymity, Tor-equivalence, or production claim
is made. Package version remains 0.26.0; `v0.27` here is the research
label used by the PIR increments, not a release.
