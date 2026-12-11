# AEGIS v0.27 research note — geometric-floor validation policies for RTTs

## Purpose and source

Follow-up to item 1 of "Next work, in order" in `docs/ROADMAP.md`. The
route-selection stress report
(`experiments/ROUTE-SELECTION-STRESS-REPORT-v0.27.md`) showed an attacker
middle/exit pair advertising 0.1 ms on every link captures a median 100%
of selections, and left the policy decision open: reject, clamp, or
penalize measured RTTs below the geometric propagation floor, with what
tolerance for coordinate error. This note measures that decision.
Harness: `experiments/rtt_floor_policies.py` (research tooling; nothing
in `src/anonlab` imports it and no selection behavior changed yet).
Raw artifact: `experiments/rtt-floor-policies-v0.27.json`.
Regression tests: `RttFloorPolicyTests` in `tests/test_route_selection.py`
(existing file, because CI pins the test-file inventory at 26).

## Method (pre-registered in the harness docstring before the first run)

- Base revision: `12d5e03` (main, PR #42). Seed `20261211`, same
  generator as the stress harness: 20 topologies x 25 clients = 500
  selections per scenario, 60 relays per topology.
- Policies applied to the measurement table before selection: `none`
  (control), `clamp_floor` (effective = max(measured, floor)),
  `clamp_tolerance` (clamp to floor only below floor - max(2 ms, 15%)),
  `drop_impossible` (remove links below that threshold, falling back to
  the unknown-link estimate floor x 2.5 + 12 ms), `penalize_deficit`
  (effective = measured + 2 x max(0, floor - measured)).
- Scenarios: falsified attacker pair (0.1 ms everywhere); honest
  measurements with exact coordinates; honest measurements where true
  positions are offset up to 0.9 degrees (~100 km) from advertised
  coordinates and RTTs derive from true positions.
- Hypotheses H1-H4 are stated in the harness docstring.

Reproduce:

```bash
PYTHONPATH=src python3 experiments/rtt_floor_policies.py \
    --output experiments/rtt-floor-policies-v0.27.json
```

## Results

Attacker baseline share (honest metrics): median 0.04.

| Policy | Falsified capture (median) | Honest exact coords | Honest coord-error flagged links | Score inflation | Failures |
| --- | --- | --- | --- | --- | --- |
| none | 1.00 | identical | 0 | 0% | 0 |
| clamp_floor | 0.34 | identical | 0.0000 median | 0% median | 0 |
| clamp_tolerance | 0.34 | identical | 0.0000 median | 0% median | 0 |
| drop_impossible | 0.00 | identical | 0.0000 median | 0% median | 0 |
| penalize_deficit | 0.04 | identical | 0.0000 median | 0% median | 0 |

Hypothesis verdicts: H1 **partly refuted** — clamping does not restore
the baseline; only dropping (0.00) and penalizing (0.04, exactly
baseline) do. H2 confirmed: every policy is a no-op on honest
exact-coordinate measurements. H3 confirmed in effect: with up to
~100 km coordinate error, flagged honest links are ~0 at the median and
median score inflation is 0% for every policy, because the honest model
(floor x 1.3-2.2 + 0.5-5 ms) absorbs that much coordinate error; the
clamp-vs-drop honest-cost difference H3 expected did not materialize at
this error scale. H4 confirmed: 0 selection failures in all scenarios —
no policy turns one forged link into a denial of service.

## Security reading

- **Clamping to the floor is not enough.** A forged link clamped to the
  exact propagation floor still beats every honest measurement, which
  sits at 1.3-2.2x the floor, so the attacker keeps a median 34% of
  selections (vs 4% baseline). The floor is a lower bound, not a
  plausible value; treating it as the effective RTT rewards forgery.
- **Dropping impossible links works** because the unknown-link fallback
  (floor x 2.5 + 12 ms) is worse than honest measurements, so forged
  links become a liability instead of an asset: capture 0.00.
- **Penalizing the deficit also works** (capture back to the 0.04
  baseline) and degrades more gracefully than dropping if coordinate
  error is larger than modeled, since the measurement is kept with a
  surcharge instead of discarded.
- None of this catches plausible-but-false RTTs above the floor. Signed/
  authenticated relay metrics from a directory remain the stronger fix.

## Recommendation (not implemented here)

Implement `penalize_deficit`-style validation in `select_route` (or
`drop_impossible` if simplicity wins in review), with the tolerance
threshold floor - max(2 ms, 15% of floor) deciding what counts as
impossible, then re-run both harnesses: the falsified-capture assertion
in `tests/test_route_selection.py` is written to move when that lands.
Do not implement plain clamping; this experiment shows it leaves a
median 34% capture.

## Limitations

Synthetic topologies and measurement model; one seed, 20 topologies;
medians without confidence intervals. Coordinate error is uniform
jitter, not a model of real directory geolocation error, and the honest
multiplier range (1.3-2.2x floor) is assumed, not measured — a network
whose honest RTTs sit closer to the floor would flag more honest links
and shrink the clamp penalty gap. Attacker model is a single pair
forging all incident links to 0.1 ms; adaptive forgery just above the
tolerance threshold is not measured and is the obvious next experiment.
No anonymity, Tor-equivalence, or production claim is made. Package
version remains 0.26.0; `v0.27` is the research label, not a release.
