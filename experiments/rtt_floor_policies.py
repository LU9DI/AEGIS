"""Compare geometric-floor validation policies for caller-supplied RTTs.

Follow-up to roadmap item 1 in ``docs/ROADMAP.md``. The route-selection
stress harness showed a middle/exit pair advertising 0.1 ms on every link
captures a median 100% of selections, and left one decision open: validate
measured RTTs against the geometric propagation floor by rejecting,
clamping, or penalizing them, and with what tolerance for coordinate
error. This harness measures that decision; it changes no ``src/`` code.

Policies (applied to the measurement table before selection, simulating
what a future ``select_route`` validation would do):

- ``none``: trust measurements as-is (current behavior, control).
- ``clamp_floor``: effective RTT = max(measured, floor).
- ``clamp_tolerance``: only if measured < floor - max(2 ms, 15% of floor),
  effective RTT = floor; small violations (coordinate error) pass through.
- ``drop_impossible``: links below that threshold are removed, so the
  selector falls back to its unknown-link estimate (floor x 2.5 + 12 ms).
- ``penalize_deficit``: effective RTT = measured + 2 x max(0, floor -
  measured), so a forged 0.1 ms on a 100 ms floor scores ~200 ms.

Pre-registered hypotheses (written before the first run):

H1. ``clamp_floor``, ``clamp_tolerance`` and ``drop_impossible`` each cut
    falsified-metric capture from ~1.0 to near the attacker baseline
    share; ``penalize_deficit`` cuts it at least as much.
H2. On honest measurements with exact coordinates every policy is a no-op
    (honest model never goes below the floor): identical selections.
H3. On honest measurements with coordinate error (true positions offset
    up to ~0.9 degrees from advertised, RTTs from true positions), the
    tolerance policies flag only a minority of links, and
    ``clamp_tolerance`` inflates median score less than
    ``drop_impossible`` (dropping discards real measurements).
H4. No policy causes selection failures in any scenario (validation must
    not become a denial-of-service lever: one forged link must not make
    routing impossible).

Run:
    PYTHONPATH=src python experiments/rtt_floor_policies.py \
        --output experiments/rtt-floor-policies-v0.27.json

Synthetic data only; no anonymity or live-network claim. Floor validation
cannot catch plausible-but-false RTTs above the floor; signed directory
metrics remain the stronger fix.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import random
import statistics
import sys
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from anonlab.cli import write_output_text  # noqa: E402
from anonlab.route_selection import (  # noqa: E402
    Endpoint,
    RelayCandidate,
    RoutePlan,
    RoutePolicy,
    geometric_rtt_floor_ms,
    select_route,
)

_spec = importlib.util.spec_from_file_location(
    "route_selection_stress", Path(__file__).resolve().parent / "route_selection_stress.py"
)
assert _spec is not None and _spec.loader is not None
stress = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = stress
_spec.loader.exec_module(stress)

POLICIES = ("none", "clamp_floor", "clamp_tolerance", "drop_impossible", "penalize_deficit")
_TOLERANCE_MS = 2.0
_TOLERANCE_FRACTION = 0.15


def _threshold(floor: float) -> float:
    return floor - max(_TOLERANCE_MS, _TOLERANCE_FRACTION * floor)


def apply_policy(
    policy: str,
    links: Mapping[tuple[str, str], float],
    nodes: Mapping[str, Endpoint | RelayCandidate],
) -> tuple[dict[tuple[str, str], float], int]:
    """Return (processed links, flagged count) for one floor policy."""
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}")
    out: dict[tuple[str, str], float] = {}
    flagged = 0
    for (a, b), measured in links.items():
        if policy == "none" or a not in nodes or b not in nodes:
            out[(a, b)] = measured
            continue
        floor = geometric_rtt_floor_ms(nodes[a], nodes[b])
        if policy == "clamp_floor":
            if measured < floor:
                flagged += 1
            out[(a, b)] = max(measured, floor)
        elif policy == "clamp_tolerance":
            if measured < _threshold(floor):
                flagged += 1
                out[(a, b)] = floor
            else:
                out[(a, b)] = measured
        elif policy == "drop_impossible":
            if measured < _threshold(floor):
                flagged += 1
            else:
                out[(a, b)] = measured
        else:  # penalize_deficit
            deficit = max(0.0, floor - measured)
            if deficit > 0:
                flagged += 1
            out[(a, b)] = measured + 2.0 * deficit
    return out, flagged


def _nodes(topo: Any) -> dict[str, Endpoint | RelayCandidate]:
    nodes: dict[str, Endpoint | RelayCandidate] = {r.relay_id: r for r in topo.relays}
    for client, destination, _g in topo.clients:
        nodes[client.endpoint_id] = client
        nodes[destination.endpoint_id] = destination
    return nodes


def _select(topo: Any, links: Mapping[tuple[str, str], float]) -> tuple[list[RoutePlan], int]:
    plans, failures = [], 0
    for client, destination, guard_id in topo.clients:
        try:
            plans.append(select_route(
                candidates=topo.relays, client=client, destination=destination,
                link_rtts_ms=links, policy=RoutePolicy(pinned_guard_id=guard_id),
            ))
        except ValueError:
            failures += 1
    return plans, failures


def _median(values: Sequence[float]) -> float | None:
    return round(statistics.median(values), 4) if values else None


def _attacker(topo: Any) -> tuple[RelayCandidate, RelayCandidate]:
    client0 = topo.clients[0][0]
    middles = [r for r in topo.relays if "middle" in r.roles]
    exits = [r for r in topo.relays if "exit" in r.roles]
    return (
        max(middles, key=lambda r: geometric_rtt_floor_ms(client0, r)),
        max(exits, key=lambda r: geometric_rtt_floor_ms(client0, r)),
    )


def run_policies(config: Any | None = None) -> dict[str, Any]:
    config = config or stress.StressConfig()
    rng = random.Random(config.seed)
    topologies = [stress.generate_topology(rng, config) for _ in range(config.topologies)]

    capture: dict[str, list[float]] = {p: [] for p in POLICIES}
    baseline_share: list[float] = []
    failures: dict[str, int] = {p: 0 for p in POLICIES}
    honest_identical: dict[str, bool] = {p: True for p in POLICIES}
    coord_flagged: dict[str, list[float]] = {p: [] for p in POLICIES}
    coord_score_inflation_pct: dict[str, list[float]] = {p: [] for p in POLICIES}
    coord_changed: dict[str, list[float]] = {p: [] for p in POLICIES}

    for topo_index, topo in enumerate(topologies):
        nodes = _nodes(topo)
        attacker_middle, attacker_exit = _attacker(topo)
        attacker_ids = {attacker_middle.relay_id, attacker_exit.relay_id}
        base_plans, _ = _select(topo, topo.links)
        if base_plans:
            baseline_share.append(
                sum(1 for p in base_plans if attacker_ids & set(p.relay_ids[1:])) / len(base_plans)
            )
        forged = dict(topo.links)
        for attacker in (attacker_middle, attacker_exit):
            for other_id in nodes:
                if other_id != attacker.relay_id:
                    forged[tuple(sorted((attacker.relay_id, other_id)))] = 0.1

        # Honest RTTs from true positions offset from advertised ones.
        err_rng = random.Random((config.seed ^ 0xC00D) + topo_index)
        true_nodes = {
            nid: replace(node, latitude=node.latitude + err_rng.uniform(-0.9, 0.9),
                         longitude=node.longitude + err_rng.uniform(-0.9, 0.9))
            for nid, node in nodes.items()
        }
        honest_err = {
            key: geometric_rtt_floor_ms(true_nodes[key[0]], true_nodes[key[1]])
            * err_rng.uniform(1.3, 2.2) + err_rng.uniform(0.5, 5.0)
            for key in topo.links
        }
        none_err_plans, _ = _select(topo, honest_err)

        for policy in POLICIES:
            forged_links, _ = apply_policy(policy, forged, nodes)
            plans, f = _select(topo, forged_links)
            failures[policy] += f
            if plans:
                capture[policy].append(
                    sum(1 for p in plans if attacker_ids & set(p.relay_ids[1:])) / len(plans)
                )
            honest_links, _ = apply_policy(policy, topo.links, nodes)
            honest_plans, f = _select(topo, honest_links)
            failures[policy] += f
            if [p.relay_ids for p in honest_plans] != [p.relay_ids for p in base_plans]:
                honest_identical[policy] = False
            err_links, flagged = apply_policy(policy, honest_err, nodes)
            err_plans, f = _select(topo, err_links)
            failures[policy] += f
            if honest_err:
                coord_flagged[policy].append(flagged / len(honest_err))
            if err_plans and none_err_plans and len(err_plans) == len(none_err_plans):
                coord_changed[policy].append(
                    sum(1 for a, b in zip(err_plans, none_err_plans)
                        if a.relay_ids != b.relay_ids) / len(err_plans)
                )
                base_med = statistics.median(p.score_ms for p in none_err_plans)
                if base_med > 0:
                    coord_score_inflation_pct[policy].append(
                        100.0 * (statistics.median(p.score_ms for p in err_plans) - base_med)
                        / base_med
                    )

    return {
        "experiment": "rtt-floor-policies",
        "roadmap_source": "docs/ROADMAP.md Next work item 1 follow-up",
        "synthetic": True,
        "live_network": False,
        "config": {
            "seed": config.seed,
            "topologies": config.topologies,
            "clients_per_topology": config.clients_per_topology,
            "tolerance_ms": _TOLERANCE_MS,
            "tolerance_fraction": _TOLERANCE_FRACTION,
            "coordinate_error_degrees": 0.9,
        },
        "attacker_baseline_share_median": _median(baseline_share),
        "policies": {
            policy: {
                "falsified_capture_either_share_median": _median(capture[policy]),
                "honest_exact_coords_identical_selections": honest_identical[policy],
                "honest_coordinate_error_flagged_link_share_median": _median(coord_flagged[policy]),
                "honest_coordinate_error_median_score_inflation_pct": _median(
                    coord_score_inflation_pct[policy]
                ),
                "honest_coordinate_error_changed_selection_share_median": _median(
                    coord_changed[policy]
                ),
                "selection_failures_all_scenarios": failures[policy],
            }
            for policy in POLICIES
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=stress.StressConfig.seed)
    parser.add_argument("--topologies", type=int, default=stress.StressConfig.topologies)
    parser.add_argument("--clients", type=int, default=stress.StressConfig.clients_per_topology)
    parser.add_argument("--output", type=Path, help="write JSON artifact to this path")
    args = parser.parse_args(argv)
    if args.topologies < 1 or args.clients < 1:
        parser.error("--topologies and --clients must be >= 1")
    result = run_policies(stress.StressConfig(
        seed=args.seed, topologies=args.topologies, clients_per_topology=args.clients))
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        write_output_text(args.output, encoded.removesuffix("\n"))
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
