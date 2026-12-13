"""Deterministic stress/benchmark harness for offline route scoring.

Implements roadmap item 1 in ``docs/ROADMAP.md`` ("Next work, in order"):

    Stress/benchmark route scoring over generated topologies: stale or
    falsified relay metrics, guard loss, topology churn, speed/privacy
    trade-offs, and concentration of selected relays.

This is research tooling. It lives in ``experiments/`` on purpose: nothing in
the production package (``src/anonlab``) imports it, and it changes no
selection behavior. It only *measures* ``anonlab.route_selection.select_route``
on synthetic topologies with a pinned seed.

Pre-registered hypotheses / acceptance criteria (written before first run):

H1. Guard loss fails closed: when the pinned confirmed guard is offline,
    selection raises instead of rotating to another guard, in 100% of cases.
H2. Diversity invariants hold on every selected plan (ASN/family/subnet
    within policy limits) in every scenario: 0 violations.
H3. Falsified metrics capture traffic: an attacker middle/exit pair that
    advertises physically impossible link RTTs (below the geometric
    propagation floor) is selected materially more often than its baseline
    share. This is a *finding to quantify*, not a pass/fail gate: the
    selector currently trusts caller-supplied measurements, so capture is
    expected. The number bounds how much damage unverified metrics do.
H4. Stale metrics cost score regret: plans chosen with stale link RTTs are
    worse, under fresh RTTs, than plans chosen with fresh RTTs (regret > 0
    at the median).
H5. Concentration is measurable: repeated fastest-path selection over many
    clients concentrates middle/exit choices (top-1 share and Herfindahl
    index reported; no threshold is claimed as "safe").

Speed/privacy trade-off and churn are reported descriptively (success rate,
median score, concentration) for policy variants; no winner is declared
from synthetic data alone.

Run:
    PYTHONPATH=src python experiments/route_selection_stress.py \
        --output experiments/route-selection-stress-v0.27.json

Synthetic data only. No coordinates of real users, no live network, and no
anonymity claim: concentration/capture numbers describe this heuristic on
these generated topologies, nothing more.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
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

# Synthetic city pool: (name, latitude, longitude, country). Public city
# centroids only; no user locations.
_CITIES = [
    ("sao-paulo", -23.55, -46.63, "BR"),
    ("rio", -22.91, -43.17, "BR"),
    ("brasilia", -15.79, -47.88, "BR"),
    ("buenos-aires", -34.60, -58.38, "AR"),
    ("santiago", -33.45, -70.66, "CL"),
    ("new-york", 40.71, -74.01, "US"),
    ("chicago", 41.88, -87.63, "US"),
    ("dallas", 32.78, -96.80, "US"),
    ("toronto", 43.65, -79.38, "CA"),
    ("london", 51.51, -0.13, "GB"),
    ("frankfurt", 50.11, 8.68, "DE"),
    ("amsterdam", 52.37, 4.90, "NL"),
    ("paris", 48.86, 2.35, "FR"),
    ("madrid", 40.42, -3.70, "ES"),
    ("tokyo", 35.68, 139.69, "JP"),
    ("singapore", 1.35, 103.82, "SG"),
    ("sydney", -33.87, 151.21, "AU"),
    ("mumbai", 19.08, 72.88, "IN"),
]


@dataclass(frozen=True)
class StressConfig:
    seed: int = 20261211
    topologies: int = 20
    clients_per_topology: int = 25
    guards: int = 15
    middles: int = 25
    exits: int = 20
    asn_pool: int = 30
    family_pool: int = 40
    subnet_pool: int = 45
    unknown_link_fraction: float = 0.20
    churn_fraction: float = 0.30
    stale_degradation_factor: float = 4.0


@dataclass
class Topology:
    relays: list[RelayCandidate]
    links: dict[tuple[str, str], float]
    clients: list[tuple[Endpoint, Endpoint, str]]  # client, destination, pinned guard id


def _jitter(rng: random.Random, lat: float, lon: float) -> tuple[float, float]:
    return lat + rng.uniform(-1.5, 1.5), lon + rng.uniform(-1.5, 1.5)


def generate_topology(rng: random.Random, config: StressConfig) -> Topology:
    relays: list[RelayCandidate] = []
    role_counts = (("guard", config.guards), ("middle", config.middles), ("exit", config.exits))
    for role, count in role_counts:
        for i in range(count):
            _name, lat, lon, country = rng.choice(_CITIES)
            lat, lon = _jitter(rng, lat, lon)
            relays.append(
                RelayCandidate(
                    relay_id=f"{role}-{i}",
                    roles=frozenset({role}),
                    latitude=lat,
                    longitude=lon,
                    bandwidth_mbps=rng.uniform(10, 500),
                    asn_group=f"asn-{rng.randrange(config.asn_pool)}",
                    family_id=f"family-{rng.randrange(config.family_pool)}",
                    subnet_group=f"subnet-{rng.randrange(config.subnet_pool)}",
                    country_code=country,
                    utilization=rng.uniform(0, 0.8),
                    failure_rate=rng.uniform(0, 0.05),
                    running=True,
                    confirmed_guard=(role == "guard"),
                )
            )
    clients: list[tuple[Endpoint, Endpoint, str]] = []
    guard_ids = [r.relay_id for r in relays if "guard" in r.roles]
    nodes: dict[str, Endpoint | RelayCandidate] = {r.relay_id: r for r in relays}
    for c in range(config.clients_per_topology):
        _n, clat, clon, _cc = rng.choice(_CITIES)
        _n, dlat, dlon, _dc = rng.choice(_CITIES)
        client = Endpoint(f"client-{c}", *_jitter(rng, clat, clon))
        destination = Endpoint(f"destination-{c}", *_jitter(rng, dlat, dlon))
        clients.append((client, destination, rng.choice(guard_ids)))
        nodes[client.endpoint_id] = client
        nodes[destination.endpoint_id] = destination
    links: dict[tuple[str, str], float] = {}
    ids = sorted(nodes)
    for a in ids:
        for b in ids:
            if a >= b:
                continue
            if rng.random() < config.unknown_link_fraction:
                continue
            floor = geometric_rtt_floor_ms(nodes[a], nodes[b])
            # Honest measurement model: never below the propagation floor.
            links[(a, b)] = floor * rng.uniform(1.3, 2.2) + rng.uniform(0.5, 5.0)
    return Topology(relays=relays, links=links, clients=clients)


def _diversity_violations(plan: RoutePlan, relays: Sequence[RelayCandidate], policy: RoutePolicy) -> int:
    by_id = {r.relay_id: r for r in relays}
    path = [by_id[rid] for rid in plan.relay_ids]
    violations = 0
    for field, limit in (
        ("asn_group", policy.max_same_asn),
        ("family_id", policy.max_same_family),
        ("subnet_group", policy.max_same_subnet),
        ("country_code", policy.max_same_country),
    ):
        counts = Counter(getattr(node, field) for node in path)
        violations += sum(1 for n in counts.values() if n > limit)
    return violations


def _select_all(
    topology: Topology,
    *,
    relays: Sequence[RelayCandidate] | None = None,
    links: Mapping[tuple[str, str], float] | None = None,
    policy_overrides: Mapping[str, Any] | None = None,
) -> tuple[list[RoutePlan], int, int]:
    """Return (plans, failures, diversity_violations) over all clients."""
    use_relays = list(relays) if relays is not None else topology.relays
    use_links = links if links is not None else topology.links
    plans: list[RoutePlan] = []
    failures = 0
    violations = 0
    for client, destination, guard_id in topology.clients:
        policy = RoutePolicy(pinned_guard_id=guard_id, **(policy_overrides or {}))
        try:
            plan = select_route(
                candidates=use_relays,
                client=client,
                destination=destination,
                link_rtts_ms=use_links,
                policy=policy,
            )
        except ValueError:
            failures += 1
            continue
        violations += _diversity_violations(plan, use_relays, policy)
        plans.append(plan)
    return plans, failures, violations


def _concentration(tagged_plans: Sequence[tuple[int, RoutePlan]], hop: int) -> dict[str, float]:
    """Median per-topology concentration.

    Relay IDs repeat across generated topologies (``middle-0`` in topology A
    is not the same relay as ``middle-0`` in topology B), so pooling plans
    across topologies would fabricate concentration. Compute top-1 share and
    Herfindahl index inside each topology, then report medians.
    """
    by_topology: dict[int, list[RoutePlan]] = {}
    for index, plan in tagged_plans:
        by_topology.setdefault(index, []).append(plan)
    if not by_topology:
        return {"distinct_median": 0, "top1_share_median": 0.0, "herfindahl_median": 0.0}
    distinct, top1, herfindahl = [], [], []
    for plans in by_topology.values():
        counts = Counter(plan.relay_ids[hop] for plan in plans)
        shares = [n / len(plans) for n in counts.values()]
        distinct.append(len(counts))
        top1.append(max(shares))
        herfindahl.append(sum(s * s for s in shares))
    return {
        "distinct_median": statistics.median(distinct),
        "top1_share_median": round(statistics.median(top1), 4),
        "herfindahl_median": round(statistics.median(herfindahl), 4),
    }


def _median(values: Sequence[float]) -> float | None:
    return round(statistics.median(values), 3) if values else None


def _scenario_baseline(topologies: Sequence[Topology]) -> dict[str, Any]:
    plans, failures, violations = [], 0, 0
    tagged: list[tuple[int, RoutePlan]] = []
    for index, topo in enumerate(topologies):
        p, f, v = _select_all(topo)
        plans += p
        tagged += [(index, plan) for plan in p]
        failures += f
        violations += v
    return {
        "selections": len(plans),
        "failures": failures,
        "diversity_violations": violations,
        "median_score_ms": _median([p.score_ms for p in plans]),
        "median_estimated_rtt_ms": _median([p.estimated_rtt_ms for p in plans]),
        "concentration_middle": _concentration(tagged, 1),
        "concentration_exit": _concentration(tagged, 2),
    }


def _scenario_guard_loss(topologies: Sequence[Topology]) -> dict[str, Any]:
    attempts = 0
    fail_closed = 0
    for topo in topologies:
        for client, destination, guard_id in topo.clients:
            relays = [
                replace(r, running=False) if r.relay_id == guard_id else r for r in topo.relays
            ]
            attempts += 1
            try:
                select_route(
                    candidates=relays,
                    client=client,
                    destination=destination,
                    link_rtts_ms=topo.links,
                    policy=RoutePolicy(pinned_guard_id=guard_id),
                )
            except ValueError:
                fail_closed += 1
    return {
        "attempts": attempts,
        "fail_closed": fail_closed,
        "fail_closed_rate": round(fail_closed / attempts, 4) if attempts else None,
    }


def _scenario_falsified(topologies: Sequence[Topology]) -> dict[str, Any]:
    baseline_attacker_share: list[float] = []
    capture_middle: list[float] = []
    capture_exit: list[float] = []
    capture_either: list[float] = []
    impossible_links = 0
    violations = 0
    for topo in topologies:
        # Attacker: the middle and exit farthest (by floor) from the median
        # client, i.e. relays honest metrics would rarely pick.
        client0 = topo.clients[0][0]
        middles = [r for r in topo.relays if "middle" in r.roles]
        exits = [r for r in topo.relays if "exit" in r.roles]
        attacker_middle = max(middles, key=lambda r: geometric_rtt_floor_ms(client0, r))
        attacker_exit = max(exits, key=lambda r: geometric_rtt_floor_ms(client0, r))
        attacker_ids = {attacker_middle.relay_id, attacker_exit.relay_id}

        base_plans, _f, _v = _select_all(topo)
        if base_plans:
            baseline_attacker_share.append(
                sum(1 for p in base_plans if attacker_ids & set(p.relay_ids[1:])) / len(base_plans)
            )
        nodes: dict[str, Endpoint | RelayCandidate] = {r.relay_id: r for r in topo.relays}
        for client, destination, _g in topo.clients:
            nodes[client.endpoint_id] = client
            nodes[destination.endpoint_id] = destination
        forged = dict(topo.links)
        for attacker in (attacker_middle, attacker_exit):
            for other_id, other in nodes.items():
                if other_id == attacker.relay_id:
                    continue
                key = tuple(sorted((attacker.relay_id, other_id)))
                forged[key] = 0.1  # advertised RTT, ms
                if 0.1 < geometric_rtt_floor_ms(attacker, other):
                    impossible_links += 1
        plans, _f, v = _select_all(topo, links=forged)
        violations += v
        if plans:
            capture_middle.append(
                sum(1 for p in plans if p.relay_ids[1] == attacker_middle.relay_id) / len(plans)
            )
            capture_exit.append(
                sum(1 for p in plans if p.relay_ids[2] == attacker_exit.relay_id) / len(plans)
            )
            capture_either.append(
                sum(1 for p in plans if attacker_ids & set(p.relay_ids[1:])) / len(plans)
            )
    return {
        "baseline_attacker_share_median": _median(baseline_attacker_share),
        "capture_middle_share_median": _median(capture_middle),
        "capture_exit_share_median": _median(capture_exit),
        "capture_either_share_median": _median(capture_either),
        "physically_impossible_advertised_links": impossible_links,
        "diversity_violations": violations,
    }


def _true_score_of_plan(
    topo: Topology, client: Endpoint, destination: Endpoint, guard_id: str,
    plan: RoutePlan, fresh_links: Mapping[tuple[str, str], float],
) -> float | None:
    """Score a fixed path under fresh links by restricting candidates to it."""
    chosen = [r for r in topo.relays if r.relay_id in plan.relay_ids]
    try:
        rescored = select_route(
            candidates=chosen,
            client=client,
            destination=destination,
            link_rtts_ms=fresh_links,
            policy=RoutePolicy(pinned_guard_id=guard_id),
        )
    except ValueError:
        return None
    return rescored.score_ms


def _scenario_stale(topologies: Sequence[Topology], config: StressConfig) -> dict[str, Any]:
    regrets_pct: list[float] = []
    compared = 0
    for topo in topologies:
        # Fresh reality: a random 25% of measured links degraded; the
        # selector still sees the stale table.
        rng = random.Random(config.seed ^ 0x57A1E)
        fresh = {
            key: (value * config.stale_degradation_factor if rng.random() < 0.25 else value)
            for key, value in topo.links.items()
        }
        for client, destination, guard_id in topo.clients:
            policy = RoutePolicy(pinned_guard_id=guard_id)
            try:
                stale_plan = select_route(
                    candidates=topo.relays, client=client, destination=destination,
                    link_rtts_ms=topo.links, policy=policy,
                )
                fresh_plan = select_route(
                    candidates=topo.relays, client=client, destination=destination,
                    link_rtts_ms=fresh, policy=policy,
                )
            except ValueError:
                continue
            stale_true = _true_score_of_plan(topo, client, destination, guard_id, stale_plan, fresh)
            if stale_true is None or fresh_plan.score_ms <= 0:
                continue
            compared += 1
            regrets_pct.append(100.0 * (stale_true - fresh_plan.score_ms) / fresh_plan.score_ms)
    return {
        "compared_selections": compared,
        "median_regret_pct": _median(regrets_pct),
        "p90_regret_pct": (
            round(sorted(regrets_pct)[int(0.9 * (len(regrets_pct) - 1))], 3) if regrets_pct else None
        ),
        "share_with_any_regret": (
            round(sum(1 for r in regrets_pct if r > 0.01) / len(regrets_pct), 4) if regrets_pct else None
        ),
    }


def _scenario_churn(topologies: Sequence[Topology], config: StressConfig) -> dict[str, Any]:
    rng = random.Random(config.seed ^ 0xC40A)
    plans, failures, violations = [], 0, 0
    for topo in topologies:
        survivors = [
            r for r in topo.relays
            if "guard" in r.roles or rng.random() >= config.churn_fraction
        ]
        p, f, v = _select_all(topo, relays=survivors)
        plans += p
        failures += f
        violations += v
    total = len(plans) + failures
    return {
        "churn_fraction_non_guard": config.churn_fraction,
        "selections": len(plans),
        "failures": failures,
        "success_rate": round(len(plans) / total, 4) if total else None,
        "median_score_ms": _median([p.score_ms for p in plans]),
        "diversity_violations": violations,
    }


def _scenario_policy_tradeoff(topologies: Sequence[Topology]) -> dict[str, Any]:
    variants = {
        "default_max_same_country_3": {},
        "strict_max_same_country_1": {"max_same_country": 1},
        "high_unknown_link_penalty_60ms": {"unknown_link_penalty_ms": 60.0},
        "no_load_failure_penalties": {"load_penalty_ms": 0.0, "failure_penalty_ms": 0.0},
    }
    result: dict[str, Any] = {}
    for name, overrides in variants.items():
        plans, failures, violations = [], 0, 0
        tagged = []
        for index, topo in enumerate(topologies):
            p, f, v = _select_all(topo, policy_overrides=overrides)
            plans += p
            tagged += [(index, plan) for plan in p]
            failures += f
            violations += v
        result[name] = {
            "selections": len(plans),
            "failures": failures,
            "median_score_ms": _median([p.score_ms for p in plans]),
            "concentration_exit": _concentration(tagged, 2),
            "diversity_violations": violations,
        }
    return result


def run_stress(config: StressConfig | None = None) -> dict[str, Any]:
    config = config or StressConfig()
    rng = random.Random(config.seed)
    topologies = [generate_topology(rng, config) for _ in range(config.topologies)]
    return {
        "experiment": "route-selection-stress",
        "roadmap_source": "docs/ROADMAP.md Next work item 1",
        "synthetic": True,
        "live_network": False,
        "config": {
            "seed": config.seed,
            "topologies": config.topologies,
            "clients_per_topology": config.clients_per_topology,
            "relays_per_topology": config.guards + config.middles + config.exits,
            "unknown_link_fraction": config.unknown_link_fraction,
        },
        "baseline": _scenario_baseline(topologies),
        "guard_loss": _scenario_guard_loss(topologies),
        "falsified_metrics": _scenario_falsified(topologies),
        "stale_metrics": _scenario_stale(topologies, config),
        "churn": _scenario_churn(topologies, config),
        "policy_tradeoff": _scenario_policy_tradeoff(topologies),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=StressConfig.seed)
    parser.add_argument("--topologies", type=int, default=StressConfig.topologies)
    parser.add_argument("--clients", type=int, default=StressConfig.clients_per_topology)
    parser.add_argument("--output", type=Path, help="write JSON artifact to this path")
    args = parser.parse_args(argv)
    if args.topologies < 1 or args.clients < 1:
        parser.error("--topologies and --clients must be >= 1")
    result = run_stress(
        StressConfig(seed=args.seed, topologies=args.topologies, clients_per_topology=args.clients)
    )
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        write_output_text(args.output, encoded.removesuffix("\n"))
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
