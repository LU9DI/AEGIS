"""Measure adaptive RTT forgery against the opt-in geometric-floor validation.

Follow-up to roadmap item 1 in ``docs/ROADMAP.md``. PR #44 implemented
``RoutePolicy.rtt_floor_mode`` (``off`` default, ``penalize``, ``drop``;
tolerance floor - max(2 ms, 15%)) and the roadmap left one question
unmeasured: an adaptive attacker who knows the tolerance and advertises
RTTs just above the flagging threshold instead of physically impossible
ones. This harness measures that attacker against the real ``select_route``
validation; it changes no ``src/`` code.

Attacker: the farthest middle + farthest exit (same choice as the stress
harness falsified-metrics scenario), forging every incident link RTT as:

- ``naive``: 0.1 ms (control; already known to be caught by validation).
- ``at_threshold``: floor - max(2 ms, 15% of floor) + 0.01 ms, the lowest
  value that is not flagged.
- ``at_floor``: exactly the geometric propagation floor.
- ``floor_x1.05`` / ``floor_x1.3``: plausible-but-false values inside the
  honest measurement range (honest model: floor x U(1.3, 2.2) + U(0.5, 5)).

Pre-registered hypotheses (written before the first run):

H1. ``penalize``/``drop`` neutralize ``naive`` (capture near baseline) but
    do not reduce ``at_threshold``/``at_floor`` capture vs ``off`` at all,
    because those values are never flagged.
H2. ``at_threshold`` still captures a large share (median > 50% of
    selections include an attacker hop), i.e. floor validation alone does
    not stop a tolerance-aware attacker; it only raises the advertised
    RTT from ~0 to ~85% of floor.
H3. Capture decreases monotonically as the forged multiplier rises toward
    the honest range (``floor_x1.3`` captures least), approaching baseline.
H4. No mode/strategy causes selection failures.

Run:
    PYTHONPATH=src python experiments/rtt_adaptive_forgery.py \
        --output experiments/rtt-adaptive-forgery-v0.27.json

Synthetic data only; no anonymity or live-network claim. Expected remedy
for plausible-but-false RTTs is signed/measured directory metrics, not a
tighter floor tolerance (which would flag honest coordinate error).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import random
import statistics
import sys
from typing import Any, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from anonlab.cli import write_output_text  # noqa: E402
from anonlab.route_selection import (  # noqa: E402
    Endpoint,
    RelayCandidate,
    geometric_rtt_floor_ms,
)

_spec = importlib.util.spec_from_file_location(
    "route_selection_stress", Path(__file__).resolve().parent / "route_selection_stress.py"
)
assert _spec is not None and _spec.loader is not None
stress = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = stress
_spec.loader.exec_module(stress)

STRATEGIES = ("naive", "at_threshold", "at_floor", "floor_x1.05", "floor_x1.3")
MODES = ("off", "penalize", "drop")


def _forged(strategy: str, floor: float) -> float:
    if strategy == "naive":
        return 0.1
    if strategy == "at_threshold":
        return max(0.1, floor - max(2.0, 0.15 * floor) + 0.01)
    if strategy == "at_floor":
        return max(0.1, floor)
    if strategy == "floor_x1.05":
        return floor * 1.05
    if strategy == "floor_x1.3":
        return floor * 1.3
    raise ValueError(f"unknown strategy {strategy!r}")


def run(config: Any | None = None) -> dict[str, Any]:
    cfg = config or stress.StressConfig()
    rng = random.Random(cfg.seed)
    topologies = [stress.generate_topology(rng, cfg) for _ in range(cfg.topologies)]
    results: dict[str, dict[str, dict[str, Any]]] = {s: {} for s in STRATEGIES}
    baseline_shares: list[float] = []
    captures: dict[tuple[str, str], list[float]] = {
        (s, m): [] for s in STRATEGIES for m in MODES
    }
    failures: dict[tuple[str, str], int] = {(s, m): 0 for s in STRATEGIES for m in MODES}

    for topo in topologies:
        nodes: dict[str, Endpoint | RelayCandidate] = {r.relay_id: r for r in topo.relays}
        for client, destination, _guard in topo.clients:
            nodes[client.endpoint_id] = client
            nodes[destination.endpoint_id] = destination
        client0 = topo.clients[0][0]
        middles = [r for r in topo.relays if "middle" in r.roles]
        exits = [r for r in topo.relays if "exit" in r.roles]
        atk_mid = max(middles, key=lambda r: geometric_rtt_floor_ms(client0, r))
        atk_exit = max(exits, key=lambda r: geometric_rtt_floor_ms(client0, r))
        attacker_ids = {atk_mid.relay_id, atk_exit.relay_id}

        base_plans, _f, _v = stress._select_all(topo)
        if base_plans:
            baseline_shares.append(
                sum(1 for p in base_plans if attacker_ids & set(p.relay_ids[1:]))
                / len(base_plans)
            )
        for strategy in STRATEGIES:
            links = dict(topo.links)
            for attacker in (atk_mid, atk_exit):
                for other_id, other in nodes.items():
                    if other_id == attacker.relay_id:
                        continue
                    key = tuple(sorted((attacker.relay_id, other_id)))
                    links[key] = _forged(
                        strategy, geometric_rtt_floor_ms(attacker, other)
                    )
            for mode in MODES:
                plans, fails, _viol = stress._select_all(
                    topo, links=links, policy_overrides={"rtt_floor_mode": mode}
                )
                failures[(strategy, mode)] += fails
                if plans:
                    captures[(strategy, mode)].append(
                        sum(1 for p in plans if attacker_ids & set(p.relay_ids[1:]))
                        / len(plans)
                    )
    for strategy in STRATEGIES:
        for mode in MODES:
            vals = captures[(strategy, mode)]
            results[strategy][mode] = {
                "capture_median": statistics.median(vals) if vals else None,
                "capture_mean": statistics.fmean(vals) if vals else None,
                "failures": failures[(strategy, mode)],
            }
    return {
        "seed": cfg.seed,
        "topologies": cfg.topologies,
        "clients_per_topology": cfg.clients_per_topology,
        "baseline_attacker_share_median": (
            statistics.median(baseline_shares) if baseline_shares else None
        ),
        "strategies": results,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = run()
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        write_output_text(args.output, text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
