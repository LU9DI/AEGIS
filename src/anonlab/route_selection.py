"""Experimental route scoring using measured RTTs, geometry bounds, and diversity.

This selector is an offline planner. It does not obtain trustworthy relay data,
prove a route's anonymity, or send coordinates to relays. Endpoint coordinates
are input to the local process only and are deliberately omitted from output.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import itertools
import json
import os
import math
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import __version__

_ROLES = frozenset({"guard", "middle", "exit"})
_FIBRE_KM_PER_MS = 200.0  # approximate propagation speed in fibre, not a route prediction
# Topology files are untrusted input: bound them before decoding so a
# hostile file cannot exhaust memory/CPU in the JSON parser. 1 MiB is
# orders of magnitude above any plausible relay topology.
MAX_TOPOLOGY_JSON_BYTES = 1 << 20
# Selection enumerates middle x exit pairs; bound the combinatorics so a
# large (but size-legal) topology cannot force unbounded CPU/memory.
MAX_ROUTE_CANDIDATES = 512
MAX_ROUTE_PAIRS = 250_000
MAX_LINK_MEASUREMENTS = 100_000
MAX_LINK_RTT_MS = 60_000.0
MAX_RELAY_BANDWIDTH_MBPS = 1_000_000.0
MAX_ID_CHARS = 200


def _finite_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        number = float(value)
    except OverflowError as exc:
        # A several-hundred-digit JSON integer parses fine but cannot
        # convert to float; math.isfinite raises OverflowError for it,
        # escaping the ValueError contract callers (and main) rely on.
        raise ValueError(f"{name} must be a finite number") from exc
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


@dataclass(frozen=True, slots=True)
class Endpoint:
    endpoint_id: str
    latitude: float
    longitude: float

    def __post_init__(self) -> None:
        if not self.endpoint_id or not isinstance(self.endpoint_id, str):
            raise ValueError("endpoint_id must be a non-empty string")
        lat = _finite_number(self.latitude, "latitude")
        lon = _finite_number(self.longitude, "longitude")
        if not -90 <= lat <= 90 or not -180 <= lon <= 180:
            raise ValueError("endpoint coordinates are out of range")
        object.__setattr__(self, "latitude", lat)
        object.__setattr__(self, "longitude", lon)


@dataclass(frozen=True, slots=True)
class RelayCandidate:
    relay_id: str
    roles: frozenset[str]
    latitude: float
    longitude: float
    bandwidth_mbps: float
    asn_group: str
    family_id: str
    subnet_group: str
    country_code: str
    utilization: float = 0.0
    failure_rate: float = 0.0
    running: bool = True
    confirmed_guard: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.relay_id, str) or not self.relay_id.strip() or len(self.relay_id) > MAX_ID_CHARS:
            raise ValueError("relay_id must be non-empty text within the configured length")
        if isinstance(self.roles, (str, bytes)) or not hasattr(self.roles, "__iter__"):
            raise ValueError("roles must contain only guard, middle, and/or exit")
        roles = frozenset(self.roles)
        if not roles or not roles <= _ROLES:
            raise ValueError("roles must contain only guard, middle, and/or exit")
        object.__setattr__(self, "roles", roles)
        lat = _finite_number(self.latitude, "latitude")
        lon = _finite_number(self.longitude, "longitude")
        bw = _finite_number(self.bandwidth_mbps, "bandwidth_mbps")
        util = _finite_number(self.utilization, "utilization")
        fail = _finite_number(self.failure_rate, "failure_rate")
        if not -90 <= lat <= 90 or not -180 <= lon <= 180:
            raise ValueError("relay coordinates are out of range")
        if not 0 < bw <= MAX_RELAY_BANDWIDTH_MBPS:
            raise ValueError(f"bandwidth_mbps must be within (0, {MAX_RELAY_BANDWIDTH_MBPS:g}]")
        if not 0 <= util <= 1 or not 0 <= fail <= 1:
            raise ValueError("utilization and failure_rate must be within [0, 1]")
        for name in ("running", "confirmed_guard"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a bool")
        for name in ("asn_group", "family_id", "subnet_group", "country_code"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"{name} must be a non-empty string")
        object.__setattr__(self, "latitude", lat)
        object.__setattr__(self, "longitude", lon)
        object.__setattr__(self, "bandwidth_mbps", bw)
        object.__setattr__(self, "utilization", util)
        object.__setattr__(self, "failure_rate", fail)


# Generous fail-closed caps: finite-but-huge penalties/multipliers would
# overflow route scores to inf and silently corrupt selection ordering.
MAX_POLICY_PENALTY_MS = 60_000.0
MAX_GEOMETRY_MULTIPLIER = 100.0
MAX_MIN_BANDWIDTH_MBPS = 1_000_000.0
MAX_SAME_GROUP = 64
MAX_SCORE_MS = 3_600_000.0
MAX_RTT_FLOOR_PENALTY_FACTOR = 100.0
MAX_RTT_FLOOR_TOLERANCE_MS = 60_000.0


@dataclass(frozen=True, slots=True)
class RoutePolicy:
    pinned_guard_id: str
    min_bandwidth_mbps: float = 1.0
    max_same_asn: int = 1
    max_same_family: int = 1
    max_same_subnet: int = 1
    max_same_country: int = 3
    unknown_link_penalty_ms: float = 12.0
    geometry_multiplier: float = 2.5
    load_penalty_ms: float = 10.0
    bandwidth_penalty_ms_mbps: float = 15.0
    failure_penalty_ms: float = 20.0
    max_score_ms: float | None = None
    # Opt-in validation of measured RTTs against the geometric propagation
    # floor (roadmap item 1 follow-up; see
    # experiments/RTT-FLOOR-POLICIES-REPORT-v0.27.md). Default "off" keeps
    # caller-supplied measurements trusted exactly as before: enabling a
    # mode is a policy decision for the operator, not a silent default.
    # "penalize": a measurement below floor - max(tolerance_ms,
    # tolerance_ratio * floor) keeps its value plus
    # penalty_factor * (floor - measured) of surcharge.
    # "drop": such a measurement is discarded and the link falls back to
    # the unknown-link geometry estimate. Plain clamping to the floor is
    # deliberately not offered: measured capture stayed at a median 34%.
    rtt_floor_mode: str = "off"
    rtt_floor_penalty_factor: float = 2.0
    rtt_floor_tolerance_ms: float = 2.0
    rtt_floor_tolerance_ratio: float = 0.15

    def __post_init__(self) -> None:
        if not isinstance(self.pinned_guard_id, str) or not self.pinned_guard_id.strip():
            raise ValueError("pinned_guard_id is required; do not rotate entry guards per circuit")
        caps = {
            "min_bandwidth_mbps": MAX_MIN_BANDWIDTH_MBPS,
            "geometry_multiplier": MAX_GEOMETRY_MULTIPLIER,
        }
        for name in ("min_bandwidth_mbps", "unknown_link_penalty_ms", "geometry_multiplier", "load_penalty_ms", "bandwidth_penalty_ms_mbps", "failure_penalty_ms"):
            val = _finite_number(getattr(self, name), name)
            if val < 0 or val > caps.get(name, MAX_POLICY_PENALTY_MS) or (name == "min_bandwidth_mbps" and val == 0):
                raise ValueError(f"{name} is outside its valid range")
            object.__setattr__(self, name, val)
        for name in ("max_same_asn", "max_same_family", "max_same_subnet", "max_same_country"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_SAME_GROUP:
                raise ValueError(f"{name} must be an integer within 1..{MAX_SAME_GROUP}")
        if self.max_score_ms is not None:
            cap = _finite_number(self.max_score_ms, "max_score_ms")
            if not 0 < cap <= MAX_SCORE_MS:
                raise ValueError(f"max_score_ms must be within (0, {MAX_SCORE_MS:g}]")
            object.__setattr__(self, "max_score_ms", cap)
        if self.rtt_floor_mode not in ("off", "penalize", "drop"):
            raise ValueError('rtt_floor_mode must be "off", "penalize", or "drop"')
        floor_caps = {
            "rtt_floor_penalty_factor": MAX_RTT_FLOOR_PENALTY_FACTOR,
            "rtt_floor_tolerance_ms": MAX_RTT_FLOOR_TOLERANCE_MS,
            "rtt_floor_tolerance_ratio": 1.0,
        }
        for name in ("rtt_floor_penalty_factor", "rtt_floor_tolerance_ms", "rtt_floor_tolerance_ratio"):
            val = _finite_number(getattr(self, name), name)
            if val < 0 or val > floor_caps[name] or (name == "rtt_floor_tolerance_ratio" and val >= 1):
                raise ValueError(f"{name} is outside its valid range")
            object.__setattr__(self, name, val)


@dataclass(frozen=True, slots=True)
class RoutePlan:
    relay_ids: tuple[str, str, str]
    score_ms: float
    estimated_rtt_ms: float
    geometric_rtt_floor_ms: float
    bottleneck_mbps: float
    measured_link_count: int
    estimated_link_count: int
    # Links whose measured RTT fell below the geometric floor minus
    # tolerance while rtt_floor_mode was enabled (0 when mode is "off").
    rtt_floor_flagged_link_count: int = 0
    warning: str = (
        "Offline heuristic only; geometry is a propagation lower bound, not a ping guarantee. "
        "No zero-knowledge proof or anonymity guarantee is provided."
    )

    def to_dict(self) -> dict[str, Any]:
        # Intentionally omit endpoint coordinates, destination identity, and raw link records.
        return {
            "relays": list(self.relay_ids),
            "score_ms": round(self.score_ms, 3),
            "estimated_rtt_ms": round(self.estimated_rtt_ms, 3),
            "geometric_rtt_floor_ms": round(self.geometric_rtt_floor_ms, 3),
            "bottleneck_mbps": round(self.bottleneck_mbps, 3),
            "measured_link_count": self.measured_link_count,
            "estimated_link_count": self.estimated_link_count,
            "rtt_floor_flagged_link_count": self.rtt_floor_flagged_link_count,
            "uses_zero_knowledge_proofs": False,
            "is_live_network_test": False,
            "warning": self.warning,
        }


def great_circle_km(a: Endpoint | RelayCandidate, b: Endpoint | RelayCandidate) -> float:
    """Haversine distance in km; used only for an optimistic physical bound."""
    lat1, lon1 = math.radians(a.latitude), math.radians(a.longitude)
    lat2, lon2 = math.radians(b.latitude), math.radians(b.longitude)
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 6371.0088 * 2 * math.asin(math.sqrt(min(1.0, max(0.0, h))))


def geometric_rtt_floor_ms(a: Endpoint | RelayCandidate, b: Endpoint | RelayCandidate) -> float:
    """Theoretical RTT floor assuming propagation in fibre near 200 km/ms."""
    return (great_circle_km(a, b) / _FIBRE_KM_PER_MS) * 2


def _link_metric(
    source: Endpoint | RelayCandidate,
    target: Endpoint | RelayCandidate,
    measurements: Mapping[tuple[str, str], float],
    policy: RoutePolicy,
) -> tuple[float, float, bool, bool]:
    """Return (effective_rtt_ms, floor_ms, is_measured, floor_flagged)."""
    direct = measurements.get((source.endpoint_id if isinstance(source, Endpoint) else source.relay_id,
                              target.endpoint_id if isinstance(target, Endpoint) else target.relay_id))
    reverse = measurements.get((target.endpoint_id if isinstance(target, Endpoint) else target.relay_id,
                                source.endpoint_id if isinstance(source, Endpoint) else source.relay_id))
    floor = geometric_rtt_floor_ms(source, target)
    if direct is not None or reverse is not None:
        measured = _finite_number(direct if direct is not None else reverse, "link RTT")
        if measured < 0:
            raise ValueError("link RTT must be >= 0")
        if policy.rtt_floor_mode != "off":
            threshold = floor - max(policy.rtt_floor_tolerance_ms,
                                    policy.rtt_floor_tolerance_ratio * floor)
            if measured < threshold:
                if policy.rtt_floor_mode == "drop":
                    estimate = floor * policy.geometry_multiplier + policy.unknown_link_penalty_ms
                    return estimate, floor, False, True
                surcharge = policy.rtt_floor_penalty_factor * (floor - measured)
                return measured + surcharge, floor, True, True
        return measured, floor, True, False
    estimate = floor * policy.geometry_multiplier + policy.unknown_link_penalty_ms
    return estimate, floor, False, False


def _counts_within(items: Sequence[RelayCandidate], field: str, limit: int) -> bool:
    counts: dict[str, int] = {}
    for node in items:
        key = getattr(node, field)
        counts[key] = counts.get(key, 0) + 1
        if counts[key] > limit:
            return False
    return True


def select_route(
    *,
    candidates: Sequence[RelayCandidate],
    client: Endpoint,
    destination: Endpoint,
    link_rtts_ms: Mapping[tuple[str, str], float] | None,
    policy: RoutePolicy,
) -> RoutePlan:
    """Select a three-hop guard/middle/exit path while preserving a pinned guard.

    Measured per-link RTT is preferred. Geometry only fills missing measurements
    with a conservative penalty. ASN/family/subnet diversity are hard constraints.
    The result is local planning metadata, not a zero-knowledge route proof.
    """
    if len(candidates) > MAX_ROUTE_CANDIDATES:
        raise ValueError(f"candidates exceed the configured limit of {MAX_ROUTE_CANDIDATES}")
    ids = [node.relay_id for node in candidates]
    if len(ids) != len(set(ids)):
        raise ValueError("relay IDs must be unique")
    if client.endpoint_id == destination.endpoint_id or any(n.relay_id in {client.endpoint_id, destination.endpoint_id} for n in candidates):
        raise ValueError("endpoint IDs must be distinct from relay IDs")
    links = link_rtts_ms or {}
    if len(links) > MAX_LINK_MEASUREMENTS:
        raise ValueError(f"link measurements exceed the configured limit of {MAX_LINK_MEASUREMENTS}")
    for key, value in links.items():
        if not isinstance(key, tuple) or len(key) != 2 or not all(isinstance(part, str) and part for part in key):
            raise ValueError("link measurement keys must be (source_id, target_id) tuples")
        number = _finite_number(value, "link RTT")
        if not 0 <= number <= MAX_LINK_RTT_MS:
            raise ValueError(f"link RTT must be within 0..{MAX_LINK_RTT_MS:g}")
    usable = [n for n in candidates if n.running and n.bandwidth_mbps >= policy.min_bandwidth_mbps]
    guard_matches = [n for n in usable if n.relay_id == policy.pinned_guard_id and "guard" in n.roles and n.confirmed_guard]
    if not guard_matches:
        raise ValueError("pinned confirmed guard is missing or unusable; no automatic guard rotation is performed")
    guard = guard_matches[0]
    middles = [n for n in usable if n.relay_id != guard.relay_id and "middle" in n.roles]
    exits = [n for n in usable if n.relay_id not in {guard.relay_id} and "exit" in n.roles]
    if len(middles) * len(exits) > MAX_ROUTE_PAIRS:
        raise ValueError("middle/exit combinations exceed the configured limit")
    plans: list[RoutePlan] = []
    for middle, exit_node in itertools.product(middles, exits):
        path = (guard, middle, exit_node)
        if len({n.relay_id for n in path}) != 3:
            continue
        if not _counts_within(path, "asn_group", policy.max_same_asn):
            continue
        if not _counts_within(path, "family_id", policy.max_same_family):
            continue
        if not _counts_within(path, "subnet_group", policy.max_same_subnet):
            continue
        if not _counts_within(path, "country_code", policy.max_same_country):
            continue
        sequence: tuple[Endpoint | RelayCandidate, ...] = (client, guard, middle, exit_node, destination)
        estimated = floor = 0.0
        measured_n = estimated_n = flagged_n = 0
        for a, b in zip(sequence, sequence[1:]):
            link_estimate, geo_floor, is_measured, floor_flagged = _link_metric(a, b, links, policy)
            estimated += link_estimate
            floor += geo_floor
            if is_measured:
                measured_n += 1
            else:
                estimated_n += 1
            if floor_flagged:
                flagged_n += 1
        bottleneck = min(n.bandwidth_mbps for n in path)
        load = sum(n.utilization * n.utilization * policy.load_penalty_ms for n in path)
        reliability = sum(n.failure_rate * policy.failure_penalty_ms for n in path)
        bandwidth_penalty = policy.bandwidth_penalty_ms_mbps / bottleneck
        score = estimated + load + reliability + bandwidth_penalty
        if policy.max_score_ms is not None and score > policy.max_score_ms:
            continue
        plans.append(RoutePlan(
            relay_ids=(guard.relay_id, middle.relay_id, exit_node.relay_id),
            score_ms=score,
            estimated_rtt_ms=estimated,
            geometric_rtt_floor_ms=floor,
            bottleneck_mbps=bottleneck,
            measured_link_count=measured_n,
            estimated_link_count=estimated_n,
            rtt_floor_flagged_link_count=flagged_n,
        ))
    if not plans:
        raise ValueError("no route satisfies the pinned-guard, capacity, and diversity constraints")
    plans.sort(key=lambda p: (p.score_ms, p.relay_ids))
    return plans[0]


_MAX_JSON_RELAYS = 1000
_MAX_JSON_LINKS = 100_000


def _json_string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _reject_unknown(raw: Mapping[str, Any], allowed: frozenset, label: str) -> None:
    # Fail closed: an unrecognized field must not be silently ignored,
    # or the plan would run on a topology different from the one presented.
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"{label} has unknown fields: {sorted(unknown)}")


_RELAY_FIELDS = frozenset({
    "relay_id", "roles", "latitude", "longitude", "bandwidth_mbps",
    "asn_group", "family_id", "subnet_group", "country_code",
    "utilization", "failure_rate", "running", "confirmed_guard",
})
_ENDPOINT_FIELDS = frozenset({"id", "latitude", "longitude"})
_LINK_FIELDS = frozenset({"source", "target", "rtt_ms"})
_TOPOLOGY_FIELDS = frozenset({
    "client", "destination", "pinned_guard_id", "relays",
    "link_rtts_ms", "policy",
})


def _node_from_json(raw: Mapping[str, Any]) -> RelayCandidate:
    if not isinstance(raw, Mapping):
        raise ValueError("relay entries must be objects")
    _reject_unknown(raw, _RELAY_FIELDS, "relay entry")
    roles = raw["roles"]
    if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
        raise ValueError("roles must be a list of strings")
    return RelayCandidate(
        relay_id=_json_string(raw["relay_id"], "relay_id"), roles=frozenset(roles),
        latitude=raw["latitude"], longitude=raw["longitude"],
        bandwidth_mbps=raw["bandwidth_mbps"], asn_group=_json_string(raw["asn_group"], "asn_group"),
        family_id=_json_string(raw["family_id"], "family_id"),
        subnet_group=_json_string(raw["subnet_group"], "subnet_group"),
        country_code=_json_string(raw["country_code"], "country_code"),
        utilization=raw.get("utilization", 0.0),
        failure_rate=raw.get("failure_rate", 0.0), running=raw.get("running", True),
        confirmed_guard=raw.get("confirmed_guard", False),
    )


def plan_from_json(raw: Mapping[str, Any]) -> RoutePlan:
    try:
        _reject_unknown(raw, _TOPOLOGY_FIELDS, "topology")
        client_raw, dest_raw = raw["client"], raw["destination"]
        _reject_unknown(client_raw, _ENDPOINT_FIELDS, "client")
        _reject_unknown(dest_raw, _ENDPOINT_FIELDS, "destination")
        client = Endpoint(_json_string(client_raw["id"], "client.id"),
                          client_raw["latitude"], client_raw["longitude"])
        destination = Endpoint(_json_string(dest_raw["id"], "destination.id"),
                               dest_raw["latitude"], dest_raw["longitude"])
        relays_raw = raw["relays"]
        if not isinstance(relays_raw, list) or len(relays_raw) > _MAX_JSON_RELAYS:
            raise ValueError(f"relays must be a list of at most {_MAX_JSON_RELAYS} entries")
        candidates = [_node_from_json(item) for item in relays_raw]
        links_raw = raw.get("link_rtts_ms", [])
        if not isinstance(links_raw, list) or len(links_raw) > _MAX_JSON_LINKS:
            raise ValueError(f"link_rtts_ms must be a list of at most {_MAX_JSON_LINKS} entries")
        links: dict[tuple[str, str], Any] = {}
        for item in links_raw:
            if not isinstance(item, Mapping):
                raise ValueError("link measurement entries must be objects")
            _reject_unknown(item, _LINK_FIELDS, "link measurement entry")
            key = (_json_string(item["source"], "link source"),
                   _json_string(item["target"], "link target"))
            if key in links or (key[1], key[0]) in links:
                raise ValueError("duplicate link measurement for the same pair")
            links[key] = item["rtt_ms"]
        policy_fields = raw.get("policy", {})
        if not isinstance(policy_fields, Mapping):
            raise ValueError("policy must be an object")
        policy = RoutePolicy(
            pinned_guard_id=_json_string(raw["pinned_guard_id"], "pinned_guard_id"),
            **policy_fields)
    except (KeyError, TypeError) as exc:
        raise ValueError(f"invalid route topology schema: missing or invalid {exc}") from exc
    return select_route(candidates=candidates, client=client, destination=destination, link_rtts_ms=links, policy=policy)


def demo_topology() -> dict[str, Any]:
    """Synthetic topology for a quick, explicitly non-live smoke test."""
    return {
        "client": {"id": "client-local", "latitude": -23.5505, "longitude": -46.6333},
        "destination": {"id": "destination-local", "latitude": -23.5617, "longitude": -46.6559},
        "pinned_guard_id": "guard-pinned-sp",
        "relays": [
            {"relay_id": "guard-pinned-sp", "roles": ["guard"], "latitude": -23.55, "longitude": -46.63, "bandwidth_mbps": 50, "asn_group": "asn-1", "family_id": "family-1", "subnet_group": "subnet-1", "country_code": "BR", "utilization": 0.25, "confirmed_guard": True},
            {"relay_id": "middle-sp", "roles": ["middle"], "latitude": -23.56, "longitude": -46.64, "bandwidth_mbps": 80, "asn_group": "asn-2", "family_id": "family-2", "subnet_group": "subnet-2", "country_code": "BR", "utilization": 0.15},
            {"relay_id": "middle-rj", "roles": ["middle"], "latitude": -22.90, "longitude": -43.20, "bandwidth_mbps": 150, "asn_group": "asn-3", "family_id": "family-3", "subnet_group": "subnet-3", "country_code": "BR", "utilization": 0.1},
            {"relay_id": "middle-eu", "roles": ["middle"], "latitude": 50.11, "longitude": 8.68, "bandwidth_mbps": 250, "asn_group": "asn-4", "family_id": "family-4", "subnet_group": "subnet-4", "country_code": "DE", "utilization": 0.45},
            {"relay_id": "exit-sp", "roles": ["exit"], "latitude": -23.55, "longitude": -46.64, "bandwidth_mbps": 40, "asn_group": "asn-5", "family_id": "family-5", "subnet_group": "subnet-5", "country_code": "BR", "utilization": 0.2},
            {"relay_id": "exit-usa", "roles": ["exit"], "latitude": 40.71, "longitude": -74.00, "bandwidth_mbps": 300, "asn_group": "asn-6", "family_id": "family-6", "subnet_group": "subnet-6", "country_code": "US", "utilization": 0.05},
        ],
        "link_rtts_ms": [
            {"source": "client-local", "target": "guard-pinned-sp", "rtt_ms": 4.2},
            {"source": "guard-pinned-sp", "target": "middle-sp", "rtt_ms": 1.5},
            {"source": "middle-sp", "target": "exit-sp", "rtt_ms": 1.7},
            {"source": "exit-sp", "target": "destination-local", "rtt_ms": 3.1},
            {"source": "guard-pinned-sp", "target": "middle-rj", "rtt_ms": 18.0},
            {"source": "middle-rj", "target": "exit-sp", "rtt_ms": 17.0},
            {"source": "middle-sp", "target": "exit-usa", "rtt_ms": 135.0},
        ],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AEGIS offline route scoring prototype (not a live anonymity route)")
    parser.add_argument("--input", type=Path, help="JSON topology file; omitting it runs a synthetic demo")
    parser.add_argument("--output", type=Path, help="write plan JSON to this path instead of stdout")
    args = parser.parse_args(argv)
    try:
        if args.input:
            def _strict_object(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("topology JSON contains duplicate fields")
                    result[key] = value
                return result
            encoded = args.input.read_bytes()
            if len(encoded) > MAX_TOPOLOGY_JSON_BYTES:
                raise ValueError("topology JSON exceeds the 1 MiB input limit")
            raw = json.loads(encoded.decode("utf-8"),
                             object_pairs_hook=_strict_object)
        else:
            raw = demo_topology()
        result = plan_from_json(raw).to_dict()
        result["metadata"] = {"component": "AEGIS route scoring prototype", "version": __version__, "input_source": "json" if args.input else "synthetic_demo"}
        encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            # O_NOFOLLOW: a pre-planted symlink must not truncate its
            # target with plan JSON (mirrors cli._write_output).
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(args.output, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(encoded)
        else:
            print(encoded, end="")
        return 0
    except (OSError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        # Deeply nested JSON makes the decoder raise RecursionError,
        # not JSONDecodeError; fail closed like every other parser.
        parser.error(str(exc))
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
