"""Opt-in bounded-load consistent hashing (placement decision only).

Gap: nothing in the queue decides *where a shard/cache entry lives*
stably when the node set changes. P2C dispatch (night51) picks a
replica per request from current load, the phi detector (night52)
signals suspicion, and a circuit breaker (night47) ejects after
counted failures -- none of them gives the same key the same home
across a membership change. The legacy behaviour modelled here is
``hash(key) % len(nodes)``: perfectly balanced for a fixed node set,
but adding or removing one node remaps almost every key, so a join,
leave, or failure turns into a near-total cache/shard migration
(thundering re-fetch, cold caches, bulk re-transfer) exactly when
the system is already absorbing a membership change.

Mechanism (consistent hashing with bounded loads, Mirrokni, Thorup
& Zadimoghaddam 2018, clean-room): each node owns ``vnodes_per_node``
points on a hash ring; a key's home is the first distinct node
clockwise from the key's hash, unless that node is already at its
load bound ``ceil((1 + epsilon) * (total + 1) / N)``, in which case
the walk continues clockwise to the next distinct node below its
bound ("spill"). A membership change then remaps only roughly the
joining/leaving node's share of keys, and no node can be assigned
past the bound by a caller whose load snapshot is current. This
module only returns the placement decision: no wiring into
sender/RACK/TLP/framing/``pir_rpc``, no wire format, no data
movement. It does not change the 1-hop bulk path, threshold k-of-N
query fan-out, guard pinning, or PIR discovery/metadata-only scope;
placement of PIR query routing is explicitly not this module.

Legacy behaviour (``enabled=False``, the default) is exact modulo
placement over the node sequence as given: membership/load
authentication and epoch are ignored, no ring is built, loads are
ignored.

Fail-closed: enabling requires ``authenticated_membership=True`` at
construction (the caller asserts membership arrives over an
authenticated channel), and every enabled call must present
``membership_authenticated=True``, a ``load_snapshot_authenticated=
True`` load map covering exactly the member nodes, and a membership
epoch that never goes backwards and never reuses an epoch for a
different node set. An unauthenticated member list is exactly how
an attacker injects its own node and harvests the keys that hash
to it, and an unauthenticated/stale load map is how every assigner
herds onto the same spill target; both are refused rather than
degraded. Authentication binds membership/loads to a source; it
does not make them fresh or the keys ungrindable, which the paired
model quantifies instead of hiding. Invalid config/inputs raise
``ValueError``. Node and vnode counts are capped so a hostile or
buggy membership cannot force unbounded ring construction.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import math
import random
import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class PlacementDecision:
    node: str
    reason: str  # legacy|ring|spill
    epoch: int | None  # None in legacy mode
    walk: int  # distinct nodes examined (1 = primary accepted)
    spilled: bool
    capacity: int | None  # load bound applied; None in legacy mode


def _hash64(text: str) -> int:
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big")


class BoundedLoadPlacement:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_membership: bool = False,
        vnodes_per_node: int = 128,
        epsilon: float = 0.25,
        max_nodes: int = 256,
        max_vnodes_per_node: int = 1024,
    ) -> None:
        if enabled and not authenticated_membership:
            raise ValueError(
                "enabling bounded-load placement requires "
                "authenticated_membership=True"
            )
        if not math.isfinite(epsilon) or not 0 < epsilon <= 2.0:
            raise ValueError("epsilon must be finite and in (0, 2]")
        if not 1 <= vnodes_per_node <= max_vnodes_per_node:
            raise ValueError("vnodes_per_node out of range")
        if max_nodes < 1:
            raise ValueError("max_nodes must be >= 1")
        if max_vnodes_per_node < 1:
            raise ValueError("max_vnodes_per_node must be >= 1")
        self.enabled = enabled
        self.vnodes_per_node = int(vnodes_per_node)
        self.epsilon = float(epsilon)
        self.max_nodes = int(max_nodes)
        self._epoch: int | None = None
        self._epoch_nodes: tuple[str, ...] | None = None
        self._ring_cache: dict[tuple[str, ...], tuple[list[int], list[str]]] = {}

    def _validate(self, key: str, nodes) -> tuple[str, ...]:
        if not isinstance(key, str) or not key or len(key) > 512:
            raise ValueError("key must be a non-empty str of <= 512 chars")
        nodes = tuple(nodes)
        if not nodes:
            raise ValueError("nodes must be non-empty")
        if len(nodes) > self.max_nodes:
            raise ValueError("node count exceeds max_nodes cap")
        for node in nodes:
            if not isinstance(node, str) or not node or len(node) > 128:
                raise ValueError("node ids must be non-empty strs <= 128 chars")
        if len(set(nodes)) != len(nodes):
            raise ValueError("node ids must be distinct")
        return nodes

    def _ring(self, nodes_sorted: tuple[str, ...]):
        ring = self._ring_cache.get(nodes_sorted)
        if ring is None:
            points = sorted(
                (_hash64(f"{node}#{v}"), node)
                for node in nodes_sorted
                for v in range(self.vnodes_per_node)
            )
            ring = ([p for p, _ in points], [n for _, n in points])
            if len(self._ring_cache) >= 4:
                self._ring_cache.clear()
            self._ring_cache[nodes_sorted] = ring
        return ring

    def assign(
        self,
        key: str,
        nodes,
        *,
        epoch: int | None = None,
        membership_authenticated: bool = False,
        loads: dict | None = None,
        load_snapshot_authenticated: bool = False,
    ) -> PlacementDecision:
        nodes = self._validate(key, nodes)
        if not self.enabled:
            node = nodes[_hash64(key) % len(nodes)]
            return PlacementDecision(node, "legacy", None, 1, False, None)
        if not membership_authenticated:
            raise ValueError("enabled placement requires authenticated membership")
        if not load_snapshot_authenticated:
            raise ValueError("enabled placement requires authenticated load snapshot")
        if epoch is None or not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError("enabled placement requires a non-negative int epoch")
        nodes_sorted = tuple(sorted(nodes))
        if self._epoch is not None:
            if epoch < self._epoch:
                raise ValueError("membership epoch went backwards (stale membership)")
            if epoch == self._epoch and nodes_sorted != self._epoch_nodes:
                raise ValueError("membership epoch reused for a different node set")
        if loads is None or set(loads) != set(nodes):
            raise ValueError("loads must cover exactly the member nodes")
        for node, load in loads.items():
            if not isinstance(load, int) or isinstance(load, bool) or load < 0:
                raise ValueError("loads must be non-negative ints")
        self._epoch, self._epoch_nodes = epoch, nodes_sorted

        total = sum(loads.values())
        capacity = math.ceil((1.0 + self.epsilon) * (total + 1) / len(nodes))
        positions, owners = self._ring(nodes_sorted)
        start = bisect.bisect_left(positions, _hash64(key)) % len(positions)
        seen: set[str] = set()
        least: str | None = None
        for step in range(len(positions)):
            node = owners[(start + step) % len(positions)]
            if node in seen:
                continue
            seen.add(node)
            if least is None or loads[node] < loads[least]:
                least = node
            if loads[node] < capacity:
                spilled = len(seen) > 1
                return PlacementDecision(
                    node, "spill" if spilled else "ring",
                    epoch, len(seen), spilled, capacity,
                )
            if len(seen) == len(nodes):
                break
        # Unreachable with a consistent load map (the least-loaded
        # node is at most the mean, always below the bound); kept as
        # a defensive fallback rather than dropping the placement.
        return PlacementDecision(
            least, "spill", epoch, len(seen), True, capacity
        )


# ---------------------------------------------------------------- model
# Seeded paired model, labelled emulation -- NOT a WAN measurement.
# Identical pre-generated key streams in every arm; only the
# placement rule changes. Loads are assignment counts maintained by
# the caller, exactly as the module contract requires.

def _assign_all(enabled: bool, keys, nodes, epoch: int = 1, **cfg):
    placer = BoundedLoadPlacement(
        enabled=enabled, authenticated_membership=enabled, **cfg)
    loads = {n: 0 for n in nodes}
    placed, spills, walks = [], 0, []
    for key in keys:
        d = placer.assign(
            key, nodes, epoch=epoch, membership_authenticated=True,
            loads=loads, load_snapshot_authenticated=True)
        placed.append(d.node)
        loads[d.node] += 1
        spills += d.spilled
        walks.append(d.walk)
    return placed, loads, spills, walks


def _imbalance(loads: dict) -> float:
    mean = sum(loads.values()) / len(loads)
    return round(max(loads.values()) / mean, 3) if mean else 0.0


def run_paired_model(seed: int = 20261218, keys_n: int = 20000) -> dict:
    gen = random.Random(seed)
    nodes16 = [f"node-{i:02d}" for i in range(16)]
    keys = [f"shard-{gen.getrandbits(64):016x}" for _ in range(keys_n)]

    out: dict = {"seed": seed, "keys": keys_n, "label": "seeded emulation, not WAN"}

    # 1) Churn: one node joins (16->17), one leaves (16->15).
    for label, after in (("join_16_to_17", nodes16 + ["node-16"]),
                         ("leave_16_to_15", nodes16[:-1])):
        row = {}
        for arm, enabled in (("legacy", False), ("bounded", True)):
            before, loads_b, _, _ = _assign_all(enabled, keys, nodes16, epoch=1)
            after_p, loads_a, spills, walks = _assign_all(
                enabled, keys, after, epoch=2)
            remapped = sum(a != b for a, b in zip(before, after_p)) / keys_n
            row[arm] = {
                "remapped_frac": round(remapped, 4),
                "max_mean_load": _imbalance(loads_a),
                "spill_frac": round(spills / keys_n, 4),
                "mean_walk": round(statistics.mean(walks), 3),
            }
        out[label] = row

    # 2) Hot keys: Zipf-like request stream over 2000 keys; loads are
    # request counts, so spilling a hot key duplicates its home.
    pool = [f"hot-{i}" for i in range(2000)]
    weights = [1.0 / (i + 1) for i in range(2000)]
    requests = gen.choices(pool, weights=weights, k=keys_n)
    row = {}
    for arm, enabled in (("legacy", False), ("bounded", True)):
        placed, loads, spills, _ = _assign_all(enabled, requests, nodes16)
        primary = {}
        locality = 0
        for key, node in zip(requests, placed):
            primary.setdefault(key, node)
            locality += primary[key] == node
        row[arm] = {
            "max_mean_load": _imbalance(loads),
            "spill_frac": round(spills / keys_n, 4),
            "locality_frac": round(locality / keys_n, 4),
        }
    out["hot_keys_zipf"] = row

    # 3) Tight epsilon: bound bought with spill/locality loss.
    row = {}
    for eps in (0.05, 0.25, 1.0):
        _, loads, spills, walks = _assign_all(
            True, requests, nodes16, epsilon=eps)
        row[f"eps_{eps}"] = {
            "max_mean_load": _imbalance(loads),
            "spill_frac": round(spills / keys_n, 4),
            "mean_walk": round(statistics.mean(walks), 3),
        }
    out["epsilon_sweep_hot"] = row

    # 4) Stale load snapshot herd: 32 assigners share one snapshot in
    # which the hot key's primary is at capacity; each places the
    # same hot key once. Fresh sequential loads spread the spill.
    placer = BoundedLoadPlacement(enabled=True, authenticated_membership=True)
    loads = {n: 100 for n in nodes16}
    primary = placer.assign(
        "hot-0", nodes16, epoch=1, membership_authenticated=True,
        loads={n: 0 for n in nodes16}, load_snapshot_authenticated=True).node
    loads[primary] = 10_000
    stale_targets = [
        placer.assign("hot-0", nodes16, epoch=1,
                      membership_authenticated=True, loads=dict(loads),
                      load_snapshot_authenticated=True).node
        for _ in range(32)
    ]
    fresh_loads = dict(loads)
    fresh_targets = []
    for _ in range(32):
        d = placer.assign("hot-0", nodes16, epoch=1,
                          membership_authenticated=True, loads=fresh_loads,
                          load_snapshot_authenticated=True)
        fresh_targets.append(d.node)
        fresh_loads[d.node] += 1000
    out["stale_snapshot_herd"] = {
        "stale_distinct_spill_targets": len(set(stale_targets)),
        "fresh_distinct_spill_targets": len(set(fresh_targets)),
        "assigners": 32,
    }

    # 5) Adversarial key grinding: keys are cheap to mint, so an
    # attacker can aim keys at one target node in both arms; the
    # bound caps what the target finally holds, at spill cost.
    # The attacker adapts to the deployed rule: keys are ground so
    # their *ring primary* is the target (zero-load placement).
    target = "node-00"
    prober = BoundedLoadPlacement(enabled=True, authenticated_membership=True)
    zero = {n: 0 for n in nodes16}
    ground, trials = [], 0
    while len(ground) < 2000:
        cand = f"grind-{gen.getrandbits(64):016x}"
        trials += 1
        home = prober.assign(
            cand, nodes16, epoch=1, membership_authenticated=True,
            loads=zero, load_snapshot_authenticated=True).node
        if home == target:
            ground.append(cand)
    row = {"trials_to_mint_2000_ring_target_keys": trials}
    for arm, enabled in (("legacy", False), ("bounded", True)):
        placed, loads, spills, _ = _assign_all(enabled, ground, nodes16)
        row[arm] = {
            "target_share": round(loads[target] / len(ground), 4),
            "max_mean_load": _imbalance(loads),
            "spill_frac": round(spills / len(ground), 4),
        }
    out["key_grinding"] = row

    # 6) Few vnodes: primary-only ring imbalance (zero loads, bound
    # never binds), median over 20 node-id sets so one lucky ring
    # does not hide the variance.
    row = {}
    for vnodes in (8, 128):
        imbalances = []
        for trial in range(20):
            nodes4 = [f"t{trial}-node-{i}" for i in range(4)]
            placer = BoundedLoadPlacement(
                enabled=True, authenticated_membership=True,
                vnodes_per_node=vnodes)
            zero4 = {n: 0 for n in nodes4}
            counts = {n: 0 for n in nodes4}
            for key in keys[:5000]:
                d = placer.assign(
                    key, nodes4, epoch=1, membership_authenticated=True,
                    loads=zero4, load_snapshot_authenticated=True)
                counts[d.node] += 1
            imbalances.append(_imbalance(counts))
        row[f"vnodes_{vnodes}"] = {
            "median_max_mean_primary": round(statistics.median(imbalances), 3),
            "worst_max_mean_primary": round(max(imbalances), 3),
        }
    out["vnodes_4_nodes"] = row
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
