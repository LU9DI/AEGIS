"""Opt-in bulkhead partition of a shared concurrency budget across pools.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller names the pool
a unit of work belongs to (e.g. PIR discovery/control vs. bulk fetch vs.
prefetch -- classification is the caller's, audited elsewhere) and asks this
module only whether that unit may start now, releasing the slot when done.

Problem: one shared in-flight budget with first-come admission lets a single
noisy/slow pool occupy every slot, so a latency-sensitive pool is shed not
because the downstream is dead but because a neighbour got there first and
holds slots for a long time (noisy-neighbour / head-of-line starvation).
Neighbours bound other things: adaptive concurrency (night49) caps the
*total* in-flight for one downstream, the circuit breaker (night47) ejects a
dead replica, dynamic credit partition (night46) splits receiver stream
credit, DRR (night38-ish queueing) shares a queue fairly once work is
queued, the error-budget gate (night70) sheds optional classes while the
service error budget burns. None partitions admission itself into per-pool
guaranteed reserves plus bounded borrowing, so none can promise that pool A
can always start its first ``g_A`` units immediately no matter what pool B
did earlier. Grep of the night1-70 manifests for ``bulkhead`` finds only
mentions as an absent idea (nights 48/55/70 dedupe lists); no slice
implements it.

Decision, when enabled (fail-closed):
- Construction requires ``authenticated_control=True`` and every
  acquire/release requires ``authenticated=True``. A forged acquire could
  squat another pool's reserve; a forged release could free slots that are
  really in flight and break the total bound. Unauthenticated operations
  are refused, counted, and leave state intact.
- Config: ``total_capacity`` C and pools ``name -> (guarantee g, hard cap
  h)`` with ``0 <= g <= h <= C`` and ``sum(g) <= C`` (an over-subscribed
  guarantee is a lie, so it is rejected at construction, not discovered
  under load).
- Acquire for pool i admits iff either (a) ``in_flight_i < g_i`` -- the
  guaranteed reserve, always available by the invariant below -- or
  (b) ``in_flight_i < h_i`` and borrowing leaves room for every other
  pool's still-unused guarantee:
  ``total < C - sum_{j != i} max(0, g_j - in_flight_j)``.
- Invariant: ``total + sum_j max(0, g_j - in_flight_j) <= C`` holds after
  every operation (guaranteed admits trade one unit of unused guarantee
  for one in flight; borrowed admits are admitted only while the sum
  stays within C; releases never increase it). Hence ``total <= C``
  always, and a pool below its guarantee can always admit immediately --
  it never waits for a borrower to drain. That immediacy is the point,
  and also the cost (below).
- Unknown pools, release with nothing in flight, malformed types, and
  invalid config raise ValueError when enabled (a misclassification or a
  double-release must surface, not silently corrupt the accounting).

Default ``enabled=False`` is exact legacy: everything is admitted, releases
are no-ops, every input is ignored (including malformed config), and no
counters are kept -- the shared first-come budget, unpartitioned.

Known costs, modelled below: strict reserve protection strands capacity --
when pool A is idle, pool B still cannot borrow A's unused guarantee, so
utilisation is capped below C even under a B flood; a pool's hard cap sheds
its own burst even while other pools are idle and slots sit free; and the
guarantee is only as good as the (invented, to-be-measured) g/h split -- a
guarantee sized for yesterday's mix protects the wrong pool tomorrow.
Sizing must come from measured per-pool offered load and service times,
not from this file. This bounds admission concurrency only: it does not
prioritise queued work, preempt in-flight work, or bound bytes/CPU per unit.
"""

from __future__ import annotations

import heapq
import json
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    admitted: bool
    pool: object = None
    kind: str = "legacy"  # legacy | guaranteed | borrowed | shed | refused


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


class BulkheadPartition:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        total_capacity: int = 32,
        pools: dict | None = None,
    ):
        self.enabled = enabled is True
        self._in_flight: dict[str, int] = {}
        self._pools: dict[str, tuple[int, int]] = {}
        self._total_capacity = 0
        self.counters = {
            "guaranteed": 0,
            "borrowed": 0,
            "shed": 0,
            "refused_unauthenticated": 0,
        }
        if not self.enabled:
            return  # exact legacy: config ignored, no counters kept
        if authenticated_control is not True:
            raise ValueError("enabling bulkhead requires authenticated_control=True")
        if not _is_int(total_capacity) or total_capacity <= 0:
            raise ValueError("total_capacity must be a positive int")
        if not isinstance(pools, dict) or not pools:
            raise ValueError("pools must be a non-empty dict name -> (guarantee, hard_cap)")
        parsed: dict[str, tuple[int, int]] = {}
        for name, spec in pools.items():
            if not isinstance(name, str) or not name:
                raise ValueError("pool names must be non-empty strings")
            if (
                not isinstance(spec, (tuple, list))
                or len(spec) != 2
                or not _is_int(spec[0])
                or not _is_int(spec[1])
            ):
                raise ValueError(f"pool {name!r}: spec must be (guarantee:int, hard_cap:int)")
            g, h = spec
            if g < 0 or h < g or h > total_capacity:
                raise ValueError(f"pool {name!r}: need 0 <= guarantee <= hard_cap <= total_capacity")
            parsed[name] = (g, h)
        if sum(g for g, _ in parsed.values()) > total_capacity:
            raise ValueError("sum of guarantees exceeds total_capacity (over-subscribed reserve)")
        self._total_capacity = total_capacity
        self._pools = parsed
        self._in_flight = {name: 0 for name in parsed}

    # -- introspection (enabled only; legacy keeps no state) -------------
    @property
    def total_in_flight(self) -> int:
        return sum(self._in_flight.values())

    def in_flight(self, pool: str) -> int:
        if pool not in self._pools:
            raise ValueError(f"unknown pool {pool!r}")
        return self._in_flight[pool]

    def _unused_guarantee(self, exclude: str | None = None) -> int:
        return sum(
            max(0, g - self._in_flight[name])
            for name, (g, _h) in self._pools.items()
            if name != exclude
        )

    def invariant_holds(self) -> bool:
        if not self.enabled:
            return True
        return self.total_in_flight + self._unused_guarantee() <= self._total_capacity

    # -- operations -------------------------------------------------------
    def acquire(self, pool, authenticated: bool = False) -> Decision:
        if not self.enabled:
            return Decision(True, pool, "legacy")
        if authenticated is not True:
            self.counters["refused_unauthenticated"] += 1
            return Decision(False, pool, "refused")
        if pool not in self._pools:
            raise ValueError(f"unknown pool {pool!r}")
        g, h = self._pools[pool]
        cur = self._in_flight[pool]
        if cur < g:
            self._in_flight[pool] = cur + 1
            self.counters["guaranteed"] += 1
            return Decision(True, pool, "guaranteed")
        if cur < h and self.total_in_flight < self._total_capacity - self._unused_guarantee(exclude=pool):
            self._in_flight[pool] = cur + 1
            self.counters["borrowed"] += 1
            return Decision(True, pool, "borrowed")
        self.counters["shed"] += 1
        return Decision(False, pool, "shed")

    def release(self, pool, authenticated: bool = False) -> None:
        if not self.enabled:
            return
        if authenticated is not True:
            self.counters["refused_unauthenticated"] += 1
            return
        if pool not in self._pools:
            raise ValueError(f"unknown pool {pool!r}")
        if self._in_flight[pool] <= 0:
            raise ValueError(f"release with nothing in flight for pool {pool!r}")
        self._in_flight[pool] -= 1


# ---------------------------------------------------------------------------
# Seeded paired model (labelled emulation, NOT WAN, NOT a measurement).
#
# Two pools share C=32 admission slots; no queueing -- work that cannot
# start immediately is shed (admission model only). Arrivals are Poisson,
# service times exponential, both pre-generated per scenario so the legacy
# arm (shared first-come cap C, no partition) and the bulkhead arm see
# identical arrivals and identical service durations. Bulkhead config:
# sensitive pool A guarantee 12 / hard cap 20, bulk pool B guarantee 8 /
# hard cap 24 (sum of guarantees 20 <= 32; 12 slots of borrowable slack).
# ---------------------------------------------------------------------------

_C = 32
_POOLS = {"A": (12, 20), "B": (8, 24)}
_DURATION = 300.0


def _gen(rng: random.Random, rate_a: float, svc_a: float, rate_b: float, svc_b: float):
    specs = []  # (arrival, pool, service)
    for pool, rate, svc in (("A", rate_a, svc_a), ("B", rate_b, svc_b)):
        t = rng.expovariate(rate)
        while t < _DURATION:
            specs.append((t, pool, rng.expovariate(1.0 / svc)))
            t += rng.expovariate(rate)
    specs.sort(key=lambda s: s[0])
    return specs


def _run_arm(specs, bulkhead: bool):
    gate = (
        BulkheadPartition(
            enabled=True, authenticated_control=True,
            total_capacity=_C, pools=dict(_POOLS),
        )
        if bulkhead
        else None
    )
    arrived = {"A": 0, "B": 0}
    admitted = {"A": 0, "B": 0}
    in_flight = {"A": 0, "B": 0}
    completions = []  # heap of (finish_time, pool)
    busy_slot_seconds = 0.0
    for arrival, pool, service in specs:
        while completions and completions[0][0] <= arrival:
            _finish, done_pool = heapq.heappop(completions)
            in_flight[done_pool] -= 1
            if gate is not None:
                gate.release(done_pool, authenticated=True)
        arrived[pool] += 1
        if gate is not None:
            ok = gate.acquire(pool, authenticated=True).admitted
        else:
            ok = in_flight["A"] + in_flight["B"] < _C
        if ok:
            admitted[pool] += 1
            in_flight[pool] += 1
            busy_slot_seconds += service
            heapq.heappush(completions, (arrival + service, pool))
    out = {
        pool: {
            "arrived": arrived[pool],
            "admitted": admitted[pool],
            "admit_rate": round(admitted[pool] / arrived[pool], 4) if arrived[pool] else None,
        }
        for pool in ("A", "B")
    }
    out["utilisation"] = round(busy_slot_seconds / (_C * _DURATION), 4)
    if gate is not None:
        out["counters"] = dict(gate.counters)
        out["invariant_holds_at_end"] = gate.invariant_holds()
    return out


def _scenario(seed, rate_a, svc_a, rate_b, svc_b):
    specs = _gen(random.Random(seed), rate_a, svc_a, rate_b, svc_b)
    return {"legacy": _run_arm(specs, False), "bulkhead": _run_arm(specs, True)}


def run_paired_model(seed: int = 20261218) -> dict:
    return {
        "seed": seed,
        "label": "seeded emulation, not WAN, not a measurement",
        "config": {"total_capacity": _C, "pools": {k: list(v) for k, v in _POOLS.items()},
                   "duration_s": _DURATION},
        # B floods with long service (offered 80*0.5=40 slots > C), A modest
        # (80*0.1=8 slots, inside its guarantee of 12).
        "noisy_neighbour": _scenario(seed, 80.0, 0.1, 80.0, 0.5),
        # A nearly idle, B floods: reserve protection strands A's guarantee.
        "idle_neighbour": _scenario(seed + 1, 5.0, 0.1, 80.0, 0.5),
        # A bursts far beyond its hard cap (300*0.1=30 offered), B idle:
        # hard cap sheds A while slots sit free.
        "own_burst_capped": _scenario(seed + 2, 300.0, 0.1, 5.0, 0.5),
        # Both inside guarantees: partition should be a no-op.
        "both_quiet": _scenario(seed + 3, 40.0, 0.1, 10.0, 0.5),
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
