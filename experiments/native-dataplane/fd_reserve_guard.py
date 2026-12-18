"""Opt-in file-descriptor reserve guard for the authenticated control plane.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc or any accept loop, no wire format, no I/O, no cryptography, and it
never opens a descriptor itself: the caller asks before accepting/opening and
hands the token back on close. This module only decides admission against a
declared slot budget that mirrors the process descriptor limit.

Problem: a process has a finite descriptor budget (EMFILE). Data-plane and
pre-auth peer connections are attacker-influenced in count and holding time
(slow-hold / idle-connection floods), so a single first-come pool lets them
occupy every slot -- after which the authenticated control plane cannot even
accept the connection that would drain, rotate, or shut the node down, and
internal opens (logs, state files, PIR discovery) fail with the same EMFILE.
Neighbours bound other things: credit partition (night46) bounds in-flight
bytes/credit per class, adaptive concurrency (night50) bounds concurrent
work by latency signal, deadline admission (night51) bounds queueing time,
client puzzle (night54) bounds pre-auth cost, control policer (night45)
bounds control rate. None reserves *descriptor slots* that only authenticated
control may use. Grep of the night1-67 manifests for
``descriptor|socket|EMFILE|ulimit|open files`` = 0 slices.

Decision, when enabled (fail-closed; a deny refuses only that acquire):
- Construction requires ``authenticated_control=True``; the budget/reserve is
  a security knob, so enabling it is an authenticated control decision.
  Config is validated strictly: ``8 <= total_slots <= 1_000_000``,
  ``1 <= reserve_slots`` and ``reserve_slots * 2 <= total_slots`` (a reserve
  above half the budget is treated as misconfiguration, not policy).
- Two lanes: ``data`` may use at most ``total_slots - reserve_slots`` slots;
  ``control`` may use any slot, including the reserve. The reserve is thus
  idle capacity data can never take, not a separate pool control is confined
  to.
- The ``control`` lane requires ``authenticated_peer=True`` on every acquire:
  claiming the lane without authentication is denied, never silently demoted
  to data (demotion would hide a caller bug and still consume a data slot).
- Every admitted acquire returns an opaque single-use token; ``release``
  frees exactly that slot exactly once. Unknown, forged, or double-released
  tokens free nothing and return ``False`` -- release forgery cannot inflate
  capacity beyond the budget.
- Malformed types at the API boundary (unknown lane, non-bool flags,
  non-int config) raise ValueError when enabled; capacity/lane violations
  return deny decisions instead of raising.

Default ``enabled=False`` is exact legacy: every acquire is admitted exactly
as the caller does today (single first-come pool bounded only by the OS),
every input is ignored, no token is issued, release is a no-op, and no
counters are kept.

Known costs, modelled below: the reserve is idle whenever control is quiet,
so legit data is refused at ``total - reserve`` even with slots physically
free (quantified, not hidden); within the data lane there is no fairness, so
a slow-hold flood still starves legit data inside the non-reserve pool; and
an authenticated-but-compromised control peer can occupy the reserve itself
-- authentication gates the lane, it does not make its holder benign. Rate,
fairness, puzzle cost, and authentication remain separate slices.
"""

from __future__ import annotations

import heapq
import random
from dataclasses import dataclass, field

__all__ = ["FdReserveGuard", "FdDecision", "run_paired_model"]

_LANES = ("data", "control")


@dataclass(frozen=True)
class FdDecision:
    admitted: bool
    reason: str  # "admit" or a deny_* reason
    token: int | None = None  # single-use release token when admitted+enabled


@dataclass
class FdReserveGuard:
    enabled: bool = False
    authenticated_control: bool = False
    total_slots: int = 1024
    reserve_slots: int = 64
    _in_use: dict = field(default_factory=lambda: {"data": 0, "control": 0})
    _live: dict = field(default_factory=dict)  # token -> lane
    _next_token: int = 1
    counters: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.enabled:
            return  # exact legacy: config is not even validated
        if self.authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        for name, value in (("total_slots", self.total_slots),
                            ("reserve_slots", self.reserve_slots)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an int")
        if not 8 <= self.total_slots <= 1_000_000:
            raise ValueError("total_slots out of sane range")
        if self.reserve_slots < 1 or self.reserve_slots * 2 > self.total_slots:
            raise ValueError("reserve_slots must be >=1 and <= total_slots/2")

    def _deny(self, reason: str) -> FdDecision:
        self.counters[reason] = self.counters.get(reason, 0) + 1
        return FdDecision(False, reason)

    def acquire(self, lane, authenticated_peer=False) -> FdDecision:
        if not self.enabled:
            return FdDecision(True, "admit")  # legacy: inputs ignored
        if lane not in _LANES:
            raise ValueError(f"unknown lane: {lane!r}")
        if not isinstance(authenticated_peer, bool):
            raise ValueError("authenticated_peer must be bool")
        if lane == "control" and not authenticated_peer:
            return self._deny("deny_unauthenticated_control_lane")
        total_in_use = self._in_use["data"] + self._in_use["control"]
        if lane == "data" and self._in_use["data"] >= (
                self.total_slots - self.reserve_slots):
            # Data ceiling reached even if the reserve sits idle: that idle
            # capacity is the point, and its cost is counted separately.
            if total_in_use < self.total_slots:
                self.counters["data_denied_reserve_idle"] = (
                    self.counters.get("data_denied_reserve_idle", 0) + 1)
            return self._deny("deny_data_ceiling")
        if total_in_use >= self.total_slots:
            return self._deny("deny_budget_exhausted")
        token = self._next_token
        self._next_token += 1
        self._live[token] = lane
        self._in_use[lane] += 1
        self.counters[f"admit_{lane}"] = self.counters.get(f"admit_{lane}", 0) + 1
        return FdDecision(True, "admit", token)

    def release(self, token) -> bool:
        if not self.enabled:
            return True  # legacy no-op
        lane = self._live.pop(token, None) if isinstance(token, int) \
            and not isinstance(token, bool) else None
        if lane is None:
            self.counters["release_unknown_token"] = (
                self.counters.get("release_unknown_token", 0) + 1)
            return False
        self._in_use[lane] -= 1
        return True

    def in_use(self, lane=None) -> int:
        if lane is None:
            return self._in_use["data"] + self._in_use["control"]
        if lane not in _LANES:
            raise ValueError(f"unknown lane: {lane!r}")
        return self._in_use[lane]


def _generate_stream(seed=20261218, arrivals=20000):
    """One seeded arrival stream shared by both arms (paired).

    Kinds: legit data (short hold), attacker data slow-hold flood (long
    hold), legit authenticated control (short hold), compromised
    authenticated control (long hold, small share -- the residual).
    Holds are exponential draws in ticks; one arrival per tick.
    """
    rng = random.Random(seed)
    stream = []
    for tick in range(arrivals):
        r = rng.random()
        if r < 0.55:
            kind, mean_hold = "legit_data", 20.0
        elif r < 0.90:
            kind, mean_hold = "attacker_data", 400.0
        elif r < 0.99:
            kind, mean_hold = "legit_control", 5.0
        else:
            kind, mean_hold = "compromised_control", 400.0
        hold = max(1, int(rng.expovariate(1.0 / mean_hold)))
        stream.append((tick, kind, hold))
    return stream


def run_paired_model(seed=20261218, arrivals=20000, total_slots=100,
                     reserve_slots=16):
    """Seeded policy emulation, NOT WAN and NOT a measurement.

    Legacy arm: single first-come pool of ``total_slots`` (the OS limit is
    the only bound). Guard arm: the real FdReserveGuard with the same total
    and a reserve only authenticated control may use. Same stream both arms.
    """
    stream = _generate_stream(seed, arrivals)
    kinds = ("legit_data", "attacker_data", "legit_control",
             "compromised_control")

    # Legacy arm.
    legacy = {k: [0, 0] for k in kinds}  # kind -> [admitted, total]
    expiry = []  # heap of expiry ticks
    in_use = 0
    for tick, kind, hold in stream:
        while expiry and expiry[0] <= tick:
            heapq.heappop(expiry)
            in_use -= 1
        legacy[kind][1] += 1
        if in_use < total_slots:
            in_use += 1
            heapq.heappush(expiry, tick + hold)
            legacy[kind][0] += 1

    # Guard arm (real guard object).
    guard = FdReserveGuard(enabled=True, authenticated_control=True,
                           total_slots=total_slots,
                           reserve_slots=reserve_slots)
    guarded = {k: [0, 0] for k in kinds}
    expiry = []  # heap of (expiry tick, token)
    for tick, kind, hold in stream:
        while expiry and expiry[0][0] <= tick:
            _, token = heapq.heappop(expiry)
            guard.release(token)
        guarded[kind][1] += 1
        lane = "control" if kind.endswith("control") else "data"
        decision = guard.acquire(lane, authenticated_peer=(lane == "control"))
        if decision.admitted:
            heapq.heappush(expiry, (tick + hold, decision.token))
            guarded[kind][0] += 1

    def rates(table):
        return {k: {"admitted": a, "total": t,
                    "rate": round(a / t, 4) if t else None}
                for k, (a, t) in table.items()}

    return {
        "model": "seeded policy emulation, NOT WAN, NOT measurement",
        "seed": seed, "arrivals": arrivals,
        "total_slots": total_slots, "reserve_slots": reserve_slots,
        "mix": {"legit_data": 0.55, "attacker_data_slow_hold": 0.35,
                "legit_control": 0.09, "compromised_control": 0.01},
        "mean_hold_ticks": {"legit_data": 20, "attacker_data": 400,
                            "legit_control": 5, "compromised_control": 400},
        "legacy": rates(legacy),
        "guard": rates(guarded),
        "guard_counters": dict(sorted(guard.counters.items())),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
