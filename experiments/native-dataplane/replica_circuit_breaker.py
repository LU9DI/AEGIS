"""Opt-in per-replica circuit breaker (outlier ejection) for AEGIS.

Clean-room decision logic only: no wiring into ``pir_rpc``, the sender,
RACK/TLP or framing, and no wire format.  The problem it addresses is the
one a straggler hedge (first-k) cannot: once a PIR replica / downstream
relay is *down*, every subsequent request still pays the full RPC timeout
(``RPC_READ_TIMEOUT_SECONDS = 5.0`` in ``pir_rpc.py``) against the dead
replica before falling back, and the retry/hedge load lands on the replica
least able to absorb it.  A breaker ejects the replica after authenticated
failure evidence, fast-skips it during a cooldown, and readmits it through
a single half-open probe.

Contract
--------
* ``enabled=False`` (default) is the legacy behaviour exactly: every
  attempt is admitted, outcomes are ignored, no authentication is asked.
* Enabling requires ``authenticated_feedback=True`` at construction and
  ``authenticated=True`` on every recorded outcome.  Unauthenticated
  feedback could otherwise eject a healthy replica (a one-packet DoS), so
  it is refused, counted, and leaves state untouched (fail-closed).
* Opening needs failure *evidence*: ``failure_threshold`` consecutive
  failures, or a failure ratio >= ``failure_rate`` over the last
  ``window_size`` outcomes once ``min_samples`` exist.  A success resets
  the consecutive counter.  Slow-but-succeeding replicas never open the
  breaker -- latency-based ejection is deliberately out of scope.
* While open, attempts are denied until the cooldown elapses; then the
  breaker is half-open and admits at most ``probe_budget`` concurrent
  probes.  A probe success closes it (cooldown resets); a probe failure
  reopens it with the cooldown multiplied by ``cooldown_multiplier``
  (capped at ``max_cooldown_s``).  Outcomes from attempts admitted before
  the breaker opened are *stale*: counted, but they neither close an open
  breaker nor extend its cooldown.  A probe that never reports loses its
  slot after ``probe_lease_s`` so half-open cannot wedge.
* ``ReplicaBreakerPool`` adds the panic guard (Envoy-style
  ``max_ejection_percent``): at most ``max_open_fraction`` of the pool
  (floor of one) may be open at once.  An opening beyond that is
  suppressed and counted, and the replica must re-earn the threshold --
  when everything is failing, fast-failing everything is worse than
  still trying one replica.
* Time is caller-supplied monotonic seconds; regressions are refused.

The seeded paired model at the bottom is labelled emulation, not WAN:
identical pre-generated request specs run through legacy / breaker /
oracle arms in a discrete-event simulation.
"""

from __future__ import annotations

import heapq
import json
import math
import random
import statistics
from collections import deque
from dataclasses import dataclass

CLOSED = "closed"
OPEN = "open"
HALF_OPEN = "half_open"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    state: str
    probe_id: int | None = None
    reason: str = ""


def _check_number(name: str, value: object, lo: float, hi: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    v = float(value)
    if not math.isfinite(v) or not lo <= v <= hi:
        raise ValueError(f"{name} must be within {lo}..{hi}")
    return v


def _check_int(name: str, value: object, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise ValueError(f"{name} must be an int within {lo}..{hi}")
    return value


class ReplicaCircuitBreaker:
    """Breaker for one replica/downstream.  See module docstring."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        failure_threshold: int = 5,
        window_size: int = 20,
        min_samples: int = 10,
        failure_rate: float = 0.5,
        cooldown_s: float = 5.0,
        max_cooldown_s: float = 60.0,
        cooldown_multiplier: float = 2.0,
        probe_budget: int = 1,
        probe_lease_s: float = 10.0,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        self.enabled = enabled
        if enabled and authenticated_feedback is not True:
            raise ValueError(
                "enabling the breaker requires authenticated_feedback=True"
            )
        self.failure_threshold = _check_int("failure_threshold", failure_threshold, 1, 10_000)
        self.window_size = _check_int("window_size", window_size, 1, 100_000)
        self.min_samples = _check_int("min_samples", min_samples, 1, self.window_size)
        self.failure_rate = _check_number("failure_rate", failure_rate, 0.01, 1.0)
        self.cooldown_s = _check_number("cooldown_s", cooldown_s, 0.001, 86_400.0)
        self.max_cooldown_s = _check_number(
            "max_cooldown_s", max_cooldown_s, self.cooldown_s, 86_400.0
        )
        self.cooldown_multiplier = _check_number(
            "cooldown_multiplier", cooldown_multiplier, 1.0, 100.0
        )
        self.probe_budget = _check_int("probe_budget", probe_budget, 1, 1_000)
        self.probe_lease_s = _check_number("probe_lease_s", probe_lease_s, 0.001, 86_400.0)

        self._state = CLOSED
        self._consecutive_failures = 0
        self._window: deque[bool] = deque(maxlen=self.window_size)
        self._opened_at: float | None = None
        self._current_cooldown = self.cooldown_s
        self._probes: dict[int, float] = {}  # probe_id -> admitted_at
        self._next_probe_id = 1
        self._last_now: float | None = None
        # Pool panic guard: callable returning True if opening is allowed.
        self.open_guard = None
        self._stats = {
            "admitted": 0,
            "denied_open": 0,
            "denied_half_open": 0,
            "probes_admitted": 0,
            "probe_lease_expired": 0,
            "opened": 0,
            "open_suppressed": 0,
            "closed_after_probe": 0,
            "reopened_after_probe": 0,
            "stale_outcomes": 0,
            "unauthenticated_refused": 0,
            "time_regressions": 0,
        }

    # -- internals ---------------------------------------------------------
    def _now(self, now: float) -> float:
        t = _check_number("now", now, 0.0, 1e15)
        if self._last_now is not None and t < self._last_now:
            self._stats["time_regressions"] += 1
            raise ValueError("now must be non-decreasing (monotonic clock)")
        self._last_now = t
        return t

    @property
    def state(self) -> str:
        return self._state if self.enabled else CLOSED

    def stats(self) -> dict:
        return dict(self._stats)

    def _try_open(self, now: float) -> bool:
        if self.open_guard is not None and not self.open_guard():
            self._stats["open_suppressed"] += 1
            # Must re-earn the threshold; no instant re-trigger.
            self._consecutive_failures = 0
            self._window.clear()
            return False
        self._state = OPEN
        self._opened_at = now
        self._consecutive_failures = 0
        self._window.clear()
        self._probes.clear()
        self._stats["opened"] += 1
        return True

    # -- API ---------------------------------------------------------------
    def admit(self, now: float) -> Decision:
        t = self._now(now)
        if not self.enabled:
            return Decision(True, CLOSED, reason="legacy_off")
        if self._state == OPEN:
            assert self._opened_at is not None
            if t - self._opened_at < self._current_cooldown:
                self._stats["denied_open"] += 1
                return Decision(False, OPEN, reason="cooldown")
            self._state = HALF_OPEN
        if self._state == HALF_OPEN:
            expired = [
                pid for pid, at in self._probes.items() if t - at >= self.probe_lease_s
            ]
            for pid in expired:
                del self._probes[pid]
                self._stats["probe_lease_expired"] += 1
            if len(self._probes) >= self.probe_budget:
                self._stats["denied_half_open"] += 1
                return Decision(False, HALF_OPEN, reason="probe_budget")
            pid = self._next_probe_id
            self._next_probe_id += 1
            self._probes[pid] = t
            self._stats["probes_admitted"] += 1
            self._stats["admitted"] += 1
            return Decision(True, HALF_OPEN, probe_id=pid, reason="probe")
        self._stats["admitted"] += 1
        return Decision(True, CLOSED)

    def record_outcome(
        self,
        now: float,
        *,
        success: bool,
        authenticated: bool = False,
        probe_id: int | None = None,
    ) -> str:
        t = self._now(now)
        if not isinstance(success, bool):
            raise ValueError("success must be bool")
        if not self.enabled:
            return CLOSED  # legacy: outcomes ignored entirely
        if authenticated is not True:
            self._stats["unauthenticated_refused"] += 1
            raise PermissionError("breaker feedback must be authenticated")

        if self._state == HALF_OPEN and probe_id in self._probes:
            del self._probes[probe_id]
            if success:
                self._state = CLOSED
                self._current_cooldown = self.cooldown_s
                self._consecutive_failures = 0
                self._window.clear()
                self._probes.clear()
                self._stats["closed_after_probe"] += 1
            else:
                self._current_cooldown = min(
                    self.max_cooldown_s,
                    self._current_cooldown * self.cooldown_multiplier,
                )
                self._stats["reopened_after_probe"] += 1
                # Reopening an already-ejected replica is not a *new*
                # ejection, so the pool panic guard does not apply.
                self._state = OPEN
                self._opened_at = t
                self._probes.clear()
            return self._state

        if self._state != CLOSED:
            # Attempt admitted before ejection reporting late: it must
            # neither resurrect nor extend the cooldown.
            self._stats["stale_outcomes"] += 1
            return self._state

        self._window.append(success)
        if success:
            self._consecutive_failures = 0
            return self._state
        self._consecutive_failures += 1
        window_trips = (
            len(self._window) >= self.min_samples
            and (len(self._window) - sum(self._window)) / len(self._window)
            >= self.failure_rate
        )
        if self._consecutive_failures >= self.failure_threshold or window_trips:
            self._try_open(t)
        return self._state


class ReplicaBreakerPool:
    """One breaker per replica plus the max-open (panic) guard."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        max_open_fraction: float = 0.5,
        **breaker_kwargs,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        self.enabled = enabled
        if enabled and authenticated_feedback is not True:
            raise ValueError("enabling the pool requires authenticated_feedback=True")
        self._authenticated_feedback = authenticated_feedback
        self.max_open_fraction = _check_number(
            "max_open_fraction", max_open_fraction, 0.01, 1.0
        )
        self._breaker_kwargs = breaker_kwargs
        # Validate breaker config eagerly even before any registration.
        ReplicaCircuitBreaker(
            enabled=enabled,
            authenticated_feedback=authenticated_feedback,
            **breaker_kwargs,
        )
        self._breakers: dict[str, ReplicaCircuitBreaker] = {}
        self._unknown_refused = 0

    def register(self, replica_id: str) -> None:
        if not isinstance(replica_id, str) or not replica_id:
            raise ValueError("replica_id must be a non-empty string")
        if replica_id in self._breakers:
            raise ValueError(f"duplicate replica {replica_id!r}")
        breaker = ReplicaCircuitBreaker(
            enabled=self.enabled,
            authenticated_feedback=self._authenticated_feedback,
            **self._breaker_kwargs,
        )
        breaker.open_guard = lambda b=breaker: self._opening_allowed(b)
        self._breakers[replica_id] = breaker

    def _opening_allowed(self, candidate: ReplicaCircuitBreaker) -> bool:
        n = len(self._breakers)
        max_open = max(1, math.floor(self.max_open_fraction * n))
        open_now = sum(
            1 for b in self._breakers.values() if b is not candidate and b.state != CLOSED
        )
        return open_now < max_open

    def _get(self, replica_id: str) -> ReplicaCircuitBreaker:
        try:
            return self._breakers[replica_id]
        except KeyError:
            self._unknown_refused += 1
            raise KeyError(f"unknown replica {replica_id!r}") from None

    def admit(self, replica_id: str, now: float) -> Decision:
        return self._get(replica_id).admit(now)

    def record_outcome(self, replica_id: str, now: float, **kwargs) -> str:
        return self._get(replica_id).record_outcome(now, **kwargs)

    def state(self, replica_id: str) -> str:
        return self._get(replica_id).state

    def stats(self) -> dict:
        return {
            "unknown_refused": self._unknown_refused,
            "replicas": {rid: b.stats() for rid, b in sorted(self._breakers.items())},
        }


# ---------------------------------------------------------------------------
# Seeded paired model (emulation, not WAN)
#
# Two replicas: primary A (preferred) and fallback B.  A request tries A
# (unless the arm skips it), and on A failure/timeout falls back to B.
# Identical pre-generated specs (arrivals, service times, failure rolls)
# are replayed through legacy / breaker / oracle arms in discrete-event
# time, so breaker decisions only see outcomes that have actually
# completed -- concurrent requests already in flight to a dying replica
# are not retroactively saved.
# ---------------------------------------------------------------------------

TIMEOUT_MS = 1000.0  # model RPC timeout; pir_rpc.py default is 5 s


@dataclass
class _Spec:
    arrival_s: float
    a_service_ms: float
    b_service_ms: float
    a_fail_roll: float


@dataclass
class _Scenario:
    name: str
    duration_s: float
    arrival_interval_s: float
    a_down: tuple[float, float] | None = None  # [start, end) seconds
    b_down: tuple[float, float] | None = None
    a_partial_fail_rate: float = 0.0
    a_service_ms: float = 20.0
    b_service_ms: float = 80.0


def _make_specs(rng: random.Random, sc: _Scenario) -> list[_Spec]:
    specs = []
    t = 0.0
    while t < sc.duration_s:
        specs.append(
            _Spec(
                arrival_s=t,
                a_service_ms=sc.a_service_ms * rng.uniform(0.8, 1.2),
                b_service_ms=sc.b_service_ms * rng.uniform(0.8, 1.2),
                a_fail_roll=rng.random(),
            )
        )
        t += sc.arrival_interval_s * rng.uniform(0.7, 1.3)
    return specs


def _a_fails(sc: _Scenario, spec: _Spec, start_s: float) -> bool:
    if sc.a_down and sc.a_down[0] <= start_s < sc.a_down[1]:
        return True
    return spec.a_fail_roll < sc.a_partial_fail_rate


def _run_arm(sc: _Scenario, specs: list[_Spec], arm: str) -> dict:
    pool = None
    if arm == "breaker":
        pool = ReplicaBreakerPool(
            enabled=True,
            authenticated_feedback=True,
            max_open_fraction=0.5,
            failure_threshold=5,
            window_size=20,
            min_samples=10,
            failure_rate=0.5,
            cooldown_s=5.0,
            max_cooldown_s=30.0,
            probe_budget=1,
            probe_lease_s=10.0,
        )
        pool.register("A")
        pool.register("B")

    latencies_ms: list[float] = []
    successes = 0
    attempts_a = 0
    attempts_a_while_down = 0
    attempts_b = 0
    events: list[tuple] = []
    seq = 0

    def push(time_s: float, kind: str, idx: int, payload=None) -> None:
        nonlocal seq
        heapq.heappush(events, (time_s, seq, kind, idx, payload))
        seq += 1

    for i, spec in enumerate(specs):
        push(spec.arrival_s, "arrival", i)

    def start_b(now: float, idx: int) -> None:
        nonlocal attempts_b
        spec = specs[idx]
        if pool is not None:
            decision = pool.admit("B", now)
            if not decision.allowed:
                latencies_ms.append((now - spec.arrival_s) * 1000.0)
                return  # fast-fail, no success
            probe_id = decision.probe_id
        else:
            probe_id = None
        attempts_b += 1
        b_fails = bool(sc.b_down and sc.b_down[0] <= now < sc.b_down[1])
        dur = TIMEOUT_MS if b_fails else spec.b_service_ms
        push(now + dur / 1000.0, "b_done", idx, (not b_fails, probe_id))

    while events:
        now, _, kind, idx, payload = heapq.heappop(events)
        spec = specs[idx]
        if kind == "arrival":
            try_a = True
            probe_id = None
            if arm == "oracle" and sc.a_down and sc.a_down[0] <= now < sc.a_down[1]:
                try_a = False
            elif pool is not None:
                decision = pool.admit("A", now)
                try_a = decision.allowed
                probe_id = decision.probe_id
            if not try_a:
                start_b(now, idx)
                continue
            attempts_a += 1
            fails = _a_fails(sc, spec, now)
            if fails:
                attempts_a_while_down += 1
            dur = TIMEOUT_MS if fails else spec.a_service_ms
            push(now + dur / 1000.0, "a_done", idx, (not fails, probe_id))
        elif kind == "a_done":
            success, probe_id = payload
            if pool is not None:
                pool.record_outcome(
                    "A", now, success=success, authenticated=True, probe_id=probe_id
                )
            if success:
                successes += 1
                latencies_ms.append((now - spec.arrival_s) * 1000.0)
            else:
                start_b(now, idx)
        elif kind == "b_done":
            success, probe_id = payload
            if pool is not None:
                pool.record_outcome(
                    "B", now, success=success, authenticated=True, probe_id=probe_id
                )
            if success:
                successes += 1
            latencies_ms.append((now - spec.arrival_s) * 1000.0)

    latencies_ms.sort()
    n = len(latencies_ms)
    return {
        "requests": n,
        "mean_ms": statistics.fmean(latencies_ms),
        "p95_ms": latencies_ms[min(n - 1, int(0.95 * n))],
        "success_rate": successes / n if n else 0.0,
        "attempts_a": attempts_a,
        "attempts_a_while_down": attempts_a_while_down,
        "attempts_b": attempts_b,
    }


SCENARIOS = [
    # A dies for 10 s of a 20 s run at 20 req/s; B is 4x slower.
    _Scenario("sustained_outage", 20.0, 0.05, a_down=(2.0, 12.0)),
    # A blips for 1 s -- long enough to open, short vs the 5 s
    # cooldown, which then skips a healthy A for the slower B.
    _Scenario("transient_blip", 20.0, 0.05, a_down=(2.0, 3.0)),
    # A fails half its requests indefinitely (window-ratio territory).
    _Scenario("partial_failure_50pct", 20.0, 0.05, a_partial_fail_rate=0.5),
    # Both down: panic guard must keep one replica being tried.
    _Scenario("all_down", 20.0, 0.05, a_down=(2.0, 25.0), b_down=(2.0, 25.0)),
    # 0.5 req/s: recovery is only noticed on a later arrival/probe.
    _Scenario("low_traffic_outage", 60.0, 2.0, a_down=(4.0, 14.0)),
    # A is 20x slower than B but always succeeds: breaker never opens.
    _Scenario(
        "slow_but_succeeding", 20.0, 0.05, a_service_ms=400.0, b_service_ms=20.0
    ),
    # Healthy baseline: breaker must be a no-op.
    _Scenario("healthy", 20.0, 0.05),
]


def run_paired_model(seed: int = 20261218, trials: int = 40) -> dict:
    out: dict = {
        "label": "seeded discrete-event emulation, not WAN",
        "seed": seed,
        "trials": trials,
        "timeout_ms": TIMEOUT_MS,
        "scenarios": {},
    }
    for sc in SCENARIOS:
        per_arm: dict[str, list[dict]] = {"legacy": [], "breaker": [], "oracle": []}
        for trial in range(trials):
            rng = random.Random(seed + trial)
            specs = _make_specs(rng, sc)
            for arm in per_arm:
                per_arm[arm].append(_run_arm(sc, specs, arm))
        out["scenarios"][sc.name] = {
            arm: {
                key: statistics.median(run[key] for run in runs)
                for key in runs[0]
            }
            for arm, runs in per_arm.items()
        }
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
