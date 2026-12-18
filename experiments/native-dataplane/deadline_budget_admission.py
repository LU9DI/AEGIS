"""Opt-in authenticated deadline-budget admission gate (decision only).

Gap: partial reliability abandons a request locally and cancellation
propagates after the client gives up, but a downstream (e.g. a PIR
replica doing expensive compute) still spends service on queued
requests whose client deadline has already passed or cannot be met.
Nothing propagates the *remaining* budget so the downstream can shed
doomed work before paying for it. This is distinct from a client-side
concurrency limit (bounds in-flight count), a circuit breaker (ejects
a dead replica), a retry budget (caps retry amplification) and CoDel
(drops on queue delay alone, blind to per-request remaining budget
versus service cost).

Mechanism: the client attaches a remaining-budget duration (never an
absolute deadline, so no clock synchronisation is assumed) bound to
the request by authenticated control. At dequeue/admission the gate
sheds when ``queue_wait + margin * service_estimate`` exceeds the
effective budget. The claimed budget is capped at ``max_budget_ms``:
authentication binds the claim to a client, it does not make the
claim honest, so an inflated claim can buy at most the cap.

Legacy behaviour (``enabled=False``, the default) is exact
pass-through: every request is admitted, no state is kept and no
authentication is required. No wiring into sender/RACK/TLP/framing/
``pir_rpc`` and no wire format are defined here.

Fail-closed: enabling requires ``authenticated_control=True`` at
construction. When enabled, a request whose budget is not
authenticated is shed and counted (an unauthenticated budget could be
forged tiny to kill a victim's request or huge to bypass shedding);
likewise only authenticated completions move the service estimate.
Invalid config/inputs and clock regression raise ``ValueError``.
"""

from __future__ import annotations

import heapq
import math
import random
import statistics
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class AdmissionVerdict:
    admit: bool
    reason: str  # legacy|ok|doomed|unauthenticated
    effective_budget_ms: float | None  # None in legacy mode
    needed_ms: float | None


def _positive(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


class DeadlineBudgetGate:
    """Per-downstream admission decision from remaining budget."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        max_budget_ms: float = 1000.0,
        initial_service_estimate_ms: float = 40.0,
        margin: float = 1.0,
        estimate_alpha: float = 0.1,
    ) -> None:
        self._enabled = bool(enabled)
        self._max_budget_ms = _positive("max_budget_ms", max_budget_ms)
        self._estimate_ms = _positive(
            "initial_service_estimate_ms", initial_service_estimate_ms)
        if isinstance(margin, bool) or not isinstance(margin, (int, float)) \
                or not math.isfinite(margin) or margin < 1.0:
            raise ValueError("margin must be a finite number >= 1.0")
        self._margin = float(margin)
        if not (0.0 < estimate_alpha < 1.0):
            raise ValueError("estimate_alpha must be in (0, 1)")
        self._alpha = float(estimate_alpha)
        if self._enabled and not authenticated_control:
            raise ValueError(
                "enabling deadline-budget admission requires "
                "authenticated_control=True")
        self._last_now_ms: float | None = None
        self.admitted = 0
        self.shed_doomed = 0
        self.shed_unauthenticated = 0
        self.capped_claims = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def service_estimate_ms(self) -> float:
        return self._estimate_ms

    def decide(
        self,
        *,
        now_ms: float,
        remaining_budget_ms: float,
        queue_wait_estimate_ms: float = 0.0,
        service_estimate_ms: float | None = None,
        authenticated: bool = False,
    ) -> AdmissionVerdict:
        if not self._enabled:
            return AdmissionVerdict(True, "legacy", None, None)
        if isinstance(now_ms, bool) or not isinstance(now_ms, (int, float)) \
                or not math.isfinite(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a finite number >= 0")
        if self._last_now_ms is not None and now_ms < self._last_now_ms:
            raise ValueError("clock regression")
        self._last_now_ms = float(now_ms)
        budget = _positive("remaining_budget_ms", remaining_budget_ms)
        if isinstance(queue_wait_estimate_ms, bool) \
                or not isinstance(queue_wait_estimate_ms, (int, float)) \
                or not math.isfinite(queue_wait_estimate_ms) \
                or queue_wait_estimate_ms < 0:
            raise ValueError("queue_wait_estimate_ms must be finite and >= 0")
        estimate = self._estimate_ms if service_estimate_ms is None \
            else _positive("service_estimate_ms", service_estimate_ms)
        if not authenticated:
            self.shed_unauthenticated += 1
            return AdmissionVerdict(False, "unauthenticated", None, None)
        effective = min(budget, self._max_budget_ms)
        if budget > self._max_budget_ms:
            self.capped_claims += 1
        needed = float(queue_wait_estimate_ms) + self._margin * estimate
        if needed > effective:
            self.shed_doomed += 1
            return AdmissionVerdict(False, "doomed", effective, needed)
        self.admitted += 1
        return AdmissionVerdict(True, "ok", effective, needed)

    def observe_completion(
        self, *, service_ms: float, authenticated: bool = False
    ) -> bool:
        """Update the service EMA; unauthenticated samples never move it."""
        sample = _positive("service_ms", service_ms)
        if not self._enabled or not authenticated:
            return False
        self._estimate_ms += self._alpha * (sample - self._estimate_ms)
        return True


# ---------------------------------------------------------------- model
# Seeded paired discrete-event emulation. NOT WAN, NOT a measurement:
# one downstream, FIFO queue, c workers. Identical pre-generated request
# specs in both arms. Legacy serves every dequeued request even if its
# deadline already passed (wasted service). The gate arm sheds at
# dequeue when remaining effective budget < margin * service estimate
# (estimate = true mean service; per-request service is lognormal, so
# the estimate is wrong for individual requests by construction).

@dataclass(frozen=True)
class _Spec:
    arrival_ms: float
    service_ms: float
    deadline_ms: float
    claimed_budget_ms: float  # at arrival; liars inflate this
    long_class: bool


def _specs(seed: int, *, rate_per_s: float, duration_s: float,
           mean_service_ms: float, sigma: float, deadline_ms: float,
           degrade: tuple[float, float, float] | None,
           liar_fraction: float, long_fraction: float,
           long_factor: float) -> list[_Spec]:
    rng = random.Random(seed)
    specs: list[_Spec] = []
    t = 0.0
    mu = math.log(mean_service_ms) - sigma * sigma / 2.0
    while True:
        t += rng.expovariate(rate_per_s) * 1000.0
        if t > duration_s * 1000.0:
            break
        service = rng.lognormvariate(mu, sigma)
        long_class = rng.random() < long_fraction
        if long_class:
            service *= long_factor
        if degrade is not None:
            start, end, factor = degrade
            if start * 1000.0 <= t < end * 1000.0:
                service *= factor
        liar = rng.random() < liar_fraction
        # A liar's true deadline is 5x tighter than claimed; the claim
        # sits exactly at the policy cap, so capping cannot expose it.
        # Authentication binds the claim to a client, not to the truth.
        true_deadline = deadline_ms / 5.0 if liar else deadline_ms
        specs.append(_Spec(t, service, t + true_deadline,
                           deadline_ms, long_class))
    return specs


def _run_arm(specs: list[_Spec], *, workers: int, gate: bool,
             mean_service_ms: float, max_budget_ms: float,
             margin: float) -> dict:
    queue: deque[_Spec] = deque()
    busy_until: list[tuple[float, float]] = []  # heap (free time, service)
    idx = 0
    now = 0.0
    shed = 0
    latencies: list[float] = []
    counts = {"success": 0, "wasted_ms": 0.0, "long_total": 0,
              "long_success": 0, "short_total": 0, "short_success": 0}
    estimate_ms = mean_service_ms  # EMA of completed service, gate arm

    def try_start() -> None:
        nonlocal shed, estimate_ms
        while queue and len(busy_until) < workers:
            spec = queue[0]
            if gate:
                effective_deadline = spec.arrival_ms + min(
                    spec.claimed_budget_ms, max_budget_ms)
                if now + margin * estimate_ms > effective_deadline:
                    queue.popleft()
                    shed += 1
                    continue
            queue.popleft()
            finish = now + spec.service_ms
            heapq.heappush(busy_until, (finish, spec.service_ms))
            if finish <= spec.deadline_ms:
                latencies.append(finish - spec.arrival_ms)
                counts["success"] += 1
                counts["long_success" if spec.long_class
                       else "short_success"] += 1
            else:
                counts["wasted_ms"] += spec.service_ms

    while idx < len(specs) or queue or busy_until:
        next_arrival = specs[idx].arrival_ms if idx < len(specs) else math.inf
        next_free = busy_until[0][0] if busy_until else math.inf
        if queue and len(busy_until) < workers:
            try_start()
            continue
        now = min(next_arrival, next_free)
        while busy_until and busy_until[0][0] <= now:
            _, done_service = heapq.heappop(busy_until)
            if gate:  # estimate learns only at completion, as in reality
                estimate_ms += 0.05 * (done_service - estimate_ms)
        while idx < len(specs) and specs[idx].arrival_ms <= now:
            counts["long_total" if specs[idx].long_class
                   else "short_total"] += 1
            queue.append(specs[idx])
            idx += 1
        try_start()
    n = len(specs)
    return {
        "n": n,
        "success_rate": counts["success"] / n if n else 0.0,
        "wasted_service_s": counts["wasted_ms"] / 1000.0,
        "shed_rate": shed / n if n else 0.0,
        "mean_success_latency_ms": statistics.fmean(latencies) if latencies else None,
        "long_success_rate": (counts["long_success"] / counts["long_total"])
        if counts["long_total"] else None,
        "short_success_rate": (counts["short_success"] / counts["short_total"])
        if counts["short_total"] else None,
    }


_SCENARIOS = {
    # name: kwargs overriding defaults
    "healthy": {},
    "degrade_x4_10s": {"degrade": (5.0, 15.0, 4.0)},
    "heavy_tail_sigma1.5": {"sigma": 1.5, "degrade": (5.0, 15.0, 4.0)},
    "liars_30pct": {"degrade": (5.0, 15.0, 4.0), "liar_fraction": 0.3},
    "long_class_10pct_x5": {"degrade": (5.0, 15.0, 4.0),
                            "long_fraction": 0.1, "long_factor": 5.0},
}


def run_paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    """Median paired results per scenario; emulation only, not WAN."""
    base = dict(rate_per_s=80.0, duration_s=20.0, mean_service_ms=40.0,
                sigma=0.5, deadline_ms=1000.0, degrade=None,
                liar_fraction=0.0, long_fraction=0.0, long_factor=1.0)
    out: dict = {"seed": seed, "trials": trials, "scenarios": {}}
    for name, override in _SCENARIOS.items():
        kw = {**base, **override}
        arms: dict[str, list[dict]] = {"legacy": [], "gate": []}
        for trial in range(trials):
            specs = _specs(seed + trial, **kw)
            for arm, gate in (("legacy", False), ("gate", True)):
                arms[arm].append(_run_arm(
                    specs, workers=4, gate=gate,
                    mean_service_ms=kw["mean_service_ms"],
                    max_budget_ms=kw["deadline_ms"], margin=1.0))
        summary = {}
        for arm, rows in arms.items():
            summary[arm] = {
                key: (statistics.median(
                    [r[key] for r in rows if r[key] is not None])
                    if any(r[key] is not None for r in rows) else None)
                for key in rows[0] if key != "n"
            }
            summary[arm]["n_median"] = statistics.median([r["n"] for r in rows])
        out["scenarios"][name] = summary
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2))
