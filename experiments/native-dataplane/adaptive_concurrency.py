"""Opt-in adaptive concurrency limit per downstream (clean-room, gradient-style).

Decision only: admit/release accounting for in-flight requests to one
downstream. No wiring into sender/RACK/TLP/framing/pir_rpc, no wire format.

Legacy behaviour (``enabled=False``, the default) is exact pass-through:
every acquire is admitted, releases change nothing, no state is kept and
no authentication is required.

When enabled, the limit adapts from authenticated completion RTTs in the
spirit of gradient algorithms (cf. Netflix concurrency-limits, re-derived
here, not a port):

    gradient = clamp(1 + 0.2 * (1 - rtt_ema / rtt_min), 0.5, 1.0)
    target   = limit * gradient + max(1, 0.05 * limit)  # queue allowance
    limit   += (target - limit) / limit            # ~1 step per RTT

``rtt_min`` tracks the fastest observed completion, ageing upward slowly
so a permanent base-RTT shift does not pin the gradient at its floor
forever. A dropped/timed-out request multiplies the limit by 0.9.

Fail-closed: enabling requires ``authenticated_feedback=True`` at
construction (a forged fast RTT would inflate the limit and re-open the
flood the limiter exists to prevent; a forged slow RTT would strangle a
healthy downstream). An unauthenticated completion still decrements the
in-flight count (the request did finish; leaking the slot would deadlock
the limiter) but never moves the limit or ``rtt_min``, and is counted.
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
class ReleaseVerdict:
    limit: float
    inflight: int
    adapted: bool  # False for unauthenticated / disabled releases


class AdaptiveConcurrencyLimiter:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        initial_limit: float = 20.0,
        min_limit: float = 1.0,
        max_limit: float = 1000.0,
        drop_backoff: float = 0.9,
        rtt_min_up_alpha: float = 0.005,
        rtt_min_down_alpha: float = 0.02,
    ) -> None:
        for name, value in (
            ("initial_limit", initial_limit),
            ("min_limit", min_limit),
            ("max_limit", max_limit),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if min_limit > initial_limit or initial_limit > max_limit:
            raise ValueError("require min_limit <= initial_limit <= max_limit")
        if not (0.0 < drop_backoff < 1.0):
            raise ValueError("drop_backoff must be in (0, 1)")
        for name, value in (
            ("rtt_min_up_alpha", rtt_min_up_alpha),
            ("rtt_min_down_alpha", rtt_min_down_alpha),
        ):
            if not (0.0 < value < 1.0):
                raise ValueError(f"{name} must be in (0, 1)")
        if enabled and not authenticated_feedback:
            raise ValueError(
                "enabling requires authenticated_feedback=True: "
                "unauthenticated RTTs must not move the limit"
            )
        self.enabled = enabled
        self._min_limit = float(min_limit)
        self._max_limit = float(max_limit)
        self._drop_backoff = float(drop_backoff)
        self._up_alpha = float(rtt_min_up_alpha)
        self._down_alpha = float(rtt_min_down_alpha)
        self._limit = float(initial_limit)
        self._inflight = 0
        self._rtt_min: float | None = None
        self._rtt_ema: float | None = None
        self._last_now: float | None = None
        self.unauthenticated_releases = 0
        self.drops = 0
        self.rejected_acquires = 0

    # -- introspection -------------------------------------------------
    @property
    def limit(self) -> float:
        return self._limit

    @property
    def inflight(self) -> int:
        return self._inflight

    @property
    def rtt_min(self) -> float | None:
        return self._rtt_min

    def _check_time(self, now: float) -> None:
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or not math.isfinite(now):
            raise ValueError("now must be a finite number")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        self._last_now = float(now)

    # -- decision API --------------------------------------------------
    def try_acquire(self, now: float) -> bool:
        """Admit one request if in-flight is below the current limit."""
        self._check_time(now)
        if not self.enabled:
            return True  # legacy exact: unbounded, no state
        if self._inflight < math.floor(self._limit):
            self._inflight += 1
            return True
        self.rejected_acquires += 1
        return False

    def release(
        self,
        now: float,
        rtt_s: float | None = None,
        *,
        authenticated: bool = True,
        dropped: bool = False,
    ) -> ReleaseVerdict:
        """Report one finished request.

        ``rtt_s`` is the send-to-complete time for a successful request;
        pass ``dropped=True`` (and no RTT) for a timeout/drop. Exactly
        one of the two must be given when enabled and authenticated.
        """
        self._check_time(now)
        if not self.enabled:
            return ReleaseVerdict(self._limit, 0, adapted=False)
        if self._inflight <= 0:
            raise ValueError("release without a matching acquire")
        if not authenticated:
            # Slot is freed (the request finished) but nothing adapts.
            self._inflight -= 1
            self.unauthenticated_releases += 1
            return ReleaseVerdict(self._limit, self._inflight, adapted=False)
        if dropped:
            if rtt_s is not None:
                raise ValueError("dropped release must not carry an RTT")
            self._inflight -= 1
            self.drops += 1
            self._limit = max(self._min_limit, self._limit * self._drop_backoff)
            return ReleaseVerdict(self._limit, self._inflight, adapted=True)
        if rtt_s is None or isinstance(rtt_s, bool) \
                or not isinstance(rtt_s, (int, float)) \
                or not math.isfinite(rtt_s) or rtt_s <= 0:
            raise ValueError("rtt_s must be a positive finite number")
        self._inflight -= 1
        rtt = float(rtt_s)
        if self._rtt_min is None:
            self._rtt_min = rtt
        elif rtt < self._rtt_min:
            self._rtt_min += self._down_alpha * (rtt - self._rtt_min)
        else:
            self._rtt_min += self._up_alpha * (rtt - self._rtt_min)
        if self._rtt_ema is None:
            self._rtt_ema = rtt
        else:
            self._rtt_ema += 0.1 * (rtt - self._rtt_ema)
        gradient = min(1.0, max(0.5, 1.0 + 0.2 * (1.0 - self._rtt_ema / self._rtt_min)))
        target = self._limit * gradient + max(1.0, 0.05 * self._limit)
        self._limit += (target - self._limit) / self._limit
        self._limit = min(self._max_limit, max(self._min_limit, self._limit))
        return ReleaseVerdict(self._limit, self._inflight, adapted=True)


# ----------------------------------------------------------------------
# Paired seeded model (labelled emulation, NOT WAN evidence).
#
# One downstream: c parallel workers, FIFO server queue. Clients hold a
# local FIFO queue behind the limiter; a request that waits locally
# longer than the queue budget (250 ms) is shed without consuming server
# service. A request sent but not completed within 1 s of sending times
# out at
# the client (slot freed, drop backoff) while the server still spends
# the service on it (counted as wasted). Arrival/service specs are
# pre-generated per trial and identical across arms.
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class _Spec:
    arrival: float
    service: float
    client: int


def _gen_specs(seed: int, rate: float, duration: float, mean_service: float,
               clients: int, service_kind: str) -> list[_Spec]:
    rng = random.Random(seed)
    specs: list[_Spec] = []
    t = 0.0
    while True:
        t += rng.expovariate(rate)
        if t >= duration:
            break
        if service_kind == "normal":
            service = max(0.005, rng.gauss(mean_service, 0.3 * mean_service))
        elif service_kind == "exp":
            service = rng.expovariate(1.0 / mean_service)
        elif service_kind == "lognormal":
            sigma = 1.5
            mu = math.log(mean_service) - sigma * sigma / 2.0
            service = rng.lognormvariate(mu, sigma)
        else:  # pragma: no cover - guarded by caller
            raise ValueError(service_kind)
        specs.append(_Spec(t, service, len(specs) % clients))
    return specs


def _run_arm(specs: list[_Spec], arm: str, *, workers: int = 4,
             deadline_s: float = 1.0, queue_budget_s: float = 0.25,
             degrade: tuple[float, float, float] | None = None) -> dict:
    """arm: 'legacy' (unbounded) or 'adaptive' (one limiter per client)."""
    clients = max((s.client for s in specs), default=-1) + 1
    limiters = [
        AdaptiveConcurrencyLimiter(
            enabled=(arm == "adaptive"), authenticated_feedback=True)
        for _ in range(clients)
    ]
    # events: (time, seq, kind, req_id); kind in arrive/complete/timeout
    events: list[tuple[float, int, str, int]] = []
    seq = 0
    for i, s in enumerate(specs):
        heapq.heappush(events, (s.arrival, seq, "arrive", i))
        seq += 1
    client_queues: list[deque[int]] = [deque() for _ in range(clients)]
    server_queue: deque[int] = deque()
    busy = 0
    state = ["new"] * len(specs)  # new/queued/sent/done/timeout/shed
    sent_at = [0.0] * len(specs)
    success = shed = timeouts = 0
    wasted_service = 0.0
    latencies: list[float] = []

    def service_of(i: int, start: float) -> float:
        svc = specs[i].service
        if degrade is not None and degrade[0] <= start < degrade[1]:
            svc *= degrade[2]
        return svc

    def start_service(now: float) -> None:
        nonlocal busy, seq
        while busy < workers and server_queue:
            i = server_queue.popleft()
            busy += 1
            heapq.heappush(events, (now + service_of(i, now), seq, "complete", i))
            seq += 1

    def send(now: float, i: int) -> None:
        nonlocal seq
        state[i] = "sent"
        sent_at[i] = now
        server_queue.append(i)
        heapq.heappush(events, (now + deadline_s, seq, "timeout", i))
        seq += 1
        start_service(now)

    def admit_queued(now: float, client: int) -> None:
        nonlocal shed
        q = client_queues[client]
        while q:
            i = q[0]
            if now >= specs[i].arrival + queue_budget_s:
                q.popleft()
                state[i] = "shed"
                shed += 1
                continue
            if limiters[client].try_acquire(now):
                q.popleft()
                send(now, i)
            else:
                break

    while events:
        now, _, kind, i = heapq.heappop(events)
        client = specs[i].client
        if kind == "arrive":
            if not client_queues[client] and limiters[client].try_acquire(now):
                send(now, i)
            else:
                state[i] = "queued"
                client_queues[client].append(i)
        elif kind == "timeout":
            if state[i] == "sent":
                state[i] = "timeout"
                timeouts += 1
                limiters[client].release(now, dropped=True)
                admit_queued(now, client)
        elif kind == "complete":
            busy -= 1
            if state[i] == "sent":
                state[i] = "done"
                success += 1
                latencies.append(now - specs[i].arrival)
                limiters[client].release(now, now - sent_at[i])
                admit_queued(now, client)
            elif state[i] == "timeout":
                wasted_service += service_of(i, sent_at[i])
            start_service(now)

    for q in client_queues:  # never admitted before the horizon
        shed += len(q)
    total = len(specs)
    latencies.sort()
    return {
        "success_rate": success / total if total else 0.0,
        "shed_rate": shed / total if total else 0.0,
        "timeout_rate": timeouts / total if total else 0.0,
        "wasted_service_s": wasted_service,
        "mean_latency_ms": 1000.0 * statistics.fmean(latencies) if latencies else 0.0,
        "p95_latency_ms": 1000.0 * latencies[int(0.95 * (len(latencies) - 1))]
        if latencies else 0.0,
        "final_limit": statistics.fmean([l.limit for l in limiters]),
    }


def run_paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    """Seeded paired emulation. Labelled model only -- not WAN evidence."""
    scenarios = {
        # name: (rate, duration, mean_service, clients, kind, degrade)
        "healthy": (80.0, 20.0, 0.040, 1, "normal", None),
        "degrade_x4": (80.0, 20.0, 0.040, 1, "normal", (5.0, 15.0, 4.0)),
        "high_variance": (80.0, 20.0, 0.040, 1, "lognormal", None),
        "degrade_10_clients": (80.0, 20.0, 0.040, 10, "normal", (5.0, 15.0, 4.0)),
    }
    out: dict = {}
    for name, (rate, dur, mean_svc, clients, kind, degrade) in scenarios.items():
        per_arm: dict[str, list[dict]] = {"legacy": [], "adaptive": []}
        for trial in range(trials):
            specs = _gen_specs(seed + trial, rate, dur, mean_svc, clients, kind)
            for arm in per_arm:
                per_arm[arm].append(_run_arm(specs, arm, degrade=degrade))
        out[name] = {
            arm: {
                key: round(statistics.median(r[key] for r in runs), 4)
                for key in runs[0]
            }
            for arm, runs in per_arm.items()
        }
    return out


if __name__ == "__main__":  # pragma: no cover - manual evidence run
    import json

    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
