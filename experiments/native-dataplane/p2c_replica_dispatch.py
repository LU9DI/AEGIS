"""Opt-in power-of-two-choices (P2C) replica dispatch (decision only).

Gap: nothing in the queue chooses *which* replica receives a request
based on load. Straggler detection (night10) reacts after dispatch and
completes first-k; a circuit breaker (night47) ejects a dead replica;
adaptive concurrency (night49) bounds in-flight count per downstream;
guard pinning / route selection on main pins a confirmed guard with
ASN/family/subnet diversity for the bulk path. Uniform-random dispatch
(the legacy behaviour modelled here) sends the same share to a replica
that is 3x slower or already queued as to an idle one, so tail latency
is set by the worst replica a request happens to land on.

Mechanism (Mitzenmacher's power of two choices, clean-room): sample
two distinct replicas uniformly, dispatch to the one with the lower
score, where score = EWMA of its authenticated reported queue length
plus a weight times this dispatcher's own locally observed in-flight
count to it. Sampling only two (instead of global least-loaded /
join-shortest-queue) bounds both the feedback needed and the herd:
every dispatcher seeing the same "idle" replica still only sends it
the requests for which it was sampled. Scores within ``tie_epsilon``
are broken by coin flip for the same anti-herding reason.

Legacy behaviour (``enabled=False``, the default) is exact uniform
random choice over all replicas: feedback is ignored, no state is
kept and no authentication is required. No wiring into
sender/RACK/TLP/framing/``pir_rpc`` and no wire format are defined
here. This decides dispatch of one request to one replica (e.g. a
discovery/metadata replica); it does not change the 1-hop bulk path,
threshold k-of-N query fan-out, or guard pinning.

Fail-closed: enabling requires ``authenticated_feedback=True`` at
construction. When enabled, an unauthenticated load report is counted
and ignored (a forged "queue = 0" would attract requests, a forged
huge queue would starve a replica), a candidate whose report is
missing or older than ``max_report_age_ms`` is not eligible, and if
neither sampled candidate is eligible the verdict is ``replica=None``
(counted) rather than a guess. Authentication binds a report to a
replica; it does not make the replica honest about its own load --
a replica lying "idle" still attracts every request for which it is
sampled, which the paired model quantifies instead of hiding.
Invalid config/inputs and clock regression raise ``ValueError``.
"""

from __future__ import annotations

import heapq
import math
import random
import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class DispatchVerdict:
    replica: str | None  # None = fail-closed, no eligible candidate
    reason: str  # legacy|p2c|tie|single_fresh|no_fresh_feedback
    sampled: tuple[str, ...]
    scores: tuple[float, ...] | None  # aligned with sampled; None legacy


def _finite(name: str, value: float, *, minimum: float,
            exclusive: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) \
            or (value <= minimum if exclusive else value < minimum):
        op = ">" if exclusive else ">="
        raise ValueError(f"{name} must be a finite number {op} {minimum}")
    return float(value)


class P2CReplicaDispatcher:
    """Choose one replica per request: legacy random, or P2C on load."""

    def __init__(
        self,
        replicas: list[str] | tuple[str, ...],
        *,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        max_report_age_ms: float = 500.0,
        ewma_alpha: float = 0.3,
        local_inflight_weight: float = 1.0,
        tie_epsilon: float = 0.5,
    ) -> None:
        if not replicas or any(not isinstance(r, str) or not r
                               for r in replicas) \
                or len(set(replicas)) != len(replicas):
            raise ValueError("replicas must be unique non-empty strings")
        self._replicas = tuple(replicas)
        self._enabled = bool(enabled)
        if self._enabled and len(self._replicas) < 2:
            raise ValueError("P2C dispatch requires at least 2 replicas")
        if self._enabled and not authenticated_feedback:
            raise ValueError(
                "enabling P2C dispatch requires "
                "authenticated_feedback=True")
        self._max_age = _finite("max_report_age_ms", max_report_age_ms,
                                minimum=0.0, exclusive=True)
        if isinstance(ewma_alpha, bool) \
                or not isinstance(ewma_alpha, (int, float)) \
                or not (0.0 < ewma_alpha <= 1.0):
            raise ValueError("ewma_alpha must be in (0, 1]")
        self._alpha = float(ewma_alpha)
        self._weight = _finite("local_inflight_weight",
                               local_inflight_weight, minimum=0.0)
        self._tie_eps = _finite("tie_epsilon", tie_epsilon, minimum=0.0)
        self._ewma: dict[str, float] = {}
        self._report_at: dict[str, float] = {}
        self._inflight: dict[str, int] = {r: 0 for r in self._replicas}
        self._last_now_ms: float | None = None
        self.choices = 0
        self.no_fresh_feedback = 0
        self.unauthenticated_reports = 0
        self._chosen: dict[str, int] = {r: 0 for r in self._replicas}

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def replicas(self) -> tuple[str, ...]:
        return self._replicas

    def _check_clock(self, now_ms: float) -> float:
        now = _finite("now_ms", now_ms, minimum=0.0)
        if self._last_now_ms is not None and now < self._last_now_ms:
            raise ValueError("clock regression")
        self._last_now_ms = now
        return now

    def report_load(self, replica: str, queue_len: float, *,
                    now_ms: float, authenticated: bool = False) -> bool:
        """Record an authenticated queue-length report. Off: no-op."""
        if not self._enabled:
            return False
        if replica not in self._inflight:
            raise ValueError(f"unknown replica {replica!r}")
        queue = _finite("queue_len", queue_len, minimum=0.0)
        now = self._check_clock(now_ms)
        if not authenticated:
            self.unauthenticated_reports += 1
            return False
        if replica in self._ewma:
            self._ewma[replica] += self._alpha * (queue
                                                  - self._ewma[replica])
        else:
            self._ewma[replica] = queue
        self._report_at[replica] = now
        return True

    def _score(self, replica: str) -> float:
        return self._ewma[replica] \
            + self._weight * self._inflight[replica]

    def choose(self, *, now_ms: float,
               rng: random.Random) -> DispatchVerdict:
        if not self._enabled:
            replica = rng.choice(self._replicas)
            return DispatchVerdict(replica, "legacy", (replica,), None)
        now = self._check_clock(now_ms)
        sampled = tuple(rng.sample(self._replicas, 2))
        fresh = [r for r in sampled
                 if r in self._report_at
                 and now - self._report_at[r] <= self._max_age]
        scores = tuple(self._score(r) if r in self._ewma else math.inf
                       for r in sampled)
        if not fresh:
            self.no_fresh_feedback += 1
            return DispatchVerdict(None, "no_fresh_feedback",
                                   sampled, scores)
        if len(fresh) == 1:
            chosen, reason = fresh[0], "single_fresh"
        else:
            a, b = sampled
            if abs(scores[0] - scores[1]) <= self._tie_eps:
                chosen, reason = rng.choice(sampled), "tie"
            else:
                chosen = a if scores[0] < scores[1] else b
                reason = "p2c"
        self._inflight[chosen] += 1
        self._chosen[chosen] += 1
        self.choices += 1
        return DispatchVerdict(chosen, reason, sampled, scores)

    def complete(self, replica: str) -> None:
        """Locally observed completion. Off: no-op."""
        if not self._enabled:
            return
        if replica not in self._inflight:
            raise ValueError(f"unknown replica {replica!r}")
        if self._inflight[replica] <= 0:
            raise ValueError("complete() without matching choose()")
        self._inflight[replica] -= 1

    def share(self, replica: str) -> float:
        if replica not in self._chosen:
            raise ValueError(f"unknown replica {replica!r}")
        return self._chosen[replica] / self.choices if self.choices \
            else 0.0

    def inflight(self, replica: str) -> int:
        if replica not in self._inflight:
            raise ValueError(f"unknown replica {replica!r}")
        return self._inflight[replica]


# --- Seeded paired emulation (labelled, not WAN) ---------------------
# One dispatcher, 4 single-server FIFO replicas. Identical pre-generated
# arrival/service-demand specs in both arms; service time on replica i is
# demand * factor[i]. Load reports every report_interval_ms carry the true
# queue+in-service count unless the replica is the designated liar
# (reports 0, authenticated but dishonest). Legacy = uniform random.

def _simulate(*, specs, factors, enabled, report_interval_ms,
              max_report_age_ms, liar=None, seed=0):
    names = [f"r{i}" for i in range(len(factors))]
    disp = P2CReplicaDispatcher(
        names, enabled=enabled, authenticated_feedback=True,
        max_report_age_ms=max_report_age_ms, ewma_alpha=0.3,
        local_inflight_weight=0.25, tie_epsilon=0.5)
    rng = random.Random(seed)
    # events: (time, seq, kind, payload); kind 0=completion 1=report 2=arrival
    events: list = []
    seq = 0
    for idx, (arrival, _demand) in enumerate(specs):
        heapq.heappush(events, (arrival, seq, 2, idx)); seq += 1
    horizon = specs[-1][0] if specs else 0.0
    t = 0.0
    while t <= horizon:
        heapq.heappush(events, (t, seq, 1, None)); seq += 1
        t += report_interval_ms
    busy_until = [0.0] * len(factors)
    queue_at: list[list[float]] = [[] for _ in factors]  # completion times
    latencies: list[float] = []
    chosen = [0] * len(factors)
    shed = 0
    while events:
        now, _, kind, payload = heapq.heappop(events)
        if kind == 1:  # report
            for i, name in enumerate(names):
                queue_at[i] = [c for c in queue_at[i] if c > now]
                reported = 0.0 if name == liar else float(len(queue_at[i]))
                disp.report_load(name, reported, now_ms=now,
                                 authenticated=True)
        elif kind == 0:  # completion
            disp.complete(names[payload])
        else:  # arrival
            arrival, demand = specs[payload]
            verdict = disp.choose(now_ms=now, rng=rng)
            if verdict.replica is None:
                shed += 1
                continue
            i = names.index(verdict.replica)
            chosen[i] += 1
            start = max(now, busy_until[i])
            finish = start + demand * factors[i]
            busy_until[i] = finish
            queue_at[i].append(finish)
            latencies.append(finish - arrival)
            heapq.heappush(events, (finish, seq, 0, i)); seq += 1
    total = sum(chosen)
    return {
        "mean_ms": statistics.fmean(latencies) if latencies else None,
        "p95_ms": (sorted(latencies)[int(0.95 * (len(latencies) - 1))]
                   if latencies else None),
        "shares": [round(c / total, 3) if total else 0.0 for c in chosen],
        "shed_no_fresh": shed,
        "n": len(latencies),
    }


def run_paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    """Median over trials per scenario/arm. Emulation only, not WAN."""
    scenarios = {
        # name: (factors, rate/s, report_ms, max_age_ms, liar)
        "heterogeneous": ([0.7, 1.0, 1.3, 2.0], 40.0, 100.0, 500.0, None),
        "homogeneous_light": ([1.0, 1.0, 1.0, 1.0], 30.0, 100.0, 500.0,
                              None),
        "lying_slowest": ([0.7, 1.0, 1.3, 2.0], 40.0, 100.0, 500.0, "r3"),
        "stale_reports": ([0.7, 1.0, 1.3, 2.0], 40.0, 2000.0, 5000.0,
                          None),
        "all_overloaded": ([1.0, 1.0, 1.0, 1.0], 130.0, 100.0, 500.0,
                           None),
    }
    out: dict = {}
    for name, (factors, rate, report_ms, max_age, liar) in \
            scenarios.items():
        arms: dict[str, list] = {"legacy": [], "p2c": []}
        for trial in range(trials):
            gen = random.Random(seed + trial)
            specs, t = [], 0.0
            while t < 20_000.0:  # 20 s of arrivals
                t += gen.expovariate(rate / 1000.0)
                demand = gen.lognormvariate(math.log(40.0), 0.5)
                specs.append((t, demand))
            for arm, enabled in (("legacy", False), ("p2c", True)):
                arms[arm].append(_simulate(
                    specs=specs, factors=factors, enabled=enabled,
                    report_interval_ms=report_ms,
                    max_report_age_ms=max_age, liar=liar,
                    seed=seed + trial))
        out[name] = {}
        for arm, rows in arms.items():
            out[name][arm] = {
                "mean_ms": round(statistics.median(
                    r["mean_ms"] for r in rows), 1),
                "p95_ms": round(statistics.median(
                    r["p95_ms"] for r in rows), 1),
                "shares": [round(statistics.median(
                    r["shares"][i] for r in rows), 3)
                    for i in range(len(factors))],
                "shed_no_fresh": statistics.median(
                    r["shed_no_fresh"] for r in rows),
            }
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2))
