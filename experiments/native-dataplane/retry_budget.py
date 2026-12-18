"""Opt-in per-downstream retry budget (Finagle-style) for AEGIS.

Clean-room decision logic only: no wiring into ``pir_rpc``, the sender,
RACK/TLP or framing, and no wire format.  Packet retransmission already
exists in the data plane; what has no owner is *request-level* retry
amplification.  When a PIR replica / downstream relay degrades, every
client retrying up to N times multiplies the load on exactly the
downstream least able to absorb it (retry storm), and abandoned
attempts still consume server work after the client times out.  A
circuit breaker (night47) ejects a dead replica between requests, but
it does not bound how many retries a merely *slow* downstream receives.
This gate bounds retries to a fraction of recent original requests.

Contract
--------
* ``enabled=False`` (default) is the legacy behaviour exactly: every
  retry is admitted with zero imposed delay, originals are not counted,
  idempotency is not checked, no authentication is asked.
* Enabling requires ``authenticated_feedback=True`` at construction and
  ``authenticated=True`` on every recorded original and every retry
  request.  Forged originals would inflate the budget and re-enable a
  storm, so unauthenticated feedback is refused, counted, and leaves
  state untouched (fail-closed).
* Budget (per downstream): retries admitted in the sliding
  ``window_s`` window are at most
  ``max(min_retries, retry_ratio * originals_in_window)``.  The
  ``min_retries`` floor keeps low-traffic downstreams retryable; it is
  also the honest weakness at low traffic (see the model).
* A retry is admitted only if the request is idempotent, the attempt
  count is below ``max_retries_per_request``, the failure kind is
  retryable, and the budget has a token.  ``overloaded`` feedback
  (explicit downstream pushback) additionally requires the caller's
  ``retry_after_s`` hint to be honoured in the returned delay.
* Admitted retries carry an exponential-backoff delay with full
  jitter: ``uniform(0, min(cap, base * 2**attempt))``, from an
  internal seeded RNG so behaviour is reproducible in tests.
* Downstream state is bounded (``max_downstreams``); a new downstream
  beyond the bound is refused fail-closed rather than growing memory.
* Time is caller-supplied monotonic seconds; regressions are refused.

The seeded paired model at the bottom is labelled emulation, not WAN:
identical pre-generated request specs run through legacy / budget /
no-retry-oracle arms against a single FIFO server whose abandoned
attempts still consume service (no cancellation assumed).
"""

from __future__ import annotations

import heapq
import json
import random
import statistics
from collections import deque
from dataclasses import dataclass, field

RETRYABLE = frozenset({"timeout", "conn_reset", "unavailable", "overloaded"})
NON_RETRYABLE = frozenset({"bad_request", "unauthorized", "not_found"})


@dataclass
class RetryDecision:
    allowed: bool
    delay_s: float
    reason: str


@dataclass
class _Downstream:
    originals: deque = field(default_factory=deque)  # timestamps
    spends: deque = field(default_factory=deque)  # timestamps


class RetryBudget:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        retry_ratio: float = 0.2,
        window_s: float = 10.0,
        min_retries: float = 10.0,
        max_retries_per_request: int = 3,
        backoff_base_s: float = 0.05,
        backoff_cap_s: float = 2.0,
        max_downstreams: int = 256,
        seed: int = 20261218,
    ) -> None:
        if not (0.0 < retry_ratio <= 1.0):
            raise ValueError("retry_ratio must be in (0, 1]")
        if window_s <= 0 or min_retries < 0 or backoff_base_s <= 0:
            raise ValueError("window/min_retries/backoff_base invalid")
        if backoff_cap_s < backoff_base_s:
            raise ValueError("backoff_cap_s < backoff_base_s")
        if max_retries_per_request < 0 or max_downstreams < 1:
            raise ValueError("max_retries/max_downstreams invalid")
        if enabled and not authenticated_feedback:
            raise ValueError(
                "enabling retry budget requires authenticated feedback: "
                "forged originals would inflate the budget"
            )
        self.enabled = enabled
        self.retry_ratio = retry_ratio
        self.window_s = window_s
        self.min_retries = min_retries
        self.max_retries_per_request = max_retries_per_request
        self.backoff_base_s = backoff_base_s
        self.backoff_cap_s = backoff_cap_s
        self.max_downstreams = max_downstreams
        self._rng = random.Random(seed)
        self._down: dict[str, _Downstream] = {}
        self._last_t: float | None = None
        self.stats = {
            "originals": 0, "retries_allowed": 0, "retries_denied_budget": 0,
            "retries_denied_non_idempotent": 0, "retries_denied_attempt_cap": 0,
            "retries_denied_non_retryable": 0, "unauthenticated_refused": 0,
            "downstream_overflow_refused": 0, "legacy_allowed": 0,
        }

    # -- internals -----------------------------------------------------
    def _check_time(self, now: float) -> None:
        if self._last_t is not None and now < self._last_t:
            raise ValueError("monotonic time regression refused")
        self._last_t = now

    def _state(self, downstream: str, now: float) -> _Downstream | None:
        st = self._down.get(downstream)
        if st is None:
            if len(self._down) >= self.max_downstreams:
                return None
            st = self._down[downstream] = _Downstream()
        cutoff = now - self.window_s
        while st.originals and st.originals[0] <= cutoff:
            st.originals.popleft()
        while st.spends and st.spends[0] <= cutoff:
            st.spends.popleft()
        return st

    def _available(self, st: _Downstream) -> float:
        allowance = max(self.min_retries, self.retry_ratio * len(st.originals))
        return allowance - len(st.spends)

    # -- public API ----------------------------------------------------
    def record_original(self, downstream: str, now: float,
                        authenticated: bool = False) -> None:
        """Count one original (non-retry) request toward the budget."""
        if not self.enabled:
            return
        self._check_time(now)
        if not authenticated:
            self.stats["unauthenticated_refused"] += 1
            raise ValueError("unauthenticated original refused (fail-closed)")
        st = self._state(downstream, now)
        if st is None:
            self.stats["downstream_overflow_refused"] += 1
            raise ValueError("downstream bound reached (fail-closed)")
        st.originals.append(now)
        self.stats["originals"] += 1

    def request_retry(self, downstream: str, now: float, attempt: int,
                      idempotent: bool, failure_kind: str,
                      authenticated: bool = False,
                      retry_after_s: float = 0.0) -> RetryDecision:
        """Decide whether retry number ``attempt`` (0-based) may proceed."""
        if not self.enabled:
            self.stats["legacy_allowed"] += 1
            return RetryDecision(True, 0.0, "legacy-off")
        self._check_time(now)
        if not authenticated:
            self.stats["unauthenticated_refused"] += 1
            raise ValueError("unauthenticated retry request refused")
        if failure_kind not in RETRYABLE:
            # Unknown kinds are treated as non-retryable: fail-closed.
            self.stats["retries_denied_non_retryable"] += 1
            return RetryDecision(False, 0.0, "non-retryable")
        if not idempotent:
            self.stats["retries_denied_non_idempotent"] += 1
            return RetryDecision(False, 0.0, "non-idempotent")
        if attempt < 0 or attempt >= self.max_retries_per_request:
            self.stats["retries_denied_attempt_cap"] += 1
            return RetryDecision(False, 0.0, "attempt-cap")
        st = self._state(downstream, now)
        if st is None:
            self.stats["downstream_overflow_refused"] += 1
            return RetryDecision(False, 0.0, "downstream-bound")
        if self._available(st) < 1.0:
            self.stats["retries_denied_budget"] += 1
            return RetryDecision(False, 0.0, "budget-exhausted")
        st.spends.append(now)
        self.stats["retries_allowed"] += 1
        ceiling = min(self.backoff_cap_s, self.backoff_base_s * (2 ** attempt))
        delay = self._rng.uniform(0.0, ceiling)
        if failure_kind == "overloaded":
            delay = max(delay, retry_after_s)
        return RetryDecision(True, delay, "budget")

    def available(self, downstream: str, now: float) -> float:
        if not self.enabled:
            return float("inf")
        self._check_time(now)
        st = self._state(downstream, now)
        return 0.0 if st is None else self._available(st)


# ----------------------------------------------------------------------
# Seeded paired model (emulation, NOT WAN)
# ----------------------------------------------------------------------
@dataclass
class _Spec:
    arrival: float
    service_s: float
    rolls: tuple  # per-attempt independent-failure uniform rolls


def _gen_specs(seed: int, rate: float, duration: float) -> list[_Spec]:
    rng = random.Random(seed)
    specs, t = [], 0.0
    while True:
        t += rng.expovariate(rate)
        if t >= duration:
            return specs
        specs.append(_Spec(t, rng.expovariate(1 / 0.010),
                           tuple(rng.random() for _ in range(8))))


def _run_arm(specs, arm, fail_p=0.0, degrade=None, timeout_s=0.2,
             max_retries=3):
    """Single FIFO server; abandoned attempts still consume service.

    degrade=(start,end,multiplier): service time multiplied while the
    job *starts* inside the window.  Client times out at timeout_s.
    """
    budget = RetryBudget(enabled=(arm == "budget"),
                         authenticated_feedback=True)
    events = []  # (time, seq, kind, spec_idx, attempt)
    seq = 0
    for i, s in enumerate(specs):
        heapq.heappush(events, (s.arrival, seq, "attempt", i, 0)); seq += 1
    server_free = 0.0
    wasted = 0.0
    attempts = 0
    outcomes = {}  # idx -> (success, latency_s)
    while events:
        now, _, kind, i, attempt = heapq.heappop(events)
        if kind == "attempt":
            s = specs[i]
            if attempt == 0 and arm == "budget":
                budget.record_original("d", now, authenticated=True)
            attempts += 1
            start = max(now, server_free)
            svc = s.service_s
            if degrade and degrade[0] <= start < degrade[1]:
                svc *= degrade[2]
            completion = start + svc
            server_free = completion
            if completion > now + timeout_s:
                wasted += svc  # client abandons; server still does it
                heapq.heappush(events, (now + timeout_s, seq, "fail", i, attempt))
                seq += 1
            elif s.rolls[min(attempt, 7)] < fail_p:
                heapq.heappush(events, (completion, seq, "fail", i, attempt))
                seq += 1
            else:
                outcomes[i] = (True, completion - s.arrival)
        else:  # failure of attempt; maybe retry
            s = specs[i]
            allowed, delay = False, 0.01
            if arm == "legacy" and attempt < max_retries:
                allowed = True
            elif arm == "budget":
                d = budget.request_retry("d", now, attempt, True, "timeout",
                                         authenticated=True)
                allowed, delay = d.allowed, d.delay_s
            # arm == "noretry" oracle-ish baseline: never retries
            if allowed:
                heapq.heappush(events, (now + delay, seq, "attempt", i,
                                        attempt + 1)); seq += 1
            else:
                outcomes[i] = (False, now - s.arrival)
    succ = [lat for ok, lat in outcomes.values() if ok]
    lats = sorted(lat for _, lat in outcomes.values())
    return {
        "success_rate": round(len(succ) / max(1, len(specs)), 4),
        "mean_latency_ms": round(1000 * statistics.mean(lats), 1) if lats else 0,
        "p95_latency_ms": round(1000 * lats[int(0.95 * (len(lats) - 1))], 1)
        if lats else 0,
        "attempts_per_original": round(attempts / max(1, len(specs)), 3),
        "wasted_service_s": round(wasted, 2),
        "requests": len(specs),
    }


def run_paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    """Median over trials; identical specs in every arm of a trial."""
    scenarios = {
        # 50 req/s, 10 ms service (util 0.5); 5 s degradation x6 service
        # (util 3.0) starting at 5 s of 20 s: queue + timeouts + retries.
        "degradation_storm": dict(rate=50.0, duration=20.0,
                                  degrade=(5.0, 10.0, 6.0)),
        # Independent 10% attempt failure, ample capacity: retries help
        # and the 20% budget should mostly preserve that.
        "transient_fail_10pct": dict(rate=40.0, duration=20.0, fail_p=0.10),
        # Independent 30% failure: needed retries ~43% > 20% budget.
        "transient_fail_30pct": dict(rate=40.0, duration=20.0, fail_p=0.30),
        # Low traffic + degradation: min_retries floor dominates.
        "low_traffic_degradation": dict(rate=1.0, duration=40.0,
                                        degrade=(5.0, 25.0, 30.0)),
        "healthy": dict(rate=50.0, duration=20.0),
    }
    out = {"seed": seed, "trials": trials,
           "label": "seeded paired emulation, not WAN", "scenarios": {}}
    for name, kw in scenarios.items():
        rate, duration = kw.pop("rate"), kw.pop("duration")
        per_arm = {a: [] for a in ("legacy", "budget", "noretry")}
        for tr in range(trials):
            specs = _gen_specs(seed + tr, rate, duration)
            for arm in per_arm:
                per_arm[arm].append(_run_arm(specs, arm, **kw))
        out["scenarios"][name] = {
            arm: {k: (round(statistics.median([r[k] for r in rows]), 4)
                      if k != "requests" else rows[0][k])
                  for k in rows[0]}
            for arm, rows in per_arm.items()
        }
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
