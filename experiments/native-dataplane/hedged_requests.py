"""Opt-in hedged requests with a hard hedge budget and loser cancellation.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O. Default ``enabled=False`` is exact legacy:
never hedge, keep no state, every request waits for its primary attempt.

Why this is not straggler first-k or the retry budget: first-k fans out to
all N replicas immediately (paying N queries for every request to bound the
tail of a k-of-N threshold read); the retry budget only acts after a failure
or timeout. A hedge is the middle point for a *single* idempotent,
non-sensitive request (manifest/directory fetch class): wait until the
primary is already in the tail (default: observed p95), then issue ONE
duplicate to a distinct replica, first completion wins, loser is cancelled.
A token bucket caps hedges at a configured fraction of completions, so the
extra load is bounded even when every primary is slow.

Safety rails, all fail-closed:
- Enabling requires ``authenticated_control=True``: the caller verified the
  replica set's identities and that latency feedback comes from those
  authenticated replicas. Unauthenticated feedback could be poisoned to
  force hedges (load amplification) or suppress them.
- Never hedge a non-idempotent request, and never hedge a sensitive one.
  In particular a PIR share query must not be duplicated to an extra
  replica: that hands another party linkable query material and erodes the
  k-of-N threshold assumption. ``sensitive=True`` is refused unconditionally.
- At most one hedge per request; hedge target must be a distinct replica.
- No hedge when the remaining deadline cannot plausibly fit it.
- Budget exhaustion means "wait for the primary" (legacy), never queueing.

Cancellation is bookkeeping only: :class:`HedgeRace` names the losers the
caller must cancel; a late loser completion is counted and ignored. If the
transport cannot actually cancel, the hedge still costs server work -- that
cost is exactly what the budget bounds, and the paired model charges it.
"""

from __future__ import annotations

import json
import math
import random
import statistics
from collections import deque
from dataclasses import dataclass, field

__all__ = ["HedgePolicy", "HedgeDecision", "HedgeRace", "run_paired_model"]


@dataclass(frozen=True)
class HedgeDecision:
    hedge: bool
    reason: str  # machine-readable; "off" is the exact-legacy path
    hedge_at_s: float | None = None


class HedgePolicy:
    """Decide whether a slow primary earns one budgeted duplicate."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        hedge_fraction: float = 0.10,
        burst: float = 4.0,
        min_delay_s: float = 0.050,
        max_delay_s: float = 2.0,
        quantile: float = 0.95,
        window: int = 256,
        min_samples: int = 32,
    ) -> None:
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling hedged requests requires authenticated_control=True "
                "(verified replica identities + authenticated latency feedback)"
            )
        if not 0.0 < hedge_fraction <= 1.0:
            raise ValueError("hedge_fraction must be in (0, 1]")
        if burst < 1.0:
            raise ValueError("burst must be >= 1")
        if not 0.0 < min_delay_s <= max_delay_s:
            raise ValueError("require 0 < min_delay_s <= max_delay_s")
        if not 0.5 <= quantile < 1.0:
            raise ValueError("quantile must be in [0.5, 1)")
        if window < 8 or min_samples < 1 or min_samples > window:
            raise ValueError("require 1 <= min_samples <= window and window >= 8")
        self.enabled = enabled
        self.hedge_fraction = hedge_fraction
        self.burst = burst
        self.min_delay_s = min_delay_s
        self.max_delay_s = max_delay_s
        self.quantile = quantile
        self.min_samples = min_samples
        self._samples: deque[float] = deque(maxlen=window)
        self._tokens = burst  # start full: bounded burst, then fraction-paced
        self.hedges_issued = 0
        self.hedges_denied_budget = 0
        self.completions = 0

    # -- feedback -----------------------------------------------------------
    def observe_completion(self, latency_s: float, *, was_hedge: bool = False) -> None:
        """Record an authenticated primary latency; earns budget credit.

        Hedge completions do not earn credit and do not enter the latency
        window (they are tail-selected samples; feeding them back would
        drag the quantile down and self-trigger more hedges).
        """
        if not self.enabled:
            return  # legacy exact: no state at all
        if not math.isfinite(latency_s) or latency_s <= 0:
            raise ValueError("latency_s must be positive and finite")
        if was_hedge:
            return
        self.completions += 1
        self._samples.append(latency_s)
        self._tokens = min(self.burst, self._tokens + self.hedge_fraction)

    def hedge_delay_s(self) -> float | None:
        """Current hedge delay, or None before enough authenticated samples."""
        if len(self._samples) < self.min_samples:
            return None
        ordered = sorted(self._samples)
        idx = min(len(ordered) - 1, math.ceil(self.quantile * len(ordered)) - 1)
        return min(self.max_delay_s, max(self.min_delay_s, ordered[idx]))

    @property
    def tokens(self) -> float:
        return self._tokens

    # -- decision -----------------------------------------------------------
    def decide(
        self,
        *,
        elapsed_s: float,
        idempotent: bool,
        sensitive: bool = False,
        already_hedged: bool = False,
        distinct_replica_available: bool = True,
        deadline_remaining_s: float | None = None,
    ) -> HedgeDecision:
        if not self.enabled:
            return HedgeDecision(False, "off")
        if sensitive:
            return HedgeDecision(False, "sensitive_refused")
        if not idempotent:
            return HedgeDecision(False, "not_idempotent")
        if already_hedged:
            return HedgeDecision(False, "already_hedged")
        if not distinct_replica_available:
            return HedgeDecision(False, "no_distinct_replica")
        delay = self.hedge_delay_s()
        if delay is None:
            return HedgeDecision(False, "insufficient_samples")
        if elapsed_s < delay:
            return HedgeDecision(False, "primary_not_in_tail_yet", delay)
        if deadline_remaining_s is not None and deadline_remaining_s < delay:
            return HedgeDecision(False, "deadline_too_close", delay)
        if self._tokens < 1.0:
            self.hedges_denied_budget += 1
            return HedgeDecision(False, "budget_exhausted", delay)
        self._tokens -= 1.0
        self.hedges_issued += 1
        return HedgeDecision(True, "hedge", delay)


@dataclass
class HedgeRace:
    """First completion wins; the caller must cancel the named losers."""

    attempts: list[str] = field(default_factory=list)
    winner: str | None = None
    late_completions: int = 0

    def add_attempt(self, attempt_id: str) -> None:
        if self.winner is not None:
            raise ValueError("race already decided")
        if attempt_id in self.attempts:
            raise ValueError("duplicate attempt id")
        self.attempts.append(attempt_id)

    def complete(self, attempt_id: str) -> list[str]:
        """Return loser ids to cancel ([] if this completion is late)."""
        if attempt_id not in self.attempts:
            raise ValueError("unknown attempt id")
        if self.winner is not None:
            self.late_completions += 1
            return []
        self.winner = attempt_id
        return [a for a in self.attempts if a != attempt_id]


# ---------------------------------------------------------------------------
# Paired seeded model. EMULATION ONLY -- labelled, not WAN, no claim.
# Same latency draws in every arm. Extra attempts charge load: every arm's
# latencies scale by (1 + load_coeff * extra_attempt_fraction_of_arm) in a
# second pass approximation of queueing feedback. Correlated scenario shares
# a common slowdown factor between primary and hedge replica.
# ---------------------------------------------------------------------------

def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1)]


def _summarise(lat: list[float], extra: int) -> dict:
    return {
        "mean_ms": round(1000 * statistics.fmean(lat), 2),
        "p50_ms": round(1000 * _pct(lat, 0.50), 2),
        "p95_ms": round(1000 * _pct(lat, 0.95), 2),
        "p99_ms": round(1000 * _pct(lat, 0.99), 2),
        "extra_attempts_pct": round(100.0 * extra / len(lat), 2),
    }


def run_paired_model(seed: int = 20261218, n: int = 20000) -> dict:
    rng = random.Random(seed)
    # Base service: lognormal median 100 ms, sigma 0.6; 5% straggler x8.
    def draw() -> float:
        v = rng.lognormvariate(math.log(0.100), 0.6)
        if rng.random() < 0.05:
            v *= 8.0
        return v

    primary = [draw() for _ in range(n)]
    hedge_draw = [draw() for _ in range(n)]
    common = [rng.lognormvariate(0.0, 0.9) for _ in range(n)]  # shared factor
    delay = _pct(primary, 0.95)  # hedge at observed p95, as the policy would
    load_coeff = 0.5  # each +100% attempts => +50% latency (queueing proxy)

    def arm(hedge_at: float | None, budget_fraction: float | None,
            correlated: bool = False, prim: list[float] | None = None,
            hed: list[float] | None = None) -> dict:
        prim = primary if prim is None else prim
        hed = hedge_draw if hed is None else hed
        if correlated:
            prim = [p * c for p, c in zip(prim, common)]
            hed = [h * c for h, c in zip(hed, common)]
        lat, extra, tokens = [], 0, 4.0
        for p, h in zip(prim, hed):
            tokens = min(4.0, tokens + (budget_fraction or 0.0))
            if hedge_at is not None and p > hedge_at and (
                budget_fraction is None or tokens >= 1.0
            ):
                if budget_fraction is not None:
                    tokens -= 1.0
                extra += 1
                lat.append(min(p, hedge_at + h))
            else:
                lat.append(p)
        scale = 1.0 + load_coeff * extra / len(lat)
        return _summarise([v * scale for v in lat], extra)

    # Low-variance service: sigma 0.15, no stragglers; delay mis-set at p50.
    rng2 = random.Random(seed + 1)
    calm_p = [rng2.lognormvariate(math.log(0.100), 0.15) for _ in range(n)]
    calm_h = [rng2.lognormvariate(math.log(0.100), 0.15) for _ in range(n)]

    return {
        "label": "seeded paired emulation, NOT WAN",
        "seed": seed,
        "n": n,
        "hedge_delay_ms": round(1000 * delay, 2),
        "independent_tail": {
            "legacy": arm(None, None),
            "hedge_budget10": arm(delay, 0.10),
            "hedge_unlimited": arm(delay, None),
        },
        "correlated_slowdown": {
            "legacy": arm(None, None, correlated=True),
            "hedge_budget10": arm(delay, 0.10, correlated=True),
        },
        "straggler_storm_budget_starved": {
            # 40% stragglers: demand for hedges >> 10% budget.
            "legacy": arm(None, None,
                          prim=[p * (8.0 if i % 5 < 2 else 1.0)
                                for i, p in enumerate(primary)]),
            "hedge_budget10": arm(delay, 0.10,
                                  prim=[p * (8.0 if i % 5 < 2 else 1.0)
                                        for i, p in enumerate(primary)]),
            "hedge_unlimited": arm(delay, None,
                                   prim=[p * (8.0 if i % 5 < 2 else 1.0)
                                         for i, p in enumerate(primary)]),
        },
        "calm_service_delay_at_p50": {
            "legacy": arm(None, None, prim=calm_p, hed=calm_h),
            "hedge_unlimited": arm(_pct(calm_p, 0.50), None,
                                   prim=calm_p, hed=calm_h),
            "hedge_budget10": arm(_pct(calm_p, 0.50), 0.10,
                                  prim=calm_p, hed=calm_h),
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
