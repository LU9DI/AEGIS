"""Opt-in speculative-prefetch admission guard with a privacy/bandwidth budget.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller supplies
booleans asserting what it already authenticated (the hint's provenance, the
session scope) and this module only decides admit/deny for one speculative
prefetch of a predicted next object.

Grounding: the repo roadmap (docs/architecture/PRIVACY-PERFORMANCE-ROADMAP.md
section 6, issue #14) requires defining cache/prefetch leakage policy *before*
enabling prefetch: a prefetch reveals interest to the exit/origin earlier
than the demand fetch would, an unused prefetch reveals interest that never
materialised at all, and an unauthenticated hint lets an attacker steer the
victim's apparent interest profile and burn its bandwidth. This slice is
that admission policy, modelled only -- it fetches nothing.

Default ``enabled=False`` is exact legacy: no prefetch is ever admitted
(fetch on demand only), every input is ignored, and no state is kept.

Enabled policy (fail-closed; a denial is never a demand-fetch decision, the
demand path is untouched):
- Construction requires ``authenticated_control=True``; every hint must be
  authenticated (``authenticated_hint=True``) or it is denied and counted.
  An unauthenticated hint proves nothing about the user's interest.
- Confidence floor: predicted probability below ``min_confidence`` denies.
- Class allowlist: only ``allowed_classes`` (default bulk/discovery) may be
  prefetched; sensitive classes are never speculated on, however confident.
- Scope match: the hint must belong to the current authenticated session
  scope; cross-scope prefetch leaks interest across contexts.
- Freshness: hints older than ``max_hint_age_s`` deny (stale prediction).
- Idle only: while demand traffic is in flight, prefetch denies rather
  than compete with work the user actually asked for.
- No waste on the known: already-cached objects and objects admitted
  within ``dedupe_ttl_s`` deny.
- Two hard caps bound amplification: a byte token bucket
  (``max_prefetch_bytes_per_window`` per ``window_s``) and a count ratio
  (admitted prefetches <= burst + ``max_prefetch_per_demand`` x demands
  noted through authenticated ``note_demand``). A hint flood cannot turn
  into unbounded speculative traffic.
- Malformed input (bad types/ranges, clock regression) raises ValueError
  when enabled; it is never silently normalised into admission.

Known costs, modelled below: the confidence floor and idle-only rule throw
away real hits; even a used prefetch reveals interest earlier than demand
would; and the caps bind exactly in the bursty-locality regime where
prefetch would help most.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass

__all__ = [
    "PrefetchAdmissionGuard",
    "PrefetchDecision",
    "run_paired_model",
]

_DEFAULT_CLASSES = frozenset({"bulk", "discovery"})


@dataclass(frozen=True)
class PrefetchDecision:
    admit: bool
    reason: str


def _is_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


class PrefetchAdmissionGuard:
    """Admission policy for speculative prefetch. Default off = legacy."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        min_confidence: float = 0.65,
        max_prefetch_bytes_per_window: int = 8 * 1024 * 1024,
        window_s: float = 60.0,
        max_prefetch_per_demand: float = 1.0,
        burst_allowance: int = 4,
        allowed_classes: frozenset[str] = _DEFAULT_CLASSES,
        max_hint_age_s: float = 30.0,
        dedupe_ttl_s: float = 300.0,
        max_tracked: int = 4096,
    ) -> None:
        self._enabled = bool(enabled)
        # Counters exist only in enabled mode; legacy keeps no state at all.
        self._counters: dict[str, int] | None = None
        if not self._enabled:
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling prefetch admission requires authenticated_control=True"
            )
        if not _is_number(min_confidence) or not 0.0 < min_confidence <= 1.0:
            raise ValueError("min_confidence must be in (0, 1]")
        if (
            not isinstance(max_prefetch_bytes_per_window, int)
            or isinstance(max_prefetch_bytes_per_window, bool)
            or max_prefetch_bytes_per_window <= 0
        ):
            raise ValueError("max_prefetch_bytes_per_window must be a positive int")
        if not _is_number(window_s) or window_s <= 0:
            raise ValueError("window_s must be positive")
        if not _is_number(max_prefetch_per_demand) or max_prefetch_per_demand < 0:
            raise ValueError("max_prefetch_per_demand must be >= 0")
        if (
            not isinstance(burst_allowance, int)
            or isinstance(burst_allowance, bool)
            or burst_allowance < 0
        ):
            raise ValueError("burst_allowance must be a non-negative int")
        if (
            not isinstance(allowed_classes, (frozenset, set))
            or not allowed_classes
            or not all(isinstance(c, str) and c for c in allowed_classes)
        ):
            raise ValueError("allowed_classes must be a non-empty set of strings")
        if not _is_number(max_hint_age_s) or max_hint_age_s < 0:
            raise ValueError("max_hint_age_s must be >= 0")
        if not _is_number(dedupe_ttl_s) or dedupe_ttl_s < 0:
            raise ValueError("dedupe_ttl_s must be >= 0")
        if (
            not isinstance(max_tracked, int)
            or isinstance(max_tracked, bool)
            or max_tracked <= 0
        ):
            raise ValueError("max_tracked must be a positive int")

        self._min_confidence = float(min_confidence)
        self._bucket_capacity = float(max_prefetch_bytes_per_window)
        self._refill_per_s = max_prefetch_bytes_per_window / float(window_s)
        self._max_per_demand = float(max_prefetch_per_demand)
        self._burst = burst_allowance
        self._allowed_classes = frozenset(allowed_classes)
        self._max_hint_age_s = float(max_hint_age_s)
        self._dedupe_ttl_s = float(dedupe_ttl_s)
        self._max_tracked = max_tracked

        self._tokens = self._bucket_capacity
        self._last_now: float | None = None
        self._demands = 0
        self._admitted = 0
        self._seen: dict[str, float] = {}  # object_id -> dedupe expiry
        self._counters = {}

    # -- introspection -----------------------------------------------------
    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def counters(self) -> dict[str, int]:
        """Reason -> count, enabled mode only; legacy returns {} (no state)."""
        return dict(self._counters) if self._counters is not None else {}

    # -- internal helpers --------------------------------------------------
    def _count(self, reason: str) -> PrefetchDecision:
        assert self._counters is not None
        self._counters[reason] = self._counters.get(reason, 0) + 1
        return PrefetchDecision(admit=(reason == "admitted"), reason=reason)

    def _advance_clock(self, now: float) -> None:
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        if self._last_now is not None:
            elapsed = now - self._last_now
            self._tokens = min(
                self._bucket_capacity, self._tokens + elapsed * self._refill_per_s
            )
        self._last_now = now

    # -- API ---------------------------------------------------------------
    def note_demand(self, *, now: float, authenticated: bool) -> None:
        """Record one real demand fetch; earns prefetch ratio allowance.

        Unauthenticated demand notes earn nothing (an attacker must not be
        able to mint prefetch allowance). Legacy mode: exact no-op.
        """
        if not self._enabled:
            return
        if not _is_number(now):
            raise ValueError("now must be a finite number")
        self._advance_clock(float(now))
        if authenticated is True:
            self._demands += 1
        else:
            assert self._counters is not None
            self._counters["unauthenticated_demand_note"] = (
                self._counters.get("unauthenticated_demand_note", 0) + 1
            )

    def decide(
        self,
        *,
        now: float,
        authenticated_hint: bool,
        confidence: float,
        object_id: str,
        object_bytes: int,
        object_class: str,
        hint_age_s: float,
        demand_in_flight: int,
        already_cached: bool,
        session_scope_match: bool,
    ) -> PrefetchDecision:
        """Admit or deny one speculative prefetch. Legacy: always deny."""
        if not self._enabled:
            return PrefetchDecision(admit=False, reason="disabled_legacy")

        if not _is_number(now):
            raise ValueError("now must be a finite number")
        if not _is_number(confidence) or not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be in [0, 1]")
        if not isinstance(object_id, str) or not object_id:
            raise ValueError("object_id must be a non-empty string")
        if (
            not isinstance(object_bytes, int)
            or isinstance(object_bytes, bool)
            or object_bytes <= 0
        ):
            raise ValueError("object_bytes must be a positive int")
        if not isinstance(object_class, str) or not object_class:
            raise ValueError("object_class must be a non-empty string")
        if not _is_number(hint_age_s) or hint_age_s < 0:
            raise ValueError("hint_age_s must be >= 0")
        if (
            not isinstance(demand_in_flight, int)
            or isinstance(demand_in_flight, bool)
            or demand_in_flight < 0
        ):
            raise ValueError("demand_in_flight must be a non-negative int")

        self._advance_clock(float(now))

        # Authentication first: an unauthenticated hint is denied before any
        # policy detail leaks through distinguishable reasons.
        if authenticated_hint is not True:
            return self._count("unauthenticated_hint")
        if session_scope_match is not True:
            return self._count("scope_mismatch")
        if object_class not in self._allowed_classes:
            return self._count("class_not_allowed")
        if confidence < self._min_confidence:
            return self._count("low_confidence")
        if hint_age_s > self._max_hint_age_s:
            return self._count("stale_hint")
        if demand_in_flight > 0:
            return self._count("demand_in_flight")
        if already_cached is True:
            return self._count("already_cached")

        # Dedupe with bounded memory; expiry pruned lazily.
        expiry = self._seen.get(object_id)
        if expiry is not None and now < expiry:
            return self._count("duplicate_recent")
        if expiry is not None:
            del self._seen[object_id]
        if len(self._seen) >= self._max_tracked:
            self._seen = {k: v for k, v in self._seen.items() if now < v}
            if len(self._seen) >= self._max_tracked:
                return self._count("dedupe_capacity")

        if object_bytes > self._bucket_capacity:
            return self._count("object_too_large")
        allowance = self._burst + self._max_per_demand * self._demands
        if self._admitted + 1 > allowance:
            return self._count("ratio_cap")
        if object_bytes > self._tokens:
            return self._count("budget_exhausted")

        self._tokens -= object_bytes
        self._admitted += 1
        self._seen[object_id] = float(now) + self._dedupe_ttl_s
        return self._count("admitted")


# ---------------------------------------------------------------------------
# Paired seeded model (emulation, NOT WAN). Same draws in every arm.
# ---------------------------------------------------------------------------

def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(q * len(ordered))))
    return ordered[idx]


def run_paired_model(seed: int = 20261218, trials: int = 20000) -> dict:
    """Legacy vs naive prefetch vs guard thresholds, on identical draws.

    Per demand: a calibrated predictor emits a confidence for the next
    object (uniform draw; correct with probability == confidence), object
    size lognormal (median 64 KiB), demand latency lognormal (median
    120 ms), 20% of moments have demand in flight, 10% of predicted
    objects are a sensitive class. A used prefetch serves locally in 5 ms;
    an unused one wastes its bytes and leaks an interest that never
    materialised. Attack arms add one unauthenticated hint (confidence
    0.99, median-size object) per demand. All parameters are invented
    emulation inputs, not measurements.
    """
    rng = random.Random(seed)
    draws = []
    for _ in range(trials):
        confidence = rng.random()
        draws.append(
            {
                "confidence": confidence,
                "correct": rng.random() < confidence,
                "object_bytes": int(rng.lognormvariate(math.log(64 * 1024), 0.6)),
                "latency_ms": rng.lognormvariate(math.log(120.0), 0.4),
                "busy": rng.random() < 0.20,
                "sensitive": rng.random() < 0.10,
                "interarrival_s": rng.expovariate(1.0),
            }
        )

    def run_arm(kind: str, threshold: float | None, attack: bool) -> dict:
        guard = None
        if kind == "guard":
            guard = PrefetchAdmissionGuard(
                enabled=True,
                authenticated_control=True,
                min_confidence=threshold,
            )
        latencies: list[float] = []
        admitted = used = wasted_bytes = sensitive_prefetched = 0
        attack_wasted_bytes = 0
        now = 0.0
        for i, d in enumerate(draws):
            now += d["interarrival_s"]
            if guard is not None:
                guard.note_demand(now=now, authenticated=True)
            admit = False
            if kind == "naive":
                admit = True
            elif kind == "guard":
                assert guard is not None
                decision = guard.decide(
                    now=now,
                    authenticated_hint=True,
                    confidence=d["confidence"],
                    object_id=f"obj-{i}",
                    object_bytes=d["object_bytes"],
                    object_class="identity" if d["sensitive"] else "bulk",
                    hint_age_s=1.0,
                    demand_in_flight=1 if d["busy"] else 0,
                    already_cached=False,
                    session_scope_match=True,
                )
                admit = decision.admit
            if admit:
                admitted += 1
                if d["sensitive"]:
                    sensitive_prefetched += 1
                if d["correct"]:
                    used += 1
                else:
                    wasted_bytes += d["object_bytes"]
            latencies.append(5.0 if (admit and d["correct"]) else d["latency_ms"])
            if attack:
                if kind == "naive":
                    attack_wasted_bytes += 64 * 1024
                elif kind == "guard":
                    assert guard is not None
                    decision = guard.decide(
                        now=now,
                        authenticated_hint=False,
                        confidence=0.99,
                        object_id=f"attack-{i}",
                        object_bytes=64 * 1024,
                        object_class="bulk",
                        hint_age_s=0.0,
                        demand_in_flight=0,
                        already_cached=False,
                        session_scope_match=True,
                    )
                    if decision.admit:  # must never happen; counted if it did
                        attack_wasted_bytes += 64 * 1024
        n = len(draws)
        return {
            "mean_latency_ms": round(sum(latencies) / n, 2),
            "p95_latency_ms": round(_percentile(latencies, 0.95), 2),
            "admitted_per_demand": round(admitted / n, 4),
            "hit_rate": round(used / n, 4),
            "unused_prefetch_rate": round((admitted - used) / n, 4),
            "wasted_kib_per_demand": round(wasted_bytes / n / 1024, 2),
            "sensitive_prefetched_per_demand": round(sensitive_prefetched / n, 4),
            "attack_wasted_kib_per_demand": round(attack_wasted_bytes / n / 1024, 2),
        }

    return {
        "seed": seed,
        "trials": trials,
        "emulation_not_wan": True,
        "arms": {
            "legacy_no_prefetch": run_arm("legacy", None, attack=False),
            "naive_always_prefetch": run_arm("naive", None, attack=False),
            "guard_0.50": run_arm("guard", 0.50, attack=False),
            "guard_0.65": run_arm("guard", 0.65, attack=False),
            "guard_0.80": run_arm("guard", 0.80, attack=False),
            "naive_under_hint_injection": run_arm("naive", None, attack=True),
            "guard_0.65_under_hint_injection": run_arm("guard", 0.65, attack=True),
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
