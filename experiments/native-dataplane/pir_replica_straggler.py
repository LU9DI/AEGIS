"""Opt-in PIR replica straggler detection + first-k completion policy (model).

Gap this addresses: the PIR RPC client (``src/anonlab/pir_rpc.py``) queries
replicas with ``asyncio.gather`` under one fixed timeout and has no notion of
a slow/straggler replica.  With a k-of-N threshold client (queued separately)
completion can stop at the first k answers, which cuts tail latency -- but
selecting by speed is not free: a fast Byzantine replica is selected *more*
often than uniform, and excluding slow-but-honest replicas concentrates the
used set further.  This module models that tradeoff honestly instead of
claiming a pure win.

Scope limits (non-claims): seeded latency simulation only.  No WAN, no real
hosts, no anonymity/ZK claim, no wiring into ``pir_rpc``.  Default is OFF:
with the policy disabled the behaviour is exactly wait-all, as today.
Fail-closed: invalid configuration raises; if exclusion would leave fewer
than ``k + margin`` candidates the exclusion is refused (never silently
shrink the anonymity/correctness set below the configured floor).
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field

__all__ = [
    "StragglerConfig",
    "ReplicaLatencyTracker",
    "paired_model",
]


@dataclass(frozen=True)
class StragglerConfig:
    """Policy configuration.  ``enabled=False`` (default) = wait-all."""

    enabled: bool = False
    k: int = 3                 # answers needed to complete (threshold)
    margin: int = 1            # candidates kept beyond k after exclusion
    slow_factor: float = 3.0   # EWMA > factor * peer lower-quartile EWMA => slow
    min_samples: int = 8       # observations before a replica can be flagged
    ewma_alpha: float = 0.25
    cooldown_observations: int = 16  # observations a flag lasts at minimum
    deadline_seconds: float = 5.0    # mirrors pir_rpc default timeout

    def validate(self, n_replicas: int) -> None:
        if not isinstance(n_replicas, int) or isinstance(n_replicas, bool) or n_replicas < 1:
            raise ValueError("n_replicas must be a positive int")
        if not isinstance(self.k, int) or isinstance(self.k, bool) or not 1 <= self.k <= n_replicas:
            raise ValueError("k must be within 1..n_replicas")
        if not isinstance(self.margin, int) or isinstance(self.margin, bool) or self.margin < 0:
            raise ValueError("margin must be a non-negative int")
        if self.k + self.margin > n_replicas:
            raise ValueError("k + margin must not exceed n_replicas")
        if not math.isfinite(self.slow_factor) or self.slow_factor <= 1.0:
            raise ValueError("slow_factor must be finite and > 1")
        if not isinstance(self.min_samples, int) or self.min_samples < 1:
            raise ValueError("min_samples must be a positive int")
        if not 0.0 < self.ewma_alpha <= 1.0:
            raise ValueError("ewma_alpha must be within (0, 1]")
        if not isinstance(self.cooldown_observations, int) or self.cooldown_observations < 0:
            raise ValueError("cooldown_observations must be a non-negative int")
        if not math.isfinite(self.deadline_seconds) or self.deadline_seconds <= 0:
            raise ValueError("deadline_seconds must be finite and positive")


@dataclass
class _ReplicaState:
    ewma: float | None = None
    samples: int = 0
    flagged_until_observation: int = -1  # global observation index


@dataclass
class ReplicaLatencyTracker:
    """EWMA latency tracker with slow-flag hysteresis and a candidate floor."""

    config: StragglerConfig
    replica_ids: tuple[str, ...]
    _state: dict[str, _ReplicaState] = field(init=False)
    _observations: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if len(set(self.replica_ids)) != len(self.replica_ids) or not self.replica_ids:
            raise ValueError("replica_ids must be non-empty and unique")
        self.config.validate(len(self.replica_ids))
        self._state = {rid: _ReplicaState() for rid in self.replica_ids}

    def observe(self, replica_id: str, latency_seconds: float) -> None:
        if replica_id not in self._state:
            raise ValueError(f"unknown replica {replica_id!r}")
        if not math.isfinite(latency_seconds) or latency_seconds < 0:
            raise ValueError("latency_seconds must be finite and non-negative")
        st = self._state[replica_id]
        alpha = self.config.ewma_alpha
        st.ewma = latency_seconds if st.ewma is None else (
            alpha * latency_seconds + (1.0 - alpha) * st.ewma
        )
        st.samples += 1
        self._observations += 1
        if self._is_slow(replica_id):
            st.flagged_until_observation = max(
                st.flagged_until_observation,
                self._observations + self.config.cooldown_observations,
            )

    def _peer_reference_ewma(self, exclude: str) -> float | None:
        """Lower-quartile peer EWMA as the "normal speed" reference.

        A plain median breaks when a majority of replicas are slow (the
        reference itself becomes slow and nobody is flagged); a minimum
        breaks the other way -- one fast Byzantine replica would make every
        honest replica look slow.  The lower quartile resists both as long
        as roughly a quarter of peers are honest-speed; beyond that the
        candidate floor in ``candidates()`` is the remaining protection.
        """
        values = sorted(
            st.ewma for rid, st in self._state.items()
            if rid != exclude and st.ewma is not None
            and st.samples >= self.config.min_samples
        )
        if not values:
            return None
        pos = 0.25 * (len(values) - 1)
        lo, hi = math.floor(pos), math.ceil(pos)
        if lo == hi:
            return values[lo]
        return values[lo] + (values[hi] - values[lo]) * (pos - lo)

    def _is_slow(self, replica_id: str) -> bool:
        st = self._state[replica_id]
        if st.ewma is None or st.samples < self.config.min_samples:
            return False
        reference = self._peer_reference_ewma(replica_id)
        return reference is not None and st.ewma > self.config.slow_factor * reference

    def is_flagged(self, replica_id: str) -> bool:
        if replica_id not in self._state:
            raise ValueError(f"unknown replica {replica_id!r}")
        st = self._state[replica_id]
        # Hysteresis: flag persists through cooldown, then requires the
        # replica to actually stop being slow before it clears.
        return self._observations <= st.flagged_until_observation or self._is_slow(replica_id)

    def candidates(self) -> tuple[str, ...]:
        """Replicas to query next.  Disabled policy => all (wait-all today).

        Fail-closed floor: exclusion never drops below ``k + margin``
        candidates; if it would, the least-slow flagged replicas are kept.
        """
        if not self.config.enabled:
            return self.replica_ids
        floor = self.config.k + self.config.margin
        kept = [rid for rid in self.replica_ids if not self.is_flagged(rid)]
        if len(kept) >= floor:
            return tuple(kept)
        flagged = [rid for rid in self.replica_ids if self.is_flagged(rid)]
        flagged.sort(key=lambda rid: self._state[rid].ewma or math.inf)
        kept.extend(flagged[: floor - len(kept)])
        return tuple(rid for rid in self.replica_ids if rid in set(kept))


def _simulate(
    *,
    policy: str,
    trials: int,
    seed: int,
    medians: dict[str, float],
    sigma: float,
    byzantine_id: str,
    config: StragglerConfig,
) -> dict:
    rng = random.Random(seed)
    tracker = ReplicaLatencyTracker(config, tuple(medians))
    completions: list[float] = []
    aborts = 0
    byzantine_used = 0
    used_total = 0
    slow_excluded_rounds = 0
    candidates_queried = 0
    for _ in range(trials):
        candidates = tracker.candidates() if policy == "first_k_exclude_slow" else tuple(medians)
        if policy == "first_k_exclude_slow" and len(candidates) < len(medians):
            slow_excluded_rounds += 1
        candidates_queried += len(candidates)
        latencies = {
            rid: rng.lognormvariate(math.log(medians[rid]), sigma) for rid in candidates
        }
        for rid, lat in latencies.items():
            tracker.observe(rid, lat)
        ordered = sorted(latencies.items(), key=lambda kv: kv[1])
        if policy == "wait_all":
            used, completion = ordered, ordered[-1][1]
        else:  # first_k / first_k_exclude_slow
            used, completion = ordered[: config.k], ordered[config.k - 1][1]
        if completion > config.deadline_seconds:
            aborts += 1
            continue
        completions.append(completion)
        used_total += len(used)
        byzantine_used += sum(1 for rid, _ in used if rid == byzantine_id)
    completions.sort()

    def pct(p: float) -> float | None:
        if not completions:
            return None
        idx = min(len(completions) - 1, math.ceil(p * len(completions)) - 1)
        return round(completions[idx], 4)

    return {
        "policy": policy,
        "trials": trials,
        "completed": len(completions),
        "abort_rate": round(aborts / trials, 4),
        "completion_p50_s": pct(0.50),
        "completion_p95_s": pct(0.95),
        # Share of used answer slots held by the fast Byzantine replica.
        # Uniform selection would give 1/N.
        "byzantine_used_share": round(byzantine_used / used_total, 4) if used_total else None,
        "rounds_with_exclusion": slow_excluded_rounds,
        "avg_candidates_queried": round(candidates_queried / trials, 4),
    }


def paired_model(trials: int = 4000, seed: int = 20261218) -> dict:
    """Paired seeded comparison: same latency draws budget per policy.

    Scenario (labelled simulation, not WAN): N=7 replicas, k=3, honest
    median 0.30 s lognormal sigma 0.5; one honest-but-slow replica at
    10x median; one fast Byzantine replica at 0.2x median that always
    answers quickly.  Deadline 5 s mirrors the pir_rpc default timeout.
    """
    medians = {f"r{i}": 0.30 for i in range(5)}
    medians["r_slow_honest"] = 3.0
    medians["r_fast_byzantine"] = 0.06
    base = StragglerConfig(enabled=True, k=3, margin=1, deadline_seconds=5.0)
    return {
        "scenario": {
            "n_replicas": len(medians), "k": 3, "trials": trials, "seed": seed,
            "honest_median_s": 0.30, "slow_honest_median_s": 3.0,
            "fast_byzantine_median_s": 0.06, "sigma": 0.5, "deadline_s": 5.0,
            "uniform_byzantine_share": round(1 / len(medians), 4),
            "note": "seeded lognormal simulation; not WAN/host evidence",
        },
        "results": [
            _simulate(policy=p, trials=trials, seed=seed, medians=medians,
                      sigma=0.5, byzantine_id="r_fast_byzantine", config=base)
            for p in ("wait_all", "first_k", "first_k_exclude_slow")
        ],
    }


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
