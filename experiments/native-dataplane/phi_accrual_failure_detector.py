"""Opt-in phi-accrual failure detector (suspicion signal only).

Gap: nothing in the queue estimates *how suspicious* a silent replica
is from its own heartbeat history. A circuit breaker (night47) ejects
a replica after counted request failures, a stall watchdog (night26)
notices a data stream that stopped moving, NAT keepalive on main keeps
a mapping warm, and Happy Eyeballs (night32) races connection attempts.
None of them answers "this replica normally beats every 1.0 s +- 0.05 s
and has now been silent for 1.4 s" differently from "this replica
normally beats every 1.0 s +- 0.6 s and has been silent for 1.4 s".
The legacy behaviour modelled here is a single fixed silence timeout
for every replica: tuned tight it false-suspects jittery-but-alive
replicas (and whatever ejects on suspicion then flaps traffic onto the
survivors), tuned loose it pays the full timeout before a dead replica
is even suspected, during which dispatch keeps sending it requests
that each pay an RPC timeout.

Mechanism (phi accrual, Hayashibara et al., clean-room): keep a bounded
window of authenticated heartbeat inter-arrival times per replica,
estimate mean and standard deviation, and report
``phi = -log10(P(inter-arrival > elapsed silence))`` under a normal
approximation. Phi is a continuous suspicion level, not a boolean:
phi = 1 means "a gap this long happens ~1 time in 10 for this replica",
phi = 8 means ~1 in 10^8. The caller picks the threshold at which
suspicion becomes action (ejection, deprioritising dispatch, ...);
this module only produces the signal. No wiring into
sender/RACK/TLP/framing/``pir_rpc`` and no wire format are defined
here. It does not change the 1-hop bulk path, threshold k-of-N query
fan-out, guard pinning, or PIR discovery/metadata-only scope.

Legacy behaviour (``enabled=False``, the default) is exact fixed
timeout: suspect iff silence >= ``legacy_timeout_ms``, heartbeat
authentication is ignored, and no history/phi is kept.

Fail-closed: enabling requires ``authenticated_heartbeats=True`` at
construction. When enabled, an unauthenticated heartbeat is counted
and ignored (a forged heartbeat would keep a dead replica looking
alive forever; a forged burst would poison the distribution). Samples
are capped at ``max_sample_ms`` so one long delay cannot inflate the
variance without bound, the effective standard deviation has a floor
(``min_std_ms`` and ``std_floor_fraction`` of the mean) so a very
regular replica does not become hypersensitive to trivial jitter, and
until ``min_samples`` inter-arrivals exist the detector falls back to
the legacy timeout instead of trusting a phi estimated from almost no
data. An unknown replica is suspect in both modes. Authentication
binds a heartbeat to a replica; it does not make the replica timely --
heartbeats delayed or batched by the network, a GC pause, or a skewed
sender clock all look exactly like silence, which the paired model
quantifies instead of hiding. Invalid config/inputs and per-replica
clock regression raise ``ValueError``.
"""

from __future__ import annotations

import math
import random
import statistics
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class PhiVerdict:
    suspect: bool
    phi: float | None  # None in legacy mode / warming up / unknown
    reason: str  # legacy|legacy_no_heartbeat|phi|warming_up|no_heartbeat
    samples: int
    silence_ms: float | None  # None if never seen


class _ReplicaState:
    __slots__ = ("last_ms", "samples", "cached_stats")

    def __init__(self, now_ms: float, max_samples: int) -> None:
        self.last_ms = now_ms
        self.samples: deque[float] = deque(maxlen=max_samples)
        self.cached_stats: tuple[float, float] | None = None


class PhiAccrualFailureDetector:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_heartbeats: bool = False,
        legacy_timeout_ms: float = 3000.0,
        phi_threshold: float = 8.0,
        min_samples: int = 10,
        max_samples: int = 200,
        min_std_ms: float = 25.0,
        std_floor_fraction: float = 0.05,
        acceptable_pause_ms: float = 0.0,
        max_sample_ms: float = 10000.0,
        max_replicas: int = 256,
    ) -> None:
        if enabled and not authenticated_heartbeats:
            raise ValueError(
                "enabling phi accrual requires authenticated_heartbeats=True"
            )
        for name, value in (
            ("legacy_timeout_ms", legacy_timeout_ms),
            ("phi_threshold", phi_threshold),
            ("min_std_ms", min_std_ms),
            ("max_sample_ms", max_sample_ms),
        ):
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and > 0")
        if not math.isfinite(acceptable_pause_ms) or acceptable_pause_ms < 0:
            raise ValueError("acceptable_pause_ms must be finite and >= 0")
        if not math.isfinite(std_floor_fraction) or std_floor_fraction < 0:
            raise ValueError("std_floor_fraction must be finite and >= 0")
        if min_samples < 2:
            raise ValueError("min_samples must be >= 2")
        if max_samples < min_samples:
            raise ValueError("max_samples must be >= min_samples")
        if max_replicas < 1:
            raise ValueError("max_replicas must be >= 1")
        self.enabled = enabled
        self.legacy_timeout_ms = float(legacy_timeout_ms)
        self.phi_threshold = float(phi_threshold)
        self.min_samples = min_samples
        self.max_samples = max_samples
        self.min_std_ms = float(min_std_ms)
        self.std_floor_fraction = float(std_floor_fraction)
        self.acceptable_pause_ms = float(acceptable_pause_ms)
        self.max_sample_ms = float(max_sample_ms)
        self.max_replicas = max_replicas
        self._replicas: dict[str, _ReplicaState] = {}
        self.counters = {
            "heartbeats_accepted": 0,
            "unauthenticated_ignored": 0,
            "duplicate_ignored": 0,
            "replica_cap_ignored": 0,
            "checks": 0,
            "suspect_checks": 0,
        }

    @staticmethod
    def _validate(replica: str, now_ms: float) -> None:
        if not isinstance(replica, str) or not replica:
            raise ValueError("replica must be a non-empty string")
        if not math.isfinite(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be finite and >= 0")

    def record_heartbeat(
        self, replica: str, now_ms: float, *, authenticated: bool = True
    ) -> bool:
        """Record one heartbeat; return True iff it was accepted."""
        self._validate(replica, now_ms)
        if self.enabled and not authenticated:
            self.counters["unauthenticated_ignored"] += 1
            return False
        state = self._replicas.get(replica)
        if state is None:
            if len(self._replicas) >= self.max_replicas:
                self.counters["replica_cap_ignored"] += 1
                return False
            self._replicas[replica] = _ReplicaState(now_ms, self.max_samples)
            self.counters["heartbeats_accepted"] += 1
            return True
        if now_ms < state.last_ms:
            raise ValueError("clock regression for replica")
        if now_ms == state.last_ms:
            self.counters["duplicate_ignored"] += 1
            return False
        if self.enabled:
            interval = min(now_ms - state.last_ms, self.max_sample_ms)
            state.samples.append(interval)
            state.cached_stats = None
        state.last_ms = now_ms
        self.counters["heartbeats_accepted"] += 1
        return True

    def _phi(self, state: _ReplicaState, silence_ms: float) -> float:
        if state.cached_stats is None:
            state.cached_stats = (
                statistics.fmean(state.samples),
                statistics.pstdev(state.samples),
            )
        mean, std = state.cached_stats
        effective_std = max(
            std, self.min_std_ms, self.std_floor_fraction * mean
        )
        elapsed = max(0.0, silence_ms - self.acceptable_pause_ms)
        z = (elapsed - mean) / effective_std
        # Survival function of the normal: 0.5 * erfc(z / sqrt(2)).
        survival = 0.5 * math.erfc(z / math.sqrt(2.0))
        return -math.log10(max(survival, 1e-300))

    def check(self, replica: str, now_ms: float) -> PhiVerdict:
        self._validate(replica, now_ms)
        self.counters["checks"] += 1
        state = self._replicas.get(replica)
        if state is None:
            self.counters["suspect_checks"] += 1
            reason = "no_heartbeat" if self.enabled else "legacy_no_heartbeat"
            return PhiVerdict(True, None, reason, 0, None)
        if now_ms < state.last_ms:
            raise ValueError("clock regression for replica")
        silence = now_ms - state.last_ms
        if not self.enabled:
            suspect = silence >= self.legacy_timeout_ms
            if suspect:
                self.counters["suspect_checks"] += 1
            return PhiVerdict(suspect, None, "legacy", 0, silence)
        if len(state.samples) < self.min_samples:
            suspect = silence >= self.legacy_timeout_ms
            if suspect:
                self.counters["suspect_checks"] += 1
            return PhiVerdict(
                suspect, None, "warming_up", len(state.samples), silence
            )
        phi = self._phi(state, silence)
        suspect = phi >= self.phi_threshold
        if suspect:
            self.counters["suspect_checks"] += 1
        return PhiVerdict(suspect, phi, "phi", len(state.samples), silence)


# ---------------------------------------------------------------------------
# Paired seeded model (labelled emulation, not WAN).
#
# One monitored replica, nominal 1 s heartbeat, checks every 100 ms.
# Identical pre-generated heartbeat arrival timelines feed both arms:
# legacy fixed 3 s timeout vs phi threshold 8. Scenarios differ only in
# the inter-arrival process and in whether/when the replica dies.
# ---------------------------------------------------------------------------

_CHECK_MS = 100.0
_WARMUP_MS = 20_000.0
_HORIZON_MS = 120_000.0
_DEATH_MS = 60_000.0


def _timeline(scenario: str, gen: random.Random) -> list[float]:
    arrivals: list[float] = []
    t = 0.0
    next_pause = gen.uniform(25_000.0, 35_000.0)
    while t < _HORIZON_MS:
        if scenario in ("regular_alive", "regular_dead", "pause_alive",
                        "pause_dead", "batched_dead"):
            interval = max(100.0, gen.gauss(1000.0, 50.0))
        elif scenario in ("jittery_alive", "jittery_dead"):
            interval = gen.lognormvariate(math.log(1000.0), 0.45)
        else:  # pragma: no cover - guarded by caller
            raise ValueError(scenario)
        t += interval
        if scenario in ("pause_alive", "pause_dead") and t >= next_pause:
            # 4 s stop-the-world pause: heartbeats simply do not arrive,
            # then resume on the same cadence.
            t += 4000.0
            next_pause = t + gen.uniform(25_000.0, 35_000.0)
        if scenario.endswith("_dead") and t >= _DEATH_MS:
            break
        arrivals.append(t)
    if scenario == "batched_dead":
        # Authenticated heartbeats delayed and delivered in batches of
        # ~5 every ~5 s (buffering middlebox / sender batching): the
        # replica is alive and beating, arrivals just bunch up.
        batched: list[float] = []
        batch: list[float] = []
        for arrival in arrivals:
            batch.append(arrival)
            if len(batch) == 5:
                release = batch[-1] + gen.uniform(0.0, 200.0)
                batched.extend(release + 10.0 * i for i in range(5))
                batch = []
        arrivals = [a for a in batched if a < _DEATH_MS]
    return arrivals


def _simulate(scenario: str, arrivals: list[float], enabled: bool) -> dict:
    detector = PhiAccrualFailureDetector(
        enabled=enabled, authenticated_heartbeats=True
    )
    idx = 0
    suspect_checks = 0
    total_checks = 0
    episodes = 0
    was_suspect = False
    detection_ms: float | None = None
    dead = scenario.endswith("_dead")
    t = _CHECK_MS
    while t <= _HORIZON_MS:
        while idx < len(arrivals) and arrivals[idx] <= t:
            detector.record_heartbeat("replica", arrivals[idx])
            idx += 1
        if t >= _WARMUP_MS:
            verdict = detector.check("replica", t)
            if dead and t >= _DEATH_MS:
                if verdict.suspect and detection_ms is None:
                    detection_ms = t - _DEATH_MS
                    break
            else:
                total_checks += 1
                if verdict.suspect:
                    suspect_checks += 1
                    if not was_suspect:
                        episodes += 1
                was_suspect = verdict.suspect
        t += _CHECK_MS
    return {
        "suspect_fraction": (suspect_checks / total_checks
                             if total_checks else 0.0),
        "episodes": episodes,
        "detection_ms": detection_ms,
    }


def run_paired_model(seed: int = 20261218, trials: int = 40) -> dict:
    scenarios = (
        "regular_alive", "jittery_alive", "pause_alive",
        "regular_dead", "jittery_dead", "pause_dead", "batched_dead",
    )
    out: dict = {}
    for scenario in scenarios:
        arms: dict[str, list] = {"legacy": [], "phi": []}
        for trial in range(trials):
            gen = random.Random(seed + trial)
            arrivals = _timeline(scenario, gen)
            for arm, enabled in (("legacy", False), ("phi", True)):
                arms[arm].append(_simulate(scenario, arrivals, enabled))
        out[scenario] = {}
        for arm, rows in arms.items():
            detections = [r["detection_ms"] for r in rows
                          if r["detection_ms"] is not None]
            out[scenario][arm] = {
                "suspect_fraction": round(statistics.median(
                    r["suspect_fraction"] for r in rows), 4),
                "episodes": statistics.median(r["episodes"] for r in rows),
                "detection_ms": (round(statistics.median(detections), 1)
                                 if detections else None),
                "detected_trials": len(detections),
            }
    return out


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2))
