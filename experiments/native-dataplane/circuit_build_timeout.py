"""Opt-in adaptive circuit-build timeout (CBT) estimator -- decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no clock: the caller measures circuit-build durations
locally, presents outcomes, and asks for the current abandon deadline.

Legacy behaviour (``enabled=False``, the default) is exact: the deadline is
always ``fixed_timeout_s`` and presented outcomes are ignored (not recorded,
not validated beyond type), mirroring a fixed build timeout.

Enabling requires ``authenticated_control=True`` at construction
(fail-closed): the sample stream decides how long the client waits on a
possibly hostile path, so outcomes must come from the client's own
authenticated build machinery, never from peer-supplied feedback. A relay
that can inject fake "slow success" samples inflates the quantile and
restores the hang cost; one that injects fake "fast" samples deflates it
and makes the client abandon legitimate circuits (churn / guard pressure).

Enabled rule:
  * Only *completed* builds contribute a sample. Abandoned/timed-out builds
    are censored observations: they are counted but never inserted as a
    sample at the deadline value (that would self-reinforce a shrinking
    timeout).
  * Samples are winsorized to ``[min_sample_s, sample_cap_s]`` and kept in
    a bounded FIFO window (``window`` entries, oldest evicted).
  * With fewer than ``min_samples`` samples the deadline is the fixed
    legacy timeout (cold start = legacy, never a guess).
  * Otherwise deadline = clamp(margin * Q(quantile), floor_s, ceiling_s)
    over the window, with Q the nearest-rank empirical quantile.
  * Rate-of-change limit: each recomputation moves the deadline at most
    ``max_step_ratio`` (multiplicatively) from the previous deadline, so a
    burst of poisoned samples cannot swing it in one step. It still can
    over many samples -- see the paired model negatives.
  * Fail-safe widening: after ``widen_after_abandons`` consecutive abandons
    with no intervening success, the deadline widens to at least the fixed
    legacy timeout until the next success. A regime shift (network got
    slower) must not lock the client into abandoning everything.

Not thread-safe; the caller serializes. Malformed input while enabled
raises ``ValueError`` and leaves state intact.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Deadline:
    timeout_s: float
    source: str  # "legacy" | "cold_start" | "quantile" | "widened"
    samples: int


class CircuitBuildTimeout:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        fixed_timeout_s: float = 10.0,
        quantile: float = 0.85,
        margin: float = 1.5,
        floor_s: float = 0.5,
        ceiling_s: float = 30.0,
        min_samples: int = 20,
        window: int = 1000,
        min_sample_s: float = 0.01,
        sample_cap_s: float = 60.0,
        max_step_ratio: float = 1.25,
        widen_after_abandons: int = 3,
    ) -> None:
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling CBT requires authenticated_control=True (fail-closed)"
            )
        for name, value in (
            ("fixed_timeout_s", fixed_timeout_s),
            ("margin", margin),
            ("floor_s", floor_s),
            ("ceiling_s", ceiling_s),
            ("min_sample_s", min_sample_s),
            ("sample_cap_s", sample_cap_s),
            ("max_step_ratio", max_step_ratio),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and > 0")
        if isinstance(quantile, bool) or not isinstance(quantile, (int, float)):
            raise ValueError("quantile must be a number")
        if not 0.0 < quantile < 1.0:
            raise ValueError("quantile must be in (0, 1)")
        if floor_s > ceiling_s:
            raise ValueError("floor_s must be <= ceiling_s")
        if min_sample_s > sample_cap_s:
            raise ValueError("min_sample_s must be <= sample_cap_s")
        if max_step_ratio < 1.0:
            raise ValueError("max_step_ratio must be >= 1")
        for name, value in (
            ("min_samples", min_samples),
            ("window", window),
            ("widen_after_abandons", widen_after_abandons),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be an int >= 1")
        if min_samples > window:
            raise ValueError("min_samples must be <= window")

        self.enabled = enabled
        self.fixed_timeout_s = float(fixed_timeout_s)
        self.quantile = float(quantile)
        self.margin = float(margin)
        self.floor_s = float(floor_s)
        self.ceiling_s = float(ceiling_s)
        self.min_samples = min_samples
        self.window = window
        self.min_sample_s = float(min_sample_s)
        self.sample_cap_s = float(sample_cap_s)
        self.max_step_ratio = float(max_step_ratio)
        self.widen_after_abandons = widen_after_abandons

        self._samples: deque[float] = deque(maxlen=window)
        self._deadline_s = self.fixed_timeout_s
        self._consecutive_abandons = 0
        self.successes = 0
        self.abandons = 0
        self.widened = 0

    # -- inputs ---------------------------------------------------------
    def record_success(self, duration_s: float) -> Deadline:
        """Record a completed build. Legacy mode: ignored, exact legacy."""
        if not self.enabled:
            return self.deadline()
        if isinstance(duration_s, bool) or not isinstance(
            duration_s, (int, float)
        ):
            raise ValueError("duration_s must be a number")
        if not math.isfinite(duration_s) or duration_s < 0:
            raise ValueError("duration_s must be finite and >= 0")
        sample = min(max(float(duration_s), self.min_sample_s), self.sample_cap_s)
        self._samples.append(sample)
        self.successes += 1
        self._consecutive_abandons = 0
        self._recompute()
        return self.deadline()

    def record_abandon(self) -> Deadline:
        """Record an abandoned (timed-out) build: counted, never sampled."""
        if not self.enabled:
            return self.deadline()
        self.abandons += 1
        self._consecutive_abandons += 1
        return self.deadline()

    # -- decision -------------------------------------------------------
    def deadline(self) -> Deadline:
        if not self.enabled:
            return Deadline(self.fixed_timeout_s, "legacy", 0)
        if len(self._samples) < self.min_samples:
            return Deadline(self.fixed_timeout_s, "cold_start", len(self._samples))
        if self._consecutive_abandons >= self.widen_after_abandons:
            widened = max(self._deadline_s, self.fixed_timeout_s)
            return Deadline(widened, "widened", len(self._samples))
        return Deadline(self._deadline_s, "quantile", len(self._samples))

    def should_abandon(self, elapsed_s: float) -> bool:
        if isinstance(elapsed_s, bool) or not isinstance(elapsed_s, (int, float)):
            raise ValueError("elapsed_s must be a number")
        if not math.isfinite(elapsed_s) or elapsed_s < 0:
            raise ValueError("elapsed_s must be finite and >= 0")
        return float(elapsed_s) >= self.deadline().timeout_s

    # -- internals ------------------------------------------------------
    def _recompute(self) -> None:
        if len(self._samples) < self.min_samples:
            return
        ordered = sorted(self._samples)
        rank = max(1, math.ceil(self.quantile * len(ordered)))
        q = ordered[rank - 1]
        target = min(max(self.margin * q, self.floor_s), self.ceiling_s)
        lo = self._deadline_s / self.max_step_ratio
        hi = self._deadline_s * self.max_step_ratio
        self._deadline_s = min(max(target, lo), hi)
