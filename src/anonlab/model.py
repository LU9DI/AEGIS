"""Typed models used by the REA anonymous-network simulator."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

CoverMode = Literal["none", "independent_noise", "fixed_rate"]


def _finite_number(value: object, name: str) -> None:
    """Reject non-finite/non-numeric model parameters.

    NaN comparisons are all False, so bare range checks accepted NaN
    (silently sampled as a plausible zero hop delay) and inf (an inf
    duration or request rate makes the workload generator loop forever
    appending flows). Huge ints overflow float conversion and must fail
    the same way, as ValueError.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    try:
        finite = math.isfinite(float(value))
    except OverflowError:
        finite = False
    if not finite:
        raise ValueError(f"{name} must be a finite number")


def _integer(value: object, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")


@dataclass(frozen=True, slots=True)
class Hop:
    """A simplified network hop.

    `latency_ms` is one-way propagation/forwarding delay. `bandwidth_mbps` is
    the modeled service capacity for the flow-level approximation.
    """

    latency_ms: float
    jitter_ms: float
    bandwidth_mbps: float

    def __post_init__(self) -> None:
        _finite_number(self.latency_ms, "hop latency")
        _finite_number(self.jitter_ms, "hop jitter")
        _finite_number(self.bandwidth_mbps, "hop bandwidth")
        if self.latency_ms < 0:
            raise ValueError("hop latency must be >= 0")
        if self.jitter_ms < 0:
            raise ValueError("hop jitter must be >= 0")
        if self.bandwidth_mbps <= 0:
            raise ValueError("hop bandwidth must be > 0")


@dataclass(frozen=True, slots=True)
class NetworkProfile:
    """Hypothetical network profile for comparative experiments."""

    name: str
    hops: tuple[Hop, ...]
    cover_mode: CoverMode = "none"
    cover_ratio_per_edge: float = 0.0
    fixed_rate_mbps: float = 0.0
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("profile name must not be empty")
        if not self.hops:
            raise ValueError("profile must contain at least one hop")
        if self.cover_mode not in ("none", "independent_noise", "fixed_rate"):
            raise ValueError(f"unsupported cover mode: {self.cover_mode}")
        _finite_number(self.cover_ratio_per_edge, "cover ratio")
        _finite_number(self.fixed_rate_mbps, "fixed_rate_mbps")
        if self.cover_ratio_per_edge < 0:
            raise ValueError("cover ratio must be >= 0")
        if self.fixed_rate_mbps < 0:
            raise ValueError("fixed_rate_mbps must be >= 0")
        if self.cover_mode == "fixed_rate" and self.fixed_rate_mbps <= 0:
            raise ValueError("fixed_rate mode requires fixed_rate_mbps > 0")

    @property
    def bottleneck_mbps(self) -> float:
        return min(hop.bandwidth_mbps for hop in self.hops)

    @property
    def propagation_ms(self) -> float:
        return sum(hop.latency_ms for hop in self.hops)


# Fail-closed work bounds: finite-but-huge duration/rate/bin values from
# the CLI would otherwise make the workload generator and the binned
# correlation series allocate/loop without bound. Caps are generous
# relative to the defaults (180 s, 1.4 req/s, 100 ms bins, 3 s lag).
MAX_DURATION_S = 86_400.0
MAX_REQUEST_RATE_PER_S = 1_000.0
MAX_EXPECTED_FLOWS = 1_000_000
MAX_BIN_MS = 86_400_000
MAX_OBSERVATION_BINS = 2_000_000
MAX_CORRELATION_LAG_MS = 3_600_000
MAX_CORRELATION_LAG_BINS = 100_000


@dataclass(frozen=True, slots=True)
class ExperimentConfig:
    duration_s: float = 180.0
    bin_ms: int = 100
    request_rate_per_s: float = 1.4
    seed: int = 20261009
    max_correlation_lag_ms: int = 3000

    def __post_init__(self) -> None:
        _finite_number(self.duration_s, "duration_s")
        _finite_number(self.request_rate_per_s, "request_rate_per_s")
        _integer(self.bin_ms, "bin_ms")
        _integer(self.seed, "seed")
        _integer(self.max_correlation_lag_ms, "max_correlation_lag_ms")
        if self.duration_s <= 0:
            raise ValueError("duration_s must be > 0")
        if self.bin_ms <= 0:
            raise ValueError("bin_ms must be > 0")
        if self.request_rate_per_s <= 0:
            raise ValueError("request_rate_per_s must be > 0")
        if self.max_correlation_lag_ms < 0:
            raise ValueError("max_correlation_lag_ms must be >= 0")
        if self.duration_s > MAX_DURATION_S:
            raise ValueError(f"duration_s must be <= {MAX_DURATION_S:g}")
        if self.request_rate_per_s > MAX_REQUEST_RATE_PER_S:
            raise ValueError(
                f"request_rate_per_s must be <= {MAX_REQUEST_RATE_PER_S:g}")
        if float(self.duration_s) * float(self.request_rate_per_s) > MAX_EXPECTED_FLOWS:
            raise ValueError("expected workload exceeds the configured flow limit")
        if self.bin_ms > MAX_BIN_MS:
            raise ValueError(f"bin_ms must be <= {MAX_BIN_MS}")
        # simulate_profile allocates ceil((duration_ms + 10 s) / bin_ms) bins.
        if (float(self.duration_s) * 1000.0 + 10_000.0) / self.bin_ms > MAX_OBSERVATION_BINS:
            raise ValueError("observation series exceeds the configured bin limit")
        if self.max_correlation_lag_ms > MAX_CORRELATION_LAG_MS:
            raise ValueError(
                f"max_correlation_lag_ms must be <= {MAX_CORRELATION_LAG_MS}")
        if self.max_correlation_lag_ms // self.bin_ms > MAX_CORRELATION_LAG_BINS:
            raise ValueError("correlation lag exceeds the configured bin limit")


@dataclass(frozen=True, slots=True)
class ExperimentResult:
    profile: str
    event_count: int
    payload_mb: float
    offered_load_mbps: float
    bottleneck_mbps: float
    p50_latency_ms: float
    p95_latency_ms: float
    max_lag_pearson: float | None
    correlation_lag_ms: int | None
    cover_mb: float
    traffic_overhead_ratio: float
    fixed_rate_mbps: float | None
    interpretation: str

    def to_dict(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "event_count": self.event_count,
            "payload_mb": round(self.payload_mb, 3),
            "offered_load_mbps": round(self.offered_load_mbps, 3),
            "bottleneck_mbps": round(self.bottleneck_mbps, 3),
            "p50_latency_ms": round(self.p50_latency_ms, 2),
            "p95_latency_ms": round(self.p95_latency_ms, 2),
            "max_lag_pearson": None if self.max_lag_pearson is None else round(self.max_lag_pearson, 4),
            "correlation_lag_ms": self.correlation_lag_ms,
            "cover_mb": round(self.cover_mb, 3),
            "traffic_overhead_ratio": round(self.traffic_overhead_ratio, 4),
            "fixed_rate_mbps": self.fixed_rate_mbps,
            "interpretation": self.interpretation,
        }
