"""Typed models used by the REA anonymous-network simulator."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

CoverMode = Literal["none", "independent_noise", "fixed_rate"]

# Generous fail-closed caps for hop/profile parameters, mirroring the
# ExperimentConfig work bounds below: finite-but-huge latency, cover
# ratios, or hop counts would otherwise drive unbounded modeled work
# and series spreading in the simulator.
MAX_HOP_LATENCY_MS = 60_000.0
MAX_HOP_JITTER_MS = 60_000.0
MAX_HOP_BANDWIDTH_MBPS = 1_000_000.0
# Bandwidth floor (1 kbit/s, 10_000x below the slowest modeled profile):
# a positive-but-denormal rate otherwise overflows service-time math
# (OverflowError, not a clean rejection) or reports absurd/infinite
# latencies with a bottleneck that rounds to 0.0.
MIN_BANDWIDTH_MBPS = 0.001
MAX_PROFILE_HOPS = 64
MAX_COVER_RATIO_PER_EDGE = 100.0
MAX_FIXED_RATE_MBPS = 1_000_000.0
MAX_PROFILE_NAME_CHARS = 200
MAX_PROFILE_DESCRIPTION_CHARS = 1000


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
        if not 0 <= self.latency_ms <= MAX_HOP_LATENCY_MS:
            raise ValueError(f"hop latency must be within 0..{MAX_HOP_LATENCY_MS:g}")
        if not 0 <= self.jitter_ms <= MAX_HOP_JITTER_MS:
            raise ValueError(f"hop jitter must be within 0..{MAX_HOP_JITTER_MS:g}")
        if not MIN_BANDWIDTH_MBPS <= self.bandwidth_mbps <= MAX_HOP_BANDWIDTH_MBPS:
            raise ValueError(
                f"hop bandwidth must be within "
                f"[{MIN_BANDWIDTH_MBPS:g}, {MAX_HOP_BANDWIDTH_MBPS:g}]")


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
        if not isinstance(self.name, str) or not self.name.strip() or len(self.name) > MAX_PROFILE_NAME_CHARS:
            raise ValueError("profile name must be non-empty text within the configured length")
        if (
            not isinstance(self.hops, tuple)
            or not 1 <= len(self.hops) <= MAX_PROFILE_HOPS
            or not all(isinstance(hop, Hop) for hop in self.hops)
        ):
            raise ValueError(f"profile hops must be a tuple of 1..{MAX_PROFILE_HOPS} Hop values")
        if (not isinstance(self.description, str)
                or len(self.description) > MAX_PROFILE_DESCRIPTION_CHARS):
            raise ValueError("profile description must be text within the configured length")
        if self.cover_mode not in ("none", "independent_noise", "fixed_rate"):
            raise ValueError(f"unsupported cover mode: {self.cover_mode}")
        _finite_number(self.cover_ratio_per_edge, "cover ratio")
        _finite_number(self.fixed_rate_mbps, "fixed_rate_mbps")
        if not 0 <= self.cover_ratio_per_edge <= MAX_COVER_RATIO_PER_EDGE:
            raise ValueError(f"cover ratio must be within 0..{MAX_COVER_RATIO_PER_EDGE:g}")
        if not 0 <= self.fixed_rate_mbps <= MAX_FIXED_RATE_MBPS:
            raise ValueError(f"fixed_rate_mbps must be within 0..{MAX_FIXED_RATE_MBPS:g}")
        # 0 is the unset sentinel outside fixed_rate mode; any actual
        # rate must clear the same floor as hop bandwidth.
        if 0 < self.fixed_rate_mbps < MIN_BANDWIDTH_MBPS:
            raise ValueError(
                f"fixed_rate_mbps must be 0 or >= {MIN_BANDWIDTH_MBPS:g}")
        if self.cover_mode == "fixed_rate" and self.fixed_rate_mbps <= 0:
            raise ValueError("fixed_rate mode requires fixed_rate_mbps > 0")
        # Mode/parameter mismatch fails closed: simulate_profile reads
        # cover_ratio only in independent_noise mode and fixed_rate
        # only in fixed_rate mode, so a nonzero value elsewhere was
        # silently ignored while the profile still advertised cover
        # (or a padded rate) the simulation never modeled.
        if self.cover_mode != "independent_noise" and self.cover_ratio_per_edge != 0:
            raise ValueError(
                "cover_ratio_per_edge requires independent_noise mode")
        if self.cover_mode != "fixed_rate" and self.fixed_rate_mbps != 0:
            raise ValueError("fixed_rate_mbps requires fixed_rate mode")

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
# Floors (1 ms / 1 flow per ~17 min, far below any modeled experiment):
# positive-but-denormal values otherwise pass the > 0 checks and yield
# inf/absurd offered-load (payload / duration) instead of a clean
# rejection, mirroring MIN_BANDWIDTH_MBPS above.
MIN_DURATION_S = 0.001
MIN_REQUEST_RATE_PER_S = 0.001
MAX_EXPECTED_FLOWS = 1_000_000
MAX_BIN_MS = 86_400_000
MAX_OBSERVATION_BINS = 2_000_000
MAX_CORRELATION_LAG_MS = 3_600_000
MAX_CORRELATION_LAG_BINS = 100_000
# Observation bins and lag bins are capped individually, but the
# correlation scan costs O(lags x bins) Pearson passes: in-caps values
# (2M bins x 200k lags) would run for days. 250M bin-lag pairs keeps
# generous research configs (1 h at 10 ms bins, +/-3 s lag = 217M)
# while bounding the scan to minutes, not days.
MAX_CORRELATION_WORK = 250_000_000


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
        if self.duration_s < MIN_DURATION_S:
            raise ValueError(f"duration_s must be >= {MIN_DURATION_S:g}")
        if self.bin_ms <= 0:
            raise ValueError("bin_ms must be > 0")
        if self.request_rate_per_s < MIN_REQUEST_RATE_PER_S:
            raise ValueError(
                f"request_rate_per_s must be >= {MIN_REQUEST_RATE_PER_S:g}")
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
        observation_bins = math.ceil(
            (float(self.duration_s) * 1000.0 + 10_000.0) / self.bin_ms)
        lag_count = 2 * (self.max_correlation_lag_ms // self.bin_ms) + 1
        if lag_count * observation_bins > MAX_CORRELATION_WORK:
            raise ValueError("correlation scan exceeds the configured work limit")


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

    def __post_init__(self) -> None:
        # Fail closed on impossible metrics: an unvalidated result could
        # otherwise carry NaN/inf (invalid JSON from to_dict consumers),
        # a Pearson value outside [-1, 1], negative latencies/overhead,
        # or a correlation without its lag into a report as if measured.
        if (not isinstance(self.profile, str) or not self.profile.strip()
                or len(self.profile) > MAX_PROFILE_NAME_CHARS):
            raise ValueError("result profile must be non-empty text")
        _integer(self.event_count, "event_count")
        if not 1 <= self.event_count <= MAX_EXPECTED_FLOWS:
            raise ValueError("event_count outside the configured flow limit")
        for name in ("payload_mb", "offered_load_mbps", "bottleneck_mbps",
                     "p50_latency_ms", "p95_latency_ms", "cover_mb",
                     "traffic_overhead_ratio"):
            _finite_number(getattr(self, name), name)
        if self.payload_mb <= 0 or self.offered_load_mbps <= 0:
            raise ValueError("result payload/offered load must be positive")
        # Per-event payload is bounded by the Flow cap (1..1e9 bytes);
        # a result outside it reports traffic no workload could carry.
        if not (self.event_count * 1e-6 <= self.payload_mb
                <= self.event_count * 1_000.0):
            raise ValueError("result payload outside per-event flow bounds")
        # Offered load is payload*8/duration (simulator), so the implied
        # duration must lie within the ExperimentConfig duration caps;
        # otherwise the pair describes a window that cannot be modeled.
        implied_duration_s = self.payload_mb * 8.0 / self.offered_load_mbps
        if not MIN_DURATION_S * (1 - 1e-9) <= implied_duration_s <= MAX_DURATION_S * (1 + 1e-9):
            raise ValueError("result offered load implies an unmodelable duration")
        # Internal consistency: overhead is defined as cover/payload
        # (simulator), so a mismatched pair reports cover that was
        # never modeled (or hides modeled cover) in either field.
        if not math.isclose(self.traffic_overhead_ratio,
                            self.cover_mb / self.payload_mb,
                            rel_tol=1e-6, abs_tol=1e-9):
            raise ValueError("traffic_overhead_ratio must equal cover_mb/payload_mb")
        if not MIN_BANDWIDTH_MBPS <= self.bottleneck_mbps <= MAX_HOP_BANDWIDTH_MBPS:
            raise ValueError("result bottleneck outside hop bandwidth bounds")
        if not 0 <= self.p50_latency_ms <= self.p95_latency_ms:
            raise ValueError("result latencies must satisfy 0 <= p50 <= p95")
        if self.cover_mb < 0 or self.traffic_overhead_ratio < 0:
            raise ValueError("result cover/overhead must be >= 0")
        if (self.max_lag_pearson is None) != (self.correlation_lag_ms is None):
            raise ValueError("correlation and its lag must both be set or both None")
        if self.max_lag_pearson is not None:
            _finite_number(self.max_lag_pearson, "max_lag_pearson")
            if not -1.0 <= self.max_lag_pearson <= 1.0:
                raise ValueError("max_lag_pearson must be within [-1, 1]")
            _integer(self.correlation_lag_ms, "correlation_lag_ms")
            if abs(self.correlation_lag_ms) > MAX_CORRELATION_LAG_MS:
                raise ValueError("correlation lag outside the configured limit")
        if self.fixed_rate_mbps is not None:
            _finite_number(self.fixed_rate_mbps, "fixed_rate_mbps")
            if not MIN_BANDWIDTH_MBPS <= self.fixed_rate_mbps <= MAX_FIXED_RATE_MBPS:
                raise ValueError("result fixed rate outside configured bounds")
            # simulate_profile rejects fixed rate above the bottleneck;
            # a directly constructed result must not report one either.
            if self.fixed_rate_mbps > self.bottleneck_mbps:
                raise ValueError("result fixed rate exceeds bottleneck")
        # Cover must be modelable: without a fixed rate it comes from
        # independent noise, capped at MAX_COVER_RATIO_PER_EDGE of the
        # payload on each of the two edges; with one, it cannot exceed
        # the padded stream's total wire bytes over the observation
        # window (implied duration + 10 s tail + at most one max bin).
        if self.fixed_rate_mbps is None:
            if self.traffic_overhead_ratio > 2 * MAX_COVER_RATIO_PER_EDGE * (1 + 1e-9):
                raise ValueError("result cover exceeds independent-noise bounds")
        elif self.cover_mb > float(self.fixed_rate_mbps) * (
                implied_duration_s + 10.0 + MAX_BIN_MS / 1000.0) / 8.0 * (1 + 1e-9):
            raise ValueError("result cover exceeds fixed-rate wire bytes")
        elif self.fixed_rate_mbps is not None and self.cover_mb < max(
                0.0, float(self.fixed_rate_mbps)
                * (implied_duration_s + 10.0) / 8.0 - self.payload_mb) * (1 - 1e-9):
            # Simulator cover = wire bytes over the observation window
            # (>= duration + 10 s tail) minus payload; less understates
            # the padded stream's overhead as if it were cheaper.
            raise ValueError("result cover understates fixed-rate wire bytes")
        if (not isinstance(self.interpretation, str)
                or not self.interpretation.strip()
                or len(self.interpretation) > 1000):
            raise ValueError("result interpretation must be non-empty text")

    def to_dict(self) -> dict[str, object]:
        # Re-validate at the reporting boundary: a frozen result mutated
        # via object.__setattr__ bypasses construction-time checks.
        self.__post_init__()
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
