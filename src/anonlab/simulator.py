"""Flow-level simulation for latency, overhead, and timing-correlation studies.

Important: this is a research model, not packet-accurate emulation and not a
cryptographic or anonymity proof. Assumptions are documented in README.md.
"""

from __future__ import annotations

import itertools
import math
import random
import statistics
from dataclasses import dataclass
from typing import Iterable

from .model import (
    MAX_BIN_MS, MAX_CORRELATION_LAG_BINS, MAX_CORRELATION_LAG_MS,
    MAX_CORRELATION_WORK, MAX_EXPECTED_FLOWS, MAX_FIXED_RATE_MBPS,
    MAX_HOP_BANDWIDTH_MBPS, MIN_BANDWIDTH_MBPS, ExperimentConfig,
    ExperimentResult, Hop, NetworkProfile,
)


# Fail-closed bounds for caller-supplied flows, mirroring the model caps:
# _add_burst iterates duration/bin_ms chunks, so a huge payload combined
# with a negative start_ms loops effectively forever before reaching the
# observation series, and NaN/negative values silently corrupt timings.
# Caps are generous vs generated flows (start < duration <= 1 day,
# payload clamped to 8_000..3_000_000).
MAX_FLOW_START_MS = 86_400_000.0
MAX_FLOW_PAYLOAD_BYTES = 1_000_000_000
# Independent-noise work bound: flows (<=1M) x payload (<=1 GB) x cover
# ratio (<=100) are capped individually, but their product is the noise
# target and _add_independent_noise loops in >=8_000-byte bursts, so an
# in-caps caller workload could demand tens of billions of bursts.
# 8 GB/edge is far above the default experiment's noise target while
# bounding the loop to <=1M bursts per edge.
MAX_COVER_BYTES_PER_EDGE = 8_000_000_000
# Timing work bound: flows (<=1M) and hops (<=64) are capped
# individually, but _flow_timings loops flows x hops with a Gaussian
# sample per hop, so an in-caps pairing demands 64M iterations.
# 8M still allows 1M flows over 8 hops (far above modeled profiles).
MAX_TIMING_WORK = 8_000_000
# Burst-spreading work bound: _add_burst iterates payload/rate/bin_ms
# chunks per flow per series (capped only by the observation length),
# so in-caps flows x bins (1M flows, 2M bins, floor-rate bottleneck)
# demands billions of chunk iterations. 64M chunk writes is far above
# modeled profiles while bounding the spreading loops to seconds.
MAX_BURST_WORK = 64_000_000
# Suite size bound: each profile repeats the capped timing/burst/
# correlation work, so an unbounded (or infinite) profiles iterable
# multiplies every per-profile cap without limit. 32 is far above the
# modeled profile sets (CLI default: single digits).
MAX_SUITE_PROFILES = 32
# Noise attempts bound: a burst starting near the series end is partly
# truncated, so reaching the byte target can take more bursts than the
# >=8_000-byte minimum size implies. 4x that count is generous for a
# series covering the observation window, and simulate_profile's burst
# work estimate charges the same factor so the bound stays honest.
MAX_NOISE_ATTEMPT_FACTOR = 4


@dataclass(frozen=True, slots=True)
class Flow:
    start_ms: float
    payload_bytes: int

    def __post_init__(self) -> None:
        if isinstance(self.start_ms, bool) or not isinstance(self.start_ms, (int, float)):
            raise ValueError("flow start_ms must be a finite number")
        try:
            finite = math.isfinite(float(self.start_ms))
        except OverflowError:
            finite = False
        if not finite or not 0 <= self.start_ms <= MAX_FLOW_START_MS:
            raise ValueError(f"flow start_ms must be within 0..{MAX_FLOW_START_MS:g}")
        if isinstance(self.payload_bytes, bool) or not isinstance(self.payload_bytes, int):
            raise ValueError("flow payload_bytes must be an integer")
        if not 1 <= self.payload_bytes <= MAX_FLOW_PAYLOAD_BYTES:
            raise ValueError(
                f"flow payload_bytes must be within 1..{MAX_FLOW_PAYLOAD_BYTES}")


def _validated_config(config: ExperimentConfig) -> ExperimentConfig:
    """Re-run ExperimentConfig caps at the public entry points.

    Construction-time validation alone is bypassable: a duck-typed fake
    or a frozen instance mutated via object.__setattr__ otherwise skips
    every duration/bin/lag/work cap (bin_ms=0 crashes, huge bins/lags
    allocate and scan without bound). Reconstructing re-checks all caps.
    """
    if not isinstance(config, ExperimentConfig):
        raise ValueError("config must be an ExperimentConfig value")
    return ExperimentConfig(
        duration_s=config.duration_s, bin_ms=config.bin_ms,
        request_rate_per_s=config.request_rate_per_s, seed=config.seed,
        max_correlation_lag_ms=config.max_correlation_lag_ms)


def _validated_profile(profile: NetworkProfile) -> NetworkProfile:
    """Re-run NetworkProfile/Hop caps; see _validated_config.

    A fake/mutated profile otherwise injects NaN hop latency (silently
    sampled as zero delay), sub-floor bandwidth, or unbounded cover
    past every model cap.
    """
    if not isinstance(profile, NetworkProfile):
        raise ValueError("profile must be a NetworkProfile value")
    hops = profile.hops
    if isinstance(hops, tuple):
        hops = tuple(
            Hop(hop.latency_ms, hop.jitter_ms, hop.bandwidth_mbps)
            if isinstance(hop, Hop) else hop
            for hop in hops)
    return NetworkProfile(
        name=profile.name, hops=hops, cover_mode=profile.cover_mode,
        cover_ratio_per_edge=profile.cover_ratio_per_edge,
        fixed_rate_mbps=profile.fixed_rate_mbps,
        description=profile.description)


def generate_workload(config: ExperimentConfig) -> list[Flow]:
    """Generate a deterministic, bursty workload from a Poisson arrival model."""
    config = _validated_config(config)
    rng = random.Random(config.seed)
    flows: list[Flow] = []
    t_s = rng.expovariate(config.request_rate_per_s)
    while t_s < config.duration_s:
        # The config cap bounds the Poisson mean, not the draw: at the
        # cap the actual count exceeds MAX_EXPECTED_FLOWS about half
        # the time, and simulate_profile only checked caller-supplied
        # flows, so a generated workload ran unbounded past the cap and
        # failed only at ExperimentResult construction, after all work.
        if len(flows) >= MAX_EXPECTED_FLOWS:
            raise ValueError("generated workload exceeds the configured flow limit")
        # Log-normal page sizes create a long-tailed workload. Clamp extremes to
        # keep a single event from dominating every run.
        payload = int(rng.lognormvariate(math.log(160_000), 0.9))
        payload = max(8_000, min(payload, 3_000_000))
        flows.append(Flow(start_ms=t_s * 1000.0, payload_bytes=payload))
        t_s += rng.expovariate(config.request_rate_per_s)
    return flows


def _validated_rate(rate_mbps: float, cap: float, label: str) -> float:
    try:
        finite = (not isinstance(rate_mbps, bool)
                  and isinstance(rate_mbps, (int, float))
                  and math.isfinite(float(rate_mbps)))
    except OverflowError:
        finite = False
    if not finite or not MIN_BANDWIDTH_MBPS <= rate_mbps <= cap:
        raise ValueError(
            f"{label} must be within [{MIN_BANDWIDTH_MBPS:g}, {cap:g}] Mbps")
    return float(rate_mbps)


def _validated_bin_ms(bin_ms: int) -> int:
    if (isinstance(bin_ms, bool) or not isinstance(bin_ms, int)
            or not 1 <= bin_ms <= MAX_BIN_MS):
        raise ValueError(f"bin_ms must be within 1..{MAX_BIN_MS}")
    return bin_ms


def _validated_seed(seed: int) -> int:
    # random.Random(None) seeds from OS entropy and Random("x") from a
    # hash, so a non-int seed silently breaks the reproducibility the
    # experiment comparisons rely on instead of failing closed.
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer")
    return seed


def _finite_nonnegative(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value)) and value >= 0
    except OverflowError:
        return False


def _add_burst(series: list[float], start_ms: float, payload_bytes: float,
               rate_mbps: float, bin_ms: int) -> float:
    """Spread a flow's bytes over bins at a modeled link rate.

    Returns the bytes actually written: chunks landing past the series
    end are truncated, and callers accounting cover must not report
    bytes that never entered the observation window.
    """
    # Fail closed for direct callers too: a NaN rate silently dumped the
    # whole payload into one bin (max(bin, NaN) keeps the bin), a zero
    # rate/bin crashed, and inf payload overflowed, each distorting or
    # aborting the correlation series instead of rejecting the input.
    rate_mbps = _validated_rate(rate_mbps, MAX_HOP_BANDWIDTH_MBPS, "burst rate")
    bin_ms = _validated_bin_ms(bin_ms)
    if not isinstance(series, list):
        raise ValueError("burst series must be a list")
    # Overflow-safe finite checks: float(10**400) raises OverflowError,
    # and a merely-finite huge payload (1e308) overflowed duration_ms to
    # inf and crashed in math.ceil instead of failing closed. The flow
    # payload cap bounds every modeled burst (noise bursts are <=3 MB).
    if not _finite_nonnegative(start_ms):
        raise ValueError("burst start_ms must be finite and >= 0")
    if (not _finite_nonnegative(payload_bytes)
            or payload_bytes > MAX_FLOW_PAYLOAD_BYTES):
        raise ValueError(
            f"burst payload_bytes must be within 0..{MAX_FLOW_PAYLOAD_BYTES}")
    if payload_bytes == 0 or not series:
        return 0.0
    duration_ms = max(float(bin_ms), payload_bytes * 8.0 / (rate_mbps * 1000.0))
    chunks = max(1, math.ceil(duration_ms / bin_ms))
    per_chunk = payload_bytes / chunks
    touched: list[int] = []
    for chunk in range(chunks):
        idx = int((start_ms + chunk * bin_ms) // bin_ms)
        if idx >= len(series):
            break
        if idx >= 0:
            touched.append(idx)
    # A poisoned (NaN/negative/non-numeric) bin would silently absorb
    # the burst and corrupt the correlation series; reject before any
    # write so a bad bin never leaves a partially-spread burst behind.
    # Only touched bins are checked, keeping this O(chunks) as before.
    if not all(_finite_nonnegative(series[idx]) for idx in touched):
        raise ValueError("burst series bins must be finite and >= 0")
    for idx in touched:
        series[idx] += per_chunk
    return per_chunk * len(touched)


def _sample_hop_delay(rng: random.Random, mean_ms: float, jitter_ms: float) -> float:
    return max(0.0, rng.gauss(mean_ms, jitter_ms))


def _flow_timings(
    flows: list[Flow], profile: NetworkProfile, seed: int
) -> list[tuple[Flow, float, float]]:
    """Return (flow, exit_start_ms, completion_ms) using a fluid/flow approximation.

    Link serialization is modeled as a shared FIFO server at each hop, while the
    payload is treated as a flow rather than millions of packets. The model is
    suitable for comparative experiments, not accurate production forecasts.
    """
    rng = random.Random(seed)
    available_ms = [0.0] * len(profile.hops)
    results: list[tuple[Flow, float, float]] = []
    min_rate = profile.bottleneck_mbps

    for flow in flows:
        cumulative_propagation = 0.0
        cumulative_queue_wait = 0.0
        for idx, hop in enumerate(profile.hops):
            cumulative_propagation += _sample_hop_delay(rng, hop.latency_ms, hop.jitter_ms)
            arrival_ms = flow.start_ms + cumulative_propagation + cumulative_queue_wait
            wait_ms = max(0.0, available_ms[idx] - arrival_ms)
            cumulative_queue_wait += wait_ms
            service_ms = flow.payload_bytes * 8.0 / (hop.bandwidth_mbps * 1000.0)
            service_start_ms = arrival_ms + wait_ms
            available_ms[idx] = service_start_ms + service_ms

        serialization_ms = flow.payload_bytes * 8.0 / (min_rate * 1000.0)
        exit_start_ms = flow.start_ms + cumulative_propagation + cumulative_queue_wait
        completion_ms = exit_start_ms + serialization_ms
        results.append((flow, exit_start_ms, completion_ms))
    return results


def _pearson(x: list[float], y: list[float]) -> float | None:
    n = min(len(x), len(y))
    if n < 3:
        return None
    x = x[:n]
    y = y[:n]
    # Fail closed: a NaN/inf bin would otherwise poison the reported
    # correlation (NaN wins as "best" and blocks every later lag).
    try:
        finite = all(math.isfinite(v) for v in (*x, *y))
    except (OverflowError, TypeError):
        return None
    if not finite:
        return None
    mean_x = sum(x) / n
    mean_y = sum(y) / n
    dx = [v - mean_x for v in x]
    dy = [v - mean_y for v in y]
    ss_x = sum(v * v for v in dx)
    ss_y = sum(v * v for v in dy)
    if ss_x <= 1e-12 or ss_y <= 1e-12:
        return None
    corr = sum(a * b for a, b in zip(dx, dy)) / math.sqrt(ss_x * ss_y)
    return max(-1.0, min(1.0, corr)) if math.isfinite(corr) else None


def _max_lag_correlation(
    ingress: list[float], egress: list[float], bin_ms: int, max_lag_ms: int
) -> tuple[float | None, int | None]:
    """Find the largest Pearson correlation over a lag window.

    This is intentionally a simple timing/volume attacker. It does not implement
    packet fingerprints, direction sequences, website fingerprints, or ML attacks.
    """
    # Fail closed for direct callers too: ExperimentConfig caps bin/lag
    # and scan work, but this entry point otherwise divides by a zero
    # bin, silently truncates unequal series to the shorter window,
    # and lets an in-caps series with a huge lag loop without bound.
    if (isinstance(bin_ms, bool) or not isinstance(bin_ms, int)
            or bin_ms <= 0 or isinstance(max_lag_ms, bool)
            or not isinstance(max_lag_ms, int) or max_lag_ms < 0):
        raise ValueError("correlation bin_ms must be > 0 and max_lag_ms >= 0")
    if len(ingress) != len(egress):
        raise ValueError("correlation series must have equal length")
    # The work product below is 0 for an empty series, so a huge lag
    # looped forever there; and a huge bin/lag pair with a small ratio
    # reported a lag past the model cap. Bound both to the model caps.
    if bin_ms > MAX_BIN_MS or max_lag_ms > MAX_CORRELATION_LAG_MS:
        raise ValueError("correlation bin/lag exceeds the configured limit")
    max_bins = max_lag_ms // bin_ms
    if max_bins > MAX_CORRELATION_LAG_BINS:
        raise ValueError("correlation lag exceeds the configured bin limit")
    if (2 * max_bins + 1) * len(ingress) > MAX_CORRELATION_WORK:
        raise ValueError("correlation scan exceeds the configured work limit")
    best: tuple[float, int] | None = None
    n = len(ingress)
    # Fail closed on the whole observation window: checking only each lag's
    # slice would let a lag that excludes a poisoned edge bin report a
    # correlation as if that bin had never been observed. Negative bins
    # are impossible byte volumes and likewise poison the result.
    def _valid_bin(v: object) -> bool:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return False
        try:
            return math.isfinite(float(v)) and v >= 0
        except OverflowError:
            return False
    if not all(_valid_bin(v) for v in (*ingress, *egress)):
        return None, None
    for lag in range(-max_bins, max_bins + 1):
        if lag < 0:
            x = ingress[-lag:n]
            y = egress[: n + lag]
        elif lag > 0:
            x = ingress[: n - lag]
            y = egress[lag:n]
        else:
            x, y = ingress[:n], egress[:n]
        corr = _pearson(x, y)
        if corr is not None and (best is None or corr > best[0]):
            best = (corr, lag * bin_ms)
    return (None, None) if best is None else best


def _add_independent_noise(
    ingress: list[float], egress: list[float], target_bytes_per_edge: float,
    config: ExperimentConfig, seed: int, rate_mbps: float
) -> float:
    """Add independent, flow-shaped synthetic traffic to both observations.

    This intentionally represents an optimistic *independent-noise ceiling*.
    Noise bursts are page-flow-sized, not tiny random packets, so the experiment
    asks whether independent background demand can obscure flow-scale timing.
    It is not automatically achievable by adding dummy packets to one circuit.
    """
    # Overflow-safe: math.isfinite(10**400) raised OverflowError and a
    # bool target silently counted as one byte of cover.
    if not _finite_nonnegative(target_bytes_per_edge) or (
        target_bytes_per_edge > MAX_COVER_BYTES_PER_EDGE
    ):
        raise ValueError(
            f"independent-noise target must be within "
            f"0..{MAX_COVER_BYTES_PER_EDGE} bytes per edge")
    # Direct callers bypass simulate_profile's revalidation: a mutated
    # config (bin_ms=0) or zero/NaN rate crashed or silently compressed
    # bursts, and empty/unequal series still reported cover as added.
    config = _validated_config(config)
    rate_mbps = _validated_rate(rate_mbps, MAX_HOP_BANDWIDTH_MBPS, "noise rate")
    seed = _validated_seed(seed)
    if (not isinstance(ingress, list) or not isinstance(egress, list)
            or not ingress or len(ingress) != len(egress)):
        raise ValueError("noise series must be non-empty lists of equal length")
    # Reject poisoned bins in either series before writing to the
    # first: otherwise ingress kept a partial cover when an egress
    # burst hit a NaN/negative bin and raised mid-way.
    if not all(_finite_nonnegative(v) for v in (*ingress, *egress)):
        raise ValueError("noise series bins must be finite and >= 0")
    rng = random.Random(seed)
    total_added = 0.0
    active_ms = config.duration_s * 1000.0
    max_attempts = MAX_NOISE_ATTEMPT_FACTOR * (
        math.ceil(target_bytes_per_edge / 8_000) + 8)
    for series in (ingress, egress):
        added = 0.0
        attempts = 0
        while added < target_bytes_per_edge and attempts < max_attempts:
            attempts += 1
            size = int(rng.lognormvariate(math.log(160_000), 0.9))
            size = max(8_000, min(size, 3_000_000))
            size = min(float(size), target_bytes_per_edge - added)
            if size <= 0:
                break
            start_ms = rng.uniform(0.0, active_ms)
            # Count only bytes that landed in the series: bursts
            # starting past its end (or truncated by it) previously
            # reported cover that was never observed.
            added += _add_burst(
                series, start_ms, size, rate_mbps, config.bin_ms)
        total_added += added
    return total_added


def _fixed_rate_observations(
    ingress: list[float], egress: list[float], fixed_rate_mbps: float,
    bin_ms: int, seed: int
) -> None:
    """Replace observable volume with a constant-rate padded stream plus tiny noise.

    This is a deliberately idealized abstraction. Real implementations can leak
    through direction, packet sizes, connection lifecycle, congestion, and drops.
    """
    # A negative/NaN fixed rate otherwise wrote negative/NaN bins into
    # both series, poisoning the correlation instead of failing closed.
    fixed_rate_mbps = _validated_rate(
        fixed_rate_mbps, MAX_FIXED_RATE_MBPS, "fixed rate")
    bin_ms = _validated_bin_ms(bin_ms)
    seed = _validated_seed(seed)
    if (not isinstance(ingress, list) or not isinstance(egress, list)
            or not ingress or len(ingress) != len(egress)):
        raise ValueError("fixed-rate series must be non-empty lists of equal length")
    rng = random.Random(seed)
    bytes_per_bin = fixed_rate_mbps * 1_000_000.0 * (bin_ms / 1000.0) / 8.0
    # The padded stream stays established for the whole observation window,
    # including the modeled tail. Otherwise synchronized tunnel startup/shutdown
    # would dominate the score and make the experiment misleading.
    active_bins = min(len(ingress), len(egress))
    for i in range(active_bins):
        # Tiny independent perturbations avoid zero-variance series while retaining
        # the idealized constant-rate observation assumption.
        ingress[i] = bytes_per_bin * (1.0 + rng.uniform(-0.005, 0.005))
        egress[i] = bytes_per_bin * (1.0 + rng.uniform(-0.005, 0.005))


def simulate_profile(
    profile: NetworkProfile,
    config: ExperimentConfig,
    flows: list[Flow] | None = None,
) -> ExperimentResult:
    profile = _validated_profile(profile)
    config = _validated_config(config)
    if flows is None:
        flows = generate_workload(config)
    else:
        # Fail closed on caller-supplied workloads: _flow_timings models
        # each hop as a FIFO server in list order, so out-of-order flows
        # silently fabricate queue waits (distorting latency and the
        # correlation series), and an unbounded list bypasses the
        # ExperimentConfig flow cap. generate_workload is chronological.
        if not isinstance(flows, (list, tuple)) or not all(
            isinstance(flow, Flow) for flow in flows
        ):
            raise ValueError("flows must be a list or tuple of Flow values")
        if len(flows) > MAX_EXPECTED_FLOWS:
            raise ValueError("workload exceeds the configured flow limit")
        # Reconstruct so a Flow mutated past its caps fails closed too.
        flows = [Flow(flow.start_ms, flow.payload_bytes) for flow in flows]
        if any(b.start_ms < a.start_ms for a, b in zip(flows, flows[1:])):
            raise ValueError("flows must be in chronological start_ms order")
        # A flow starting at/after the observation window is counted in
        # payload/offered-load/latency but its ingress burst lands past
        # the series (or in the tail, where no noise is modeled), so the
        # correlation silently describes a different workload than the
        # one reported. generate_workload only emits start < duration.
        if flows and flows[-1].start_ms >= config.duration_s * 1000.0:
            raise ValueError("flows must start within the observation window")
    if not flows:
        raise ValueError("workload is empty; increase duration or request_rate_per_s")
    if len(flows) * len(profile.hops) > MAX_TIMING_WORK:
        raise ValueError(
            f"flows x hops exceeds the timing work limit {MAX_TIMING_WORK}")
    # Fail closed before any spreading: estimate _add_burst chunk
    # iterations for both series (real flows, plus worst-case
    # independent-noise bursts: >=8_000-byte bursts of <=3 MB).
    n_bins_est = math.ceil((config.duration_s * 1000.0 + 10_000.0) / config.bin_ms)
    rate_est = profile.bottleneck_mbps
    def _chunks(payload: float) -> int:
        duration = max(float(config.bin_ms), payload * 8.0 / (rate_est * 1000.0))
        return min(math.ceil(duration / config.bin_ms), n_bins_est)
    burst_work = 2 * sum(_chunks(flow.payload_bytes) for flow in flows)
    if profile.cover_mode == "independent_noise":
        target_est = sum(flow.payload_bytes for flow in flows) * profile.cover_ratio_per_edge
        burst_work += (2 * MAX_NOISE_ATTEMPT_FACTOR
                       * math.ceil(target_est / 8_000) * _chunks(3_000_000))
    if burst_work > MAX_BURST_WORK:
        raise ValueError(
            f"burst spreading exceeds the work limit {MAX_BURST_WORK}")

    # Separate, deterministic streams prevent the profile's hop jitter from
    # changing the actual user workload between comparisons.
    timing = _flow_timings(flows, profile, config.seed + 17)
    real_payload = sum(flow.payload_bytes for flow in flows)
    horizon_ms = config.duration_s * 1000.0 + 10_000.0
    n_bins = math.ceil(horizon_ms / config.bin_ms)
    ingress = [0.0] * n_bins
    egress = [0.0] * n_bins
    flow_rate = profile.bottleneck_mbps
    latencies: list[float] = []

    for flow, exit_start_ms, completion_ms in timing:
        _add_burst(ingress, flow.start_ms, flow.payload_bytes, flow_rate, config.bin_ms)
        _add_burst(egress, exit_start_ms, flow.payload_bytes, flow_rate, config.bin_ms)
        latencies.append(max(0.0, completion_ms - flow.start_ms))

    cover_bytes = 0.0
    fixed_rate: float | None = None
    if profile.cover_mode == "independent_noise":
        # Phase 0 isolates the effect on the attacker's observations. The noise
        # byte budget is reported, but it is not charged to hop queues yet. See
        # README limitations; phase 1 must model shared congestion explicitly.
        target_per_edge = real_payload * profile.cover_ratio_per_edge
        cover_bytes = _add_independent_noise(
            ingress, egress, target_per_edge, config, config.seed + 1009, flow_rate
        )
    elif profile.cover_mode == "fixed_rate":
        fixed_rate = profile.fixed_rate_mbps
        if fixed_rate > profile.bottleneck_mbps:
            raise ValueError(
                f"fixed rate {fixed_rate} Mbps exceeds profile bottleneck "
                f"{profile.bottleneck_mbps} Mbps"
            )
        _fixed_rate_observations(
            ingress, egress, fixed_rate, config.bin_ms, config.seed + 2017
        )
        observation_duration_s = min(len(ingress), len(egress)) * config.bin_ms / 1000.0
        total_fixed_wire_bytes = fixed_rate * 1_000_000 * observation_duration_s / 8.0
        cover_bytes = max(0.0, total_fixed_wire_bytes - real_payload)
        # In the padded-stream abstraction, a flow waits for a transmission slot
        # and is serialized at the configured fixed rate. We retain path delay and
        # use one shared FIFO to expose the performance cost of a low fixed rate.
        rng = random.Random(config.seed + 3023)
        next_available_ms = 0.0
        fixed_latencies: list[float] = []
        for flow, _, _ in timing:
            slot_wait_ms = rng.uniform(0.0, config.bin_ms)
            start_ms = max(flow.start_ms + slot_wait_ms, next_available_ms)
            service_ms = flow.payload_bytes * 8.0 / (fixed_rate * 1000.0)
            finish_ms = start_ms + service_ms
            next_available_ms = finish_ms
            path_delay_ms = max(0.0, timing[len(fixed_latencies)][1] - flow.start_ms)
            fixed_latencies.append(path_delay_ms + (finish_ms - flow.start_ms))
        latencies = fixed_latencies

    corr, lag = _max_lag_correlation(
        ingress, egress, config.bin_ms, config.max_correlation_lag_ms
    )
    offered_load_mbps = real_payload * 8.0 / (config.duration_s * 1_000_000.0)
    overhead_ratio = cover_bytes / real_payload if real_payload else 0.0

    if profile.cover_mode == "independent_noise":
        interpretation = (
            "Optimistic noise-only result; independent edge noise is an assumption, not a protocol guarantee."
        )
    elif profile.cover_mode == "fixed_rate":
        interpretation = (
            "Idealized constant-rate tunnel; correlation result excludes several real-world side channels."
        )
    elif profile.name == "direct_reference":
        interpretation = "Direct path baseline; useful for speed comparison, not an anonymity solution."
    elif profile.name == "onion_reference":
        interpretation = "Illustrative three-hop baseline; parameters are not measurements of live Tor."
    else:
        interpretation = "Hypothetical candidate; performance follows assumed link capacities and delays."

    return ExperimentResult(
        profile=profile.name,
        event_count=len(flows),
        payload_mb=real_payload / 1_000_000.0,
        offered_load_mbps=offered_load_mbps,
        bottleneck_mbps=profile.bottleneck_mbps,
        p50_latency_ms=statistics.median(latencies),
        p95_latency_ms=_percentile(latencies, 0.95),
        max_lag_pearson=corr,
        correlation_lag_ms=lag,
        cover_mb=cover_bytes / 1_000_000.0,
        traffic_overhead_ratio=overhead_ratio,
        fixed_rate_mbps=fixed_rate,
        interpretation=interpretation,
    )


def _percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lower = math.floor(pos)
    upper = math.ceil(pos)
    if lower == upper:
        return ordered[lower]
    fraction = pos - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def run_suite(
    config: ExperimentConfig,
    profiles: Iterable[NetworkProfile],
) -> list[ExperimentResult]:
    """Run profiles over the same deterministic workload for fair comparison."""
    config = _validated_config(config)
    # Materialize at most cap+1 so an infinite generator fails closed
    # instead of looping (and simulating) forever.
    bounded = list(itertools.islice(profiles, MAX_SUITE_PROFILES + 1))
    if len(bounded) > MAX_SUITE_PROFILES:
        raise ValueError(
            f"suite exceeds the profile limit {MAX_SUITE_PROFILES}")
    if not all(isinstance(profile, NetworkProfile) for profile in bounded):
        raise ValueError("profiles must be NetworkProfile values")
    flows = generate_workload(config)
    return [simulate_profile(profile, config, flows) for profile in bounded]
