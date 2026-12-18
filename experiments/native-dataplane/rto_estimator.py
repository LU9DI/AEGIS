"""Opt-in Jacobson/Karels RTO estimator with Karn exclusion (model).

Gap this addresses: every native-dataplane experiment so far estimates RTT
ad hoc -- SRTT is an EWMA (alpha 1/8) of samples capped at ``4 * RTT`` where
``RTT`` is the *true, constant* round-trip time known to the simulation
(``joint_bdp_tlp.py``, ``rack_guard.py``), there is no RTT-variance term, no
Karn exclusion of samples from retransmitted frames, no exponential backoff,
and the retransmission timeout is a fixed ``RTO = 1000 ms`` with
``PTO = max(10, 2 * SRTT)``.  On a real path the RTT is unknown and variable:
a fixed 1 s RTO makes loss detection ~25x slower than a 40 ms path needs,
while the sample cap silently assumes the answer.  This module models the
classic RFC 6298 estimator as an opt-in alternative and measures where it
wins and where it loses (spurious timeouts under jitter/spikes, Karn sample
starvation under heavy loss).

Scope limits (non-claims): seeded emulation only.  No WAN, no real hosts, no
95%/ZK/anonymity claim, no wiring into the sender/RACK/TLP experiments.
Default is OFF: with the policy disabled behaviour is exactly the legacy
fixed-RTO estimator reproduced below.  Fail-closed: invalid configuration or
samples raise; nothing is silently clamped into acceptance except the
documented RTO floor/ceiling.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass

__all__ = ["RtoConfig", "LegacyEstimator", "JacobsonEstimator", "RtoPolicy",
           "paired_model"]

LEGACY_RTO_MS = 1000.0  # joint_bdp_tlp.RTO / rack_guard import


def _positive_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive finite number")
    return float(value)


@dataclass(frozen=True)
class RtoConfig:
    """Estimator configuration.  ``enabled=False`` (default) = legacy."""

    enabled: bool = False
    assumed_rtt_ms: float = 40.0     # legacy SRTT seed / sample cap base
    initial_rto_ms: float = LEGACY_RTO_MS
    min_rto_ms: float = 200.0        # RFC 6298 floor is 1 s; 200 ms = Linux-like
    max_rto_ms: float = 60_000.0
    granularity_ms: float = 10.0     # clock granularity G in RFC 6298
    karn_exclude: bool = True        # drop samples from retransmitted frames
    backoff_factor: float = 2.0      # RTO multiplier per consecutive timeout

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(self.karn_exclude, bool):
            raise ValueError("enabled/karn_exclude must be bool")
        for name in ("assumed_rtt_ms", "initial_rto_ms", "min_rto_ms",
                     "max_rto_ms", "granularity_ms", "backoff_factor"):
            _positive_finite(name, getattr(self, name))
        if self.min_rto_ms > self.max_rto_ms:
            raise ValueError("min_rto_ms must be <= max_rto_ms")
        if not self.min_rto_ms <= self.initial_rto_ms <= self.max_rto_ms:
            raise ValueError("initial_rto_ms outside [min_rto_ms, max_rto_ms]")
        if self.backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1")


class LegacyEstimator:
    """Exact reproduction of the estimator embedded in the experiments.

    SRTT seeded at the assumed (in-simulation: true) RTT, EWMA alpha 1/8,
    samples capped at 4x assumed RTT, retransmitted-frame samples included,
    fixed RTO, PTO = max(10, 2*SRTT), no backoff.
    """

    def __init__(self, config: RtoConfig) -> None:
        config.validate()
        self._cfg = config
        self.srtt_ms = float(config.assumed_rtt_ms)
        self.samples = 0

    @property
    def rto_ms(self) -> float:
        return LEGACY_RTO_MS

    @property
    def pto_ms(self) -> float:
        return max(10.0, 2.0 * self.srtt_ms)

    def on_sample(self, rtt_ms: float, *, retransmitted: bool = False) -> bool:
        rtt = _positive_finite("rtt_ms", rtt_ms)
        if not isinstance(retransmitted, bool):
            raise ValueError("retransmitted must be bool")
        capped = min(rtt, 4.0 * self._cfg.assumed_rtt_ms)
        self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * capped
        self.samples += 1
        return True

    def on_timeout(self) -> float:
        return self.rto_ms  # legacy: no backoff


class JacobsonEstimator:
    """RFC 6298 Jacobson/Karels estimator with Karn exclusion + backoff."""

    def __init__(self, config: RtoConfig) -> None:
        config.validate()
        self._cfg = config
        self.srtt_ms: float | None = None
        self.rttvar_ms: float | None = None
        self._rto_ms = float(config.initial_rto_ms)
        self.samples = 0          # accepted samples
        self.karn_dropped = 0     # samples excluded as ambiguous
        self.timeouts = 0

    @property
    def rto_ms(self) -> float:
        return self._rto_ms

    @property
    def pto_ms(self) -> float:
        # Probe timeout keeps the experiments' 2*SRTT shape, but on the
        # estimated SRTT; before any sample, fall back to the initial RTO.
        if self.srtt_ms is None:
            return self._rto_ms
        return max(10.0, 2.0 * self.srtt_ms)

    def _recompute_rto(self) -> None:
        assert self.srtt_ms is not None and self.rttvar_ms is not None
        raw = self.srtt_ms + max(self._cfg.granularity_ms, 4.0 * self.rttvar_ms)
        self._rto_ms = min(self._cfg.max_rto_ms, max(self._cfg.min_rto_ms, raw))

    def on_sample(self, rtt_ms: float, *, retransmitted: bool = False) -> bool:
        """Feed one RTT sample; returns True iff it updated the estimator."""
        rtt = _positive_finite("rtt_ms", rtt_ms)
        if not isinstance(retransmitted, bool):
            raise ValueError("retransmitted must be bool")
        if retransmitted and self._cfg.karn_exclude:
            self.karn_dropped += 1
            return False  # ambiguous: ACK may belong to either transmission
        if self.srtt_ms is None:
            self.srtt_ms = rtt
            self.rttvar_ms = rtt / 2.0
        else:
            err = abs(self.srtt_ms - rtt)
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * err
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * rtt
        self.samples += 1
        self._recompute_rto()  # a valid sample also clears any backoff
        return True

    def on_timeout(self) -> float:
        self.timeouts += 1
        self._rto_ms = min(self._cfg.max_rto_ms,
                           self._rto_ms * self._cfg.backoff_factor)
        return self._rto_ms


class RtoPolicy:
    """Selects legacy (default, off) or Jacobson (opt-in) estimator."""

    def __init__(self, config: RtoConfig | None = None) -> None:
        self.config = config or RtoConfig()
        self.config.validate()
        self.estimator = (JacobsonEstimator(self.config) if self.config.enabled
                          else LegacyEstimator(self.config))

    @property
    def rto_ms(self) -> float:
        return self.estimator.rto_ms

    def on_sample(self, rtt_ms: float, *, retransmitted: bool = False) -> bool:
        return self.estimator.on_sample(rtt_ms, retransmitted=retransmitted)

    def on_timeout(self) -> float:
        return self.estimator.on_timeout()


# --------------------------------------------------------------------------
# Paired seeded emulation (labelled: not WAN, not a real path).
#
# Sequential flights: each flight draws (rtt, lost) from a pre-generated
# stream shared identically by both estimators.  A flight whose RTT exceeds
# the current RTO fires a spurious timeout + retransmission; the eventual
# ACK is then ambiguous (sample measured from first send).  A lost flight is
# detected only at RTO expiry, retransmitted once (assumed to succeed with a
# fresh RTT draw), and its ACK sample is likewise ambiguous.  Metrics:
# spurious-timeout rate, mean loss-detection delay (= RTO at loss), mean
# flight completion time, accepted samples, final SRTT/RTO.
# --------------------------------------------------------------------------

_REGIMES = {
    # name: (median_rtt_ms, lognormal_sigma, loss_prob, spike_prob, spike_x, step_at, step_median)
    "stable_40ms":   (40.0, 0.15, 0.01, 0.0, 1.0, None, None),
    "jitter_40ms":   (40.0, 0.60, 0.01, 0.0, 1.0, None, None),
    "spike_40ms":    (40.0, 0.15, 0.01, 0.02, 12.0, None, None),
    "step_40_320ms": (40.0, 0.15, 0.01, 0.0, 1.0, 0.5, 320.0),
    "lossy_80ms":    (80.0, 0.30, 0.20, 0.0, 1.0, None, None),
}


def _flight_stream(rng: random.Random, regime: tuple, n: int) -> list[tuple[float, bool, float]]:
    median, sigma, loss, spike_p, spike_x, step_at, step_median = regime
    out = []
    for i in range(n):
        med = step_median if (step_at is not None and i >= step_at * n) else median
        rtt = rng.lognormvariate(math.log(med), sigma)
        if rng.random() < spike_p:
            rtt *= spike_x
        lost = rng.random() < loss
        rtx_rtt = rng.lognormvariate(math.log(med), sigma)  # retransmission RTT
        out.append((rtt, lost, rtx_rtt))
    return out


def _run(estimator, stream: list[tuple[float, bool, float]]) -> dict:
    spurious = losses = 0
    detection_delays: list[float] = []
    completions: list[float] = []
    for rtt, lost, rtx_rtt in stream:
        rto = estimator.rto_ms
        if lost:
            losses += 1
            detection_delays.append(rto)
            estimator.on_timeout()
            completions.append(rto + rtx_rtt)
            # ACK ambiguous: measured from first send it spans RTO + rtx RTT.
            estimator.on_sample(rto + rtx_rtt, retransmitted=True)
        elif rtt > rto:
            spurious += 1
            estimator.on_timeout()
            completions.append(rtt)  # original still completes the flight
            estimator.on_sample(rtt, retransmitted=True)
        else:
            completions.append(rtt)
            estimator.on_sample(rtt, retransmitted=False)
    n = len(stream)
    return {
        "flights": n,
        "spurious_timeouts": spurious,
        "spurious_rate": round(spurious / n, 4),
        "losses": losses,
        "mean_loss_detection_ms": round(sum(detection_delays) / losses, 1) if losses else None,
        "mean_completion_ms": round(sum(completions) / n, 1),
        "accepted_samples": estimator.samples,
        "karn_dropped": getattr(estimator, "karn_dropped", 0),
        "final_srtt_ms": round(estimator.srtt_ms, 1) if estimator.srtt_ms else None,
        "final_rto_ms": round(estimator.rto_ms, 1),
    }


def paired_model(seed: int = 20261218, flights: int = 4000) -> dict:
    if not isinstance(flights, int) or isinstance(flights, bool) or flights < 100:
        raise ValueError("flights must be an int >= 100")
    results: dict = {"seed": seed, "flights_per_regime": flights,
                     "model": "seeded sequential-flight emulation, not WAN",
                     "regimes": {}}
    for name, regime in _REGIMES.items():
        stream = _flight_stream(random.Random(seed), regime, flights)
        legacy = _run(LegacyEstimator(RtoConfig(assumed_rtt_ms=regime[0])), stream)
        jac = _run(JacobsonEstimator(RtoConfig(enabled=True)), stream)
        jac_nokarn = _run(JacobsonEstimator(
            RtoConfig(enabled=True, karn_exclude=False)), stream)
        results["regimes"][name] = {"legacy_fixed_rto": legacy,
                                    "jacobson_karn": jac,
                                    "jacobson_no_karn_ablation": jac_nokarn}
    return results


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
