"""Opt-in LEDBAT-style scavenger congestion control for background traffic.

Experiment only. Default off = exact legacy behaviour (no adjustment is
computed or applied; the caller keeps whatever controller it already has).
No wiring into sender/RACK/TLP/pir_rpc: this module is a standalone
controller object plus a seeded paired emulation, nothing else.

Motivation: a relay also moves background bulk (dataset/index sync,
pre-positioning, maintenance transfers). A loss-based controller for that
bulk competes as an equal with foreground user traffic and fills the
bottleneck queue, adding queuing delay to the traffic that matters.
LEDBAT (RFC 6817) is a delay-based *scavenger*: it estimates queuing delay
as (measured RTT - base delay), where base delay is the minimum RTT seen
over a sliding window, and adjusts cwnd to keep queuing delay near a small
target. When foreground traffic builds a queue, the scavenger backs off;
when the link is idle, it uses the spare capacity.

This is not CoDel/FQ-CoDel (AQM at the queue, already in the tree), not
ECN/DCTCP (explicit marks), and not retransmission pacing. It is the
sender-side controller for the background class only.

Fail-closed: RTT samples drive cwnd directly, so a forged/delayed ACK
stream can inflate the base-delay estimate (scavenger stops yielding) or
deflate measured queuing. Enabling therefore requires
``authenticated_ack=True`` (the opt-in HMAC ACK already in the tree);
enabling without it raises. Samples with non-positive RTT, clock
regression, or non-finite values are rejected, never clamped silently.

Known LEDBAT weaknesses are modelled, not hidden (see paired_model):
latecomer base-delay pollution, base-delay drift after a route change,
and utilisation cost when the scavenger runs alone with a small target.
Emulation is labelled non-WAN; no WAN/95%/ZK/anonymity claim is made.
"""

from __future__ import annotations

import math
import random
from collections import deque
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LedbatConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    target_ms: float = 25.0          # target queuing delay
    base_window_s: float = 600.0     # sliding window for base-delay min
    initial_cwnd: float = 10.0       # segments
    max_cwnd: float = 4096.0         # segments, hard cap
    min_cwnd: float = 1.0            # segments, hard floor

    def validate(self) -> None:
        if not self.enabled:
            return
        if not self.authenticated_ack:
            raise ValueError(
                "ledbat scavenger requires authenticated_ack=True "
                "(unauthenticated RTT samples can poison base delay)")
        for name in ("target_ms", "base_window_s", "initial_cwnd",
                     "max_cwnd", "min_cwnd"):
            v = getattr(self, name)
            if not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be finite and > 0")
        if self.min_cwnd > self.max_cwnd:
            raise ValueError("min_cwnd > max_cwnd")
        if not (self.min_cwnd <= self.initial_cwnd <= self.max_cwnd):
            raise ValueError("initial_cwnd outside [min_cwnd, max_cwnd]")


@dataclass
class LedbatScavenger:
    """Delay-based scavenger controller. Units: cwnd in segments, ms, s."""

    config: LedbatConfig = field(default_factory=LedbatConfig)
    _cwnd: float = field(init=False)
    _samples: deque = field(init=False)   # (t_s, rtt_ms), min-filter window
    _last_t: float = field(init=False, default=-math.inf)
    _in_slow_start: bool = field(init=False, default=True)
    _loss_events: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.config.validate()
        self._cwnd = float(self.config.initial_cwnd)
        self._samples = deque()

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    @property
    def cwnd(self) -> float:
        return self._cwnd

    @property
    def in_slow_start(self) -> bool:
        return self._in_slow_start

    @property
    def loss_events(self) -> int:
        return self._loss_events

    @property
    def base_delay_ms(self) -> float | None:
        if not self._samples:
            return None
        return min(rtt for _, rtt in self._samples)

    def on_ack(self, *, now_s: float, rtt_ms: float,
               acked_segments: float = 1.0) -> float | None:
        """Feed one authenticated ACK's RTT sample; returns new cwnd.

        Returns None when disabled (legacy exact: caller unchanged).
        Raises ValueError on invalid sample/clock (fail-closed).
        """
        if not self.config.enabled:
            return None
        if not (math.isfinite(now_s) and math.isfinite(rtt_ms)
                and math.isfinite(acked_segments)):
            raise ValueError("non-finite ack sample")
        if rtt_ms <= 0 or acked_segments <= 0:
            raise ValueError("rtt_ms and acked_segments must be > 0")
        if now_s < self._last_t:
            raise ValueError("clock regression")
        self._last_t = now_s

        cfg = self.config
        self._samples.append((now_s, rtt_ms))
        cutoff = now_s - cfg.base_window_s
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()
        base = self.base_delay_ms
        queuing_ms = max(0.0, rtt_ms - base)
        off_target_ms = cfg.target_ms - queuing_ms

        if self._in_slow_start:
            # Grow fast only while the queue is essentially empty; exit
            # for good once queuing approaches the target (RFC 6817
            # slow-start is capped so a scavenger never bursts a queue).
            if queuing_ms >= cfg.target_ms / 2.0:
                self._in_slow_start = False
            else:
                self._cwnd += acked_segments
                self._clamp()
                return self._cwnd

        # RFC 6817: cwnd += GAIN * off_target * acked / cwnd,
        # GAIN = 1 / TARGET. off_target == TARGET -> +acked/cwnd per ACK
        # (~+1 segment/RTT, AIMD-like); negative off_target shrinks cwnd
        # proportionally to how far queuing exceeds the target.
        gain = 1.0 / cfg.target_ms
        self._cwnd += gain * off_target_ms * acked_segments / max(self._cwnd, 1.0)
        self._clamp()
        return self._cwnd

    def on_loss(self) -> float | None:
        """Loss response: halve cwnd (floor applies), exit slow start."""
        if not self.config.enabled:
            return None
        self._in_slow_start = False
        self._loss_events += 1
        self._cwnd *= 0.5
        self._clamp()
        return self._cwnd

    def _clamp(self) -> None:
        self._cwnd = min(self.config.max_cwnd,
                         max(self.config.min_cwnd, self._cwnd))


# ---------------------------------------------------------------------------
# Seeded paired emulation (labelled non-WAN). Round = 1 base RTT.
# Bottleneck: capacity C segments/round, BDP = C (base RTT = 1 round),
# FIFO queue = max(0, inflight - C), queuing_ms = queue / C * base_rtt_ms.
# Foreground: loss-based AIMD (+1/round, halve when queue > buffer).
# Background legacy: identical AIMD (competes as an equal).
# Background scavenger: LedbatScavenger fed the round's measured RTT.
# Same seed/draws for both arms; only the background controller differs.
# ---------------------------------------------------------------------------

def _run_arm(rng: random.Random, *, scavenger: bool, rounds: int,
             capacity: float, base_rtt_ms: float, buffer_segs: float,
             fg_present: bool, fg_app_limited: bool, latecomer_pollution_ms: float,
             drift_at: int | None, drift_ms: float,
             target_ms: float) -> dict:
    wf = 10.0                       # foreground window (segments)
    ctrl = LedbatScavenger(LedbatConfig(
        enabled=True, authenticated_ack=True, target_ms=target_ms,
        base_window_s=1e9, initial_cwnd=10.0))
    wb = 10.0                       # legacy background window
    if latecomer_pollution_ms > 0:
        # Scavenger starts while a queue already exists: its first base
        # samples include that queue, so base delay is overestimated by
        # the pollution amount and it yields less (classic latecomer).
        ctrl.on_ack(now_s=0.0, rtt_ms=base_rtt_ms + latecomer_pollution_ms)
    fg_bytes = bg_bytes = 0.0
    queue_samples: list[float] = []
    util_samples: list[float] = []
    for r in range(rounds):
        drift = drift_ms if (drift_at is not None and r >= drift_at) else 0.0
        bg_window = ctrl.cwnd if scavenger else wb
        inflight = (wf if fg_present else 0.0) + bg_window
        queue = max(0.0, inflight - capacity)
        queuing_ms = queue / capacity * base_rtt_ms
        served = min(inflight, capacity)
        if inflight > 0:
            fg_share = (wf / inflight) if fg_present else 0.0
            fg_bytes += served * fg_share
            bg_bytes += served * (1.0 - fg_share)
        util_samples.append(served / capacity)
        if r >= rounds // 4:        # skip warm-up quarter
            queue_samples.append(queuing_ms)
        # Foreground: bulk AIMD, or app-limited (fixed demand, does not
        # grow into freed capacity -- interactive traffic).
        if fg_present and fg_app_limited:
            wf = 0.6 * capacity
        elif fg_present:
            if queue > buffer_segs:
                wf = max(1.0, wf * 0.5)
            else:
                wf += 1.0
        # Background update.
        noise = rng.uniform(-1.0, 1.0)   # ms, same draw both arms
        if scavenger:
            rtt = base_rtt_ms + drift + queuing_ms + noise
            ctrl.on_ack(now_s=float(r + 1), rtt_ms=max(1.0, rtt),
                        acked_segments=max(1.0, bg_window))
            if queue > buffer_segs:
                ctrl.on_loss()
        else:
            if queue > buffer_segs:
                wb = max(1.0, wb * 0.5)
            else:
                wb += 1.0
    queue_samples.sort()
    n = len(queue_samples)
    return {
        "fg_segs_per_round": fg_bytes / rounds,
        "bg_segs_per_round": bg_bytes / rounds,
        "utilisation": sum(util_samples) / len(util_samples),
        "queuing_ms_mean": sum(queue_samples) / n,
        "queuing_ms_p50": queue_samples[n // 2],
        "queuing_ms_p95": queue_samples[min(n - 1, int(n * 0.95))],
    }


def paired_model(seed: int = 20261218, trials: int = 200,
                 rounds: int = 400) -> dict:
    """Paired legacy-AIMD vs scavenger background, 4 declared scenarios."""
    scenarios = {
        # name: (fg_present, fg_app_limited, pollution_ms, drift_at, drift_ms)
        "fg_bulk_plus_bg": (True, False, 0.0, None, 0.0),
        "fg_app_limited_plus_bg": (True, True, 0.0, None, 0.0),
        "bg_alone": (False, False, 0.0, None, 0.0),
        "latecomer_polluted_base": (True, True, 60.0, None, 0.0),
        "base_drift_route_change": (True, False, 0.0, rounds // 2, 40.0),
    }
    out: dict = {"seed": seed, "trials": trials, "rounds": rounds,
                 "label": "seeded emulation, not WAN", "scenarios": {}}
    for name, (fg, app_lim, pollution, drift_at, drift_ms) in scenarios.items():
        arms: dict[str, list[dict]] = {"legacy": [], "scavenger": []}
        for t in range(trials):
            # Paired draws: identical capacity/RTT/buffer per trial.
            draw = random.Random(seed * 100003 + t)
            capacity = draw.uniform(40.0, 120.0)       # segments/round
            base_rtt_ms = draw.uniform(20.0, 80.0)
            buffer_segs = capacity * draw.uniform(0.5, 2.0)
            for arm, scav in (("legacy", False), ("scavenger", True)):
                arms[arm].append(_run_arm(
                    random.Random(seed * 7919 + t), scavenger=scav,
                    rounds=rounds, capacity=capacity,
                    base_rtt_ms=base_rtt_ms, buffer_segs=buffer_segs,
                    fg_present=fg, fg_app_limited=app_lim,
                    latecomer_pollution_ms=pollution,
                    drift_at=drift_at, drift_ms=drift_ms, target_ms=25.0))
        agg = {}
        for arm, rows in arms.items():
            agg[arm] = {k: sum(r[k] for r in rows) / len(rows)
                        for k in rows[0]}
        out["scenarios"][name] = agg
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
