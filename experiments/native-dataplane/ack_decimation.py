"""Opt-in adaptive ACK decimation (delayed-ACK thinning) model.

Status: experiment only.  Nothing in the sender, receiver, SACK codec or
``pir_rpc`` imports this module.  ``enabled=False`` (the default) is a
pass-through: every segment event is answered with ``ack_now=True``, which
is the ack-per-segment baseline used by the paired model below.  That
baseline is a *model assumption*, not a verified description of current
wire behaviour (the merged aggregated/range SACK slices shrink each ACK;
nothing merged or queued thins how *often* ACKs are emitted).

Idea: on an asymmetric path the reverse ACK stream costs bandwidth and,
per ACK, fixed processing/crypto at both ends.  Classic delayed ACK
(RFC 1122 style, every 2 segments / <=40 ms) thins it, but a fixed
decimation factor is wrong at both ends of the window range:

* small congestion window: ACKing every 8th segment leaves <1 ACK per RTT,
  starving the ACK clock that pacing/RACK/TLP timing implicitly rely on
  and releasing the sender in window-sized bursts;
* sparse/interactive traffic: waiting for the Nth segment adds the full
  delay timer to every exchange;
* loss/reordering: delaying the ACK that first reports a hole delays
  loss detection by the same timer.

This slice therefore decimates *adaptively*: the factor is derived from
the sender window estimate so at least ``min_acks_per_rtt`` ACKs are
emitted per window of data, capped by ``max_segments_per_ack`` and by a
hard ``max_delay_ms`` timer, and holes / ECN marks / end-of-flight /
duplicate segments always ACK immediately.  An unknown or non-positive
window estimate fails safe to ack-per-segment (factor 1), never to the
maximum factor.

Non-claims: labelled emulation only.  No WAN, 95%, ZK or anonymity claim.
ACK size, arrival spacing and ACK-loss effects in the model are stated
assumptions, not measurements; interaction with pacing (which can absorb
release bursts), RACK reorder timing and the authenticated-ACK channel
must be arbitrated before any wiring.
"""
from __future__ import annotations

import json
import math
import random
import statistics
from dataclasses import dataclass, field

ACK_BYTES_ASSUMED = 64  # model assumption: header + aggregated SACK + tag


@dataclass(frozen=True)
class AckDecimationConfig:
    enabled: bool = False
    max_segments_per_ack: int = 8
    max_delay_ms: float = 10.0
    min_acks_per_rtt: int = 4
    immediate_on_hole: bool = True
    immediate_on_ecn: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if not isinstance(self.max_segments_per_ack, int) or isinstance(
            self.max_segments_per_ack, bool
        ):
            raise ValueError("max_segments_per_ack must be int")
        if not 1 <= self.max_segments_per_ack <= 64:
            raise ValueError("max_segments_per_ack out of range 1..64")
        if not isinstance(self.min_acks_per_rtt, int) or isinstance(
            self.min_acks_per_rtt, bool
        ):
            raise ValueError("min_acks_per_rtt must be int")
        if not 1 <= self.min_acks_per_rtt <= 64:
            raise ValueError("min_acks_per_rtt out of range 1..64")
        if (
            not isinstance(self.max_delay_ms, (int, float))
            or isinstance(self.max_delay_ms, bool)
            or not math.isfinite(self.max_delay_ms)
            or not 0.0 < self.max_delay_ms <= 200.0
        ):
            raise ValueError("max_delay_ms out of range (0, 200]")


def decimation_factor(config: AckDecimationConfig, cwnd_segments) -> int:
    """Segments per ACK for a window estimate; fails safe to 1."""
    if not config.enabled:
        return 1
    if (
        cwnd_segments is None
        or isinstance(cwnd_segments, bool)
        or not isinstance(cwnd_segments, (int, float))
        or not math.isfinite(cwnd_segments)
        or cwnd_segments <= 0
    ):
        return 1
    by_clock = int(cwnd_segments // config.min_acks_per_rtt)
    return max(1, min(config.max_segments_per_ack, by_clock))


@dataclass
class AckDecimator:
    """Receiver-side decision state.  Times are caller-supplied ms."""

    config: AckDecimationConfig = field(default_factory=AckDecimationConfig)
    _pending: int = 0
    _first_pending_ms: float | None = None
    _last_now_ms: float | None = None
    acks_emitted: int = 0
    segments_seen: int = 0
    immediate_acks: int = 0
    timer_acks: int = 0

    def _check_clock(self, now_ms: float) -> None:
        if (
            isinstance(now_ms, bool)
            or not isinstance(now_ms, (int, float))
            or not math.isfinite(now_ms)
        ):
            raise ValueError("now_ms must be finite")
        if self._last_now_ms is not None and now_ms < self._last_now_ms:
            raise ValueError("clock regression")
        self._last_now_ms = float(now_ms)

    def _emit(self, immediate: bool = False, timer: bool = False) -> bool:
        self._pending = 0
        self._first_pending_ms = None
        self.acks_emitted += 1
        self.immediate_acks += int(immediate)
        self.timer_acks += int(timer)
        return True

    def on_segment(
        self,
        now_ms: float,
        *,
        cwnd_segments=None,
        hole: bool = False,
        ecn: bool = False,
        duplicate: bool = False,
        end_of_flight: bool = False,
    ) -> bool:
        """Return True iff an ACK should be emitted for this segment."""
        self._check_clock(now_ms)
        self.segments_seen += 1
        if not self.config.enabled:
            return self._emit()
        if (
            (hole and self.config.immediate_on_hole)
            or (ecn and self.config.immediate_on_ecn)
            or duplicate
            or end_of_flight
        ):
            return self._emit(immediate=True)
        if self._pending == 0:
            self._first_pending_ms = float(now_ms)
        self._pending += 1
        if self._pending >= decimation_factor(self.config, cwnd_segments):
            return self._emit()
        if (
            self._first_pending_ms is not None
            and now_ms - self._first_pending_ms >= self.config.max_delay_ms
        ):
            return self._emit(timer=True)
        return False

    def tick(self, now_ms: float) -> bool:
        """Timer path: flush a pending ACK once max_delay_ms elapsed."""
        self._check_clock(now_ms)
        if not self.config.enabled or self._pending == 0:
            return False
        if (
            self._first_pending_ms is not None
            and now_ms - self._first_pending_ms >= self.config.max_delay_ms
        ):
            return self._emit(timer=True)
        return False

    @property
    def pending(self) -> int:
        return self._pending


# --------------------------------------------------------------------------
# Paired seeded emulation (labelled model, not WAN).
#
# Identical arrival streams feed three arms: legacy ack-per-segment, fixed
# decimation (every 8th segment / 25 ms, no immediate-on-hole), and the
# adaptive policy above.  Arrivals are evenly spaced over one RTT per
# window (spacing = rtt/cwnd) with seeded jitter; sparse traffic arrives
# every 20 ms.  An emitted ACK is lost with probability ack_loss; a lost
# ACK delays the sender's release of the segments it covered until the
# next surviving ACK (release_delay), which is where decimation can hurt.
# --------------------------------------------------------------------------

REGIMES = {
    # name: (cwnd_segments, rtt_ms, segments, hole_rate, spacing_ms or None)
    "bulk_cwnd200": (200, 50.0, 20000, 0.0, None),
    "small_cwnd12": (12, 50.0, 12000, 0.0, None),
    "lossy_cwnd100": (100, 50.0, 20000, 0.01, None),
    "sparse_interactive": (10, 50.0, 2000, 0.0, 20.0),
}


def _run_arm(kind: str, regime, seed: int, ack_loss: float) -> dict:
    cwnd, rtt_ms, n, hole_rate, spacing = regime
    rng = random.Random(seed)
    if kind == "legacy":
        cfg = AckDecimationConfig(enabled=False)
    elif kind == "fixed8":
        cfg = AckDecimationConfig(
            enabled=True,
            max_segments_per_ack=8,
            max_delay_ms=25.0,
            min_acks_per_rtt=1,  # cwnd//1 huge -> factor pinned at cap 8
            immediate_on_hole=False,
            immediate_on_ecn=False,
        )
    elif kind == "adaptive":
        cfg = AckDecimationConfig(enabled=True)
    else:  # pragma: no cover
        raise ValueError(kind)
    dec = AckDecimator(cfg)
    step = spacing if spacing is not None else rtt_ms / cwnd
    ack_times: list[float] = []
    covered: list[int] = []  # segments covered by each emitted ACK
    hole_delays: list[float] = []
    ack_delays: list[float] = []
    pending_since: list[float] = []  # arrival times not yet ACKed
    hole_pending_since: float | None = None
    now = 0.0
    for i in range(n):
        now += step * rng.uniform(0.8, 1.2)
        hole = rng.random() < hole_rate
        if hole and hole_pending_since is None:
            hole_pending_since = now
        # Timer flush between arrivals (sparse traffic): the ACK left at
        # its deadline, before this segment arrived.
        if dec.tick(now):
            t_ack = pending_since[0] + cfg.max_delay_ms
            ack_times.append(t_ack)
            covered.append(len(pending_since))
            ack_delays.extend(t_ack - t for t in pending_since)
            pending_since = []
            if hole_pending_since is not None:
                hole_delays.append(t_ack - hole_pending_since)
                hole_pending_since = None
        pending_since.append(now)
        if dec.on_segment(now, cwnd_segments=cwnd, hole=hole):
            ack_times.append(now)
            covered.append(len(pending_since))
            ack_delays.extend(now - t for t in pending_since)
            pending_since = []
            if hole_pending_since is not None:
                hole_delays.append(now - hole_pending_since)
                hole_pending_since = None
    if pending_since:  # final timer flush
        t = now + cfg.max_delay_ms
        ack_times.append(t)
        covered.append(len(pending_since))
        ack_delays.extend(t - x for x in pending_since)
        if hole_pending_since is not None:
            hole_delays.append(t - hole_pending_since)

    # ACK-loss release delay: covered segments wait for next surviving ACK.
    rng_loss = random.Random(seed + 1)
    release_delays: list[float] = []
    next_surviving = None
    surviving = [rng_loss.random() >= ack_loss for _ in ack_times]
    # walk backwards to find, for each ACK, when its release happens
    release_at = [None] * len(ack_times)
    nxt = None
    for idx in range(len(ack_times) - 1, -1, -1):
        if surviving[idx]:
            nxt = ack_times[idx]
        release_at[idx] = nxt
    for idx, t in enumerate(ack_times):
        if release_at[idx] is not None:
            release_delays.extend([release_at[idx] - t] * covered[idx])
    return {
        "acks": len(ack_times),
        "reverse_bytes": len(ack_times) * ACK_BYTES_ASSUMED,
        "max_burst_segments": max(covered) if covered else 0,
        "mean_burst_segments": round(statistics.fmean(covered), 3) if covered else 0,
        "hole_detect_delay_ms_mean": (
            round(statistics.fmean(hole_delays), 3) if hole_delays else None
        ),
        "release_delay_ms_mean_ackloss": (
            round(statistics.fmean(release_delays), 3) if release_delays else None
        ),
        "ack_delay_ms_mean": round(statistics.fmean(ack_delays), 3) if ack_delays else None,
        "timer_acks": dec.timer_acks,
        "immediate_acks": dec.immediate_acks,
    }


def paired_model(seed: int = 20261218, ack_loss: float = 0.02) -> dict:
    out = {"seed": seed, "ack_loss": ack_loss, "ack_bytes_assumed": ACK_BYTES_ASSUMED,
           "model": "labelled emulation, identical seeded arrivals per arm; not WAN",
           "regimes": {}}
    for name, regime in REGIMES.items():
        out["regimes"][name] = {
            arm: _run_arm(arm, regime, seed, ack_loss)
            for arm in ("legacy", "fixed8", "adaptive")
        }
    return out


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
