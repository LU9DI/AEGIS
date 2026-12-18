"""Opt-in Appropriate Byte Counting (ABC, RFC 3465-style) cwnd growth.

Status: experiment only.  Nothing in the sender, ACK decimation, SACK,
RACK/TLP, PRR or ``pir_rpc`` imports this module.  ``enabled=False`` (the
default) is the labelled legacy baseline: cwnd grows per ACK *count*
(slow start ``+1 SMSS`` per ACK; congestion avoidance ``+SMSS**2/cwnd``
per ACK, the ``cwnd += 1/cwnd`` segments form already used in
``aqm_codel.py``), regardless of how many bytes that ACK acknowledges.

Why it matters here: merged aggregated/range SACK and the queued ACK
decimation slice (night15) deliberately reduce ACK frequency.  Under
per-ACK-count growth that silently slows cwnd growth per RTT by the
decimation factor, and conversely a receiver splitting one segment's ACK
into many tiny ACKs inflates slow start far beyond one window per RTT.
ABC grows cwnd by bytes acknowledged instead:

* slow start (``cwnd < ssthresh``): ``increase = min(bytes_acked,
  L * SMSS)`` with ``L = 2`` (RFC 3465);
* congestion avoidance: ``increase = SMSS * bytes_acked / cwnd``
  (one SMSS per window ACKed, independent of ACK frequency);
* app-limited ACKs grow nothing in ABC mode (growth the sender cannot
  use only becomes a later burst; cf. cwnd restart validation, night13).

Fail-closed: enabling requires ``authenticated_ack=True`` (``bytes_acked``
drives cwnd, so a forged ACK stream is a window-inflation oracle; the
intended source is the merged ACK-HMAC channel).  ``bytes_acked`` larger
than the outstanding flight, negative/non-integer byte counts, invalid
config, or a non-bool ``app_limited`` raise ``ValueError``; nothing falls
back to a larger increase.  Duplicate ACKs (``bytes_acked == 0``) never
grow cwnd in either mode.  ``max_cwnd_bytes`` is a hard cap.

Non-claims: labelled emulation only.  No WAN, 95%, ZK or anonymity claim.
Honest negatives are in the paired model: with ACK decimation factor > L,
ABC slow start is still slower than ACK-per-segment; ABC's per-ACK
increase (up to ``L`` segments) is burstier than legacy's 1 segment and
relies on the already-merged pacing; and with ACK-per-segment in
congestion avoidance ABC is identical to legacy (no gain).
"""
from __future__ import annotations

import json
import math
import random
import statistics
from dataclasses import dataclass

SMSS_BYTES = 1200


@dataclass(frozen=True)
class AbcConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    l_segments: int = 2
    smss_bytes: int = SMSS_BYTES
    max_cwnd_bytes: int = 10_000 * SMSS_BYTES

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(
            self.authenticated_ack, bool
        ):
            raise ValueError("flags must be bool")
        for name, value in (
            ("l_segments", self.l_segments),
            ("smss_bytes", self.smss_bytes),
            ("max_cwnd_bytes", self.max_cwnd_bytes),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError(f"{name} must be a positive int")
        if self.l_segments > 2:
            raise ValueError("l_segments must be <= 2 (RFC 3465 L bound)")
        if self.max_cwnd_bytes < self.smss_bytes:
            raise ValueError("max_cwnd_bytes must be at least one SMSS")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "ABC requires authenticated ACKs (bytes_acked drives cwnd)"
            )


class AbcCwnd:
    """One sender's cwnd (bytes, float internally)."""

    def __init__(
        self,
        cwnd_bytes: float,
        ssthresh_bytes: float,
        config: AbcConfig | None = None,
    ) -> None:
        self.config = config or AbcConfig()
        self.config.validate()
        for name, value in (
            ("cwnd_bytes", cwnd_bytes),
            ("ssthresh_bytes", ssthresh_bytes),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be a positive finite number")
        self.cwnd_bytes = min(float(cwnd_bytes), float(self.config.max_cwnd_bytes))
        self.ssthresh_bytes = float(ssthresh_bytes)

    @property
    def in_slow_start(self) -> bool:
        return self.cwnd_bytes < self.ssthresh_bytes

    def on_ack(
        self,
        bytes_acked: int,
        flight_bytes: int,
        app_limited: bool = False,
    ) -> float:
        """Apply one ACK; return the cwnd increase in bytes (>= 0)."""
        if not isinstance(app_limited, bool):
            raise ValueError("app_limited must be bool")
        for name, value in (
            ("bytes_acked", bytes_acked),
            ("flight_bytes", flight_bytes),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if bytes_acked > flight_bytes:
            raise ValueError("bytes_acked exceeds outstanding flight")
        if bytes_acked == 0:
            return 0.0
        smss = float(self.config.smss_bytes)
        if not self.config.enabled:
            increase = smss if self.in_slow_start else smss * smss / self.cwnd_bytes
        elif app_limited:
            increase = 0.0
        elif self.in_slow_start:
            increase = min(float(bytes_acked), self.config.l_segments * smss)
        else:
            increase = smss * bytes_acked / self.cwnd_bytes
        room = float(self.config.max_cwnd_bytes) - self.cwnd_bytes
        increase = max(0.0, min(increase, room))
        self.cwnd_bytes += increase
        return increase


def _round_acks(flight_segments: int, ack_every: int, split: int) -> list[int]:
    """Partition one RTT flight into ACK byte counts (deterministic)."""
    if split > 1:
        each = SMSS_BYTES // split
        return [each] * (flight_segments * split)
    counts, remaining = [], flight_segments
    while remaining > 0:
        take = min(ack_every, remaining)
        counts.append(take * SMSS_BYTES)
        remaining -= take
    return counts


def _simulate(
    enabled: bool,
    start_segments: float,
    ssthresh_segments: float,
    ack_pattern: list[int],
    *,
    split: int = 1,
    target_segments: float | None = None,
) -> dict:
    """RTT-round emulation: flight = floor(cwnd) each round, ACKs partition it.

    ``ack_pattern`` is the per-round ack_every trace, shared (paired)
    between arms.  Returns rounds run, final cwnd (segments) and the max
    single-ACK increase (segments).
    """
    ctl = AbcCwnd(
        start_segments * SMSS_BYTES,
        ssthresh_segments * SMSS_BYTES,
        AbcConfig(enabled=enabled, authenticated_ack=enabled),
    )
    max_increase = 0.0
    rounds = 0
    for ack_every in ack_pattern:
        if target_segments is not None and ctl.cwnd_bytes >= target_segments * SMSS_BYTES:
            break
        flight_segments = max(1, int(ctl.cwnd_bytes // SMSS_BYTES))
        remaining = flight_segments * SMSS_BYTES
        for ack_bytes in _round_acks(flight_segments, ack_every, split):
            inc = ctl.on_ack(ack_bytes, remaining)
            remaining -= ack_bytes
            max_increase = max(max_increase, inc / SMSS_BYTES)
        rounds += 1
    return {
        "rounds": rounds,
        "final_cwnd_segments": round(ctl.cwnd_bytes / SMSS_BYTES, 3),
        "max_ack_increase_segments": round(max_increase, 3),
        "reached_target": (
            None
            if target_segments is None
            else ctl.cwnd_bytes >= target_segments * SMSS_BYTES
        ),
    }


def paired_model(seed: int = 20261218, trials: int = 2000) -> dict:
    """Seeded paired emulation (not WAN): legacy per-ACK vs ABC per-byte."""
    rng = random.Random(seed)
    # Slow start 10 -> 256 segments, per-round ack_every in {1,2,4,8}.
    ss_rounds = {"legacy": [], "abc": []}
    # Congestion avoidance from 64 (ssthresh 32), 20 rounds, same traces.
    ca_final = {"legacy": [], "abc": []}
    for _ in range(trials):
        trace = [rng.choice((1, 2, 4, 8)) for _ in range(64)]
        for arm, enabled in (("legacy", False), ("abc", True)):
            ss_rounds[arm].append(
                _simulate(enabled, 10, 1e9, trace,
                          target_segments=256)["rounds"]
            )
            ca_final[arm].append(
                _simulate(enabled, 64, 32, trace[:20])["final_cwnd_segments"]
            )
    fixed = {}
    for ack_every in (1, 2, 4, 8):
        trace = [ack_every] * 64
        fixed[f"ack_every_{ack_every}"] = {
            arm: _simulate(enabled, 10, 1e9, trace,
                           target_segments=256)
            for arm, enabled in (("legacy", False), ("abc", True))
        }
    split_trace = [1] * 64
    return {
        "model": "seeded emulation, not WAN",
        "seed": seed,
        "trials": trials,
        "slow_start_10_to_256_ack_every_uniform_1_2_4_8": {
            arm: {"rounds_p50": statistics.median(v), "rounds_p95": sorted(v)[int(0.95 * len(v)) - 1]}
            for arm, v in ss_rounds.items()
        },
        "congestion_avoidance_64seg_20_rounds": {
            arm: {"final_cwnd_segments_p50": statistics.median(v)}
            for arm, v in ca_final.items()
        },
        "slow_start_fixed_ack_every": fixed,
        "ack_splitting_x8_slow_start_10_to_256": {
            arm: _simulate(enabled, 10, 1e9, split_trace,
                           split=8, target_segments=256)
            for arm, enabled in (("legacy", False), ("abc", True))
        },
    }


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
