"""Opt-in spin-bit passive RTT observer (clean-room, decision/estimate only).

The latency spin bit (RFC 9000 section 17.4; VEC in
draft-ietf-quic-spin-exp) flips once per round trip at each endpoint, so a
passive observer on the path sees an edge roughly every RTT. This module is
only the observer-side estimator: it consumes (timestamp, spin) observations
of packets in ONE direction and produces a smoothed RTT estimate plus a
valid-edge counter (VEC-style confidence). It does not generate spin bits,
does not parse packets, does no I/O, and is not wired into sender, RACK,
TLP, framing, or ``pir_rpc``. There is no wire format here.

Trust model (read before enabling): the spin bit is unauthenticated by
design -- any on-path party can flip, zero (bleach), or randomize it. The
estimate is therefore an untrusted hint for telemetry/diagnostics only and
must never be the sole input to congestion control, RTO, admission, or any
security decision. Enabling the observer still requires authenticated
control (fail-closed) so an unauthenticated peer cannot switch on a new
measurement surface, and plausibility gating (absolute bounds, ratio to the
current estimate, staleness) bounds -- but does not eliminate -- the bias
an adversary can inject within the accepted window.

Default ``enabled=False`` is exact legacy behaviour: every observation is
ignored (including malformed ones), no state is kept, no counters move,
and ``estimate()`` always returns ``None``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class RttEstimate:
    """A smoothed passive RTT estimate. Untrusted hint, see module docstring."""

    srtt_s: float
    last_sample_s: float
    valid_edges: int  # consecutive valid edges (VEC-style)
    confidence: float  # valid_edges / (valid_edges + 2), in [0, 1)
    age_s: float  # now - last valid edge time


class SpinBitRttObserver:
    """Estimate RTT from spin-bit edges observed in one direction.

    An edge is a change of the spin value between consecutive observed
    packets. The interval between consecutive edges is one RTT sample.
    A sample is valid only if it lies within ``[min_rtt_s, max_rtt_s]``
    and, once an estimate exists, within ``[srtt / ratio, srtt * ratio]``.
    Invalid edges reset the valid-edge counter and resynchronise the edge
    clock without updating the estimate (so a burst of forged flips cannot
    drag the estimate, but also cannot be distinguished from a genuine
    abrupt path change -- see the negatives in the design doc).
    """

    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        min_rtt_s: float = 0.001,
        max_rtt_s: float = 10.0,
        ratio: float = 4.0,
        alpha: float = 0.125,
        stale_factor: float = 4.0,
        bleach_min_packets: int = 64,
        rebaseline_streak: int = 8,
    ) -> None:
        self._enabled = bool(enabled)
        if not self._enabled:
            # Legacy exact: ignore config entirely, keep no state.
            self._srtt = None
            self._last_sample = None
            self._last_spin = None
            self._last_edge_ts = None
            self._last_valid_edge_ts = None
            self._last_ts = None
            self._valid_edges = 0
            self._packets = 0
            self._edges = 0
            self._valid = 0
            self._invalid = 0
            self._packets_since_edge = 0
            self._suspected_bleach = 0
            self._bleach_counted = False
            self._rebaselines = 0
            self._invalid_streak = 0
            self._last_invalid_sample = None
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the spin-bit observer requires authenticated control"
            )
        for name, value in (
            ("min_rtt_s", min_rtt_s),
            ("max_rtt_s", max_rtt_s),
            ("ratio", ratio),
            ("alpha", alpha),
            ("stale_factor", stale_factor),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive")
        if min_rtt_s >= max_rtt_s:
            raise ValueError("min_rtt_s must be < max_rtt_s")
        if ratio < 1.0:
            raise ValueError("ratio must be >= 1")
        if alpha > 1.0:
            raise ValueError("alpha must be <= 1")
        if stale_factor < 1.0:
            raise ValueError("stale_factor must be >= 1")
        if (
            isinstance(rebaseline_streak, bool)
            or not isinstance(rebaseline_streak, int)
            or rebaseline_streak < 2
        ):
            raise ValueError("rebaseline_streak must be an int >= 2")
        self._rebaseline_streak = rebaseline_streak
        if (
            isinstance(bleach_min_packets, bool)
            or not isinstance(bleach_min_packets, int)
            or bleach_min_packets < 1
        ):
            raise ValueError("bleach_min_packets must be a positive int")
        self._min_rtt = float(min_rtt_s)
        self._max_rtt = float(max_rtt_s)
        self._ratio = float(ratio)
        self._alpha = float(alpha)
        self._stale_factor = float(stale_factor)
        self._bleach_min_packets = bleach_min_packets
        self._srtt = None
        self._last_sample = None
        self._last_spin = None
        self._last_edge_ts = None
        self._last_valid_edge_ts = None
        self._last_ts = None
        self._valid_edges = 0
        self._packets = 0
        self._edges = 0
        self._valid = 0
        self._invalid = 0
        self._packets_since_edge = 0
        self._suspected_bleach = 0
        self._bleach_counted = False
        self._rebaselines = 0
        self._invalid_streak = 0
        self._last_invalid_sample = None

    @property
    def enabled(self) -> bool:
        return self._enabled

    def counters(self) -> dict:
        return {
            "packets": self._packets,
            "edges": self._edges,
            "valid_samples": self._valid,
            "invalid_edges": self._invalid,
            "valid_edges": self._valid_edges,
            "suspected_bleach_episodes": self._suspected_bleach,
            "rebaselines": self._rebaselines,
        }

    def observe(self, ts_s, spin):
        """Feed one observed packet. Returns the RTT sample (seconds) when
        this packet completes a valid edge interval, else ``None``.

        Disabled: always ``None``, inputs ignored even if malformed.
        Enabled: malformed input or a regressing clock raises ValueError
        and leaves state untouched.
        """
        if not self._enabled:
            return None
        if isinstance(ts_s, bool) or not isinstance(ts_s, (int, float)):
            raise ValueError("ts_s must be a number")
        ts = float(ts_s)
        if not math.isfinite(ts):
            raise ValueError("ts_s must be finite")
        if isinstance(spin, bool):
            spin_v = int(spin)
        elif isinstance(spin, int) and spin in (0, 1):
            spin_v = spin
        else:
            raise ValueError("spin must be 0 or 1")
        if self._last_ts is not None and ts < self._last_ts:
            raise ValueError("timestamp regression")
        self._last_ts = ts
        self._packets += 1
        if self._last_spin is None:
            self._last_spin = spin_v
            self._last_edge_ts = ts
            self._packets_since_edge = 0
            return None
        if spin_v == self._last_spin:
            self._packets_since_edge += 1
            self._maybe_count_bleach(ts)
            return None
        # Edge.
        self._edges += 1
        sample = ts - self._last_edge_ts
        self._last_spin = spin_v
        self._last_edge_ts = ts
        self._packets_since_edge = 0
        self._bleach_counted = False
        if not self._plausible(sample):
            self._invalid += 1
            self._valid_edges = 0
            if self._maybe_rebaseline(sample, ts):
                return sample
            return None
        self._valid += 1
        self._invalid_streak = 0
        self._last_invalid_sample = None
        self._last_valid_edge_ts = ts
        self._valid_edges += 1
        self._last_sample = sample
        if self._srtt is None:
            self._srtt = sample
        else:
            self._srtt += self._alpha * (sample - self._srtt)
        return sample

    def _maybe_rebaseline(self, sample: float, ts: float) -> bool:
        if sample < self._min_rtt or sample > self._max_rtt:
            self._invalid_streak = 0
            self._last_invalid_sample = None
            return False
        if (
            self._last_invalid_sample is not None
            and sample <= 1.5 * self._last_invalid_sample
            and self._last_invalid_sample <= 1.5 * sample
        ):
            self._invalid_streak += 1
        else:
            self._invalid_streak = 1
        self._last_invalid_sample = sample
        if self._invalid_streak < self._rebaseline_streak:
            return False
        self._srtt = sample
        self._last_sample = sample
        self._last_valid_edge_ts = ts
        self._valid_edges = 1
        self._rebaselines += 1
        self._invalid_streak = 0
        self._last_invalid_sample = None
        return True

    def _plausible(self, sample: float) -> bool:
        if sample < self._min_rtt or sample > self._max_rtt:
            return False
        if self._srtt is not None:
            if sample < self._srtt / self._ratio or sample > self._srtt * self._ratio:
                return False
        return True

    def _maybe_count_bleach(self, ts: float) -> None:
        # Many packets, no edge, for far longer than the known RTT: the
        # spin bit may be bleached (zeroed) on path, or the flow may be
        # one-way/idle in the other direction. Counted as suspicion only;
        # the two causes are indistinguishable from one direction.
        if self._bleach_counted or self._srtt is None:
            return
        if self._packets_since_edge < self._bleach_min_packets:
            return
        if ts - self._last_edge_ts > self._stale_factor * self._srtt:
            self._suspected_bleach += 1
            self._bleach_counted = True

    def estimate(self, now_s=None):
        """Current estimate, or ``None`` if disabled, no valid sample yet,
        or stale (no valid edge for ``stale_factor * srtt``)."""
        if not self._enabled or self._srtt is None:
            return None
        if now_s is None:
            now = self._last_ts
        else:
            if isinstance(now_s, bool) or not isinstance(now_s, (int, float)):
                raise ValueError("now_s must be a number")
            now = float(now_s)
            if not math.isfinite(now):
                raise ValueError("now_s must be finite")
            if self._last_ts is not None and now < self._last_ts:
                raise ValueError("timestamp regression")
        age = now - self._last_valid_edge_ts
        if age > self._stale_factor * self._srtt:
            return None
        return RttEstimate(
            srtt_s=self._srtt,
            last_sample_s=self._last_sample,
            valid_edges=self._valid_edges,
            confidence=self._valid_edges / (self._valid_edges + 2),
            age_s=age,
        )
