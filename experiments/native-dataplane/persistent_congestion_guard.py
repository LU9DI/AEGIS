"""Opt-in persistent-congestion guard (decision only, clean-room).

Default ``off`` is exact legacy behaviour: no action is ever recommended,
nothing is validated, no state is kept.  Turning the guard on requires an
authenticated control channel (fail-closed at construction) and, per call,
the caller's assertion that the loss/ACK feedback was authenticated (e.g.
it came from AEAD-protected ACKs the caller already verified).  The guard
itself does no I/O and no cryptography; it only decides whether the caller
should collapse its congestion window to the minimum, and remembers the
current loss epoch.  No wiring into sender/RACK/TLP/framing/``pir_rpc``.

Idea (persistent-congestion class, cf. the concept in RFC 9002 sec. 7.6.2,
re-derived here, not copied): ordinary loss response (halve cwnd) assumes
the path still resembles the one cwnd was measured on.  When ack-eliciting,
in-flight packets sent over a span longer than a multiple of the probe
timeout (PTO) are *all* lost with no ACK in between, the path has likely
been down or has changed underneath the sender (outage, route shrink,
middlebox reset).  Keeping a cwnd sized for the old path then bursts into
whatever came back.  The guard recommends collapsing to ``min_cwnd_packets``
once per such epoch; a subsequent authenticated ACK (evidence the path
answers again) closes the epoch and re-arms the guard.

Rules when on, in order: unauthenticated feedback refuses with no state
change; losses that are not ack-eliciting or not in-flight are ignored
(they carry no path evidence); a loss sent at/before the last ACKed send
time is ignored as stale; otherwise the loss joins the current epoch span
(min/max send times, order-independent) and, once the span strictly
exceeds ``threshold_multiplier * pto_ms``, the guard fires exactly once
(``collapse_to_min_cwnd``) and latches for the rest of the epoch.  An
authenticated ACK clears span and latch.  Malformed numbers (non-finite,
negative times, non-positive PTO) raise ``ValueError`` with state intact:
bad input is never repaired or clamped.  Not thread-safe; caller serialises.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    action: str  # collapse_to_min_cwnd | no_action | ignored | refused
    reason: str
    epoch: int
    span_ms: float
    threshold_ms: float
    recommended_cwnd_packets: int | None


def _is_number(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


class PersistentCongestionGuard:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        threshold_multiplier: float = 3.0,
        min_cwnd_packets: int = 2,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        self.enabled = enabled
        if not enabled:
            self._threshold_multiplier = 3.0
            self._min_cwnd = 2
            self._epoch = 0
            self._reset_epoch_state()
            self.counters: dict[str, int] = {}
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling persistent-congestion guard requires "
                "authenticated_control=True (fail-closed)"
            )
        if (
            not _is_number(threshold_multiplier)
            or not math.isfinite(threshold_multiplier)
            or threshold_multiplier <= 0
        ):
            raise ValueError("threshold_multiplier must be finite and > 0")
        if (
            not isinstance(min_cwnd_packets, int)
            or isinstance(min_cwnd_packets, bool)
            or min_cwnd_packets < 1
        ):
            raise ValueError("min_cwnd_packets must be an int >= 1")
        self._threshold_multiplier = float(threshold_multiplier)
        self._min_cwnd = min_cwnd_packets
        self._epoch = 0
        self._reset_epoch_state()
        self.counters = {}

    def _reset_epoch_state(self) -> None:
        self._span_min: float | None = None
        self._span_max: float | None = None
        self._latched = False
        self._last_acked_sent_ms: float | None = None

    def _count(self, key: str) -> None:
        self.counters[key] = self.counters.get(key, 0) + 1

    def _span(self) -> float:
        if self._span_min is None or self._span_max is None:
            return 0.0
        return self._span_max - self._span_min

    def observe_loss(
        self,
        sent_time_ms: float,
        pto_ms: float,
        *,
        authenticated_feedback: bool = False,
        ack_eliciting: bool = True,
        in_flight: bool = True,
    ) -> Decision:
        if not self.enabled:
            return Decision("no_action", "legacy_off", 0, 0.0, 0.0, None)
        threshold = self._threshold_multiplier * float(pto_ms) if _is_number(pto_ms) else 0.0
        if authenticated_feedback is not True:
            self._count("unauthenticated_feedback")
            return Decision(
                "refused", "unauthenticated_feedback", self._epoch,
                self._span(), threshold, None,
            )
        for name, v in (("sent_time_ms", sent_time_ms), ("pto_ms", pto_ms)):
            if not _is_number(v) or not math.isfinite(v):
                raise ValueError(f"{name} must be a finite number")
        if sent_time_ms < 0:
            raise ValueError("sent_time_ms must be >= 0")
        if pto_ms <= 0:
            raise ValueError("pto_ms must be > 0")
        threshold = self._threshold_multiplier * float(pto_ms)
        if not ack_eliciting or not in_flight:
            self._count("ignored_non_evidence_loss")
            return Decision(
                "ignored", "not_ack_eliciting_or_not_in_flight", self._epoch,
                self._span(), threshold, None,
            )
        if (
            self._last_acked_sent_ms is not None
            and sent_time_ms <= self._last_acked_sent_ms
        ):
            self._count("ignored_stale_loss")
            return Decision(
                "ignored", "stale_loss_before_last_ack", self._epoch,
                self._span(), threshold, None,
            )
        t = float(sent_time_ms)
        self._span_min = t if self._span_min is None else min(self._span_min, t)
        self._span_max = t if self._span_max is None else max(self._span_max, t)
        span = self._span()
        if self._latched:
            self._count("already_collapsed_this_epoch")
            return Decision(
                "no_action", "already_collapsed_this_epoch", self._epoch,
                span, threshold, None,
            )
        if span > threshold:
            self._latched = True
            self._count("collapse_to_min_cwnd")
            return Decision(
                "collapse_to_min_cwnd", "persistent_congestion", self._epoch,
                span, threshold, self._min_cwnd,
            )
        self._count("loss_within_threshold")
        return Decision(
            "no_action", "loss_span_within_threshold", self._epoch,
            span, threshold, None,
        )

    def observe_ack(
        self,
        acked_sent_time_ms: float,
        *,
        authenticated_feedback: bool = False,
    ) -> Decision:
        """Authenticated ACK: path answers; close epoch and re-arm."""
        if not self.enabled:
            return Decision("no_action", "legacy_off", 0, 0.0, 0.0, None)
        if authenticated_feedback is not True:
            self._count("unauthenticated_feedback")
            return Decision(
                "refused", "unauthenticated_feedback", self._epoch,
                self._span(), 0.0, None,
            )
        if not _is_number(acked_sent_time_ms) or not math.isfinite(acked_sent_time_ms):
            raise ValueError("acked_sent_time_ms must be a finite number")
        if acked_sent_time_ms < 0:
            raise ValueError("acked_sent_time_ms must be >= 0")
        had_epoch = self._span_min is not None
        t = float(acked_sent_time_ms)
        self._last_acked_sent_ms = (
            t if self._last_acked_sent_ms is None
            else max(self._last_acked_sent_ms, t)
        )
        self._span_min = None
        self._span_max = None
        self._latched = False
        if had_epoch:
            self._epoch += 1
        self._count("ack_epoch_closed" if had_epoch else "ack_no_epoch")
        return Decision(
            "no_action",
            "ack_closed_epoch" if had_epoch else "ack_no_open_epoch",
            self._epoch, 0.0, 0.0, None,
        )
