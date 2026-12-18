"""Opt-in adaptive NAT keepalive interval -- decision/accounting only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no sockets, no clock: the caller owns the timer and
the probe, and asks this guard how long it may stay idle before the next
keepalive, then reports what the authenticated probe reply showed.

Why: a fixed keepalive interval is a bad compromise in both directions.
Shorter than the NAT mapping lifetime it burns radio wakeups, bandwidth
and a perfectly periodic beacon on the wire for nothing; longer than the
lifetime (short UDP timeouts, aggressive carrier NAT) the mapping dies
between probes and the peer is unreachable until the next probe happens
to re-create it -- the fixed timer neither learns nor reacts. The tree
already has fixed NAT keepalive; nothing learns the mapping lifetime.

Legacy behaviour (``enabled=False``, the default) is exact: the interval
is always ``legacy_interval_s``, observations and resets are no-ops, and
inputs are not validated. Nothing is recorded.

Enabling requires ``authenticated_feedback=True`` at construction
(fail-closed), and each observation that can *lengthen* the interval
must itself be authenticated. The feedback decides how long the sender
may go silent, so an unauthenticated "same mapping, all fine" is exactly
the spoof that stretches the interval until the mapping is long dead.
Unauthenticated observations are counted and ignored -- never a fallback
to legacy, never a state change.

Enabled rule (learn the lifetime by stretching, pay for proof):
  * Start at the legacy interval. A gap only counts as evidence if it
    actually tested the current interval (``gap >= 0.9 * interval``);
    short gaps caused by ordinary traffic prove nothing about idle
    lifetime and do not advance the learner.
  * ``successes_to_grow`` consecutive authenticated same-mapping replies
    at the current interval grow it by ``grow_factor``, clamped to
    ``max_interval_s`` and to any ceiling learned from a failure.
    ``proven_gap_s`` tracks the largest gap survived with the mapping
    intact.
  * A failure observation shrinks the interval by ``shrink_factor``
    (floor ``min_interval_s``). Evidence strength differs by outcome:
    ``mapping_changed`` is proof the lifetime is below the failed gap,
    so it lowers the ceiling to ``0.9 * min(proven_gap_s, failed_gap)``
    and ratchets ``proven_gap_s`` down to the failed gap -- a lifetime
    that shrinks mid-path then re-learns in a few losses instead of
    re-paying the same loss each regrowth cycle. ``no_reply`` is
    ambiguous (ack loss looks identical), so it only caps the ceiling
    at ``0.9 * proven_gap_s`` and never ratchets it below that; before
    anything is proven either outcome caps at ``0.9 * failed_gap``.
    Learning from below (lifetime shorter than legacy) stays allowed,
    so a short-lifetime NAT is still found.
  * ``reset(authenticated=True)`` (path/network change) forgets the
    learned state and returns to the legacy interval. Unauthenticated
    reset is counted and ignored.

Honest limits: stretching is an experiment on a live mapping -- the
first failure at each new lifetime costs one mapping loss and the
unreachable window that precedes it; a lifetime that *shrinks* mid-path
(regime shift) is only re-learned through repeated losses. If ordinary
traffic already keeps the mapping warm, this guard should never fire.
See the doc.

Not thread-safe; the caller serializes. Malformed input while enabled
raises ``ValueError`` and leaves state intact.
"""

from __future__ import annotations

import math

OUTCOMES = ("same_mapping", "mapping_changed", "no_reply")


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class NatKeepaliveAdaptive:
    """Adaptive idle-keepalive interval with authenticated feedback."""

    def __init__(
        self,
        enabled: bool = False,
        authenticated_feedback: bool = False,
        legacy_interval_s: float = 25.0,
        min_interval_s: float = 10.0,
        max_interval_s: float = 240.0,
        grow_factor: float = 1.5,
        shrink_factor: float = 0.5,
        successes_to_grow: int = 3,
    ):
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        self.enabled = enabled
        self._legacy = legacy_interval_s
        if not enabled:
            # Legacy exact: no validation, no state beyond the constant.
            self._interval = legacy_interval_s
            return
        if authenticated_feedback is not True:
            raise ValueError(
                "enabling requires authenticated_feedback=True (fail-closed)"
            )
        for name, value in (
            ("legacy_interval_s", legacy_interval_s),
            ("min_interval_s", min_interval_s),
            ("max_interval_s", max_interval_s),
            ("grow_factor", grow_factor),
            ("shrink_factor", shrink_factor),
        ):
            if not _is_number(value) or not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number")
        if not (1.0 <= min_interval_s <= legacy_interval_s <= max_interval_s <= 3600.0):
            raise ValueError("require 1 <= min <= legacy <= max <= 3600")
        if not (1.0 < grow_factor <= 2.0):
            raise ValueError("grow_factor must be in (1, 2]")
        if not (0.0 < shrink_factor < 1.0):
            raise ValueError("shrink_factor must be in (0, 1)")
        if (
            not isinstance(successes_to_grow, int)
            or isinstance(successes_to_grow, bool)
            or not (1 <= successes_to_grow <= 100)
        ):
            raise ValueError("successes_to_grow must be int in [1, 100]")
        self._min = float(min_interval_s)
        self._max = float(max_interval_s)
        self._legacy = float(legacy_interval_s)
        self._grow = float(grow_factor)
        self._shrink = float(shrink_factor)
        self._successes_to_grow = successes_to_grow
        self._reset_state()
        self._ignored_unauthenticated = 0
        self._observations = 0
        self._losses = 0
        self._growths = 0

    def _reset_state(self) -> None:
        self._interval = self._legacy
        self._proven_gap = 0.0
        self._ceiling = self._max
        self._consecutive_successes = 0

    # -- queries ---------------------------------------------------------
    def interval_s(self) -> float:
        """Idle gap the caller may wait before the next keepalive."""
        return self._interval

    def due(self, idle_s: float) -> bool:
        """True when ``idle_s`` of silence reaches the current interval."""
        if not self.enabled:
            return idle_s >= self._legacy
        if not _is_number(idle_s) or not math.isfinite(idle_s) or idle_s < 0:
            raise ValueError("idle_s must be a finite number >= 0")
        return idle_s >= self._interval

    def stats(self) -> dict:
        if not self.enabled:
            return {"enabled": False, "interval_s": self._legacy}
        return {
            "enabled": True,
            "interval_s": self._interval,
            "proven_gap_s": self._proven_gap,
            "ceiling_s": self._ceiling,
            "consecutive_successes": self._consecutive_successes,
            "observations": self._observations,
            "losses": self._losses,
            "growths": self._growths,
            "ignored_unauthenticated": self._ignored_unauthenticated,
        }

    # -- feedback --------------------------------------------------------
    def observe(self, gap_s, outcome, authenticated=False) -> float:
        """Report a probe outcome; returns the (possibly new) interval.

        ``gap_s`` is the idle gap that preceded the probe, ``outcome`` one
        of OUTCOMES. Unauthenticated observations are counted and ignored.
        """
        if not self.enabled:
            return self._legacy
        if authenticated is not True:
            if not isinstance(authenticated, bool):
                raise ValueError("authenticated must be bool")
            self._ignored_unauthenticated += 1
            return self._interval
        if not _is_number(gap_s) or not math.isfinite(gap_s) or gap_s < 0:
            raise ValueError("gap_s must be a finite number >= 0")
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {OUTCOMES}")
        gap = float(gap_s)
        self._observations += 1
        if outcome == "same_mapping":
            if gap > self._proven_gap:
                self._proven_gap = gap
            if gap >= 0.9 * self._interval:
                self._consecutive_successes += 1
                if self._consecutive_successes >= self._successes_to_grow:
                    grown = min(self._interval * self._grow, self._ceiling, self._max)
                    if grown > self._interval:
                        self._growths += 1
                        self._interval = grown
                    # Ceiling at/below current interval: hold, never let
                    # the growth path shrink below the min-interval floor.
                    self._consecutive_successes = 0
            # Short gaps (traffic kept the mapping warm) prove nothing:
            # successes neither advance nor reset.
        else:  # mapping_changed / no_reply: the gap was not survived
            self._losses += 1
            self._consecutive_successes = 0
            if outcome == "mapping_changed":
                evidence = gap if self._proven_gap == 0 else min(self._proven_gap, gap)
                if self._proven_gap > gap:
                    self._proven_gap = gap
            else:  # no_reply: ambiguous, never ratchet below proven
                evidence = self._proven_gap if self._proven_gap > 0 else gap
            if evidence > 0:
                self._ceiling = min(self._ceiling, 0.9 * evidence)
            shrunk = max(self._min, self._interval * self._shrink)
            self._interval = min(shrunk, self._ceiling)
            self._interval = max(self._min, self._interval)
        return self._interval

    def reset(self, authenticated=False) -> bool:
        """Forget learned state (path change). Authenticated only."""
        if not self.enabled:
            return False
        if authenticated is not True:
            if not isinstance(authenticated, bool):
                raise ValueError("authenticated must be bool")
            self._ignored_unauthenticated += 1
            return False
        self._reset_state()
        return True
