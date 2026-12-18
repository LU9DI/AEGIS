"""Opt-in no-progress stall watchdog, standalone.

Gap: the queue bounds every timer except the total one.  RTO estimation
(night11) schedules the next retransmit, F-RTO (night19) undoes a
spurious timeout, zero-window persist probes (night23) handle a closed
receive window, keepalive covers NAT idle, and path migration
(night20) validates a *new* path -- but nothing bounds how long a
connection may make zero cumulative-ACK progress before it is declared
dead so the caller can fail over / re-dial.  With exponential RTO
backoff that declaration is effectively "after N retries", i.e.
minutes to tens of minutes on a blackholed path, during which bulk
data and the relay slot sit parked.  This is the role TCP_USER_TIMEOUT
plays on Linux; this module is a clean-room decision function in that
spirit, not a port, and it sends nothing.

Semantics (declared, testable):

* Progress means *cumulative* ACK advance.  SACK-only progress is weak
  evidence (the cumulative hole is exactly what is stuck): it may
  extend the deadline, but total SACK extension since the last
  cumulative advance is capped at one base deadline, so a SACK trickle
  cannot keep a dead connection alive forever.
* Deadline is fixed at arm/progress time as
  ``clamp(multiplier * rto, floor_s, cap_s)``.  A growing RTO during
  the outage does *not* extend it -- that is the point of the bound.
* Abort requires sender effort: at least ``min_attempts``
  retransmit/probe attempts since the last progress.  Past the
  deadline with fewer attempts the verdict is ``starved_sender``
  (the sender, not the path, failed to try), never abort.
* Idle / app-limited / closed connections are disarmed and can never
  abort.  A legitimate zero receive window suspends the watchdog
  (persist probing is night23's job); suspension is unbounded unless
  the operator sets ``max_suspend_s``, because a receiver holding its
  window shut is a policy question, not path death.
* ``warn`` fires once the elapsed fraction crosses ``warn_fraction``
  (caller may start path validation then; this module sends nothing).
* Abort is latched.  Late progress after abort is counted and ignored,
  never resurrects the connection the caller may already have failed
  over from.
* Default ``enabled=False`` is exact legacy pass-through: every call
  returns ``legacy`` and no state is kept (legacy = retry-count
  give-up under RTO backoff, a labelled assumption in the model).
* Fail-closed: enabling requires ``authenticated_ack=True`` and every
  progress event must itself be authenticated -- a forged ACK that
  resets the watchdog would defeat blackhole detection entirely, and
  forged SACK would buy extension budget.  Invalid config/inputs and
  clock regression raise ``ValueError``.

Honest limits (see docs/STALL-WATCHDOG-GATE.md): the watchdog trades
detection time against false aborts of connections that would have
recovered (long handover, deep congestion collapse, receiver stall
misreported as path stall).  It detects death; it does not fix the
path, preserve cwnd, or decide failover policy.  The paired model
measures the tradeoff.  No WAN/95%/ZK/anonymity claim.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

DISARM_REASONS = ("idle", "app_limited", "closed")
ATTEMPT_KINDS = ("retransmit", "probe")


@dataclass(frozen=True)
class StallWatchdogConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    multiplier: float = 20.0        # deadline = multiplier * RTO ...
    floor_s: float = 15.0           # ... clamped to [floor_s, cap_s]
    # 15 s, not 5: the paired model shows a 5 s floor false-aborts
    # ~42% of hard (median-8 s) transient outages; see gate doc.
    cap_s: float = 60.0
    warn_fraction: float = 0.5
    min_attempts: int = 3
    sack_extension_cap_fraction: float = 1.0  # of one base deadline
    max_suspend_s: float | None = None        # zero-window cap, opt-in

    def validate(self) -> None:
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "stall watchdog requires authenticated_ack=True (a "
                "forged ACK would reset the no-progress deadline)")
        if not (math.isfinite(self.multiplier) and self.multiplier > 0):
            raise ValueError("multiplier must be finite and > 0")
        if not (math.isfinite(self.floor_s) and self.floor_s > 0):
            raise ValueError("floor_s must be finite and > 0")
        if not (math.isfinite(self.cap_s) and self.cap_s >= self.floor_s):
            raise ValueError("cap_s must be finite and >= floor_s")
        if not (math.isfinite(self.warn_fraction)
                and 0.0 < self.warn_fraction < 1.0):
            raise ValueError("warn_fraction must be in (0, 1)")
        if not (isinstance(self.min_attempts, int)
                and not isinstance(self.min_attempts, bool)
                and self.min_attempts >= 1):
            raise ValueError("min_attempts must be an int >= 1")
        if not (math.isfinite(self.sack_extension_cap_fraction)
                and self.sack_extension_cap_fraction >= 0):
            raise ValueError("sack_extension_cap_fraction must be >= 0")
        if self.max_suspend_s is not None and not (
                math.isfinite(self.max_suspend_s)
                and self.max_suspend_s > 0):
            raise ValueError("max_suspend_s must be finite and > 0 or None")


@dataclass(frozen=True)
class WatchdogDecision:
    mode: str   # legacy|disarmed|armed|warn|abort|starved_sender|suspended
    deadline_s: float | None      # absolute time, None when not armed
    remaining_s: float | None
    attempts_since_progress: int
    sack_extension_used_s: float
    reason: str = ""


def _check_time(now_s: float) -> float:
    if not (isinstance(now_s, (int, float)) and not isinstance(now_s, bool)
            and math.isfinite(now_s) and now_s >= 0):
        raise ValueError("now_s must be finite and >= 0")
    return float(now_s)


def _check_positive(name: str, value: float) -> float:
    if not (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value) and value > 0):
        raise ValueError(f"{name} must be finite and > 0")
    return float(value)


def _check_nonneg(name: str, value: float) -> float:
    if not (isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0):
        raise ValueError(f"{name} must be finite and >= 0")
    return float(value)


class StallWatchdog:
    """No-progress deadline state.  Pure: caller owns the wire."""

    def __init__(self, config: StallWatchdogConfig | None = None,
                 now_s: float = 0.0):
        self.config = config or StallWatchdogConfig()
        self.config.validate()
        self._last_now_s = _check_time(now_s)
        self._armed = False
        self._aborted = False
        self._suspended_since: float | None = None
        self._suspend_remaining_s: float | None = None
        self._base_deadline_s: float | None = None   # duration
        self._deadline_at_s: float | None = None     # absolute
        self._warn_at_s: float | None = None
        self._attempts = 0
        self._sack_extension_used_s = 0.0
        self.aborts = 0
        self.warns = 0
        self._warned = False
        self.late_progress_events = 0
        self.sack_extensions = 0
        self.sack_extensions_refused = 0

    # -- helpers ---------------------------------------------------------
    def _advance_clock(self, now_s: float) -> float:
        now_s = _check_time(now_s)
        if now_s < self._last_now_s:
            raise ValueError("clock regression")
        self._last_now_s = now_s
        return now_s

    def _legacy(self) -> WatchdogDecision:
        return WatchdogDecision("legacy", None, None, 0, 0.0)

    def _decision(self, mode: str, now_s: float,
                  reason: str = "") -> WatchdogDecision:
        remaining = None
        if self._deadline_at_s is not None and mode != "suspended":
            remaining = max(0.0, self._deadline_at_s - now_s)
        elif mode == "suspended":
            remaining = self._suspend_remaining_s
        return WatchdogDecision(
            mode, self._deadline_at_s, remaining, self._attempts,
            self._sack_extension_used_s, reason)

    def deadline_duration_s(self, rto_ms: float) -> float:
        rto_s = _check_positive("rto_ms", rto_ms) / 1000.0
        return min(max(self.config.multiplier * rto_s,
                       self.config.floor_s), self.config.cap_s)

    def _arm_at(self, now_s: float, rto_ms: float) -> None:
        self._base_deadline_s = self.deadline_duration_s(rto_ms)
        self._deadline_at_s = now_s + self._base_deadline_s
        self._warn_at_s = (now_s + self.config.warn_fraction
                           * self._base_deadline_s)
        self._attempts = 0
        self._sack_extension_used_s = 0.0
        self._warned = False
        self._armed = True
        self._suspended_since = None
        self._suspend_remaining_s = None

    def _abort(self, now_s: float, reason: str) -> WatchdogDecision:
        if not self._aborted:
            self._aborted = True
            self.aborts += 1
        return self._decision("abort", now_s, reason)

    # -- events ----------------------------------------------------------
    def arm(self, now_s: float, rto_ms: float, *,
            inflight_bytes: float, unsent_bytes: float,
            rwnd_bytes: float | None = None) -> WatchdogDecision:
        """Arm when data is outstanding; idle data-less state disarms."""
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if self._aborted:
            return self._abort(now_s, "latched")
        inflight = _check_nonneg("inflight_bytes", inflight_bytes)
        unsent = _check_nonneg("unsent_bytes", unsent_bytes)
        if rwnd_bytes is not None:
            _check_nonneg("rwnd_bytes", rwnd_bytes)
        if inflight == 0 and unsent == 0:
            self._armed = False
            self._deadline_at_s = None
            return self._decision("disarmed", now_s, "idle")
        self._arm_at(now_s, rto_ms)
        if rwnd_bytes == 0:
            return self.set_zero_window(now_s, True)
        return self._decision("armed", now_s)

    def on_cumulative_progress(self, now_s: float, acked_bytes: float,
                               rto_ms: float, *,
                               authenticated: bool = True
                               ) -> WatchdogDecision:
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if not authenticated:
            raise ValueError(
                "unauthenticated ACK progress refused (would reset "
                "the stall deadline)")
        _check_positive("acked_bytes", acked_bytes)
        if self._aborted:
            self.late_progress_events += 1
            return self._abort(now_s, "latched")
        self._arm_at(now_s, rto_ms)
        return self._decision("armed", now_s)

    def on_sack_progress(self, now_s: float, new_sacked_bytes: float, *,
                         authenticated: bool = True) -> WatchdogDecision:
        """Weak progress: bounded deadline extension, never a reset."""
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if not authenticated:
            raise ValueError(
                "unauthenticated SACK progress refused (would buy "
                "deadline extension)")
        _check_positive("new_sacked_bytes", new_sacked_bytes)
        if self._aborted:
            self.late_progress_events += 1
            return self._abort(now_s, "latched")
        if not self._armed or self._deadline_at_s is None \
                or self._base_deadline_s is None:
            return self._decision("disarmed", now_s, "not_armed")
        if self._suspended_since is not None:
            return self._decision("suspended", now_s, "zero_window")
        cap = (self.config.sack_extension_cap_fraction
               * self._base_deadline_s)
        grant = min(self.config.warn_fraction * self._base_deadline_s,
                    cap - self._sack_extension_used_s)
        if grant <= 0:
            self.sack_extensions_refused += 1
            return self.check(now_s)
        # Extension is from now, but never past the capped total.
        new_deadline = min(now_s + self.config.warn_fraction
                           * self._base_deadline_s,
                           self._deadline_at_s + grant)
        if new_deadline <= self._deadline_at_s:
            self.sack_extensions_refused += 1
            return self.check(now_s)
        self._sack_extension_used_s += new_deadline - self._deadline_at_s
        self._deadline_at_s = new_deadline
        self.sack_extensions += 1
        return self._decision("armed", now_s, "sack_extension")

    def on_attempt(self, now_s: float, kind: str = "retransmit"
                   ) -> WatchdogDecision:
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if kind not in ATTEMPT_KINDS:
            raise ValueError(f"kind must be one of {ATTEMPT_KINDS}")
        if self._aborted:
            return self._abort(now_s, "latched")
        if self._armed and self._suspended_since is None:
            self._attempts += 1
        return self.check(now_s)

    def disarm(self, now_s: float, reason: str) -> WatchdogDecision:
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if reason not in DISARM_REASONS:
            raise ValueError(f"reason must be one of {DISARM_REASONS}")
        if self._aborted:
            return self._abort(now_s, "latched")
        self._armed = False
        self._deadline_at_s = None
        self._suspended_since = None
        self._suspend_remaining_s = None
        return self._decision("disarmed", now_s, reason)

    def set_zero_window(self, now_s: float, zero: bool
                        ) -> WatchdogDecision:
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if not isinstance(zero, bool):
            raise ValueError("zero must be bool")
        if self._aborted:
            return self._abort(now_s, "latched")
        if not self._armed or self._deadline_at_s is None:
            return self._decision("disarmed", now_s, "not_armed")
        if zero and self._suspended_since is None:
            self._suspend_remaining_s = max(
                0.0, self._deadline_at_s - now_s)
            self._suspended_since = now_s
            return self._decision("suspended", now_s, "zero_window")
        if not zero and self._suspended_since is not None:
            suspended_for = now_s - self._suspended_since
            if self.config.max_suspend_s is not None \
                    and suspended_for > self.config.max_suspend_s:
                return self._abort(now_s, "zero_window_timeout")
            assert self._suspend_remaining_s is not None
            assert self._base_deadline_s is not None
            self._deadline_at_s = now_s + self._suspend_remaining_s
            self._warn_at_s = now_s + max(
                0.0, self._suspend_remaining_s
                - (1.0 - self.config.warn_fraction)
                * self._base_deadline_s)
            self._suspended_since = None
            self._suspend_remaining_s = None
            return self._decision("armed", now_s, "window_reopened")
        return self.check(now_s)

    def check(self, now_s: float) -> WatchdogDecision:
        now_s = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._legacy()
        if self._aborted:
            return self._abort(now_s, "latched")
        if not self._armed or self._deadline_at_s is None:
            return self._decision("disarmed", now_s, "not_armed")
        if self._suspended_since is not None:
            if self.config.max_suspend_s is not None and (
                    now_s - self._suspended_since
                    > self.config.max_suspend_s):
                return self._abort(now_s, "zero_window_timeout")
            return self._decision("suspended", now_s, "zero_window")
        if now_s >= self._deadline_at_s:
            if self._attempts < self.config.min_attempts:
                return self._decision("starved_sender", now_s,
                                      "too_few_attempts")
            return self._abort(now_s, "no_progress_deadline")
        if self._warn_at_s is not None and now_s >= self._warn_at_s:
            if not self._warned:
                self._warned = True
                self.warns += 1
            return self._decision("warn", now_s, "deadline_approaching")
        return self._decision("armed", now_s)


# ---------------------------------------------------------------------------
# Paired seeded emulation (labelled model, NOT WAN measurement)
# ---------------------------------------------------------------------------

def _attempt_times(initial_rto_s: float, retries: int,
                   cap_s: float = 60.0) -> list[float]:
    """Cumulative retransmit times under exponential RTO backoff."""
    times, t, interval = [], 0.0, initial_rto_s
    for _ in range(retries):
        t += interval
        times.append(t)
        interval = min(interval * 2.0, cap_s)
    return times


def _watchdog_abort_time(deadline_s: float, initial_rto_s: float,
                         min_attempts: int = 3) -> float:
    """First attempt time at/after deadline with enough attempts.

    The watchdog is only consulted when the sender acts (attempt or
    timer); modelling abort exactly at the deadline would flatter it,
    so abort lands on the backoff attempt schedule.
    """
    for i, t in enumerate(_attempt_times(initial_rto_s, 64), start=1):
        if t >= deadline_s and i >= min_attempts:
            return t
    raise AssertionError("unreachable")


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return math.nan
    idx = min(len(sorted_vals) - 1, max(0, int(q * len(sorted_vals))))
    return sorted_vals[idx]


def paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    """Seeded paired emulation; identical draws in both arms.

    Labelled assumptions: per trial the RTO is drawn lognormal
    (median 300 ms, sigma 0.5) and *both* arms share the retransmit
    attempt schedule it implies (initial interval = RTO, doubling,
    60 s cap).  Legacy declares death only at retry-count give-up on
    that schedule (15 retries default, 6 as sensitivity); the
    watchdog deadline is clamp(multiplier*RTO, floor, 60 s) and abort
    is evaluated on the same attempt schedule, so backoff quantisation
    is charged to the watchdog too.  Transient outages are lognormal;
    a false abort is an outage that outlasts the abort time but would
    have recovered.  This measures the detection/false-abort tradeoff
    only -- no failover cost, cwnd restart, or real path behaviour;
    not WAN evidence.
    """
    rng = random.Random(seed)
    rtos = [math.exp(rng.gauss(math.log(0.3), 0.5))
            for _ in range(trials)]
    outage_mild = [math.exp(rng.gauss(math.log(2.0), 1.0))
                   for _ in range(trials)]
    outage_hard = [math.exp(rng.gauss(math.log(8.0), 0.8))
                   for _ in range(trials)]
    alive_gaps = [math.exp(rng.gauss(math.log(0.2), 1.2))
                  for _ in range(trials)]

    def legacy(retries: int) -> dict:
        times = sorted(_attempt_times(rto, retries)[-1] for rto in rtos)
        return {"mean_s": sum(times) / trials,
                "p95_s": _quantile(times, 0.95)}

    def arm(multiplier: float, floor_s: float) -> dict:
        cfg = StallWatchdogConfig(enabled=True, authenticated_ack=True,
                                  multiplier=multiplier, floor_s=floor_s)
        wd = StallWatchdog(cfg)
        aborts = [_watchdog_abort_time(
            wd.deadline_duration_s(rto * 1000.0), rto,
            cfg.min_attempts) for rto in rtos]
        ordered = sorted(aborts)
        out: dict = {
            "multiplier": multiplier, "floor_s": floor_s,
            "detect_permanent_mean_s": sum(aborts) / trials,
            "detect_permanent_p95_s": _quantile(ordered, 0.95),
        }
        for name, outages in (("outage_median2s", outage_mild),
                              ("outage_median8s", outage_hard)):
            out[name] = {
                "false_abort_fraction": sum(
                    1 for o, a in zip(outages, aborts)
                    if o > a) / trials,
                "mean_stall_s": sum(min(o, a) for o, a
                                    in zip(outages, aborts)) / trials,
            }
        out["alive_gap_false_abort_fraction"] = sum(
            1 for g, a in zip(alive_gaps, aborts) if g > a) / trials
        return out

    # Deterministic guards: idle and zero-window must never abort.
    wd = StallWatchdog(StallWatchdogConfig(
        enabled=True, authenticated_ack=True))
    idle = wd.arm(0.0, 300.0, inflight_bytes=0, unsent_bytes=0).mode
    idle_late = wd.check(3600.0).mode
    wd2 = StallWatchdog(StallWatchdogConfig(
        enabled=True, authenticated_ack=True))
    wd2.arm(0.0, 300.0, inflight_bytes=1000, unsent_bytes=0,
            rwnd_bytes=0)
    zero_window_1h = wd2.check(3600.0).mode

    # SACK trickle: cumulative stuck, SACK every 2 s.  Bounded abort.
    wd3 = StallWatchdog(StallWatchdogConfig(
        enabled=True, authenticated_ack=True))
    wd3.arm(0.0, 300.0, inflight_bytes=100_000, unsent_bytes=0)
    sack_abort_at = None
    t = 0.0
    while t < 120.0:
        t += 1.0
        wd3.on_attempt(t)
        if int(t) % 2 == 0:
            wd3.on_sack_progress(t, 1000)
        if wd3.check(t).mode == "abort":
            sack_abort_at = t
            break

    return {
        "seed": seed, "trials": trials,
        "legacy_detect_permanent": {
            "retries15": legacy(15),
            "retries6_sensitivity": legacy(6)},
        "watchdog_sweep": [arm(m, f) for m, f in
                           ((5.0, 2.0), (20.0, 5.0),
                            (20.0, 15.0), (20.0, 30.0))],
        "guards": {"idle": idle, "idle_after_1h": idle_late,
                   "zero_window_after_1h": zero_window_1h},
        "sack_trickle_abort_at_s": sack_abort_at,
        "sack_extensions_granted": wd3.sack_extensions,
        "sack_extensions_refused": wd3.sack_extensions_refused,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
