"""Opt-in error-budget (burn-rate) gate that sheds optional work first.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller classifies work
as ``critical`` or ``optional`` (prefetch, hedges, speculative refresh --
never PIR control or bulk the user asked for), feeds back authenticated
outcomes of critical work, and asks this module only whether optional work
may start right now.

Problem: during a downstream degradation, optional work keeps consuming the
scarce capacity that critical work needs, so the error rate stays high long
after the trigger -- optional load turns a dip into an outage. Neighbours
bound other things: the circuit breaker (night47) ejects a dead replica,
the retry budget (night48) caps retry amplification, adaptive concurrency
(night49) caps total in-flight, deadline admission (night50) sheds work
that cannot finish in time, and prefetch admission (night62) gates one
optional class on its own signals. None watches the *service-level* error
budget over two windows and sheds *all* optional classes while it burns.
Grep of the night1-69 manifests for ``error.?budget|burn.?rate`` = 0 slices
(``bulkhead`` appears only in dedupe lists of absent ideas, nights 48/55).

Decision, when enabled (fail-closed):
- Construction requires ``authenticated_control=True`` and every recorded
  outcome requires ``authenticated=True``. Forged error outcomes would shed
  optional work at will (denial of service); forged successes would mask a
  real burn. Unauthenticated feedback is refused, counted, state intact.
- Burn rate = observed critical error ratio / budget ratio, where the
  budget ratio is ``1 - slo_target``. Optional outcomes never count toward
  the burn (shedding them must not improve the metric by construction).
- Enter shedding only when BOTH the short and the long window burn at or
  above ``burn_threshold`` and the short window holds at least
  ``min_samples`` critical outcomes (multi-window AND + sample floor: a
  brief blip or three requests at 03:00 must not shed anything).
- Exit only when the short-window burn falls below ``recovery_burn``
  (< threshold: hysteresis, so the gate does not flap at the boundary), or
  the short window empties below the sample floor with zero errors.
- Critical work is always admitted; the gate has no opinion on it. Unknown
  work classes raise when enabled (a misclassification must surface, not be
  silently treated as either class).
- Memory is bounded: outcomes older than the long window are pruned, and if
  more than ``max_events`` outcomes land inside the window the gate sheds
  optional work (fail-closed) until the window drains -- it never grows
  without bound and never silently drops error evidence.
- Malformed types, invalid config, and clock regression raise ValueError
  when enabled.

Default ``enabled=False`` is exact legacy: everything is admitted, outcomes
are ignored, every input is ignored, and no counters are kept.

Known costs, modelled below: detection is not instant (both windows must
burn, so optional work keeps loading the downstream for a while); hysteresis
delays optional readmission after recovery, wasting spare capacity; a
transient error burst unrelated to load (bad deploy canary, brief dependency
flap with ample capacity) sheds optional work that was harming nothing; and
at low critical traffic the sample floor can keep the gate open through a
real burn. The SLO target, windows, and thresholds are policy choices that
must come from measured error budgets, not from this file.
"""

from __future__ import annotations

import heapq
import math
import random
from collections import deque
from dataclasses import dataclass

CRITICAL = "critical"
OPTIONAL = "optional"
_CLASSES = (CRITICAL, OPTIONAL)


@dataclass(frozen=True)
class Decision:
    admit: bool
    reason: str  # legacy|critical|normal|shedding|event_overflow
    shedding: bool
    short_burn: float
    long_burn: float


def _is_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


class ErrorBudgetGate:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        slo_target: float = 0.99,
        short_window_s: float = 30.0,
        long_window_s: float = 120.0,
        burn_threshold: float = 2.0,
        recovery_burn: float = 1.0,
        min_samples: int = 100,
        max_events: int = 100_000,
    ):
        self.enabled = bool(enabled)
        self._events: deque = deque()  # (t, is_error) critical, long window
        self._short: deque = deque()   # same tuples, short window
        self._l_e = self._s_e = 0      # error counts, maintained incrementally
        self._shedding = False
        self._last_t = None
        self.counters = {
            "admitted_optional": 0,
            "shed_optional": 0,
            "admitted_critical": 0,
            "recorded_critical": 0,
            "recorded_optional_ignored": 0,
            "refused_unauthenticated": 0,
            "overflow_sheds": 0,
            "enter_shedding": 0,
            "exit_shedding": 0,
        }
        if not self.enabled:
            return
        if authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        if not _is_number(slo_target) or not 0.0 < slo_target < 1.0:
            raise ValueError("slo_target must be in (0, 1)")
        if not _is_number(short_window_s) or short_window_s <= 0:
            raise ValueError("short_window_s must be positive")
        if not _is_number(long_window_s) or long_window_s <= short_window_s:
            raise ValueError("long_window_s must exceed short_window_s")
        if not _is_number(burn_threshold) or burn_threshold <= 0:
            raise ValueError("burn_threshold must be positive")
        if not _is_number(recovery_burn) or not 0 <= recovery_burn < burn_threshold:
            raise ValueError("recovery_burn must be in [0, burn_threshold)")
        if not isinstance(min_samples, int) or isinstance(min_samples, bool) or min_samples < 1:
            raise ValueError("min_samples must be a positive int")
        if not isinstance(max_events, int) or isinstance(max_events, bool) or max_events < min_samples:
            raise ValueError("max_events must be an int >= min_samples")
        self.budget_ratio = 1.0 - float(slo_target)
        self.short_window_s = float(short_window_s)
        self.long_window_s = float(long_window_s)
        self.burn_threshold = float(burn_threshold)
        self.recovery_burn = float(recovery_burn)
        self.min_samples = min_samples
        self.max_events = max_events

    # -- internals ---------------------------------------------------------
    def _check_clock(self, now):
        if not _is_number(now):
            raise ValueError("now must be a finite number")
        if self._last_t is not None and now < self._last_t:
            raise ValueError("clock regression")
        self._last_t = float(now)
        cutoff = now - self.long_window_s
        while self._events and self._events[0][0] <= cutoff:
            self._l_e -= self._events.popleft()[1]
        short_cut = now - self.short_window_s
        while self._short and self._short[0][0] <= short_cut:
            self._s_e -= self._short.popleft()[1]

    def _burns(self, now):
        s_n, l_n = len(self._short), len(self._events)
        short_burn = (self._s_e / s_n / self.budget_ratio) if s_n else 0.0
        long_burn = (self._l_e / l_n / self.budget_ratio) if l_n else 0.0
        return short_burn, long_burn, s_n, self._s_e

    def _update_state(self, now):
        short_burn, long_burn, s_n, s_e = self._burns(now)
        if not self._shedding:
            if (
                s_n >= self.min_samples
                and short_burn >= self.burn_threshold
                and long_burn >= self.burn_threshold
            ):
                self._shedding = True
                self.counters["enter_shedding"] += 1
        else:
            if (s_n >= self.min_samples and short_burn < self.recovery_burn) or (
                s_n < self.min_samples and s_e == 0
            ):
                self._shedding = False
                self.counters["exit_shedding"] += 1
        return short_burn, long_burn

    # -- public API --------------------------------------------------------
    def record(self, now, work_class, success, authenticated=False) -> None:
        """Feed one completed outcome. Only critical outcomes move the burn."""
        if not self.enabled:
            return
        if work_class not in _CLASSES:
            raise ValueError(f"unknown work class {work_class!r}")
        if not isinstance(success, bool):
            raise ValueError("success must be bool")
        self._check_clock(now)
        if authenticated is not True:
            self.counters["refused_unauthenticated"] += 1
            raise ValueError("outcome feedback must be authenticated")
        if work_class == OPTIONAL:
            self.counters["recorded_optional_ignored"] += 1
            return
        ev = (float(now), 0 if success else 1)
        self._events.append(ev)
        self._short.append(ev)
        self._l_e += ev[1]
        self._s_e += ev[1]
        self.counters["recorded_critical"] += 1
        self._update_state(now)

    def admit(self, now, work_class) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy", False, 0.0, 0.0)
        if work_class not in _CLASSES:
            raise ValueError(f"unknown work class {work_class!r}")
        self._check_clock(now)
        short_burn, long_burn = self._update_state(now)
        if work_class == CRITICAL:
            self.counters["admitted_critical"] += 1
            return Decision(True, "critical", self._shedding, short_burn, long_burn)
        if len(self._events) > self.max_events:
            self.counters["shed_optional"] += 1
            self.counters["overflow_sheds"] += 1
            return Decision(False, "event_overflow", True, short_burn, long_burn)
        if self._shedding:
            self.counters["shed_optional"] += 1
            return Decision(False, "shedding", True, short_burn, long_burn)
        self.counters["admitted_optional"] += 1
        return Decision(True, "normal", False, short_burn, long_burn)


# ---------------------------------------------------------------------------
# Seeded paired model (labelled emulation, NOT WAN, NOT a measurement).
#
# One FIFO server, exponential service demand (mean 10 ms at full capacity),
# deadline 2 s from arrival; a job finishing after its deadline is an error
# and its service is wasted (no cancellation assumed). Identical pre-generated
# arrival specs in every arm. Capacity factor scales service speed.
#   incident: critical 40/s + optional 40/s; capacity 1.0 -> 0.55 for
#             t in [60, 180) -> 1.0. Critical alone fits the degraded
#             server (40 < 55/s); critical+optional (80/s) does not.
#   transient: capacity always 1.0 (ample), but critical outcomes fail
#             independently at 5% for t in [60, 120) regardless of load --
#             shedding optional work cannot help; it is pure cost.
#   low_traffic: critical 2/s + optional 60/s, same capacity dip; the
#             sample floor (100 in 30 s) can never be met by 60 outcomes,
#             so the gate stays open through a real burn.
# Gate: SLO 99%, windows 30 s/120 s, burn >= 2 both windows, recovery < 1,
# min_samples 100. Legacy admits everything (exact default-off behaviour).
# ---------------------------------------------------------------------------

def _gen_specs(rng, duration, crit_rate, opt_rate):
    specs = []
    for cls, rate in ((CRITICAL, crit_rate), (OPTIONAL, opt_rate)):
        t = rng.expovariate(rate)
        while t < duration:
            specs.append((t, cls, rng.expovariate(100.0)))  # service demand s
            t += rng.expovariate(rate)
    specs.sort()
    return specs


def _run_arm(specs, gate, capacity_fn, fail_roll=None):
    server_free = 0.0
    stats = {c: {"arrived": 0, "admitted": 0, "shed": 0, "ok": 0, "err": 0,
                 "ok_after_180": 0, "arrived_after_180": 0} for c in _CLASSES}
    first_shed_t = None
    # Outcomes are fed to the gate in completion order; arrivals in between
    # must see only outcomes completed by their arrival time, so process a
    # merged timeline: schedule completions, flush those due before arrival.
    pending = []  # heap of (finish_t, seq, cls, success)
    seq = 0
    for t, cls, demand in specs:
        while pending and pending[0][0] <= t:
            ft, _, fcls, ok = heapq.heappop(pending)
            gate.record(ft, fcls, ok, authenticated=True)
        st = stats[cls]
        st["arrived"] += 1
        if t >= 180:
            st["arrived_after_180"] += 1
        if not gate.admit(t, cls).admit:
            st["shed"] += 1
            if first_shed_t is None:
                first_shed_t = t
            continue
        st["admitted"] += 1
        start = max(t, server_free)
        finish = start + demand / capacity_fn(start)
        server_free = finish
        ok = finish <= t + 2.0
        if ok and fail_roll is not None and 60 <= t < 120 and cls == CRITICAL:
            ok = fail_roll() >= 0.05
        seq += 1
        heapq.heappush(pending, (finish, seq, cls, ok))
        if ok:
            st["ok"] += 1
            if t >= 180:
                st["ok_after_180"] += 1
        else:
            st["err"] += 1
    for ft, _, fcls, ok in sorted(pending):
        gate.record(ft, fcls, ok, authenticated=True)
    return stats, first_shed_t


def _scenario(seed, crit_rate, opt_rate, capacity_fn, transient=False):
    rng = random.Random(seed)
    specs = _gen_specs(rng, 300.0, crit_rate, opt_rate)
    out = {}
    for arm in ("legacy", "gate"):
        gate = (
            ErrorBudgetGate(enabled=False)
            if arm == "legacy"
            else ErrorBudgetGate(enabled=True, authenticated_control=True)
        )
        roll_rng = random.Random(seed + 7)
        stats, first_shed = _run_arm(
            specs, gate, capacity_fn,
            fail_roll=roll_rng.random if transient else None,
        )
        crit, opt = stats[CRITICAL], stats[OPTIONAL]
        out[arm] = {
            "critical_success": crit["ok"] / crit["arrived"],
            "critical_errors": crit["err"],
            "optional_success_of_arrived": opt["ok"] / opt["arrived"],
            "optional_shed": opt["shed"],
            "optional_ok_after_180": opt["ok_after_180"],
            "optional_arrived_after_180": opt["arrived_after_180"],
            "first_shed_t": first_shed,
        }
    return out


def run_paired_model(seed: int = 20261218) -> dict:
    dip = lambda t: 0.55 if 60 <= t < 180 else 1.0  # noqa: E731
    full = lambda t: 1.0  # noqa: E731
    return {
        "seed": seed,
        "label": "seeded emulation, not WAN, not a measurement",
        "incident": _scenario(seed, 40.0, 40.0, dip),
        "transient": _scenario(seed + 1, 40.0, 40.0, full, transient=True),
        "low_traffic": _scenario(seed + 2, 2.0, 60.0, dip),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2))
