"""Opt-in receive-window (stream credit) autotuning, standalone.

Gap: the queue bounds the sender (cwnd controllers nights 21/24/26,
in-flight BDP cap, pacing) and a closed window (zero-window persist,
night23), but the *receiver credit* itself is a fixed constant:
64 KiB initial / 256 KiB max per stream in the duplex profile, with
the WAN profile already noting credit stalls when the 64 KiB window
is below the path BDP (docs/WAN_DEPLOY_PROFILE.md).  A fixed window
is wrong in both directions: below BDP it caps throughput at
window/RTT no matter what cwnd does; above what a slow application
drains it is parked receiver memory, multiplied by stream count.
This is the role dynamic receive-buffer sizing (Linux DRS /
tcp_moderate_rcvbuf) plays for TCP; this module is a clean-room
decision function in that spirit, not a port, and it grants nothing
itself -- it returns a target total-outstanding-credit per stream.

Semantics (declared, testable):

* Target = ``clamp(target_factor * app_consumption_rate * rtt,
  min_window, fair_cap)`` where the rate is measured from bytes the
  application actually consumed over the observe interval (not bytes
  arrived: a fast sender into a slow app must not grow the window),
  and ``fair_cap = clamp(global_budget // active_streams,
  min_window, max_window)`` so stream count cannot multiply memory
  past the operator budget (the min_window floor can exceed the
  budget when streams * min_window > budget; that is flagged
  ``over_budget``, never hidden).
* Growth requires window-limited evidence -- ``sender_stalled``
  (sender had data and link headroom but no credit) or the app
  consumed at least half the window in the interval -- and is capped
  at ``growth_factor`` per observation, so a forged/spiky rate
  sample cannot jump the window straight to max.
* Shrink requires app-bound evidence (buffered occupancy >= 50% of
  the window) and is capped at halving per observation.  Shrinking
  the *target* never revokes credit already granted: buffered bytes
  may temporarily exceed the target and simply drain while the
  sender's allowance ``max(0, target - buffered - inflight)`` is 0.
  An idle app (low occupancy, low consumption) holds the window:
  absence of traffic is not evidence the next burst needs less.
* A fair-cap drop (more streams became active) clamps the target
  immediately -- memory bound beats shrink smoothing -- again
  without revoking committed credit.
* Default ``enabled=False`` is exact legacy pass-through: every call
  returns the fixed initial window and no state is kept.
* Fail-closed: invalid config/inputs, non-finite or non-positive
  RTT, negative consumption, buffered above max_window, and clock
  regression raise ``ValueError``.  Consumption/buffered figures are
  local receiver accounting (trusted); the RTT sample only scales a
  clamped target, so a lying peer can at most push the target to
  fair_cap, which the budget already bounds.

Honest limits (see docs/RECEIVE-WINDOW-AUTOTUNE-GATE.md): autotuning
cannot beat min(link, app) rate, costs up to target_factor x the
strict BDP in window headroom, adapts with RTT-scale lag after rate
changes, and only helps if credit updates actually reach the sender
(window-update coalescing already in main is the transport for it,
not duplicated here).  No WAN/95%/ZK/anonymity claim; window size is
visible to the peer and its adaptation pattern is a timing/size
signal this module does not model.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

KIB = 1024


@dataclass(frozen=True)
class AutotuneConfig:
    enabled: bool = False
    initial_window_bytes: int = 64 * KIB   # legacy duplex profile
    min_window_bytes: int = 16 * KIB
    max_window_bytes: int = 4 * 1024 * KIB  # WAN profile window cap
    global_budget_bytes: int = 16 * 1024 * KIB
    target_factor: float = 2.0   # target = factor * rate * rtt
    growth_factor: float = 2.0   # max growth per observation
    shrink_factor: float = 0.5   # max shrink per observation

    def validate(self) -> None:
        for name in ("initial_window_bytes", "min_window_bytes",
                     "max_window_bytes", "global_budget_bytes"):
            v = getattr(self, name)
            if not (isinstance(v, int) and not isinstance(v, bool)
                    and v > 0):
                raise ValueError(f"{name} must be a positive int")
        if not (self.min_window_bytes <= self.initial_window_bytes
                <= self.max_window_bytes):
            raise ValueError("need min <= initial <= max window")
        if self.global_budget_bytes < self.min_window_bytes:
            raise ValueError("global budget below min window")
        if not (math.isfinite(self.target_factor)
                and 1.0 <= self.target_factor <= 4.0):
            raise ValueError("target_factor must be in [1, 4]")
        if not (math.isfinite(self.growth_factor)
                and 1.0 < self.growth_factor <= 4.0):
            raise ValueError("growth_factor must be in (1, 4]")
        if not (math.isfinite(self.shrink_factor)
                and 0.0 < self.shrink_factor < 1.0):
            raise ValueError("shrink_factor must be in (0, 1)")


@dataclass(frozen=True)
class WindowDecision:
    mode: str  # legacy|hold|grow|shrink|clamp
    window_bytes: int          # target total outstanding credit
    fair_cap_bytes: int
    over_budget: bool
    reason: str = ""


def _int_at_least(name: str, v, lo: int) -> int:
    if not (isinstance(v, int) and not isinstance(v, bool) and v >= lo):
        raise ValueError(f"{name} must be an int >= {lo}")
    return v


class ReceiveWindowAutotuner:
    """Per-stream credit target; one instance per stream."""

    def __init__(self, config: AutotuneConfig | None = None):
        self.config = config or AutotuneConfig()
        self.config.validate()
        self._window = self.config.initial_window_bytes
        self._last_now: float | None = None

    @property
    def window_bytes(self) -> int:
        return self._window

    def _fair_cap(self, active_streams: int) -> tuple[int, bool]:
        c = self.config
        share = c.global_budget_bytes // active_streams
        cap = max(c.min_window_bytes, min(c.max_window_bytes, share))
        return cap, active_streams * c.min_window_bytes > \
            c.global_budget_bytes

    def observe(self, now_s: float, consumed_bytes: int, rtt_s: float,
                buffered_bytes: int, active_streams: int = 1,
                sender_stalled: bool = False) -> WindowDecision:
        c = self.config
        if not c.enabled:
            return WindowDecision("legacy", c.initial_window_bytes,
                                  c.initial_window_bytes, False,
                                  "autotune off: fixed legacy window")
        if not (isinstance(now_s, (int, float))
                and not isinstance(now_s, bool)
                and math.isfinite(now_s) and now_s >= 0):
            raise ValueError("now_s must be finite and >= 0")
        _int_at_least("consumed_bytes", consumed_bytes, 0)
        _int_at_least("buffered_bytes", buffered_bytes, 0)
        _int_at_least("active_streams", active_streams, 1)
        if buffered_bytes > c.max_window_bytes:
            raise ValueError("buffered_bytes above max window: "
                             "receiver accounting inconsistent")
        if not (isinstance(rtt_s, (int, float))
                and not isinstance(rtt_s, bool)
                and math.isfinite(rtt_s) and rtt_s > 0):
            raise ValueError("rtt_s must be finite and > 0")
        if not isinstance(sender_stalled, bool):
            raise ValueError("sender_stalled must be bool")
        if self._last_now is not None and now_s < self._last_now:
            raise ValueError("clock regression")
        fair_cap, over = self._fair_cap(active_streams)

        if self._last_now is None or now_s == self._last_now:
            # Baseline only; still enforce the memory cap.
            self._last_now = now_s
            if self._window > fair_cap:
                self._window = fair_cap
                return WindowDecision("clamp", self._window, fair_cap,
                                      over, "fair cap below window")
            return WindowDecision("hold", self._window, fair_cap, over,
                                  "baseline observation")
        elapsed = now_s - self._last_now
        self._last_now = now_s
        rate = consumed_bytes / elapsed  # app consumption, bytes/s
        desired = int(math.ceil(c.target_factor * rate * rtt_s))
        desired = max(c.min_window_bytes, min(fair_cap, desired))

        if self._window > fair_cap:
            self._window = fair_cap
            return WindowDecision("clamp", self._window, fair_cap, over,
                                  "fair cap dropped (stream count)")
        if desired > self._window:
            evidence = sender_stalled or \
                consumed_bytes * 2 >= self._window
            if not evidence:
                return WindowDecision(
                    "hold", self._window, fair_cap, over,
                    "no window-limited evidence for growth")
            grown = min(desired,
                        int(math.ceil(self._window * c.growth_factor)))
            mode = "grow" if grown > self._window else "hold"
            self._window = grown
            return WindowDecision(mode, grown, fair_cap, over,
                                  "app rate x RTT above window")
        if desired < self._window:
            if buffered_bytes * 2 < self._window:
                return WindowDecision(
                    "hold", self._window, fair_cap, over,
                    "low occupancy: idle is not app-bound evidence")
            shrunk = max(desired, c.min_window_bytes,
                         int(math.floor(self._window
                                        * c.shrink_factor)))
            self._window = shrunk
            return WindowDecision("shrink", shrunk, fair_cap, over,
                                  "app-bound: occupancy high, "
                                  "consumption low")
        return WindowDecision("hold", self._window, fair_cap, over,
                              "at target")


# ---------------------------------------------------------------- model
def _simulate_arm(arm: str, *, transfer: int, link_bps: float,
                  app_bps: float, rtt_s: float, streams: int,
                  config: AutotuneConfig) -> tuple[float, int]:
    """Fluid per-RTT rounds for one stream of `streams` identical ones.

    Returns (completion_s, peak_window, final_window) per stream.
    Peak includes the 64 KiB starting window, so a stream that only
    shrinks still peaks at 64 KiB; final window is the parked-memory
    figure for a long-lived slow-app stream.  Labelled
    emulation, not WAN: no loss, no cwnd, link share is link/streams,
    credit update delay is folded into the RTT round.
    """
    share = link_bps / streams
    if arm == "legacy64k":
        fixed = 64 * KIB
    elif arm == "fixed256k":
        fixed = 256 * KIB
    elif arm == "adaptive":
        fixed = None
    else:
        raise ValueError(arm)
    tuner = ReceiveWindowAutotuner(
        AutotuneConfig(enabled=True,
                       global_budget_bytes=config.global_budget_bytes)) \
        if fixed is None else None
    window = fixed if fixed is not None else tuner.window_bytes
    peak, remaining, buffered, t = window, transfer, 0.0, 0.0
    if tuner is not None:
        tuner.observe(0.0, 0, rtt_s, 0, streams)
    rounds = 0
    while remaining > 0 or buffered > 0:
        rounds += 1
        if rounds > 2_000_000:
            raise RuntimeError("simulation did not converge")
        allowance = max(0.0, window - buffered)
        sent = min(allowance, remaining, share * rtt_s)
        stalled = sent >= allowance and remaining > sent \
            and share * rtt_s > sent
        remaining -= sent
        buffered += sent
        consumed = min(buffered, app_bps * rtt_s)
        buffered -= consumed
        t += rtt_s
        if tuner is not None:
            d = tuner.observe(t, int(consumed), rtt_s, int(buffered),
                              streams, sender_stalled=bool(stalled))
            window = d.window_bytes
            peak = max(peak, window)
    return t, peak, window


def paired_model(seed: int = 20261218, trials: int = 400) -> dict:
    """Seeded paired emulation; same RTT draw in every arm. Not WAN."""
    rng = random.Random(seed)
    scenarios = {
        # name: transfer, link B/s, app B/s, median rtt, streams
        "high_bdp": (16 * 1024 * KIB, 12.5e6, 25e6, 0.080, 1),
        "low_rtt": (16 * 1024 * KIB, 12.5e6, 25e6, 0.005, 1),
        "slow_app_many": (2 * 1024 * KIB, 12.5e6, 0.125e6, 0.080, 32),
        "many_streams_bdp": (4 * 1024 * KIB, 100e6, 25e6, 0.080, 32),
    }
    out: dict = {"seed": seed, "trials": trials,
                 "label": "seeded paired fluid emulation, not WAN",
                 "scenarios": {}}
    cfg = AutotuneConfig(enabled=True)
    for name, (transfer, link, app, med_rtt, streams) in \
            scenarios.items():
        arms: dict[str, list] = {a: [] for a in
                                 ("legacy64k", "fixed256k", "adaptive")}
        peaks: dict[str, list] = {a: [] for a in arms}
        finals: dict[str, list] = {a: [] for a in arms}
        for _ in range(trials):
            rtt = med_rtt * math.exp(rng.gauss(0.0, 0.25))
            for arm in arms:
                t, peak, final = _simulate_arm(
                    arm, transfer=transfer, link_bps=link,
                    app_bps=app, rtt_s=rtt, streams=streams, config=cfg)
                arms[arm].append(t)
                peaks[arm].append(peak)
                finals[arm].append(final)
        entry = {"streams": streams, "median_rtt_s": med_rtt}
        for arm in arms:
            ts = sorted(arms[arm])
            entry[arm] = {
                "mean_s": round(sum(ts) / len(ts), 3),
                "p95_s": round(ts[int(0.95 * len(ts)) - 1], 3),
                "mean_peak_window_kib": round(
                    sum(peaks[arm]) / len(peaks[arm]) / KIB, 1),
                "mean_peak_total_mib": round(
                    sum(peaks[arm]) / len(peaks[arm]) * streams
                    / (1024 * KIB), 2),
                "mean_final_total_mib": round(
                    sum(finals[arm]) / len(finals[arm]) * streams
                    / (1024 * KIB), 2),
            }
        out["scenarios"][name] = entry
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
