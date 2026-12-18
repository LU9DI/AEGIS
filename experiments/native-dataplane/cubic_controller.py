"""Opt-in CUBIC-style loss-based congestion controller, standalone.

Gap: the queue has a model-based controller (BBRv1-style, night24), a
scavenger (LEDBAT, night21) and the pieces around a sender (pacing, BDP
cap, ABC, PRR, HyStart++), but the only loss-based window rule anywhere is
the labelled legacy AIMD (+1 segment/RTT, halve on loss).  On a high-BDP
1-hop bulk path AIMD needs O(BDP) round trips to recover from one loss
event; CUBIC (RFC 9438) is the standard loss-based answer and the
coexistence baseline any BBR-style promotion must be measured against.
CUBIC previously appeared only as an unmodelled fairness caveat
(night24) and as a kernel ``TCP_CONGESTION`` option that was not applied.

This module is a pure state machine in the spirit of RFC 9438, clean-room
and simplified; it is not a port of Linux ``tcp_cubic`` and sends nothing:

* Congestion avoidance follows the cubic window function
  ``W_cubic(t) = C*(t-K)^3 + W_max`` with ``K = cbrt(W_max*(1-beta)/C)``,
  ``C = 0.4``, ``beta = 0.7`` (RFC 9438 defaults), so growth depends on
  elapsed time since the loss event, not on RTT count.
* TCP-friendly region: a Reno-equivalent estimate ``W_est`` grows by
  ``alpha * acked/cwnd`` per ACK batch with
  ``alpha = 3*(1-beta)/(1+beta)``; cwnd never grows slower than that
  estimate, which is what keeps CUBIC usable at small BDP.
* Fast convergence: a loss below the previous ``W_max`` shrinks the next
  plateau (``W_max = cwnd*(2-beta)/2``) so a flow that lost share to a
  newcomer releases bandwidth faster.
* One multiplicative decrease per loss epoch: further loss/ECN signals
  inside the same RTT are counted and ignored, not stacked.
* App-limited ACK batches freeze growth *and* shift the epoch clock, so
  an idle period cannot manufacture a convex-region jump on resume
  (interaction with cwnd restart validation, night13, is the caller's).
* Slow start is plain exponential here on purpose: exit policy belongs
  to HyStart++ (night14), not to this controller.
* Default ``enabled=False`` is exact legacy pass-through: cwnd is returned
  untouched and no state is kept.  (AIMD legacy in the paired model is a
  labelled assumption, not verified wire behaviour.)
* Fail-closed: enabling requires ``authenticated_ack=True`` -- forged
  ACKs grow cwnd and forged loss/ECN signals shrink it, so both inputs
  must come from the authenticated ACK channel already merged (ACK
  HMAC).  Invalid config/inputs and clock regression raise
  ``ValueError``; nothing is silently clamped except the declared
  ``max_cwnd_segments`` ceiling and the 1-segment floor.

Honest limits (see docs/CUBIC-CONTROLLER-GATE.md): CUBIC is still
loss-based -- random loss collapses it (less than AIMD, far more than
BBR-style), its time-based growth is RTT-unfair against longer-RTT
flows, and convex probing fills deep buffers.  The paired model
measures all three.  No WAN/95%/ZK/anonymity claim.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

DEFAULT_C = 0.4          # RFC 9438 cubic constant
DEFAULT_BETA = 0.7       # RFC 9438 multiplicative decrease factor


@dataclass(frozen=True)
class CubicConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    c: float = DEFAULT_C
    beta: float = DEFAULT_BETA
    fast_convergence: bool = True
    tcp_friendly: bool = True
    max_cwnd_segments: float = 1_000_000.0
    initial_cwnd_segments: float = 10.0
    initial_ssthresh_segments: float = math.inf

    def validate(self) -> None:
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "cubic requires authenticated_ack=True (forged ACK/loss "
                "signals would drive cwnd directly)")
        if not (math.isfinite(self.c) and self.c > 0):
            raise ValueError("c must be finite and > 0")
        if not (math.isfinite(self.beta) and 0.0 < self.beta < 1.0):
            raise ValueError("beta must be in (0, 1)")
        if not (math.isfinite(self.max_cwnd_segments)
                and self.max_cwnd_segments >= 1.0):
            raise ValueError("max_cwnd_segments must be finite and >= 1")
        if not (math.isfinite(self.initial_cwnd_segments)
                and 1.0 <= self.initial_cwnd_segments
                <= self.max_cwnd_segments):
            raise ValueError("initial_cwnd_segments must be in "
                             "[1, max_cwnd_segments]")
        if not (self.initial_ssthresh_segments > 0):
            raise ValueError("initial_ssthresh_segments must be > 0")


@dataclass(frozen=True)
class CubicDecision:
    mode: str              # legacy | slow_start | cubic | friendly | app_limited
    cwnd_segments: float
    ssthresh_segments: float
    w_max_segments: float | None
    ignored_loss_signals: int


def _check_time(now_s: float) -> float:
    if not (isinstance(now_s, (int, float)) and not isinstance(now_s, bool)
            and math.isfinite(now_s) and now_s >= 0):
        raise ValueError("now_s must be finite and >= 0")
    return float(now_s)


class CubicController:
    """Sender-side CUBIC state.  Pure: caller owns the wire."""

    def __init__(self, config: CubicConfig | None = None,
                 now_s: float = 0.0):
        self.config = config or CubicConfig()
        self.config.validate()
        self._cwnd = float(self.config.initial_cwnd_segments)
        self._ssthresh = float(self.config.initial_ssthresh_segments)
        self._w_max: float | None = None       # plateau of current epoch
        self._w_last_max: float | None = None  # plateau before that
        self._w_est: float | None = None       # Reno-friendly estimate
        self._epoch_start_s: float | None = None
        self._last_loss_s: float | None = None
        self._last_rtt_s: float | None = None
        self._last_now_s = _check_time(now_s)
        self.loss_epochs = 0
        self.ignored_loss_signals = 0
        self.timeouts = 0

    # -- helpers ---------------------------------------------------------
    def _advance_clock(self, now_s: float) -> float:
        now_s = _check_time(now_s)
        if now_s < self._last_now_s:
            raise ValueError("clock regression")
        dt = now_s - self._last_now_s
        self._last_now_s = now_s
        return dt

    def _decision(self, mode: str) -> CubicDecision:
        return CubicDecision(mode, self._cwnd, self._ssthresh, self._w_max,
                             self.ignored_loss_signals)

    def _k(self) -> float:
        assert self._w_max is not None
        return ((self._w_max * (1.0 - self.config.beta))
                / self.config.c) ** (1.0 / 3.0)

    def w_cubic(self, t_s: float) -> float:
        """Cubic target window ``t_s`` seconds after the loss epoch."""
        if self._w_max is None:
            raise ValueError("no loss epoch yet: w_cubic undefined")
        if not (math.isfinite(t_s) and t_s >= 0):
            raise ValueError("t_s must be finite and >= 0")
        return self.config.c * (t_s - self._k()) ** 3 + self._w_max

    # -- events ----------------------------------------------------------
    def on_ack(self, now_s: float, acked_segments: float, rtt_ms: float,
               *, app_limited: bool = False,
               inflight_segments: float | None = None) -> CubicDecision:
        dt = self._advance_clock(now_s)
        if not self.config.enabled:
            return self._decision("legacy")
        if not (isinstance(acked_segments, (int, float))
                and not isinstance(acked_segments, bool)
                and math.isfinite(acked_segments) and acked_segments > 0):
            raise ValueError("acked_segments must be finite and > 0")
        if not (math.isfinite(rtt_ms) and rtt_ms > 0):
            raise ValueError("rtt_ms must be finite and > 0")
        if inflight_segments is not None:
            if not (math.isfinite(inflight_segments)
                    and inflight_segments >= 0):
                raise ValueError("inflight_segments must be finite and >= 0")
            if acked_segments > inflight_segments:
                raise ValueError("acked_segments exceeds inflight_segments "
                                 "(ACK inflation refused)")
        self._last_rtt_s = rtt_ms / 1000.0
        if app_limited:
            # Freeze growth and shift the epoch so idle time does not
            # count as cubic probing time.
            if self._epoch_start_s is not None:
                self._epoch_start_s += dt
            return self._decision("app_limited")
        acked = float(acked_segments)
        if self._cwnd < self._ssthresh:
            self._cwnd += acked
            mode = "slow_start"
        elif self._epoch_start_s is None or self._w_max is None:
            # Congestion avoidance without a prior loss (entered via a
            # finite initial ssthresh): start the epoch at current cwnd.
            self._w_max = self._w_last_max = self._cwnd
            self._w_est = self._cwnd
            self._epoch_start_s = now_s
            mode = "cubic"
        else:
            t = now_s - self._epoch_start_s
            target = self.w_cubic(t + self._last_rtt_s)
            growth = acked * max(0.0, target - self._cwnd) / self._cwnd
            mode = "cubic"
            if self.config.tcp_friendly:
                alpha = (3.0 * (1.0 - self.config.beta)
                         / (1.0 + self.config.beta))
                assert self._w_est is not None
                self._w_est += alpha * acked / self._cwnd
                if self._w_est > self._cwnd + growth:
                    growth = acked * (self._w_est - self._cwnd) / self._cwnd
                    mode = "friendly"
            self._cwnd += growth
        self._cwnd = min(max(self._cwnd, 1.0),
                         self.config.max_cwnd_segments)
        return self._decision(mode)

    def on_loss(self, now_s: float, *, ecn: bool = False) -> CubicDecision:
        """One loss/ECN epoch: multiplicative decrease + new epoch.

        Signals arriving within one RTT of the previous epoch are the
        same congestion event: counted, ignored, never stacked.
        """
        self._advance_clock(now_s)
        if not self.config.enabled:
            return self._decision("legacy")
        if (self._last_loss_s is not None and self._last_rtt_s is not None
                and now_s - self._last_loss_s < self._last_rtt_s):
            self.ignored_loss_signals += 1
            return self._decision("cubic")
        cfg = self.config
        if cfg.fast_convergence and self._w_last_max is not None \
                and self._cwnd < self._w_last_max:
            self._w_max = self._cwnd * (2.0 - cfg.beta) / 2.0
        else:
            self._w_max = self._cwnd
        self._w_last_max = self._cwnd
        self._ssthresh = max(1.0, self._cwnd * cfg.beta)
        self._cwnd = max(1.0, self._cwnd * cfg.beta)
        self._w_est = self._cwnd
        self._epoch_start_s = now_s
        self._last_loss_s = now_s
        self.loss_epochs += 1
        return self._decision("cubic")

    def on_timeout(self, now_s: float) -> CubicDecision:
        """Timeout: collapse to 1 segment, epoch/plateau reset.

        Declared simplification vs RFC 9438 sec. 4.8: the pre-timeout
        window is kept as ``W_max`` so post-timeout probing still has a
        plateau, but ``W_last_max`` is cleared (no fast convergence
        against a stale plateau).
        """
        self._advance_clock(now_s)
        if not self.config.enabled:
            return self._decision("legacy")
        self._w_max = self._cwnd
        self._w_last_max = None
        self._ssthresh = max(1.0, self._cwnd * self.config.beta)
        self._cwnd = 1.0
        self._w_est = 1.0
        self._epoch_start_s = None
        self._last_loss_s = now_s
        self.timeouts += 1
        return self._decision("slow_start")

    @property
    def cwnd_segments(self) -> float:
        return self._cwnd


# ---------------------------------------------------------------------------
# Paired seeded emulation (labelled model, NOT WAN measurement)
# ---------------------------------------------------------------------------

def _fluid_single(arm: str, *, capacity: float, buffer: float,
                  rtt_s: float, rounds: int, warmup: int,
                  random_loss_p: float, draws: list[float],
                  start_cwnd: float) -> dict:
    """One flow, fluid bottleneck, one update per RTT round.

    Per round the flow offers ``cwnd`` segments; the bottleneck serves
    ``capacity``, queues the excess up to ``buffer`` and drops the rest.
    Any drop (or a seeded random-loss event) is one loss epoch.  Legacy
    arm = labelled AIMD (+1/round, halve on loss).  CUBIC arm drives the
    real controller above with acked=delivered.
    """
    queue = 0.0
    delivered = dropped = offered = 0.0
    queue_sum = 0.0
    loss_rounds = 0
    counted = 0
    if arm == "cubic":
        ctl = CubicController(CubicConfig(
            enabled=True, authenticated_ack=True,
            initial_cwnd_segments=start_cwnd,
            initial_ssthresh_segments=start_cwnd))
        cwnd = start_cwnd
    else:
        ctl = None
        cwnd = start_cwnd
    for r in range(rounds):
        now = r * rtt_s
        queue_before = queue
        served = min(capacity, queue + cwnd)
        queue = queue + cwnd - served
        drop = max(0.0, queue - buffer)
        queue = min(queue, buffer)
        rand_loss = draws[r] < 1.0 - (1.0 - random_loss_p) ** cwnd
        loss = drop > 0.0 or rand_loss
        if r >= warmup:
            counted += 1
            delivered += served
            dropped += drop + cwnd * random_loss_p  # expected random drops
            offered += cwnd
            queue_sum += queue_before
            loss_rounds += 1 if loss else 0
        # Round = one base RTT by definition; queueing delay is
        # reported via mean_queue, not folded into the controller RTT.
        rtt_now_ms = rtt_s * 1000.0
        if ctl is not None:
            if loss:
                cwnd = ctl.on_loss(now).cwnd_segments
            else:
                cwnd = ctl.on_ack(now, max(served, 1e-9),
                                  rtt_now_ms).cwnd_segments
        else:
            cwnd = max(1.0, cwnd / 2.0) if loss else cwnd + 1.0
    return {
        "delivered_per_round": delivered / counted,
        "utilisation": delivered / counted / capacity,
        "loss_rate": dropped / offered if offered else 0.0,
        "mean_queue_segments": queue_sum / counted,
        "loss_round_fraction": loss_rounds / counted,
    }


def _fluid_fairness(arm: str, *, capacity: float, buffer: float,
                    ticks: int, warmup: int) -> dict:
    """Two flows sharing one bottleneck, RTT ratio 4:1.

    Tick = short RTT (50 ms).  Flow i offers ``cwnd_i / rtt_mult_i`` per
    tick and updates its window once per own RTT.  Overflow drops are
    attributed proportionally; any drop in a flow's RTT is one loss
    epoch for that flow.  Deterministic (no random loss): this isolates
    RTT fairness of the window rule itself.
    """
    mults = (1, 4)
    queues = 0.0
    if arm == "cubic":
        ctls = [CubicController(CubicConfig(
            enabled=True, authenticated_ack=True,
            initial_cwnd_segments=50.0 * m,
            initial_ssthresh_segments=50.0 * m)) for m in mults]
    else:
        ctls = [None, None]
    cwnds = [50.0 * m for m in mults]
    served_tot = [0.0, 0.0]
    pending_loss = [False, False]
    pending_acked = [0.0, 0.0]
    for tick in range(ticks):
        offers = [cwnds[i] / mults[i] for i in range(2)]
        total = sum(offers)
        served_total = min(capacity, queues + total)
        queues = queues + total - served_total
        drop = max(0.0, queues - buffer)
        queues = min(queues, buffer)
        for i in range(2):
            share = offers[i] / total if total else 0.0
            served_i = served_total * share
            pending_acked[i] += served_i
            if drop * share > 0.01:
                pending_loss[i] = True
            if tick >= warmup:
                served_tot[i] += served_i
        for i in range(2):
            if (tick + 1) % mults[i] == 0:
                now = tick * 0.05
                if ctls[i] is not None:
                    if pending_loss[i]:
                        cwnds[i] = ctls[i].on_loss(now).cwnd_segments
                    else:
                        cwnds[i] = ctls[i].on_ack(
                            now, max(pending_acked[i], 1e-9),
                            50.0 * mults[i]).cwnd_segments
                else:
                    cwnds[i] = (max(1.0, cwnds[i] / 2.0)
                                if pending_loss[i] else cwnds[i] + 1.0)
                pending_loss[i] = False
                pending_acked[i] = 0.0
    counted = ticks - warmup
    rates = [s / counted for s in served_tot]
    jain = ((sum(rates) ** 2)
            / (2.0 * sum(r * r for r in rates))) if any(rates) else 0.0
    return {"rate_short_rtt": rates[0], "rate_long_rtt": rates[1],
            "jain": jain,
            "share_ratio_short_over_long": (rates[0] / rates[1]
                                            if rates[1] else math.inf)}


def paired_model(seed: int = 20261218, trials: int = 40) -> dict:
    """Seeded paired emulation; identical draws in both arms.

    Scenarios (fluid, labelled): high-BDP clean/deep, high-BDP shallow
    buffer, high-BDP random loss 0.1%/segment, low-BDP clean, and a
    deterministic two-flow RTT-fairness (4:1) run.  This measures the
    window rule only -- no pacing granularity, ACK compression, policer
    or real queue discipline; not WAN evidence.
    """
    scenarios = {
        "high_bdp_deep": dict(capacity=400.0, buffer=400.0, rtt_s=0.1,
                              random_loss_p=0.0, start_cwnd=200.0),
        "high_bdp_shallow": dict(capacity=400.0, buffer=20.0, rtt_s=0.1,
                                 random_loss_p=0.0, start_cwnd=200.0),
        "high_bdp_random_loss_0.1pct": dict(
            capacity=400.0, buffer=400.0, rtt_s=0.1,
            random_loss_p=0.001, start_cwnd=200.0),
        "low_bdp": dict(capacity=20.0, buffer=20.0, rtt_s=0.02,
                        random_loss_p=0.0, start_cwnd=10.0),
    }
    rounds, warmup = 600, 200
    out: dict = {"seed": seed, "trials": trials, "rounds": rounds,
                 "warmup_rounds": warmup, "scenarios": {}}
    for name, kw in scenarios.items():
        agg: dict[str, dict[str, float]] = {}
        for arm in ("legacy_aimd", "cubic"):
            sums: dict[str, float] = {}
            for trial in range(trials):
                rng = random.Random(seed + trial)
                draws = [rng.random() for _ in range(rounds)]
                res = _fluid_single(arm, rounds=rounds, warmup=warmup,
                                    draws=draws, **kw)
                for k, v in res.items():
                    sums[k] = sums.get(k, 0.0) + v / trials
            agg[arm] = sums
        out["scenarios"][name] = agg
    out["fairness_rtt_4to1"] = {
        arm: _fluid_fairness(arm, capacity=200.0, buffer=200.0,
                             ticks=4000, warmup=1000)
        for arm in ("legacy_aimd", "cubic")}
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
