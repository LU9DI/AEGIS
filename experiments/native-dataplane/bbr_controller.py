"""Model-based congestion controller, BBRv1-style (opt-in, default off).

Spirit of draft-ietf-ccwg-bbr (BBRv1): estimate bottleneck bandwidth as
the windowed maximum delivery rate and propagation delay as the windowed
minimum RTT, then pace at ``gain * bw`` and cap inflight at
``cwnd_gain * bw * min_rtt``.  Loss is *not* a congestion signal here.
This is a clean-room simplification, not a port of Linux tcp_bbr, and it
is not wired into any sender.

Why: a loss-based (AIMD) sender treats random/WAN loss and shallow-buffer
drops as congestion and collapses far below the path rate (Mathis bound);
a model-based sender keeps pacing at the measured delivery rate.  That is
directly relevant to the 95%-of-surface goal, which is still unproven on
real WAN -- nothing here claims otherwise.  The delivery-rate input is
the estimator queued in night22; pacing and the in-flight/BDP cap are
already merged, but nothing in the repo *decides* the rate/window from a
bandwidth/delay model (BBR previously appeared only as a kernel
``TCP_CONGESTION`` attempt, night21 dedupe).

State machine (simplified BBRv1):

- STARTUP: pacing gain 2.89 (~2/ln2), cwnd gain 2.0.  Exit after 3
  consecutive rounds whose bw estimate grows < 25% (plateau = pipe full).
- DRAIN: pacing gain 1/2.89 until inflight <= BDP, draining the queue
  STARTUP built.
- PROBE_BW: pacing gains cycle [1.25, 0.75, 1, 1, 1, 1, 1, 1], one
  round each; cwnd gain 2.0.  The 1.25 round probes for more bandwidth,
  the 0.75 round drains what it queued.
- PROBE_RTT: when the min-RTT sample is older than ``min_rtt_window_s``
  (10 s), cap cwnd at 4 segments for at least ``probe_rtt_ms`` (200 ms)
  and one full round so a queue-free RTT sample can appear, then return
  to PROBE_BW (or STARTUP if bw was never estimated).

Deliberate simplifications vs BBRv1, declared: round = caller-supplied
monotonic ``round_id`` (one per RTT, e.g. ACK of a round-boundary
segment); bw max-filter over the last ``bw_window_rounds`` rounds (10);
app-limited samples may raise but never lower the bw estimate (they
measure the application, not the path); no loss/ECN response at all
(BBRv2/v3 territory -- see honest negatives in the gate doc); no
aggregation/ACK-compression compensation.

Default ``enabled=False`` is the labelled legacy behaviour exactly: the
caller's legacy cwnd/pacing pass through untouched and no state is kept.
(Whether the real sender is exactly AIMD is a labelled model assumption,
not verified wire behaviour.)

Fail-closed: enabling requires ``authenticated_ack=True``.  The delivery
rate and RTT samples come from ACKs; a forged fast ACK stream inflates
the bw estimate and turns this controller into a flood amplifier against
the shared bottleneck, and forged RTT samples poison min_rtt.  Intended
source is the merged ACK HMAC (rate from night22's estimator over
authenticated ACKs).  Invalid config/inputs, non-monotonic round ids and
clock regression raise ``ValueError``; nothing is silently clamped.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

STARTUP_GAIN = 2.89
DRAIN_GAIN = 1.0 / STARTUP_GAIN
PROBE_BW_GAINS = (1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)


@dataclass(frozen=True)
class BbrConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    mss_bytes: int = 1460
    initial_cwnd_segments: float = 10.0
    bw_window_rounds: int = 10
    min_rtt_window_s: float = 10.0
    probe_rtt_ms: float = 200.0
    probe_rtt_cwnd_segments: float = 4.0
    cwnd_gain: float = 2.0
    # STARTUP plateau: rounds with < plateau_growth bw growth before exit.
    plateau_rounds: int = 3
    plateau_growth: float = 0.25

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "BBR-style controller requires authenticated_ack=True: "
                "unauthenticated delivery-rate/RTT samples are a flood-"
                "amplification and min_rtt-poisoning oracle"
            )
        if not isinstance(self.mss_bytes, int) or self.mss_bytes <= 0:
            raise ValueError("mss_bytes must be a positive int")
        if self.initial_cwnd_segments <= 0:
            raise ValueError("initial_cwnd_segments must be > 0")
        if not isinstance(self.bw_window_rounds, int) or self.bw_window_rounds < 1:
            raise ValueError("bw_window_rounds must be a positive int")
        if self.min_rtt_window_s <= 0 or self.probe_rtt_ms <= 0:
            raise ValueError("min_rtt_window_s and probe_rtt_ms must be > 0")
        if self.probe_rtt_cwnd_segments <= 0 or self.cwnd_gain <= 0:
            raise ValueError("probe_rtt_cwnd_segments and cwnd_gain must be > 0")
        if self.plateau_rounds < 1 or not (0 < self.plateau_growth < 1):
            raise ValueError("plateau_rounds >= 1 and 0 < plateau_growth < 1")


@dataclass(frozen=True)
class BbrDecision:
    mode: str  # legacy|startup|drain|probe_bw|probe_rtt
    pacing_rate_bps: float | None  # None = legacy pacing untouched
    cwnd_segments: float
    pacing_gain: float | None
    bw_est_bps: float | None
    min_rtt_ms: float | None


@dataclass
class BbrController:
    config: BbrConfig = field(default_factory=BbrConfig)
    _mode: str = "startup"
    _bw_samples: list[tuple[int, float]] = field(default_factory=list)  # (round, bps)
    _bw_est: float | None = None
    _min_rtt_ms: float | None = None
    _min_rtt_at_s: float | None = None
    _last_round: int | None = None
    _last_now_s: float | None = None
    _plateau_count: int = 0
    _prev_round_bw: float | None = None
    _probe_bw_index: int = 0
    _probe_rtt_start_s: float | None = None
    _probe_rtt_round: int | None = None
    _inflight_segments: float = 0.0

    # -- inputs ---------------------------------------------------------
    def on_sample(
        self,
        *,
        now_s: float,
        round_id: int,
        delivery_rate_bps: float,
        rtt_ms: float,
        inflight_segments: float,
        app_limited: bool = False,
    ) -> BbrDecision:
        """Feed one ACK-derived sample; returns the current decision.

        With ``enabled=False`` this is a pure pass-through marker: it
        keeps no state and the caller must use its legacy cwnd/pacing
        (see ``decision(legacy_cwnd_segments=...)``).
        """
        if not self.config.enabled:
            return BbrDecision("legacy", None, 0.0, None, None, None)
        if delivery_rate_bps < 0 or rtt_ms <= 0 or inflight_segments < 0:
            raise ValueError("delivery_rate_bps/inflight >= 0 and rtt_ms > 0 required")
        if self._last_now_s is not None and now_s < self._last_now_s:
            raise ValueError("clock regression")
        if self._last_round is not None and round_id < self._last_round:
            raise ValueError("round_id regression")
        self._last_now_s = now_s
        self._inflight_segments = inflight_segments
        new_round = self._last_round is None or round_id > self._last_round

        # min-RTT windowed minimum.
        if self._min_rtt_ms is None or rtt_ms < self._min_rtt_ms:
            self._min_rtt_ms, self._min_rtt_at_s = rtt_ms, now_s
        elif now_s - (self._min_rtt_at_s or now_s) > self.config.min_rtt_window_s:
            # Stale: this sample becomes the new (possibly queued) floor
            # only via PROBE_RTT; keep old value until then, but flag by
            # entering probe_rtt below.
            pass

        # Bandwidth max-filter over recent rounds.  App-limited samples
        # may raise the estimate, never lower it.
        if delivery_rate_bps > 0 and (
            not app_limited or self._bw_est is None or delivery_rate_bps > self._bw_est
        ):
            self._bw_samples.append((round_id, delivery_rate_bps))
        cutoff = round_id - self.config.bw_window_rounds
        self._bw_samples = [(r, v) for r, v in self._bw_samples if r > cutoff]
        if self._bw_samples:
            self._bw_est = max(v for _, v in self._bw_samples)

        if new_round:
            self._on_new_round(now_s, round_id)
        self._last_round = round_id
        return self.decision()

    def _on_new_round(self, now_s: float, round_id: int) -> None:
        cfg = self.config
        # PROBE_RTT entry/exit takes precedence (except during STARTUP,
        # where RTT samples are fresh by construction).
        min_rtt_stale = (
            self._min_rtt_at_s is not None
            and now_s - self._min_rtt_at_s > cfg.min_rtt_window_s
        )
        if self._mode == "probe_rtt":
            assert self._probe_rtt_start_s is not None
            if (
                now_s - self._probe_rtt_start_s >= cfg.probe_rtt_ms / 1000.0
                and self._probe_rtt_round is not None
                and round_id > self._probe_rtt_round
            ):
                self._mode = "probe_bw" if self._bw_est else "startup"
                self._probe_rtt_start_s = None
                # The drained round's sample is the new floor candidate;
                # force refresh on next sample by expiring the stamp.
                self._min_rtt_ms = None
                self._min_rtt_at_s = None
            return
        if min_rtt_stale and self._mode in ("probe_bw", "drain"):
            self._mode = "probe_rtt"
            self._probe_rtt_start_s = now_s
            self._probe_rtt_round = round_id
            return

        if self._mode == "startup":
            if self._bw_est is not None and self._prev_round_bw:
                if self._bw_est < self._prev_round_bw * (1.0 + cfg.plateau_growth):
                    self._plateau_count += 1
                else:
                    self._plateau_count = 0
                if self._plateau_count >= cfg.plateau_rounds:
                    self._mode = "drain"
            self._prev_round_bw = self._bw_est
        elif self._mode == "drain":
            bdp = self._bdp_segments()
            if bdp is not None and self._inflight_segments <= bdp:
                self._mode = "probe_bw"
                self._probe_bw_index = 0
        elif self._mode == "probe_bw":
            self._probe_bw_index = (self._probe_bw_index + 1) % len(PROBE_BW_GAINS)

    def _bdp_segments(self) -> float | None:
        if self._bw_est is None or self._min_rtt_ms is None:
            return None
        return self._bw_est * (self._min_rtt_ms / 1000.0) / (8 * self.config.mss_bytes)

    # -- output ---------------------------------------------------------
    def decision(self, *, legacy_cwnd_segments: float = 0.0) -> BbrDecision:
        cfg = self.config
        if not cfg.enabled:
            if legacy_cwnd_segments < 0:
                raise ValueError("legacy_cwnd_segments must be >= 0")
            return BbrDecision("legacy", None, legacy_cwnd_segments, None, None, None)
        if self._mode == "startup":
            gain = STARTUP_GAIN
        elif self._mode == "drain":
            gain = DRAIN_GAIN
        elif self._mode == "probe_bw":
            gain = PROBE_BW_GAINS[self._probe_bw_index]
        else:  # probe_rtt: pace at estimated bw, cwnd is the binding cap
            gain = 1.0
        bdp = self._bdp_segments()
        if self._mode == "probe_rtt":
            cwnd = cfg.probe_rtt_cwnd_segments
        elif bdp is None:
            cwnd = cfg.initial_cwnd_segments
        else:
            cwnd = max(cfg.probe_rtt_cwnd_segments, cfg.cwnd_gain * bdp)
        pacing = gain * self._bw_est if self._bw_est is not None else None
        return BbrDecision(self._mode, pacing, cwnd, gain, self._bw_est, self._min_rtt_ms)


# ----------------------------------------------------------------------
# Paired seeded model (emulation, NOT WAN).  Fluid round-based bottleneck:
# one round = one base RTT; capacity C segments/round; FIFO queue with a
# finite buffer; random loss p applied to departures.  Both arms see the
# same capacity/loss draws per round.  Legacy arm = labelled AIMD
# assumption (cwnd += 1/round, halve on any loss event, unpaced).
# BBR arm drives this controller: send = min(cwnd, pacing_rate in
# segments/round); delivery-rate sample = departures that round.
# ----------------------------------------------------------------------

def _run_arm(arm: str, *, rounds: int, capacity: list[float], buffer_segs: float,
             loss_p: float, rng: random.Random, mss: int = 1460) -> dict:
    queue = 0.0
    cwnd = 10.0
    delivered = dropped = sent_total = 0.0
    queue_delay_sum = 0.0
    ctl = BbrController(BbrConfig(enabled=True, authenticated_ack=True, mss_bytes=mss))
    base_rtt_ms = 50.0
    for r in range(rounds):
        cap = capacity[r]
        if arm == "bbr":
            d = ctl.decision()
            pacing_segs = (
                d.pacing_rate_bps * (base_rtt_ms / 1000.0) / (8 * mss)
                if d.pacing_rate_bps is not None else cwnd
            )
            send = min(d.cwnd_segments, max(pacing_segs, 4.0))
        else:
            send = cwnd
        arrivals = queue + send
        departures = min(cap, arrivals)
        queue = arrivals - departures
        overflow = max(0.0, queue - buffer_segs)
        queue -= overflow
        # Random loss on departures (seeded binomial approximation).
        rand_lost = sum(1 for _ in range(int(departures)) if rng.random() < loss_p)
        good = departures - rand_lost
        if r >= 100:  # warm-up excluded from metrics, both arms
            delivered += good
            dropped += overflow + rand_lost
            sent_total += send
            queue_delay_sum += queue / cap if cap > 0 else 0.0  # base-RTT units
        rtt_ms = base_rtt_ms * (1.0 + queue / cap) if cap > 0 else base_rtt_ms
        if arm == "bbr":
            rate_bps = good * 8 * mss / (base_rtt_ms / 1000.0)
            ctl.on_sample(now_s=r * base_rtt_ms / 1000.0, round_id=r,
                          delivery_rate_bps=rate_bps, rtt_ms=rtt_ms,
                          inflight_segments=queue + min(send, cap))
        else:
            if overflow > 0 or rand_lost > 0:
                cwnd = max(1.0, cwnd / 2.0)
            else:
                cwnd += 1.0
    return {
        "delivered_per_round": delivered / (rounds - 100),
        "loss_rate": dropped / sent_total if sent_total else 0.0,
        "mean_queue_rtts": queue_delay_sum / (rounds - 100),
    }


def paired_model(seed: int = 20261218, trials: int = 40, rounds: int = 400) -> dict:
    """Seeded paired comparison; identical draws per arm within a trial."""
    scenarios = {
        # name: (capacity fn, buffer in segments, random loss p)
        "clean_deep_buffer": (lambda r: 100.0, 200.0, 0.0),
        "random_loss_1pct": (lambda r: 100.0, 200.0, 0.01),
        "shallow_buffer": (lambda r: 100.0, 10.0, 0.0),
        "capacity_drop_halfway": (lambda r: 100.0 if r < 200 else 40.0, 50.0, 0.0),
    }
    out: dict[str, dict] = {}
    for name, (cap_fn, buf, p) in scenarios.items():
        agg: dict[str, dict[str, float]] = {}
        for arm in ("legacy_aimd", "bbr"):
            totals = {"delivered_per_round": 0.0, "loss_rate": 0.0, "mean_queue_rtts": 0.0}
            for t in range(trials):
                # Same seed per (trial) for both arms = paired draws.
                rng = random.Random(seed + t)
                res = _run_arm(arm, rounds=rounds,
                               capacity=[cap_fn(r) for r in range(rounds)],
                               buffer_segs=buf, loss_p=p, rng=rng)
                for k in totals:
                    totals[k] += res[k] / trials
            agg[arm] = {k: round(v, 4) for k, v in totals.items()}
        out[name] = agg
    return {"seed": seed, "trials": trials, "rounds": rounds,
            "model": "fluid round-based bottleneck emulation, not WAN",
            "scenarios": out}


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
