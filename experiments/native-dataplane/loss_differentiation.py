"""Opt-in loss differentiation controller (clean-room, seeded model, not WAN).

Gap: every loss response in the tree treats a loss epoch the same way --
halve (legacy AIMD/CUBIC-style beta), or follow a model (BBR), a delay
gradient (LEDBAT/inflight-cap), or an ECN alpha (AccECN/DCTCP).  Nothing
*classifies the cause of a loss epoch* before choosing the response.  On a
path whose losses are mostly non-congestion (last-hop radio, policer,
corruption) halving per loss epoch caps throughput at the Mathis bound
~MSS/(RTT*sqrt(p)) even when the bottleneck queue is empty; on a congested
path a mild response instead keeps the queue full and steals share.  This
module is the classification decision only: given one authenticated
feedback epoch it emits a cwnd multiplier (beta).  It does not send, pace,
retransmit, or touch sender/RACK/TLP/framing/pir_rpc (no wiring).

Semantics
---------
Default ``enabled=False`` is the exact legacy: every loss epoch gets
``full_beta`` (0.5), a clean epoch gets 1.0, feedback is validated then
ignored, no classifier state is kept.

Enabled requires ``authenticated_feedback=True`` at construction: the
loss/ECN/RTT/BDP counts must come from the authenticated ACK/control path,
otherwise a forged "no queue, no ECN" report is an oracle for ignoring
congestion.  Per-epoch feedback that is not authenticated, is stale, has
too few packets, or (by default) carries no BDP estimate fails closed to
``full_beta`` and is counted; it can never earn a mild response.

Classification of a loss epoch (any one signal => congestion, full beta):
  * ECN marked fraction >= ``ecn_fraction_threshold``;
  * queue delay (rtt - min_rtt) >= max(``queue_delay_abs_ms``,
    ``queue_delay_ratio`` * min_rtt);
  * mass loss: lost >= max(``mass_loss_abs``, ``mass_loss_fraction``*sent)
    (a burst that large is not treated as background noise);
  * inflight above the bottleneck: sent > ``bdp_headroom`` * bdp_packets,
    where bdp_packets is an authenticated delivery-rate x min-RTT estimate
    (the delivery-rate estimator concept; this module only consumes it).
    This guard is what survives ECN bleaching / RTT flattening: even with
    both signals hidden, a sender inflating past the delivered BDP is
    refused a mild response.
Only if every signal is clear is the epoch treated as non-congestion loss
and given ``mild_beta`` (0.85), and at most ``max_consecutive_mild`` times
in a row, followed by ``cooldown_epochs`` full-only epochs, so a persistent
misclassification is bounded even before the BDP guard engages.

Invalid config/inputs raise ValueError (fail-closed).  This is a decision
model: signal noise, ECN remarking/bleaching, estimator error, fairness
against legacy flows, and any WAN behaviour are measured as negatives in
the paired model below where possible and otherwise explicitly not claimed.
"""
from __future__ import annotations

import bisect
import json
import math
import random
from dataclasses import dataclass, field


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v) -> bool:
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v))


@dataclass(frozen=True)
class LossDiffConfig:
    enabled: bool = False
    authenticated_feedback: bool = False
    full_beta: float = 0.5           # legacy congestion response
    mild_beta: float = 0.85          # non-congestion loss response
    ecn_fraction_threshold: float = 0.01
    ecn_min_marks: int = 2           # one mark in a small epoch is noise
    queue_delay_abs_ms: float = 10.0
    queue_delay_ratio: float = 0.25  # of min_rtt
    mass_loss_abs: int = 8
    mass_loss_fraction: float = 0.10
    max_consecutive_mild: int = 3
    cooldown_epochs: int = 2
    min_packets: int = 8             # authenticated packets per usable epoch
    stale_epochs: int = 4            # tick gap beyond this resets trust
    bdp_headroom: float = 1.10       # sent may exceed BDP estimate by this
    require_bdp_estimate: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool) or \
                not isinstance(self.authenticated_feedback, bool) or \
                not isinstance(self.require_bdp_estimate, bool):
            raise ValueError("enabled/authenticated_feedback/"
                             "require_bdp_estimate must be bool")
        if self.enabled and not self.authenticated_feedback:
            raise ValueError("enabling loss differentiation requires "
                             "authenticated_feedback=True (unauthenticated "
                             "queue/ECN reports are a congestion-ignoring "
                             "oracle)")
        if not _is_num(self.full_beta) or not 0.0 < self.full_beta < 1.0:
            raise ValueError("full_beta must be in (0, 1)")
        if not _is_num(self.mild_beta) or \
                not self.full_beta < self.mild_beta < 1.0:
            raise ValueError("mild_beta must be in (full_beta, 1)")
        if not _is_num(self.ecn_fraction_threshold) or \
                not 0.0 < self.ecn_fraction_threshold <= 1.0:
            raise ValueError("ecn_fraction_threshold must be in (0, 1]")
        if not _is_int(self.ecn_min_marks) or self.ecn_min_marks < 1:
            raise ValueError("ecn_min_marks must be an int >= 1")
        if not _is_num(self.queue_delay_abs_ms) or \
                self.queue_delay_abs_ms < 0:
            raise ValueError("queue_delay_abs_ms must be >= 0")
        if not _is_num(self.queue_delay_ratio) or \
                self.queue_delay_ratio < 0:
            raise ValueError("queue_delay_ratio must be >= 0")
        if self.queue_delay_abs_ms == 0 and self.queue_delay_ratio == 0:
            raise ValueError("queue-delay threshold must be positive")
        if not _is_int(self.mass_loss_abs) or self.mass_loss_abs < 1:
            raise ValueError("mass_loss_abs must be an int >= 1")
        if not _is_num(self.mass_loss_fraction) or \
                not 0.0 < self.mass_loss_fraction <= 1.0:
            raise ValueError("mass_loss_fraction must be in (0, 1]")
        if not _is_int(self.max_consecutive_mild) or \
                self.max_consecutive_mild < 1:
            raise ValueError("max_consecutive_mild must be an int >= 1")
        if not _is_int(self.cooldown_epochs) or self.cooldown_epochs < 0:
            raise ValueError("cooldown_epochs must be an int >= 0")
        if not _is_int(self.min_packets) or self.min_packets < 1:
            raise ValueError("min_packets must be an int >= 1")
        if not _is_int(self.stale_epochs) or self.stale_epochs < 1:
            raise ValueError("stale_epochs must be an int >= 1")
        if not _is_num(self.bdp_headroom) or self.bdp_headroom < 1.0:
            raise ValueError("bdp_headroom must be >= 1.0")


@dataclass(frozen=True)
class EpochFeedback:
    tick: int
    sent: int
    lost: int
    ecn_marked: int
    rtt_ms: float
    min_rtt_ms: float
    bdp_packets: float | None = None   # authenticated delivery-rate x min-RTT
    authenticated: bool = True

    def __post_init__(self) -> None:
        if not _is_int(self.tick) or self.tick < 0:
            raise ValueError("tick must be an int >= 0")
        for name in ("sent", "lost", "ecn_marked"):
            v = getattr(self, name)
            if not _is_int(v) or v < 0:
                raise ValueError(f"{name} must be an int >= 0")
        if self.sent < 1:
            raise ValueError("sent must be >= 1")
        if self.lost > self.sent or self.ecn_marked > self.sent:
            raise ValueError("lost/ecn_marked cannot exceed sent")
        if not _is_num(self.rtt_ms) or self.rtt_ms <= 0:
            raise ValueError("rtt_ms must be > 0")
        if not _is_num(self.min_rtt_ms) or self.min_rtt_ms <= 0:
            raise ValueError("min_rtt_ms must be > 0")
        if self.min_rtt_ms > self.rtt_ms:
            raise ValueError("min_rtt_ms cannot exceed rtt_ms")
        if self.bdp_packets is not None and \
                (not _is_num(self.bdp_packets) or self.bdp_packets <= 0):
            raise ValueError("bdp_packets must be > 0 when present")
        if not isinstance(self.authenticated, bool):
            raise ValueError("authenticated must be bool")


@dataclass(frozen=True)
class Decision:
    beta: float
    classification: str   # legacy|none|congestion|non_congestion|fail_closed
    reason: str


@dataclass
class _Stats:
    epochs: int = 0
    mild: int = 0
    full: int = 0
    clean: int = 0
    fail_closed: int = 0
    unauthenticated: int = 0


class LossDifferentiator:
    """Decision-only classifier; see module docstring for the law."""

    def __init__(self, config: LossDiffConfig | None = None):
        self.config = config or LossDiffConfig()
        self._consecutive_mild = 0
        self._cooldown_left = 0
        self._last_tick: int | None = None
        self.stats = _Stats()

    @property
    def consecutive_mild(self) -> int:
        return self._consecutive_mild

    @property
    def cooldown_left(self) -> int:
        return self._cooldown_left

    def _full(self, classification: str, reason: str) -> Decision:
        self.stats.full += 1
        if classification == "fail_closed":
            self.stats.fail_closed += 1
        return Decision(self.config.full_beta, classification, reason)

    def observe(self, fb: EpochFeedback) -> Decision:
        if not isinstance(fb, EpochFeedback):
            raise ValueError("feedback must be EpochFeedback")
        cfg = self.config
        if not cfg.enabled:
            # Exact legacy: validated above, ignored, no state kept.
            if fb.lost == 0:
                return Decision(1.0, "legacy", "legacy_off_clean")
            return Decision(cfg.full_beta, "legacy", "legacy_off_loss")
        if self._last_tick is not None and fb.tick < self._last_tick:
            raise ValueError("tick regression")
        stale = (self._last_tick is not None
                 and fb.tick - self._last_tick > cfg.stale_epochs)
        self._last_tick = fb.tick
        self.stats.epochs += 1
        if stale:
            self._consecutive_mild = 0
            self._cooldown_left = 0
            if fb.lost:
                return self._full("fail_closed", "stale_feedback")
        if not fb.authenticated:
            self.stats.unauthenticated += 1
            self._consecutive_mild = 0
            if fb.lost:
                return self._full("fail_closed", "unauthenticated_feedback")
            self.stats.clean += 1
            return Decision(1.0, "fail_closed", "unauthenticated_clean")
        if fb.lost == 0:
            self.stats.clean += 1
            self._consecutive_mild = 0
            if self._cooldown_left > 0:
                self._cooldown_left -= 1
            return Decision(1.0, "none", "no_loss")
        # Loss epoch: every fail-closed / congestion signal forces full beta.
        if fb.sent < cfg.min_packets:
            self._consecutive_mild = 0
            return self._full("fail_closed", "insufficient_packets")
        if cfg.require_bdp_estimate and fb.bdp_packets is None:
            self._consecutive_mild = 0
            return self._full("fail_closed", "missing_bdp_estimate")
        if fb.ecn_marked >= cfg.ecn_min_marks and \
                fb.ecn_marked / fb.sent >= cfg.ecn_fraction_threshold:
            self._consecutive_mild = 0
            return self._full("congestion", "ecn_marked")
        queue_delay = fb.rtt_ms - fb.min_rtt_ms
        if queue_delay >= max(cfg.queue_delay_abs_ms,
                              cfg.queue_delay_ratio * fb.min_rtt_ms):
            self._consecutive_mild = 0
            return self._full("congestion", "queue_delay")
        if fb.lost >= max(cfg.mass_loss_abs,
                          cfg.mass_loss_fraction * fb.sent):
            self._consecutive_mild = 0
            return self._full("congestion", "mass_loss")
        if fb.bdp_packets is not None and \
                fb.sent > cfg.bdp_headroom * fb.bdp_packets:
            self._consecutive_mild = 0
            return self._full("congestion", "inflight_above_bdp")
        if self._cooldown_left > 0:
            self._cooldown_left -= 1
            self._consecutive_mild = 0
            return self._full("fail_closed", "mild_cooldown")
        if self._consecutive_mild >= cfg.max_consecutive_mild:
            self._consecutive_mild = 0
            self._cooldown_left = cfg.cooldown_epochs
            return self._full("fail_closed", "consecutive_mild_cap")
        self._consecutive_mild += 1
        self.stats.mild += 1
        return Decision(cfg.mild_beta, "non_congestion",
                        "all_signals_clear")


# ---------------------------------------------------------------------------
# Seeded paired emulation (labelled emulation, NOT WAN).
#
# One AIMD sender, epoch = 1 base RTT: cwnd += 1 on a clean epoch, cwnd *=
# beta once per loss epoch.  Bottleneck serves `cap` packets/epoch with a
# drop-tail queue of `qmax` (= cap unless stated); queue delay is
# q/cap * base_rtt; ECN marking ramps from q >= qmax/4.  Random loss hits
# packets before the bottleneck.  Loss positions and RTT jitter are
# pre-generated per trial and shared identically by every arm (paired);
# arms differ only in the beta law.  The differentiated arm runs the real
# LossDifferentiator above on authenticated feedback whose bdp_packets is
# an EWMA (alpha 0.3) of packets served per epoch -- the emulation stand-in
# for a delivery-rate x min-RTT estimate, with its lag inside the result.
# ---------------------------------------------------------------------------

_MAX_CWND = 400.0
_MAX_SENT = 512


@dataclass(frozen=True)
class Scenario:
    name: str
    random_loss: float
    cap: int
    base_rtt_ms: float = 80.0
    hide_signals: bool = False        # ECN bleached + RTT flattened to min
    jitter_ms: float = 0.0            # uniform +/- jitter added to rtt_ms
    spurious_ecn_fraction: float = 0.0
    cross_queue_ms: float = 0.0       # other flows' queue in measured RTT
    bdp_estimate_scale: float = 1.0   # >1: stale/inflated BDP estimate


def _loss_positions(rng: random.Random, epochs: int, p: float):
    """Per-epoch sorted packet indices hit by random loss (paired draws)."""
    out = []
    if p <= 0:
        return [[] for _ in range(epochs)]
    log1mp = math.log(1.0 - p)
    for _ in range(epochs):
        pos, idx = [], -1
        while True:
            idx += 1 + int(math.log(1.0 - rng.random()) / log1mp)
            if idx >= _MAX_SENT:
                break
            pos.append(idx)
        out.append(pos)
    return out


def _beta_for(arm: str, diff: LossDifferentiator | None, fb: EpochFeedback,
              oracle_congestion: bool) -> float:
    if fb.lost == 0:
        return 1.0
    if arm == "legacy":
        return 0.5
    if arm == "always_mild":
        return 0.85
    if arm == "oracle":
        return 0.5 if oracle_congestion else 0.85
    assert diff is not None
    return diff.observe(fb).beta


def _make_diff(arm: str) -> LossDifferentiator | None:
    if arm == "diff":
        return LossDifferentiator(LossDiffConfig(
            enabled=True, authenticated_feedback=True))
    if arm == "diff_no_bdp_guard":
        return LossDifferentiator(LossDiffConfig(
            enabled=True, authenticated_feedback=True,
            require_bdp_estimate=False))
    return None


def simulate(arm: str, sc: Scenario, loss_pos, jitter,
             epochs: int = 800, warmup: int = 150) -> dict:
    qmax = sc.cap
    cwnd, queue = 10.0, 0.0
    served_hist: list[float] = []
    diff = _make_diff(arm)
    delivered = sent_t = lost_t = 0
    qdelays: list[float] = []
    for e in range(epochs):
        sent = max(1, int(round(cwnd)))
        rand_lost = bisect.bisect_left(loss_pos[e], sent)
        arrivals = sent - rand_lost
        total = queue + arrivals
        served = min(total, sc.cap)
        queue_next = min(qmax, max(0.0, total - sc.cap))
        cong_drops = int(max(0.0, total - sc.cap - qmax))
        qdelay = queue / sc.cap * sc.base_rtt_ms
        mark_p = 0.0 if queue < 0.25 * qmax else min(
            1.0, (queue - 0.25 * qmax) / (0.5 * qmax))
        ecn = int(round(arrivals * max(mark_p, sc.spurious_ecn_fraction)))
        lost = rand_lost + cong_drops
        if e >= warmup:
            delivered += served
            sent_t += sent
            lost_t += lost
            qdelays.append(qdelay)
        # Feedback as the sender would see it (signals may be hidden/noisy).
        if sc.hide_signals:
            fb_rtt, fb_ecn = sc.base_rtt_ms, 0
        else:
            fb_rtt = max(sc.base_rtt_ms,
                         sc.base_rtt_ms + qdelay + sc.cross_queue_ms
                         + jitter[e])
            fb_ecn = ecn
        fb = EpochFeedback(
            tick=e, sent=sent, lost=lost, ecn_marked=fb_ecn,
            rtt_ms=fb_rtt, min_rtt_ms=sc.base_rtt_ms,
            bdp_packets=None if arm == "diff_no_bdp_guard" or not served_hist
            else sc.bdp_estimate_scale * max(served_hist[-10:]),
            authenticated=True)
        oracle_cong = cong_drops > 0 or qdelay >= 10.0
        if diff is not None and lost == 0:
            diff.observe(fb)  # keep classifier state/cooldown honest
            beta = 1.0
        else:
            beta = _beta_for(arm, diff, fb, oracle_cong)
        queue = queue_next
        served_hist.append(served)
        cwnd = min(_MAX_CWND, cwnd + 1.0) if lost == 0 else \
            max(2.0, cwnd * beta)
    n = epochs - warmup
    qdelays.sort()
    return {
        "goodput_pkts_per_epoch": delivered / n,
        "loss_rate": lost_t / max(sent_t, 1),
        "queue_delay_mean_ms": sum(qdelays) / len(qdelays),
        "queue_delay_p95_ms": qdelays[int(0.95 * len(qdelays))],
        "mild_epochs": diff.stats.mild if diff else 0,
        "full_epochs": diff.stats.full if diff else 0,
    }


def simulate_pair(arm_b: str, sc: Scenario, loss_pos_a, loss_pos_b, jitter,
                  epochs: int = 800, warmup: int = 150) -> dict:
    """Legacy flow A vs arm-B flow sharing one bottleneck queue."""
    qmax = sc.cap
    cwnd = [10.0, 10.0]
    queue = 0.0
    served_hist_b: list[float] = []  # flow B's own delivered-rate history
    diff = _make_diff(arm_b)
    delivered = [0.0, 0.0]
    qdelays: list[float] = []
    for e in range(epochs):
        sent = [max(1, int(round(c))) for c in cwnd]
        rand_lost = [bisect.bisect_left(loss_pos_a[e], sent[0]),
                     bisect.bisect_left(loss_pos_b[e], sent[1])]
        arrivals = [sent[i] - rand_lost[i] for i in range(2)]
        total = queue + sum(arrivals)
        served = min(total, sc.cap)
        queue_next = min(qmax, max(0.0, total - sc.cap))
        cong_drops = int(max(0.0, total - sc.cap - qmax))
        qdelay = queue / sc.cap * sc.base_rtt_ms
        mark_p = 0.0 if queue < 0.25 * qmax else min(
            1.0, (queue - 0.25 * qmax) / (0.5 * qmax))
        arr_total = max(sum(arrivals), 1)
        # Proportional allocation of service/drops/marks by arrival share.
        share = [arrivals[i] / arr_total for i in range(2)]
        served_i = [served * share[i] for i in range(2)]
        drops_i = [int(round(cong_drops * share[i])) for i in range(2)]
        drops_i[0] = cong_drops - drops_i[1]
        if e >= warmup:
            for i in range(2):
                delivered[i] += served_i[i]
            qdelays.append(qdelay)
        for i in range(2):
            lost_i = rand_lost[i] + drops_i[i]
            ecn_i = int(round(arrivals[i] * mark_p))
            if i == 0:
                beta = 1.0 if lost_i == 0 else 0.5
            else:
                fb = EpochFeedback(
                    tick=e, sent=sent[i], lost=lost_i, ecn_marked=ecn_i,
                    rtt_ms=sc.base_rtt_ms + qdelay,
                    min_rtt_ms=sc.base_rtt_ms,
                    bdp_packets=max(served_hist_b[-10:]) if served_hist_b
                    else None, authenticated=True)
                if diff is not None:
                    beta = diff.observe(fb).beta
                else:
                    beta = _beta_for(arm_b, None, fb, cong_drops > 0)
            cwnd[i] = min(_MAX_CWND, cwnd[i] + 1.0) if lost_i == 0 else \
                max(2.0, cwnd[i] * beta)
        queue = queue_next
        served_hist_b.append(served_i[1])
    total_delivered = max(sum(delivered), 1.0)
    qdelays.sort()
    return {
        "share_b": delivered[1] / total_delivered,
        "goodput_a": delivered[0] / (epochs - warmup),
        "goodput_b": delivered[1] / (epochs - warmup),
        "queue_delay_mean_ms": sum(qdelays) / len(qdelays),
        "queue_delay_p95_ms": qdelays[int(0.95 * len(qdelays))],
    }


SCENARIOS = [
    Scenario("random_loss_0p5pct_cap120", 0.005, 120),
    Scenario("random_loss_1pct_cap120", 0.01, 120),
    Scenario("random_loss_2pct_cap120", 0.02, 120),
    Scenario("congestion_only_cap40", 0.0, 40),
    Scenario("mixed_random0p1pct_cap40", 0.001, 40),
    Scenario("hidden_signals_congestion_cap40", 0.0, 40, hide_signals=True),
    Scenario("jitter30ms_random1pct_cap120", 0.01, 120, jitter_ms=30.0),
    Scenario("spurious_ecn5pct_random1pct_cap120", 0.01, 120,
             spurious_ecn_fraction=0.05),
    Scenario("cross_traffic_queue30ms_random1pct_cap120", 0.01, 120,
             cross_queue_ms=30.0),
    Scenario("hidden_signals_inflated_bdp2x_cap40", 0.0, 40,
             hide_signals=True, bdp_estimate_scale=2.0),
    Scenario("short_base_rtt10ms_congestion_cap40", 0.0, 40,
             base_rtt_ms=10.0),
]
ARMS = ["legacy", "diff", "diff_no_bdp_guard", "oracle", "always_mild"]


def run_paired_model(seed: int = 20261218, trials: int = 10,
                     epochs: int = 800, warmup: int = 150) -> dict:
    results: dict = {"seed": seed, "trials": trials, "epochs": epochs,
                     "warmup_epochs": warmup, "scenarios": {}, "pairs": {}}
    for sc in SCENARIOS:
        per_arm: dict[str, list[dict]] = {a: [] for a in ARMS}
        for t in range(trials):
            rng = random.Random(seed + 1000 * t + len(sc.name))
            loss_pos = _loss_positions(rng, epochs, sc.random_loss)
            jitter = [rng.uniform(-sc.jitter_ms, sc.jitter_ms)
                      if sc.jitter_ms else 0.0 for _ in range(epochs)]
            for arm in ARMS:
                per_arm[arm].append(simulate(arm, sc, loss_pos, jitter,
                                             epochs, warmup))
        results["scenarios"][sc.name] = {
            arm: {k: sum(r[k] for r in rows) / len(rows) for k in rows[0]}
            for arm, rows in per_arm.items()}
    pair_specs = [
        ("congestion_cap40_legacy_vs_diff",
         Scenario("pair_cong", 0.0, 40), "diff"),
        ("congestion_cap40_legacy_vs_always_mild",
         Scenario("pair_cong", 0.0, 40), "always_mild"),
        ("random1pct_cap120_legacy_vs_diff",
         Scenario("pair_rand", 0.01, 120), "diff"),
    ]
    for name, sc, arm_b in pair_specs:
        rows = []
        for t in range(trials):
            rng = random.Random(seed + 777 * t + len(name))
            loss_a = _loss_positions(rng, epochs, sc.random_loss)
            loss_b = _loss_positions(rng, epochs, sc.random_loss)
            jitter = [0.0] * epochs
            rows.append(simulate_pair(arm_b, sc, loss_a, loss_b, jitter,
                                      epochs, warmup))
        results["pairs"][name] = {
            k: sum(r[k] for r in rows) / len(rows) for k in rows[0]}
    return results


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
