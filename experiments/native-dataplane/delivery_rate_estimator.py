"""Opt-in delivery-rate estimator (ACK-rate sampling) for the data plane.

Experiment only. Default off = exact legacy behaviour (nothing is
recorded, no estimate is produced; the caller keeps whatever rate/BDP
assumption it already has). No wiring into sender/RACK/TLP/pir_rpc:
this module is a standalone estimator object plus a seeded paired
emulation, nothing else.

Motivation: the merged in-flight cap (``inflight_cap.py``) bounds
in-flight bytes as ``ceil(mu_est * RTT_base) + Q_target`` but takes
``mu_est`` as a given. Nothing in the tree *measures* the bottleneck
delivery rate from the ACK stream. The naive measurement,
``acked_bytes / time_since_last_ack``, is badly wrong in two common
regimes: ACK compression (ACKs held, then released back-to-back, each
acking many bytes microseconds apart -> rate estimate explodes, cap
inflates, queue fills) and application-limited sending (ACK spacing
reflects the application's rate, not the path's -> estimate collapses
to the app rate and the cap starves a later burst).

This slice is a declared simplification of Linux ``tcp_rate`` /
RateSample (Cardwell et al.; Westwood+ lineage), not a port:

- Per ACK group, ``interval = max(ack_elapsed, send_elapsed)`` where
  ``ack_elapsed`` is time since the previous ACK group and
  ``send_elapsed`` is the span over which the newly acked packets were
  offered, counting the send spacing before the first of them (so a
  2-packet group paced at rate R bounds the sample at R, not 2R). ``sample = acked_bytes / interval``. Under ACK compression the
  send span bounds the sample; the bound is the sender's own pacing
  rate, not the bottleneck rate (modelled, not hidden).
- Packets sent while application-limited (no backlog; caller marks
  them) produce samples that are excluded from the max filter: they
  measure the app, not the path. If no valid sample exists yet the
  estimate is ``None`` (fail-closed: caller must not inflate any cap
  from it), never a low guess.
- Retransmitted packets are ambiguous (which copy was acked?) and
  their samples are excluded, Karn-style.
- Estimate = max sample over a sliding window (default 500 ms).
  A capacity drop therefore leaves a stale overestimate until the
  window expires (modelled).

Fail-closed: ACKs drive the estimate, and a forged ACK stream can
inflate it without bound (that is exactly the ACK-compression failure,
weaponised). Enabling therefore requires ``authenticated_ack=True``
(the opt-in HMAC ACK already in the tree); enabling without it
raises. Unknown/duplicate packet ids in an ACK group, clock
regression, and non-finite/non-positive inputs raise, never clamp
silently. Zero-interval groups yield no sample (counted), not inf.

Emulation is labelled non-WAN; no WAN/95%/ZK/anonymity claim.
"""

from __future__ import annotations

import math
import random
from collections import deque
from dataclasses import dataclass, field


@dataclass(frozen=True)
class DeliveryRateConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    window_ms: float = 500.0        # max-filter window (~10 base RTTs)
    max_tracked: int = 100_000      # unacked packet records, hard cap

    def validate(self) -> None:
        if not self.enabled:
            return
        if not self.authenticated_ack:
            raise ValueError(
                "delivery-rate estimator requires authenticated_ack=True "
                "(unauthenticated ACKs can inflate the rate estimate)")
        if not math.isfinite(self.window_ms) or self.window_ms <= 0:
            raise ValueError("window_ms must be finite and > 0")
        if self.max_tracked <= 0:
            raise ValueError("max_tracked must be > 0")


@dataclass
class _Packet:
    nbytes: int
    sent_ms: float
    prev_sent_ms: float     # previous packet's send time (spacing)
    app_limited: bool
    retransmitted: bool = False


@dataclass
class DeliveryRateEstimator:
    """Units: bytes, ms, bytes/ms. Caller passes only newly-acked ids."""

    config: DeliveryRateConfig = field(default_factory=DeliveryRateConfig)
    _packets: dict = field(init=False, default_factory=dict)
    _samples: deque = field(init=False, default_factory=deque)  # (t, rate)
    _last_ack_ms: float = field(init=False, default=-math.inf)
    _last_send_ms: float = field(init=False, default=-math.inf)
    _last_t_ms: float = field(init=False, default=-math.inf)
    excluded_app_limited: int = field(init=False, default=0)
    excluded_retransmit: int = field(init=False, default=0)
    excluded_zero_interval: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.config.validate()

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    def _check_clock(self, now_ms: float) -> None:
        if not math.isfinite(now_ms):
            raise ValueError("now_ms must be finite")
        if now_ms < self._last_t_ms:
            raise ValueError("clock regression")
        self._last_t_ms = now_ms

    def on_send(self, packet_id, nbytes: int, now_ms: float,
                app_limited: bool = False) -> None:
        if not self.enabled:
            return                      # legacy exact: record nothing
        self._check_clock(now_ms)
        if not isinstance(nbytes, int) or nbytes <= 0:
            raise ValueError("nbytes must be a positive int")
        if packet_id in self._packets:
            raise ValueError("duplicate packet_id in flight")
        if len(self._packets) >= self.config.max_tracked:
            raise ValueError("max_tracked exceeded: fail closed")
        prev = self._last_send_ms if math.isfinite(self._last_send_ms) \
            else now_ms
        self._packets[packet_id] = _Packet(nbytes, now_ms, prev,
                                           app_limited)
        self._last_send_ms = now_ms

    def mark_retransmitted(self, packet_id) -> None:
        if not self.enabled:
            return
        pkt = self._packets.get(packet_id)
        if pkt is None:
            raise ValueError("retransmit of unknown packet_id")
        pkt.retransmitted = True

    def on_ack(self, packet_ids, now_ms: float):
        """Feed one ACK group; return the sample rate or None."""
        if not self.enabled:
            return None                 # legacy exact
        self._check_clock(now_ms)
        ids = list(packet_ids)
        if not ids:
            raise ValueError("empty ACK group")
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate packet_id in ACK group")
        pkts = []
        for pid in ids:
            pkt = self._packets.pop(pid, None)
            if pkt is None:
                raise ValueError("ACK for unknown/duplicate packet_id")
            if now_ms < pkt.sent_ms:
                raise ValueError("ACK before send")
            pkts.append(pkt)
        if math.isfinite(self._last_ack_ms):
            ack_elapsed = now_ms - self._last_ack_ms
        else:   # first ACK group: age of the oldest acked packet
            ack_elapsed = now_ms - min(p.sent_ms for p in pkts)
        self._last_ack_ms = now_ms
        if any(p.retransmitted for p in pkts):
            self.excluded_retransmit += 1
            return None
        if any(p.app_limited for p in pkts):
            self.excluded_app_limited += 1
            return None
        send_elapsed = (max(p.sent_ms for p in pkts)
                        - min(p.prev_sent_ms for p in pkts))
        interval = max(ack_elapsed, send_elapsed)
        if not math.isfinite(interval) or interval <= 0:
            self.excluded_zero_interval += 1
            return None
        rate = sum(p.nbytes for p in pkts) / interval
        self._samples.append((now_ms, rate))
        self._expire(now_ms)
        return rate

    def _expire(self, now_ms: float) -> None:
        cutoff = now_ms - self.config.window_ms
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()

    def estimate(self, now_ms: float):
        """Max-filtered rate (bytes/ms) or None if no valid sample."""
        if not self.enabled:
            return None
        if not math.isfinite(now_ms) or now_ms < self._last_t_ms:
            raise ValueError("clock regression / non-finite now_ms")
        self._expire(now_ms)
        if not self._samples:
            return None
        return max(r for _, r in self._samples)


# ---------------------------------------------------------------- model
# Seeded paired packet-level emulation, NOT WAN/netem. One FIFO
# bottleneck, propagation 25 ms each way (base RTT 50 ms), segment =
# 1000 bytes. Both arms see identical send/delivery/ACK event streams;
# only the estimator differs. Legacy = EWMA (alpha=1/8) of naive
# acked/ack_elapsed, no send-elapsed correction, no app-limited/
# retransmit exclusion, interval floored at 0.05 ms (declared);
# estimate expires after WINDOW_MS without an ACK, same as
# treatment. Treatment = DeliveryRateEstimator above.
# Open-loop sender (paced at a declared multiple of capacity, or
# app-limited): this measures estimator error, not a closed-loop
# controller. Checkpoints every 50 ms after 500 ms warm-up; ratio =
# estimate / true available capacity at that instant.

SEG = 1000
BASE_RTT_MS = 50.0
DURATION_MS = 3500.0
WINDOW_SEGS = 180
WINDOW_MS = 500.0


def _events(rng, scenario, capacity):
    """Send/ack events + capacity(t). Jittered service/pacing/ACK
    return (seeded, identical for both arms); sender window-limited
    to WINDOW_SEGS in flight (proxy: ACK return of packet pid-W), so
    the bottleneck queue is finite and an app-limited phase is really
    app-limited once the queue drains."""
    def cap_at(tt):
        if scenario["cap_drop"] is not None and tt >= scenario["cap_drop"]:
            return capacity * 0.4
        return capacity

    sends, delivered = [], []   # (t, pid, app), (t_at_receiver, pid)
    pacing_t, server_free, pid = 0.0, 0.0, 0
    while pacing_t < DURATION_MS:
        app = (scenario["app_phase"] is not None
               and pacing_t >= scenario["app_phase"])
        rate = capacity * (0.3 if app else scenario["send_mult"])
        pacing_t += rng.uniform(0.9, 1.1) / rate
        send_t = pacing_t
        if pid >= WINDOW_SEGS:
            ack_proxy = delivered[pid - WINDOW_SEGS][0] + BASE_RTT_MS / 2
            send_t = max(send_t, ack_proxy)
            pacing_t = max(pacing_t, send_t)
        sends.append((send_t, pid, app))
        arrive = send_t + BASE_RTT_MS / 2
        start = max(arrive, server_free)
        done = start + rng.uniform(0.85, 1.15) / cap_at(start)
        server_free = done
        delivered.append((done, pid))
        pid += 1
    acks, group = [], []
    for (dt, pid_) in delivered:
        group.append(pid_)
        if len(group) >= scenario["ack_every"]:
            acks.append((dt + BASE_RTT_MS / 2 + rng.uniform(0.0, 2.0),
                         group))
            group = []
    if group:
        acks.append((delivered[-1][0] + BASE_RTT_MS / 2, group))
    if scenario["compress"]:
        out, release = [], None
        for (at, g) in acks:
            cycle = at % 400.0
            if 200.0 <= cycle < 350.0:      # held 150 ms of each 400
                hold_until = at - cycle + 350.0
                release = hold_until if release is None else release + 0.05
                out.append((max(hold_until, release), g))
            else:
                release = None
                out.append((at, g))
        acks = sorted(out)
    events = ([(st, "send", (pid_, app)) for (st, pid_, app) in sends]
              + [(at, "ack", g) for (at, g) in acks])
    events.sort(key=lambda e: (e[0], 0 if e[1] == "send" else 1))
    return events, cap_at


def _run_arm(events, cap_at, treatment):
    est = DeliveryRateEstimator(DeliveryRateConfig(
        enabled=True, authenticated_ack=True, window_ms=WINDOW_MS))
    legacy_ewma = None
    legacy_last_ack = -math.inf
    ratios, excess_queue_segs, no_estimate = [], [], 0
    checkpoints = [500.0 + 50.0 * i
                   for i in range(int((DURATION_MS - 500) / 50))]
    ci = 0
    for (t, kind, payload) in events:
        while ci < len(checkpoints) and checkpoints[ci] < t:
            ct = checkpoints[ci]
            ci += 1
            if treatment:
                e = est.estimate(ct)
                e = None if e is None else e / SEG   # segments/ms
            else:
                e = legacy_ewma if ct - legacy_last_ack <= WINDOW_MS \
                    else None
            if e is None:
                no_estimate += 1
            else:
                ratios.append(e / cap_at(ct))
                excess_queue_segs.append(
                    max(0.0, e - cap_at(ct)) * BASE_RTT_MS)
        if t > DURATION_MS:
            break
        if kind == "send":
            pid_, app = payload
            if treatment:
                est.on_send(pid_, SEG, t, app_limited=app)
        else:
            if treatment:
                est.on_ack(payload, t)
            else:
                interval = max(t - legacy_last_ack, 0.05)
                legacy_last_ack = t
                sample = len(payload) / interval
                legacy_ewma = sample if legacy_ewma is None else \
                    legacy_ewma + (sample - legacy_ewma) / 8.0
    return ratios, excess_queue_segs, no_estimate, len(checkpoints)


def paired_model(seed: int = 20261218, trials: int = 60) -> dict:
    scenarios = {
        # name: send_mult, ack_every, compress, app_phase, cap_drop
        "bulk_paced_ack2":      dict(send_mult=1.5, ack_every=2,
                                     compress=False, app_phase=None,
                                     cap_drop=None),
        "bulk_ack_compression": dict(send_mult=1.5, ack_every=2,
                                     compress=True, app_phase=None,
                                     cap_drop=None),
        "app_limited_after_bulk": dict(send_mult=1.5, ack_every=2,
                                       compress=False, app_phase=1200.0,
                                       cap_drop=None),
        "capacity_drop_bulk":   dict(send_mult=1.5, ack_every=2,
                                     compress=False, app_phase=None,
                                     cap_drop=1500.0),
        "app_limited_and_capacity_drop": dict(
            send_mult=1.5, ack_every=2, compress=False,
            app_phase=1200.0, cap_drop=1200.0),
    }
    out = {"seed": seed, "trials": trials,
           "label": "seeded emulation, not WAN", "scenarios": {}}
    for name, sc in scenarios.items():
        pooled = {"legacy": [[], [], 0, 0], "treatment": [[], [], 0, 0]}
        for tr in range(trials):
            draw = random.Random(seed * 100003 + tr)
            capacity = draw.uniform(0.5, 2.0)      # segments/ms
            events, cap_at = _events(draw, sc, capacity)
            for arm, treatment in (("legacy", False), ("treatment", True)):
                ratios, excess, no_est, n_cp = _run_arm(
                    events, cap_at, treatment)
                p = pooled[arm]
                p[0] += ratios
                p[1] += excess
                p[2] += no_est
                p[3] += n_cp
        agg = {}
        for arm, (ratios, excess, no_est, n_cp) in pooled.items():
            s = sorted(ratios)
            agg[arm] = {
                "mean_ratio_est_over_true": sum(s) / len(s),
                "mean_abs_rel_err": sum(abs(r - 1) for r in s) / len(s),
                "p95_ratio": s[int(0.95 * (len(s) - 1))],
                "mean_excess_queue_segs_if_cap_from_est":
                    sum(excess) / len(excess),
                "no_estimate_frac": no_est / n_cp,
            }
        out["scenarios"][name] = agg
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
