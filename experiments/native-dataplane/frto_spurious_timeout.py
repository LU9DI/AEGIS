"""Opt-in spurious-timeout (F-RTO-style, RFC 5682 spirit) detection + undo.

Status: experiment only. Nothing in the sender, RACK/TLP, PRR, SACK or
``pir_rpc`` imports this module. ``enabled=False`` (the default) is the
labelled legacy baseline: on RTO, ``ssthresh=max(flight/2,2)``,
``cwnd=1``, slow-start regrowth, no restore ever. That baseline is a
model assumption, not a verified description of current wire behaviour.
``grep -ri 'f-rto|5682'`` over the local checkout src/docs/experiments
and queued night manifests at base ``87ac3b7`` returns 0 hits. DSACK
undo (night12) covers spurious *fast retransmit* (duplicate-ACK
triggered); the RTO estimator (night11) sets the timer. Neither asks,
after the timer already fired, whether it fired spuriously -- a delay
spike longer than the RTO collapses cwnd to 1 even though every
original segment was merely late, and legacy then pays a full
slow-start regrowth for a loss that never happened.

Detection rule (causality, Eifel-style timing): on RTO, snapshot
``(cwnd, ssthresh)``, collapse as legacy, retransmit the oldest
unacked segment ``[rtx_start, rtx_end)``. An ACK is proof of a
spurious timeout only if BOTH hold:

* coverage: ``ack > rtx_end`` -- it cumulatively acks original data
  beyond the single retransmitted segment; and
* causality: it arrives ``< min_rtt`` after the retransmit was sent,
  so it cannot have been triggered by that retransmit (a real hole
  filled by the retransmit releases buffered data only after >= 1 RTT,
  producing an identical-looking ACK jump, but later).

On proof: restore ``cwnd``/``ssthresh`` to the snapshot (hard cap =
snapshot, never above pre-RTO state), once per RTO episode, and emit
``rto_backoff_hint=True`` so the night11 estimator can raise the RTO
instead of re-firing on the next spike. Anything else -- ACK covering
only the retransmit, ACK at/after ``min_rtt``, no ACK within
``detect_window_rtt * min_rtt`` -- is inconclusive/real loss: legacy
slow start stands, snapshot discarded. No probe segment is sent, so
the mechanism costs zero extra wire bytes; its price is state and the
restore burst (cwnd 1 -> snapshot on one ACK) pacing must absorb.

Fail-closed: enabling requires ``authenticated_ack=True`` (a forged
early ACK covering unsent-to-receiver data is a cwnd-restore oracle;
intended source is the merged ACK-HMAC channel). ACKs beyond
``snd_max`` (acking data never sent), non-monotonic clocks, invalid
snapshots and a second restore from one episode raise ``ValueError``
or return no action -- never a larger window.

Non-claims: labelled emulation only. No WAN, 95%, ZK or anonymity
claim. Honest negatives are in the paired model: spurious timeouts
whose ACK lands at/after ``min_rtt`` (or is lost) are missed and pay
full legacy regrowth; a stale (overestimated) ``min_rtt`` after a path
change makes a real hole-fill ACK look causal, restoring cwnd into
real loss; detection does nothing for real loss itself; and repeated
spikes loop unless the RTO estimator consumes the backoff hint.
"""
from __future__ import annotations

import json
import math
import random
import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class FrtoConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    detect_window_rtt: float = 2.0  # snapshot lifetime, in min_rtt units
    max_consecutive_restores: int = 3  # then force legacy + estimator fix

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(
            self.authenticated_ack, bool
        ):
            raise ValueError("enabled/authenticated_ack must be bool")
        if self.enabled and not self.authenticated_ack:
            raise ValueError("enabling F-RTO requires authenticated_ack=True")
        if isinstance(self.detect_window_rtt, bool) or not isinstance(
            self.detect_window_rtt, (int, float)
        ) or not 1.0 <= float(self.detect_window_rtt) <= 4.0:
            raise ValueError("detect_window_rtt must be in [1, 4]")
        if isinstance(self.max_consecutive_restores, bool) or not isinstance(
            self.max_consecutive_restores, int
        ) or not 1 <= self.max_consecutive_restores <= 8:
            raise ValueError("max_consecutive_restores must be in [1, 8]")


@dataclass(frozen=True)
class RtoOutcome:
    cwnd: float
    ssthresh: float
    retransmit: tuple[int, int]  # [start, end) segment range to resend
    snapshot_kept: bool


@dataclass(frozen=True)
class AckOutcome:
    action: str  # "restore" | "legacy" | "inconclusive" | "expired"
    cwnd: float
    ssthresh: float
    rto_backoff_hint: bool = False
    burst_segments: float = 0.0  # instant cwnd jump pacing must absorb


class FrtoGate:
    """One sender-side episode state machine. Segment units throughout."""

    def __init__(self, config: FrtoConfig | None = None) -> None:
        self.config = config or FrtoConfig()
        self.config.validate()
        self._snap: tuple[float, float] | None = None
        self._rtx_end: int | None = None
        self._snd_max: int | None = None
        self._rtx_sent_at: float | None = None
        self._min_rtt: float | None = None
        self._consecutive_restores = 0
        self._last_now: float | None = None

    def _clock(self, now: float) -> None:
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or not math.isfinite(float(now)):
            raise ValueError("now must be a finite number")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        self._last_now = float(now)

    def on_rto(self, *, cwnd: float, ssthresh: float, flight: int,
               oldest_unacked: int, snd_max: int, min_rtt: float,
               now: float) -> RtoOutcome:
        self._clock(now)
        for name, v in (("cwnd", cwnd), ("ssthresh", ssthresh),
                        ("min_rtt", min_rtt)):
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(float(v)) or float(v) <= 0:
                raise ValueError(f"{name} must be positive finite")
        for name, v in (("flight", flight), ("oldest_unacked", oldest_unacked),
                        ("snd_max", snd_max)):
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(f"{name} must be int")
        if flight < 1 or snd_max <= oldest_unacked \
                or snd_max - oldest_unacked != flight:
            raise ValueError("flight must equal snd_max - oldest_unacked >= 1")
        legacy_ssthresh = max(flight / 2.0, 2.0)
        keep = bool(self.config.enabled) and \
            self._consecutive_restores < self.config.max_consecutive_restores
        if keep:
            self._snap = (float(cwnd), float(ssthresh))
            self._rtx_end = oldest_unacked + 1
            self._snd_max = snd_max
            self._rtx_sent_at = float(now)
            self._min_rtt = float(min_rtt)
        else:
            self._clear()
        return RtoOutcome(cwnd=1.0, ssthresh=legacy_ssthresh,
                          retransmit=(oldest_unacked, oldest_unacked + 1),
                          snapshot_kept=keep)

    def _clear(self) -> None:
        self._snap = self._rtx_end = self._snd_max = None
        self._rtx_sent_at = self._min_rtt = None

    def on_ack(self, *, ack: int, cwnd: float, ssthresh: float,
               now: float) -> AckOutcome:
        self._clock(now)
        if isinstance(ack, bool) or not isinstance(ack, int):
            raise ValueError("ack must be int")
        if self._snap is None:
            return AckOutcome("legacy", float(cwnd), float(ssthresh))
        assert self._rtx_end is not None and self._snd_max is not None
        assert self._rtx_sent_at is not None and self._min_rtt is not None
        if ack > self._snd_max:
            self._clear()
            raise ValueError("ACK beyond snd_max: acking unsent data")
        elapsed = float(now) - self._rtx_sent_at
        if elapsed > self.config.detect_window_rtt * self._min_rtt:
            self._clear()
            self._consecutive_restores = 0
            return AckOutcome("expired", float(cwnd), float(ssthresh))
        if ack <= self._rtx_end:
            # Covers at most the retransmit: real-loss shaped. Keep the
            # snapshot briefly (a later ACK may still prove causality
            # only if it arrives < min_rtt, checked below), else expiry.
            if elapsed + 1e-9 >= self._min_rtt:
                self._clear()
                self._consecutive_restores = 0
                return AckOutcome("legacy", float(cwnd), float(ssthresh))
            return AckOutcome("inconclusive", float(cwnd), float(ssthresh))
        if elapsed + 1e-9 >= self._min_rtt:
            # Identical ACK jump a hole-fill would produce: ambiguous.
            self._clear()
            self._consecutive_restores = 0
            return AckOutcome("inconclusive", float(cwnd), float(ssthresh))
        snap_cwnd, snap_ssthresh = self._snap
        self._clear()
        self._consecutive_restores += 1
        return AckOutcome(
            "restore", snap_cwnd, snap_ssthresh, rto_backoff_hint=True,
            burst_segments=max(0.0, snap_cwnd - float(cwnd)))


def _legacy_rounds(cwnd0: int, backlog: int) -> float:
    """RTT rounds to send backlog regrowing 1,2,4,... capped at cwnd0."""
    sent, cwnd, rounds = 0, 1, 0
    while sent < backlog:
        sent += min(cwnd, backlog - sent)
        rounds += 1
        cwnd = min(cwnd * 2, cwnd0)
    return float(rounds)


def _restored_rounds(cwnd0: int, backlog: int, ack_at: float) -> float:
    return ack_at + math.ceil(backlog / cwnd0)


def paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    """Seeded paired emulation, labelled assumptions, RTT = 1 unit.

    Same draws both arms. Mix: 40% spurious (delay spike, all originals
    late, covering ACK lands Uniform(0.05, 1.5) RTT after the RTO
    retransmit), 40% real loss with buffered data beyond the hole
    (hole-fill ACK jump lands at the true RTT, Uniform(0.7, 1.3) while
    the gate's min_rtt estimate is 1.0 -- stale after a path change),
    20% spurious but covering ACK lost (next ACK >= 2 RTT: expired).
    Backlog 8*cwnd0 segments, cwnd0 Uniform{16..64}. Legacy pays
    slow-start regrowth; detected F-RTO restores at ACK time. A false
    positive (real loss, true RTT < estimated min_rtt) also restores:
    counted as risk, and its time 'gain' is reported separately so it
    cannot masquerade as benefit.
    """
    rng = random.Random(seed)
    rows = {"spurious": [], "real": [], "spurious_ack_lost": []}
    det = fp = 0
    bursts: list[float] = []
    for _ in range(trials):
        cwnd0 = rng.randint(16, 64)
        backlog = 8 * cwnd0
        legacy = _legacy_rounds(cwnd0, backlog)
        u = rng.random()
        if u < 0.40:
            ack_at = rng.uniform(0.05, 1.5)
            if ack_at < 1.0:
                det += 1
                bursts.append(cwnd0 - 1)
                frto = _restored_rounds(cwnd0, backlog, ack_at)
            else:
                frto = legacy
            rows["spurious"].append((legacy, frto))
        elif u < 0.80:
            true_rtt = rng.uniform(0.7, 1.3)
            if true_rtt < 1.0:
                fp += 1
                bursts.append(cwnd0 - 1)
                frto = _restored_rounds(cwnd0, backlog, true_rtt)
            else:
                frto = legacy
            rows["real"].append((legacy, frto))
        else:
            rows["spurious_ack_lost"].append((legacy, legacy))

    def agg(pairs: list[tuple[float, float]]) -> dict:
        if not pairs:
            return {"n": 0}
        leg = [a for a, _ in pairs]
        new = [b for _, b in pairs]
        return {"n": len(pairs),
                "legacy_p50_rtt": round(statistics.median(leg), 3),
                "frto_p50_rtt": round(statistics.median(new), 3),
                "legacy_mean_rtt": round(statistics.fmean(leg), 3),
                "frto_mean_rtt": round(statistics.fmean(new), 3)}

    n_spur = len(rows["spurious"])
    n_real = len(rows["real"])
    return {
        "seed": seed, "trials": trials,
        "model": "seeded paired emulation, not WAN; RTT=1, backlog=8*cwnd0, "
                 "cwnd0 U{16..64}, mix 40/40/20 spurious/real/ack-lost",
        "spurious": agg(rows["spurious"]),
        "real_loss": agg(rows["real"]),
        "spurious_ack_lost": agg(rows["spurious_ack_lost"]),
        "detection_rate_spurious": round(det / n_spur, 4) if n_spur else None,
        "false_positive_rate_real": round(fp / n_real, 4) if n_real else None,
        "restore_burst_segments_mean": round(statistics.fmean(bursts), 2)
        if bursts else None,
        "extra_wire_segments": 0,
    }


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
