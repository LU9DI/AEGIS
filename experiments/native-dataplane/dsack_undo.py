"""Opt-in DSACK spurious-retransmission detection + cwnd undo (model).

Gap this addresses: the sender experiments react to every loss signal the
same way -- halve cwnd -- and never learn whether the retransmission was
spurious (the original segment was merely reordered/delayed, or the RTO
fired early; the night11 RTO model measured spurious timeouts at
0.1--2.05% of flights under jitter/spikes).  RACK, the adaptive reorder
guard and TLP all try to *avoid* spurious retransmits, but once one fires
the cwnd collapse is permanent until AIMD climbs back.  Classic TCP solves
the recovery half with DSACK (RFC 2883: the receiver reports duplicate
segments in the first SACK block) plus Eifel/DSACK undo (RFC 3522/4015:
if a DSACK proves a retransmitted segment was already delivered, restore
the pre-loss cwnd/ssthresh once).  ``grep -ri 'dsack|eifel'`` over src/,
docs/ and experiments/ returns zero hits: neither half exists here.

Scope limits (non-claims): seeded round-based emulation only.  No WAN, no
real hosts, no 95%/ZK/anonymity claim, no wiring into the sender/RACK/TLP
experiments or ``pir_rpc``.  Default is OFF: disabled, a loss event halves
cwnd exactly as today and DSACKs are ignored.  Fail-closed: enabling undo
requires an authenticated ACK channel (the merged ACK-HMAC work) -- an
unauthenticated DSACK is a cwnd-inflation oracle, so the config refuses to
enable without it; stale, straddling or repeat DSACKs never restore, and a
restore never exceeds the pre-loss snapshot, so even a forged DSACK that
somehow passes authentication can at most undo one real reduction per
loss flight, never inflate above it.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass

__all__ = ["DsackConfig", "DsackBlock", "ReceiverDsack", "SenderUndo",
           "UndoResult", "paired_model"]

MIN_CWND = 4.0
DSACK_BLOCK_BYTES = 8      # two 32-bit edges, RFC 2883 first SACK block
SEGMENT_BYTES = 1200       # bulk segment payload assumed for overhead math


def _check_range(start: object, end: object) -> tuple[int, int]:
    for name, v in (("start", start), ("end", end)):
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError(f"range {name} must be a non-negative int")
    if end <= start:  # type: ignore[operator]
        raise ValueError("range end must exceed start")
    return int(start), int(end)  # type: ignore[arg-type]


@dataclass(frozen=True)
class DsackConfig:
    """Undo policy.  ``enabled=False`` (default) = legacy, DSACK ignored."""

    enabled: bool = False
    # Undo trusts the DSACK to restore cwnd; without ACK authentication
    # (merged ACK-HMAC slice) anyone on path can forge that trust.
    authenticated_ack: bool = False
    restore_fraction: float = 1.0   # share of the reduction restored, (0, 1]

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) \
                or not isinstance(self.authenticated_ack, bool):
            raise ValueError("enabled/authenticated_ack must be bool")
        if isinstance(self.restore_fraction, bool) \
                or not isinstance(self.restore_fraction, (int, float)) \
                or not math.isfinite(self.restore_fraction) \
                or not 0 < self.restore_fraction <= 1:
            raise ValueError("restore_fraction must be in (0, 1]")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "DSACK undo requires authenticated_ack=True (fail-closed: "
                "unauthenticated DSACK is a cwnd-inflation oracle)")


@dataclass(frozen=True)
class DsackBlock:
    """Duplicate range reported in the first SACK block (RFC 2883)."""

    start: int
    end: int

    def __post_init__(self) -> None:
        _check_range(self.start, self.end)


class ReceiverDsack:
    """Receiver half: report a segment that arrives already-delivered.

    Tracks the cumulative ACK point and SACKed ranges.  A segment fully or
    partly below the cumulative point, or overlapping a SACKed range, is a
    duplicate: the duplicate subrange is what the DSACK block carries.
    New data yields ``None`` (ordinary SACK, not modelled here).
    """

    def __init__(self) -> None:
        self._cum_ack = 0
        self._sacked: list[tuple[int, int]] = []

    def note_cumulative(self, cum_ack: int) -> None:
        _check_range(0, max(cum_ack, 1))
        if cum_ack < self._cum_ack:
            raise ValueError("cumulative ACK must not regress")
        self._cum_ack = cum_ack
        self._sacked = [(s, e) for s, e in self._sacked if e > cum_ack]

    def note_sacked(self, start: int, end: int) -> None:
        self._sacked.append(_check_range(start, end))

    def on_segment(self, start: int, end: int) -> DsackBlock | None:
        start, end = _check_range(start, end)
        dup: tuple[int, int] | None = None
        if start < self._cum_ack:
            dup = (start, min(end, self._cum_ack))
        else:
            for s, e in self._sacked:
                lo, hi = max(start, s), min(end, e)
                if lo < hi:
                    dup = (lo, hi)
                    break
        return DsackBlock(*dup) if dup else None


@dataclass(frozen=True)
class UndoResult:
    restored: bool
    reason: str
    cwnd: float
    ssthresh: float


@dataclass
class _PendingLoss:
    flight_id: int
    snapshot_cwnd: float
    snapshot_ssthresh: float
    retransmitted: tuple[tuple[int, int], ...]
    undone: bool = False


class SenderUndo:
    """Sender half: snapshot on loss response, restore once on proof.

    Legacy behaviour (default, and whenever no valid DSACK arrives) is the
    existing response: ``ssthresh = cwnd/2``, ``cwnd = max(MIN_CWND,
    cwnd/2)``.  A DSACK restores only if it names the current loss flight,
    lies wholly inside a range retransmitted in that flight, and no undo
    has fired for that flight yet.  A newer loss event supersedes the
    pending one, so a late DSACK for an old flight is stale and rejected.
    """

    def __init__(self, config: DsackConfig, cwnd: float,
                 ssthresh: float) -> None:
        config.validate()
        for name, v in (("cwnd", cwnd), ("ssthresh", ssthresh)):
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be positive and finite")
        self.config = config
        self.cwnd = float(cwnd)
        self.ssthresh = float(ssthresh)
        self._pending: _PendingLoss | None = None
        self.undos = 0

    def on_loss_event(self, flight_id: int,
                      retransmitted: tuple[tuple[int, int], ...]) -> None:
        if isinstance(flight_id, bool) or not isinstance(flight_id, int) \
                or flight_id < 0:
            raise ValueError("flight_id must be a non-negative int")
        ranges = tuple(_check_range(s, e) for s, e in retransmitted)
        if not ranges:
            raise ValueError("a loss event must retransmit at least one range")
        self._pending = _PendingLoss(flight_id, self.cwnd, self.ssthresh,
                                     ranges)
        self.ssthresh = max(MIN_CWND, self.cwnd / 2)
        self.cwnd = max(MIN_CWND, self.cwnd / 2)

    def on_dsack(self, flight_id: int, block: DsackBlock) -> UndoResult:
        def reject(reason: str) -> UndoResult:
            return UndoResult(False, reason, self.cwnd, self.ssthresh)

        if not self.config.enabled:
            return reject("disabled")
        p = self._pending
        if p is None:
            return reject("no pending loss flight")
        if flight_id != p.flight_id:
            return reject("stale flight")
        if p.undone:
            return reject("already undone for this flight")
        if not any(s <= block.start and block.end <= e
                   for s, e in p.retransmitted):
            return reject("dsack range not retransmitted in this flight")
        frac = float(self.config.restore_fraction)
        target = self.cwnd + frac * (p.snapshot_cwnd - self.cwnd)
        # Hard cap: never above the pre-loss snapshot, whatever arrives.
        self.cwnd = max(self.cwnd, min(target, p.snapshot_cwnd))
        self.ssthresh = max(self.ssthresh,
                            min(p.snapshot_ssthresh, p.snapshot_cwnd))
        p.undone = True
        self.undos += 1
        return UndoResult(True, "spurious retransmit proven by dsack",
                          self.cwnd, self.ssthresh)


# --------------------------------------------------------------------------
# Paired seeded model: identical per-round event draws for both arms.
# Steady-state AIMD bulk sender, one round = one RTT, bottleneck capacity
# in segments/round.  A spurious event (reorder / early RTO) and a real
# loss event both trigger the halving; only the spurious one produces a
# genuine DSACK one round later.  The forged regime hands the attacker a
# DSACK after every real loss (authentication assumed broken) to bound the
# damage: completion may flatter, excess-over-capacity exposes the cost.
# --------------------------------------------------------------------------

@dataclass
class _Arm:
    rounds: int = 0
    delivered: float = 0.0
    excess: float = 0.0        # segment-rounds sent above capacity (queue)
    loss_events: int = 0
    spurious_events: int = 0
    undos: int = 0
    false_undos: int = 0
    dsack_blocks: int = 0
    cwnd_sum: float = 0.0


def _run_arm(enabled: bool, draws: list[float], *, target: float,
             capacity: float, p_spurious: float, p_real: float,
             forged: bool) -> _Arm:
    sender = SenderUndo(
        DsackConfig(enabled=enabled, authenticated_ack=True),
        cwnd=capacity / 2, ssthresh=capacity)
    arm = _Arm()
    flight = 0
    due: list[tuple[int, int, bool]] = []  # (round, flight_id, genuine)
    for rnd, u in enumerate(draws):
        for _, fid, genuine in [d for d in due if d[0] == rnd]:
            arm.dsack_blocks += 1
            res = sender.on_dsack(fid, DsackBlock(0, 1))
            if res.restored:
                arm.undos += 1
                if not genuine:
                    arm.false_undos += 1
        due = [d for d in due if d[0] > rnd]
        sent = sender.cwnd
        delivered = min(sent, capacity)
        arm.delivered += delivered
        arm.excess += max(0.0, sent - capacity)
        arm.cwnd_sum += sent
        arm.rounds = rnd + 1
        if arm.delivered >= target:
            break
        # AIMD increase: ~+1 segment per RTT in congestion avoidance,
        # bounded by the merged inflight-cap idea (1.2x BDP here); without
        # a cap cwnd grows without bound above capacity and the loss
        # events become the only limiter, which would flatter undo.
        sender.cwnd = min(1.2 * capacity,
                          sender.cwnd + (delivered / sent if sent else 0.0))
        if u < p_spurious + p_real:
            spurious = u < p_spurious
            flight += 1
            sender.on_loss_event(flight, ((0, 1),))
            arm.loss_events += 1
            if spurious:
                arm.spurious_events += 1
                due.append((rnd + 1, flight, True))
            elif forged:
                due.append((rnd + 1, flight, False))
    else:
        raise RuntimeError("arm did not complete within the draw budget")
    return arm


REGIMES = {
    # name: (p_spurious, p_real, forged_dsack)
    "clean": (0.0, 0.0, False),
    "reorder_spurious_2pct": (0.02, 0.002, False),
    "reorder_spurious_0.5pct": (0.005, 0.002, False),
    "real_loss_2pct": (0.0, 0.02, False),
    "mixed_1pct_1pct": (0.01, 0.01, False),
    "forged_dsack_real_loss_2pct": (0.0, 0.02, True),
}


def paired_model(seed: int = 20261218, target_segments: float = 300_000,
                 capacity: float = 100.0) -> dict:
    rng = random.Random(seed)
    draws = [rng.random() for _ in range(200_000)]
    out: dict = {"seed": seed, "target_segments": target_segments,
                 "capacity_segments_per_round": capacity,
                 "model": "seeded round-based AIMD emulation, not WAN",
                 "regimes": {}}
    for name, (p_spur, p_real, forged) in REGIMES.items():
        arms = {}
        for label, enabled in (("legacy_no_undo", False),
                               ("dsack_undo", True)):
            a = _run_arm(enabled, draws, target=target_segments,
                         capacity=capacity, p_spurious=p_spur,
                         p_real=p_real, forged=forged)
            arms[label] = {
                "rounds": a.rounds,
                "mean_cwnd": round(a.cwnd_sum / a.rounds, 2),
                "loss_events": a.loss_events,
                "spurious_events": a.spurious_events,
                "undos": a.undos,
                "false_undos": a.false_undos,
                "excess_segment_rounds": round(a.excess, 1),
                "dsack_overhead_pct": round(
                    100 * a.dsack_blocks * DSACK_BLOCK_BYTES
                    / (target_segments * SEGMENT_BYTES), 5),
            }
        leg, new = arms["legacy_no_undo"], arms["dsack_undo"]
        arms["completion_rounds_ratio_undo_over_legacy"] = round(
            new["rounds"] / leg["rounds"], 4)
        out["regimes"][name] = arms
    return out


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2))
