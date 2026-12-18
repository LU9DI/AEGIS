"""Opt-in Early Retransmit + Limited Transmit gate (RFC 5827/3042-style).

Status: experiment only. Nothing in the sender, RACK/TLP, PRR, SACK or
``pir_rpc`` imports this module. ``enabled=False`` (the default) is the
labelled legacy baseline: fast retransmit only on the 3rd consecutive
duplicate ACK, and no new data is clocked out by duplicate ACKs. That
baseline is a model assumption, not a verified description of current
wire behaviour. ``grep -ri 'limited transmit|early retransmit'`` over the
local checkout src/docs/experiments and queued night manifests at base
``87ac3b7`` returns 0 hits; TLP (merged, ``PTO=max(10,2*SRTT)``) probes
only after a timer, and RACK needs time/SACK evidence -- neither acts on
the duplicate-ACK stream itself.

Why: with a small flight the legacy rule is unreachable, not just slow.
If the first of 2-3 outstanding segments is lost, at most 1-2 duplicate
ACKs can ever arrive, so recovery waits for TLP/RTO even though the
receiver is already signalling the hole. Two classic, bounded fixes:

* Early Retransmit: for ``flight <= max_er_flight`` (default 4) lower the
  duplicate-ACK threshold to ``min(3, ceil(flight/2))`` (flight 2->1,
  3->2, 4->2). Larger flights keep the legacy threshold of 3.
* Limited Transmit: on each of the first ``max_limited`` (default 2)
  duplicate ACKs below the threshold, clock out one *new* segment if
  unsent data exists, the receiver window allows it, and flight stays
  within ``cwnd + max_limited``. The new segment's arrival generates the
  extra duplicate ACK that can reach the threshold.

Fail-closed: enabling requires ``authenticated_ack=True`` (the
duplicate-ACK count drives retransmits and extra sends, so a forged
duplicate-ACK stream is a spurious-retransmit / window-inflation oracle;
intended source is the merged ACK-HMAC channel). Invalid counts,
``dupack_count`` beyond what the flight could have produced plus limited
sends, or acting while already in recovery (PRR's domain, night16)
raise ``ValueError`` / return no action -- never a larger send.

Non-claims: labelled emulation only. No WAN, 95%, ZK or anonymity claim.
Honest negatives are in the paired model: Early Retransmit fires
spuriously under reordering that legacy would have ridden out; Limited
Transmit is a no-op when app-limited (no unsent data) and otherwise
pushes flight up to ``cwnd+2`` (queueing the pacing layer must absorb);
a lost *tail* segment generates no duplicate ACKs at all, so neither
mechanism helps there -- that remains TLP/RTO territory, unchanged.
Interaction with the adaptive reorder guard, ACK decimation (night15:
fewer duplicate ACKs arrive at all) and RACK must be arbitrated before
any wiring.
"""
from __future__ import annotations

import heapq
import json
import math
import random
import statistics
from dataclasses import dataclass

LEGACY_DUPTHRESH = 3
RTO_RTT = 5.0  # labelled assumption, cf. night11 RTO estimator slice


@dataclass(frozen=True)
class EarlyRetransmitConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    max_er_flight: int = 4
    max_limited: int = 2

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(
            self.authenticated_ack, bool
        ):
            raise ValueError("enabled/authenticated_ack must be bool")
        for name, value in (
            ("max_er_flight", self.max_er_flight),
            ("max_limited", self.max_limited),
        ):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be int")
        if not 2 <= self.max_er_flight <= 8:
            raise ValueError("max_er_flight must be in [2, 8]")
        if not 0 <= self.max_limited <= 2:
            raise ValueError("max_limited must be in [0, 2] (RFC 3042 bound)")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling requires authenticated_ack=True: duplicate-ACK "
                "count drives retransmits/extra sends (fail-closed)"
            )

    def dupthresh(self, flight_segments: int) -> int:
        if not self.enabled or flight_segments > self.max_er_flight:
            return LEGACY_DUPTHRESH
        return min(LEGACY_DUPTHRESH, math.ceil(flight_segments / 2))


@dataclass(frozen=True)
class Decision:
    action: str  # "none" | "limited_transmit" | "fast_retransmit"
    threshold: int
    early: bool  # fast retransmit below the legacy threshold


def _check_int(name: str, value: int, lo: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo:
        raise ValueError(f"{name} must be int >= {lo}")


def on_duplicate_ack(
    cfg: EarlyRetransmitConfig,
    *,
    flight_segments: int,
    dupack_count: int,
    unsent_segments: int,
    cwnd_segments: int,
    rwnd_segments: int,
    limited_sent: int = 0,
    in_recovery: bool = False,
) -> Decision:
    """Decide the sender action for one duplicate-ACK arrival."""
    cfg.validate()
    _check_int("flight_segments", flight_segments, 1)
    _check_int("dupack_count", dupack_count, 1)
    _check_int("unsent_segments", unsent_segments, 0)
    _check_int("cwnd_segments", cwnd_segments, 1)
    _check_int("rwnd_segments", rwnd_segments, 0)
    _check_int("limited_sent", limited_sent, 0)
    if not isinstance(in_recovery, bool):
        raise ValueError("in_recovery must be bool")
    if limited_sent > cfg.max_limited:
        raise ValueError("limited_sent exceeds max_limited")
    # Each outstanding segment after the hole, plus each limited send,
    # can produce at most one duplicate ACK for this hole.
    if dupack_count > flight_segments - 1 + limited_sent:
        raise ValueError("dupack_count impossible for this flight")
    threshold = cfg.dupthresh(flight_segments)
    if in_recovery:
        # Recovery pacing/deflation is PRR's domain (night16); neither
        # mechanism may add sends or re-trigger inside recovery.
        return Decision("none", threshold, False)
    if dupack_count >= threshold:
        return Decision(
            "fast_retransmit", threshold, threshold < LEGACY_DUPTHRESH
        )
    if (
        cfg.enabled
        and dupack_count <= cfg.max_limited
        and limited_sent < cfg.max_limited
        and unsent_segments > 0
        and flight_segments < rwnd_segments
        and flight_segments < cwnd_segments + cfg.max_limited
    ):
        return Decision("limited_transmit", threshold, False)
    return Decision("none", threshold, False)


# --- Paired seeded emulation (labelled, not WAN) -------------------------
# One flight of n segments, spacing 1/n RTT, one-way delay 0.5 RTT.
# Receiver emits a duplicate ACK per out-of-order arrival; a cumulative
# ACK when the hole fills. Sender policy above decides per duplicate
# ACK. Retransmit at RTO_RTT if nothing fired earlier. Duplicate ACKs
# are dropped with p=0.05 via a per-trial flag list shared by both arms
# (paired). Limited sends are new segments arriving 0.5 RTT later.


def _simulate(cfg, *, flight, hole, kind, extent, unsent, drop_flags):
    spacing = 1.0 / flight
    events = []  # (time, seq, kind, payload)
    counter = 0

    def push(t, kind_, payload):
        nonlocal counter
        heapq.heappush(events, (t, counter, kind_, payload))
        counter += 1

    for i in range(flight):
        if kind == "loss" and i == hole:
            continue
        delay = extent * spacing if (kind == "reorder" and i == hole) else 0.0
        push(0.5 + i * spacing + delay, "arrival", i)
    push(RTO_RTT, "rto", None)

    expected = 0
    buffered = set()
    dupacks = 0
    dup_ordinal = 0
    limited_sent = 0
    cur_flight = flight
    unsent_left = unsent
    next_id = flight
    cwnd_excess_seg_rtt = 0.0
    rtx_time = None
    spurious = False
    while events:
        t, _, ev, payload = heapq.heappop(events)
        if ev == "rto":
            if rtx_time is None and kind == "loss":
                rtx_time = t
            break
        if ev == "arrival":
            seg = payload
            if seg == expected:
                expected += 1
                while expected in buffered:
                    buffered.discard(expected)
                    expected += 1
                push(t + 0.5, "cumack", expected)
            elif seg > expected:
                buffered.add(seg)
                push(t + 0.5, "dupack", expected)
            continue
        if ev == "cumack":
            if payload > hole:
                break  # hole filled; episode over
            continue
        # dupack at sender
        if dup_ordinal < len(drop_flags) and drop_flags[dup_ordinal]:
            dup_ordinal += 1
            continue
        dup_ordinal += 1
        dupacks += 1
        d = on_duplicate_ack(
            cfg,
            flight_segments=cur_flight,
            dupack_count=dupacks,
            unsent_segments=unsent_left,
            cwnd_segments=flight,
            rwnd_segments=flight + cfg.max_limited,
            limited_sent=limited_sent,
        )
        if d.action == "fast_retransmit":
            rtx_time = t
            spurious = kind != "loss"
            break
        if d.action == "limited_transmit":
            limited_sent += 1
            unsent_left -= 1
            cur_flight += 1
            cwnd_excess_seg_rtt += max(0, cur_flight - flight) * 1.0
            push(t + 0.5, "arrival", next_id)
            next_id += 1
    return {
        "rtx_time_rtt": rtx_time,
        "spurious": spurious,
        "limited_sent": limited_sent,
        "cwnd_excess_seg_rtt": cwnd_excess_seg_rtt,
        "recovered_by_rto": rtx_time is not None and rtx_time >= RTO_RTT,
    }


def run_paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    rng = random.Random(seed)
    legacy = EarlyRetransmitConfig()
    enabled = EarlyRetransmitConfig(enabled=True, authenticated_ack=True)
    classes = {
        "small_flight_loss": [],
        "large_flight_loss": [],
        "reorder_no_loss": [],
        "tail_loss": [],
        "app_limited_small_loss": [],
    }
    for _ in range(trials):
        cls = rng.choice(list(classes))
        if cls in ("small_flight_loss", "app_limited_small_loss"):
            flight = rng.choice([2, 3, 4])
            hole = rng.randrange(flight - 1)
            kind, extent = "loss", 0
            unsent = 0 if cls == "app_limited_small_loss" else rng.choice([0, 4])
        elif cls == "large_flight_loss":
            flight = rng.choice([8, 16, 32])
            hole = rng.randrange(flight - 1)
            kind, extent, unsent = "loss", 0, rng.choice([0, 8])
        elif cls == "tail_loss":
            flight = rng.choice([2, 3, 4, 8])
            hole = flight - 1
            kind, extent, unsent = "loss", 0, rng.choice([0, 4])
        else:
            flight = rng.choice([3, 4, 8, 16])
            hole = rng.randrange(flight - 1)
            kind, extent = "reorder", rng.choice([1, 2, 3, 4])
            unsent = rng.choice([0, 4])
        drop_flags = [rng.random() < 0.05 for _ in range(64)]
        kw = dict(flight=flight, hole=hole, kind=kind, extent=extent,
                  unsent=unsent, drop_flags=drop_flags)
        classes[cls].append((_simulate(legacy, **kw), _simulate(enabled, **kw)))

    out = {"model": "seeded emulation, not WAN", "seed": seed,
           "trials": trials, "rto_rtt_assumption": RTO_RTT, "classes": {}}
    for cls, pairs in classes.items():
        entry = {}
        for arm, idx in (("legacy", 0), ("enabled", 1)):
            rows = [p[idx] for p in pairs]
            times = [r["rtx_time_rtt"] for r in rows
                     if r["rtx_time_rtt"] is not None]
            entry[arm] = {
                "n": len(rows),
                "rtx_time_rtt_p50": round(statistics.median(times), 3) if times else None,
                "rto_fraction": round(
                    sum(r["recovered_by_rto"] for r in rows) / len(rows), 4),
                "spurious_fraction": round(
                    sum(r["spurious"] for r in rows) / len(rows), 4),
                "limited_sent_mean": round(
                    statistics.mean(r["limited_sent"] for r in rows), 3),
                "cwnd_excess_seg_rtt_mean": round(
                    statistics.mean(r["cwnd_excess_seg_rtt"] for r in rows), 3),
            }
        out["classes"][cls] = entry
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
