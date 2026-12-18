"""Opt-in Proportional Rate Reduction (PRR, RFC 6937-style) recovery model.

Status: experiment only.  Nothing in the sender, RACK, TLP, DSACK-undo or
``pir_rpc`` imports this module.  ``enabled=False`` (the default) is the
labelled legacy baseline: cwnd is cut to ssthresh immediately at recovery
entry and every ACK may release ``max(0, ssthresh - pipe)`` new segments,
which bursts when a cumulative ACK drops ``pipe`` far below ssthresh.

Idea: during a loss-recovery episode the sender should emit roughly
``ssthresh`` new segments spread *proportionally to ACK arrivals* over the
episode, instead of dumping the whole reopened window on the first ACKs
that report the hole filled.  PRR tracks ``prr_delivered`` (segments newly
ACKed since recovery entry) and ``prr_out`` (segments sent since entry):

* ``pipe > ssthresh``: cumulative send target is
  ``ceil(prr_delivered * ssthresh / recover_fs)`` where ``recover_fs`` is
  the flight size at entry; ``sndcnt`` is the gap to that target.
* ``pipe <= ssthresh`` (PRR-SSRB branch): send at most the newly delivered
  count, bounded by the reopened window ``ssthresh - pipe`` plus what this
  ACK just freed -- i.e. slow-start-like growth, never a window dump.

Fail-closed: enabling requires ``authenticated_ack=True`` (the delivered
count drives emission, so a forged ACK stream is a send-rate oracle; the
intended source is the merged ACK-HMAC channel).  Invalid config, negative
delivered/pipe, or ACKs outside a recovery episode raise ``ValueError``;
nothing silently falls back to a larger send allowance.

Non-claims: labelled emulation only.  No WAN, 95%, ZK or anonymity claim.
Burst sizes in the paired model are consequences of stated ACK-batch
assumptions, not measurements.  Pacing is already merged and can absorb
release bursts at the wire; PRR's remaining value (ACK-clock proportionality
when pacing is off/quantised, cwnd accounting during recovery) must be
arbitrated before any wiring.  PRR also emits *later* than legacy: that
latency cost is measured, not hidden.
"""
from __future__ import annotations

import json
import math
import random
import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class PrrConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    max_burst_per_ack: int = 16

    def validate(self) -> None:
        if not isinstance(self.enabled, bool) or not isinstance(
            self.authenticated_ack, bool
        ):
            raise ValueError("flags must be bool")
        if (
            not isinstance(self.max_burst_per_ack, int)
            or isinstance(self.max_burst_per_ack, bool)
            or self.max_burst_per_ack < 1
        ):
            raise ValueError("max_burst_per_ack must be a positive int")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "PRR requires authenticated ACKs (delivered count drives emission)"
            )


class PrrRecovery:
    """One sender's recovery-episode send allowance.  Segments are ints."""

    def __init__(self, config: PrrConfig | None = None) -> None:
        self.config = config or PrrConfig()
        self.config.validate()
        self._in_recovery = False
        self._recover_fs = 0
        self._ssthresh = 0
        self._prr_delivered = 0
        self._prr_out = 0

    @property
    def in_recovery(self) -> bool:
        return self._in_recovery

    @property
    def prr_delivered(self) -> int:
        return self._prr_delivered

    @property
    def prr_out(self) -> int:
        return self._prr_out

    def begin_recovery(self, flight_size: int, ssthresh: int) -> None:
        for name, v in (("flight_size", flight_size), ("ssthresh", ssthresh)):
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise ValueError(f"{name} must be a positive int")
        if ssthresh > flight_size:
            raise ValueError("ssthresh must not exceed flight_size at entry")
        if self._in_recovery:
            raise ValueError("already in recovery; end the episode first")
        self._in_recovery = True
        self._recover_fs = flight_size
        self._ssthresh = ssthresh
        self._prr_delivered = 0
        self._prr_out = 0

    def end_recovery(self) -> None:
        if not self._in_recovery:
            raise ValueError("not in recovery")
        self._in_recovery = False

    def on_ack(self, delivered: int, pipe: int) -> int:
        """Return how many new segments this ACK may release (>= 0)."""
        if not self._in_recovery:
            raise ValueError("ACK outside recovery episode")
        for name, v in (("delivered", delivered), ("pipe", pipe)):
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if not self.config.enabled:
            # Legacy baseline: window already cut to ssthresh; dump the gap.
            return max(0, self._ssthresh - pipe)
        self._prr_delivered += delivered
        if pipe > self._ssthresh:
            target = math.ceil(
                self._prr_delivered * self._ssthresh / self._recover_fs
            )
            sndcnt = max(0, target - self._prr_out)
        else:
            # SSRB: at most the newly delivered count, and never beyond
            # the reopened window including what this ACK freed.
            sndcnt = min(delivered, max(0, self._ssthresh - pipe + delivered))
        sndcnt = min(sndcnt, self.config.max_burst_per_ack)
        self._prr_out += sndcnt
        return sndcnt


def _episode(rng: random.Random, enabled: bool, flight: int, ssthresh: int) -> dict:
    """One emulated recovery episode under a seeded ACK-batch process.

    ACKs arrive in batches of 1..8 newly-delivered (ACKed or SACKed)
    segments; once ~1/6 of the flight is delivered, the retransmission
    fills the hole: that ACK newly delivers only 1 segment (the rest was
    already counted when SACKed, per RFC 6937 accounting) but ``pipe``
    drops by a further ~58% of the flight at once as the cumulative ACK
    covers the SACKed data -- the classic legacy window-dump trigger.
    Batches then resume.  Metrics: largest single-ACK burst, ACKs needed
    to emit ``ssthresh`` new segments (None if never), total emitted.
    """
    rec = PrrRecovery(
        PrrConfig(enabled=enabled, authenticated_ack=True, max_burst_per_ack=10**9)
        if enabled
        else PrrConfig()
    )
    rec.begin_recovery(flight, ssthresh)
    pipe, acked, emitted, acks = flight, 0, 0, 0
    max_burst, acks_to_ssthresh = 0, None
    hole_filled = False
    while acked < flight:
        if not hole_filled and acked >= flight // 6:
            delivered, pipe_drop = 1, min(int(flight * 0.58), pipe)
            hole_filled = True
        else:
            delivered = min(rng.randint(1, 8), flight - acked)
            pipe_drop = delivered
        acked += delivered
        pipe -= pipe_drop
        acks += 1
        snd = rec.on_ack(delivered, pipe)
        pipe += snd
        emitted += snd
        max_burst = max(max_burst, snd)
        if acks_to_ssthresh is None and emitted >= ssthresh:
            acks_to_ssthresh = acks
    rec.end_recovery()
    return {
        "max_burst": max_burst,
        "acks_to_emit_ssthresh": acks_to_ssthresh,
        "emitted_total": emitted,
        "acks_total": acks,
    }


def paired_model(seed: int = 20261218, trials: int = 2000) -> dict:
    """Seeded paired emulation (NOT WAN): legacy vs PRR, same ACK streams."""
    flight, ssthresh = 120, 60
    out = {}
    for label, enabled in (("legacy", False), ("prr", True)):
        rows = [
            _episode(random.Random(seed + t), enabled, flight, ssthresh)
            for t in range(trials)
        ]
        reached = [r["acks_to_emit_ssthresh"] for r in rows
                   if r["acks_to_emit_ssthresh"] is not None]
        out[label] = {
            "max_burst_p50": statistics.median(r["max_burst"] for r in rows),
            "max_burst_p95": sorted(r["max_burst"] for r in rows)[int(0.95 * trials)],
            "acks_to_emit_ssthresh_p50": (
                statistics.median(reached) if reached else None
            ),
            "frac_never_emit_ssthresh": 1 - len(reached) / trials,
            "emitted_total_p50": statistics.median(
                r["emitted_total"] for r in rows
            ),
        }
    return {
        "model": "seeded emulation, not WAN",
        "seed": seed,
        "trials": trials,
        "flight": flight,
        "ssthresh": ssthresh,
        "ack_batch": "uniform 1..8 per ACK, plus one cumulative ACK of "
        "~40% of flight after 1/3 ACKed (hole fill)",
        **out,
    }


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
