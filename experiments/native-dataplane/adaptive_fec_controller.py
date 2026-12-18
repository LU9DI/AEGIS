"""Opt-in adaptive FEC parity controller (clean-room, seeded model, not WAN).

Gap: the in-repo FEC study (docs/PROFILE-1GB-FEC-95.md, fec_hop_loss_sim.py)
evaluated only FIXED parity r=1/2/4, found always-on FEC worsens the share of
direct speed in nearly every cell, and named the surviving niche verbatim:
"adaptive r=1 when measured loss+RTT high".  Nothing in the tree decides r
from measured loss/RTT.  This module is that decision only: it emits a parity
count r per block of k data packets; it does not encode, decode, pace, or
touch sender/RACK/TLP/framing/pir_rpc (no wiring).

Semantics
---------
Default ``enabled=False`` is the exact legacy: r=0 always (retransmit only),
feedback is validated then ignored, no estimator state is kept.

Enabled requires ``authenticated_feedback=True`` at construction (the loss/RTT
counts must come from the authenticated ACK/control path); enabling without
it raises.  Per-epoch feedback that is not authenticated is ignored and
counted -- it can never raise (or lower) r, so a forged loss report cannot
make the sender burn bandwidth/CPU on parity, and a forged clean report
cannot strip parity either.

Control law (per feedback epoch, EWMA of authenticated loss rate):
  * desired r = 0 unless EWMA loss >= loss_on AND EWMA RTT >= rtt_on_ms
    (parity only pays when retransmission is both likely and expensive);
  * r = 1 in that regime, r = 2 only at EWMA loss >= loss_r2_on;
  * hysteresis: once on, r drops to 0 only below loss_off (< loss_on) or
    rtt_off_ms (< rtt_on_ms); r=2 drops to 1 only below loss_r2_off;
  * r moves at most one step per ``cooldown_epochs`` epochs (anti-flap);
  * hard caps: r <= max_r and r/k <= max_overhead_fraction;
  * epochs with < min_samples authenticated packets do not move the EWMA;
  * stale feedback (no usable epoch for > stale_epochs ticks) decays r to 0:
    parity is never kept on old evidence (fail-closed toward legacy).

Invalid config/inputs raise ValueError (fail-closed).  This is a controller
model, not a codec: GF encode CPU (measured in-repo at ~14% of a core at
1 Gb/s for r=2, naive scalar), block-completion wait, and any WAN behaviour
are explicitly NOT modelled or claimed.
"""
from __future__ import annotations

import json
import math
import random
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class FecConfig:
    enabled: bool = False
    authenticated_feedback: bool = False
    k: int = 32                      # data packets per FEC block
    max_r: int = 2                   # parity cap per block
    max_overhead_fraction: float = 0.10   # r/k hard cap
    loss_on: float = 0.01            # EWMA loss to consider r>=1
    loss_off: float = 0.003          # hysteresis: r->0 below this
    loss_r2_on: float = 0.04         # EWMA loss to consider r=2
    loss_r2_off: float = 0.025       # hysteresis: r=2->1 below this
    rtt_on_ms: float = 50.0          # parity only if retx is expensive
    rtt_off_ms: float = 25.0
    ewma_alpha: float = 0.3
    min_samples: int = 200           # authenticated packets per usable epoch
    cooldown_epochs: int = 2         # min epochs between r steps
    stale_epochs: int = 4            # ticks w/o usable feedback -> r=0

    def __post_init__(self) -> None:
        if not isinstance(self.k, int) or isinstance(self.k, bool) or self.k < 2:
            raise ValueError("k must be an int >= 2")
        if not isinstance(self.max_r, int) or isinstance(self.max_r, bool) \
                or not 0 <= self.max_r <= self.k:
            raise ValueError("max_r must be an int in [0, k]")
        if not 0.0 < self.max_overhead_fraction <= 1.0:
            raise ValueError("max_overhead_fraction must be in (0, 1]")
        if not 0.0 <= self.loss_off < self.loss_on < self.loss_r2_on <= 1.0:
            raise ValueError("need 0 <= loss_off < loss_on < loss_r2_on <= 1")
        if not self.loss_on <= self.loss_r2_off < self.loss_r2_on:
            raise ValueError("need loss_on <= loss_r2_off < loss_r2_on")
        if not 0.0 <= self.rtt_off_ms < self.rtt_on_ms:
            raise ValueError("need 0 <= rtt_off_ms < rtt_on_ms")
        if not 0.0 < self.ewma_alpha <= 1.0:
            raise ValueError("ewma_alpha must be in (0, 1]")
        if self.min_samples < 1 or self.cooldown_epochs < 0 \
                or self.stale_epochs < 1:
            raise ValueError("min_samples/stale_epochs >= 1, cooldown >= 0")
        if self.enabled and not self.authenticated_feedback:
            raise ValueError(
                "enabling adaptive FEC requires authenticated_feedback=True "
                "(loss/RTT counts must come from authenticated ACK/control)")

    @property
    def r_cap(self) -> int:
        return min(self.max_r, int(self.max_overhead_fraction * self.k))


@dataclass(frozen=True)
class Decision:
    r: int
    reason: str
    ewma_loss: float | None
    ewma_rtt_ms: float | None


class AdaptiveFecController:
    def __init__(self, config: FecConfig | None = None) -> None:
        self.config = config or FecConfig()
        self._r = 0
        self._ewma_loss: float | None = None
        self._ewma_rtt: float | None = None
        self._epochs_since_step = 10 ** 9
        self._stale_ticks = 0
        self.unauthenticated_ignored = 0
        self.insufficient_ignored = 0
        self.steps = 0

    @property
    def r(self) -> int:
        return self._r if self.config.enabled else 0

    def _decision(self, reason: str) -> Decision:
        if not self.config.enabled:
            return Decision(0, "off_legacy", None, None)
        return Decision(self._r, reason, self._ewma_loss, self._ewma_rtt)

    @staticmethod
    def _validate(sent, lost, rtt_ms) -> None:
        for v in (sent, lost):
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError("sent/lost must be non-negative ints")
        if lost > sent:
            raise ValueError("lost cannot exceed sent")
        if isinstance(rtt_ms, bool) or not isinstance(rtt_ms, (int, float)) \
                or not math.isfinite(rtt_ms) or rtt_ms < 0:
            raise ValueError("rtt_ms must be a finite non-negative number")

    def _desired_r(self) -> int:
        c = self.config
        loss, rtt = self._ewma_loss, self._ewma_rtt
        if self._r == 0:
            if loss < c.loss_on or rtt < c.rtt_on_ms:
                return 0
        else:
            if loss < c.loss_off or rtt < c.rtt_off_ms:
                return 0
        if self._r >= 2:
            return 2 if loss >= c.loss_r2_off else 1
        return 2 if loss >= c.loss_r2_on else 1

    def observe_epoch(self, sent: int, lost: int, rtt_ms: float,
                      *, authenticated: bool) -> Decision:
        """Consume one epoch of authenticated loss/RTT counts; return r."""
        self._validate(sent, lost, rtt_ms)
        if not self.config.enabled:
            return self._decision("off_legacy")   # exact legacy, no state
        if not authenticated:
            self.unauthenticated_ignored += 1
            return self._decision("unauthenticated_ignored")
        if sent < self.config.min_samples:
            self.insufficient_ignored += 1
            return self._decision("insufficient_samples")
        a = self.config.ewma_alpha
        rate = lost / sent
        self._ewma_loss = rate if self._ewma_loss is None \
            else (1 - a) * self._ewma_loss + a * rate
        self._ewma_rtt = float(rtt_ms) if self._ewma_rtt is None \
            else (1 - a) * self._ewma_rtt + a * float(rtt_ms)
        self._stale_ticks = 0
        self._epochs_since_step += 1
        desired = min(self._desired_r(), self.config.r_cap)
        if desired == self._r:
            return self._decision("hold")
        if self._epochs_since_step < self.config.cooldown_epochs:
            return self._decision("cooldown_hold")
        self._r += 1 if desired > self._r else -1   # one step at a time
        self._epochs_since_step = 0
        self.steps += 1
        return self._decision("step_up" if desired > self._r - 1
                              else "step_down")

    def tick_no_feedback(self) -> Decision:
        """One epoch passed with no usable feedback; stale evidence decays."""
        if not self.config.enabled:
            return self._decision("off_legacy")
        self._stale_ticks += 1
        self._epochs_since_step += 1
        if self._stale_ticks > self.config.stale_epochs and self._r > 0:
            self._r = 0
            self.steps += 1
            return self._decision("stale_decay_to_legacy")
        return self._decision("no_feedback_hold")


# ---------------------------------------------------------------------------
# Seeded paired model (emulation, NOT WAN).  Per block of k=32 data packets,
# loss draws for data + up-to-2 parity + retransmission positions are
# pre-generated once per trial and shared identically by all four arms
# (legacy r=0, always r=1, always r=2, adaptive).  A block completes in
# 1 RTT if lost_data <= r - lost_parity (parity recovers it), else the
# missing data is retransmitted (+1 RTT; +1 more if a retx draw also loses).
# Wire = k + r + retransmitted.  The adaptive arm gets authenticated epoch
# feedback (data sent/lost, scenario RTT) every epoch_blocks blocks, applied
# from the next epoch -- so adaptation lag is inside the measurement.
# Not modelled: GF encode CPU, block-completion wait, congestion response to
# parity bytes, queueing.  At a saturated bottleneck the wire-overhead %
# below is a direct goodput tax; that is reported, not hidden.
# ---------------------------------------------------------------------------

_K = 32
_EPOCH_BLOCKS = 25
_BLOCKS = 2000


def _loss_draws(rng: random.Random, scenario: dict) -> list[list[bool]]:
    """Pre-generate per-block loss booleans: k data + 2 parity + k retx."""
    kind = scenario["kind"]
    blocks: list[list[bool]] = []
    bad = False
    for b in range(_BLOCKS):
        if kind == "iid":
            p = scenario["p"]
        elif kind == "spike_then_clean":
            p = scenario["p_hi"] if b < 0.3 * _BLOCKS else scenario["p_lo"]
        elif kind == "oscillating":
            epoch = b // _EPOCH_BLOCKS
            p = scenario["p_hi"] if (epoch // 10) % 2 == 0 else scenario["p_lo"]
        elif kind == "burst":
            p = None  # Gilbert-Elliott below
        else:  # pragma: no cover
            raise ValueError(kind)
        row = []
        for _ in range(2 * _K + 2):
            if kind == "burst":
                if bad:
                    row.append(rng.random() < scenario["p_loss_bad"])
                    if rng.random() < scenario["p_bad_to_good"]:
                        bad = False
                else:
                    row.append(rng.random() < scenario["p_loss_good"])
                    if rng.random() < scenario["p_good_to_bad"]:
                        bad = True
            else:
                row.append(rng.random() < p)
        blocks.append(row)
    return blocks


def _run_arm(draws, arm: str, rtt_ms: float) -> dict:
    ctrl = AdaptiveFecController(FecConfig(
        enabled=True, authenticated_feedback=True)) if arm == "adaptive" \
        else None
    lat: list[float] = []
    wire = 0
    retx_blocks = 0
    r_sum = 0
    epoch_sent = epoch_lost = 0
    for b, row in enumerate(draws):
        r = {"legacy": 0, "always1": 1, "always2": 2}.get(arm)
        if arm == "adaptive":
            r = ctrl.r
        r_sum += r
        lost_data = sum(row[:_K])
        lost_parity = sum(row[_K:_K + r])
        missing = lost_data - max(0, r - lost_parity)
        wire += _K + r
        if missing <= 0:
            lat.append(1.0)
        else:
            retx_blocks += 1
            wire += missing
            retx_lost = sum(row[_K + 2:_K + 2 + missing])
            lat.append(2.0 if retx_lost == 0 else 3.0)
            if retx_lost:
                wire += retx_lost
        epoch_sent += _K
        epoch_lost += lost_data
        if ctrl is not None and (b + 1) % _EPOCH_BLOCKS == 0:
            ctrl.observe_epoch(epoch_sent, epoch_lost, rtt_ms,
                               authenticated=True)
            epoch_sent = epoch_lost = 0
    lat.sort()
    n = len(lat)
    return {
        "mean_latency_rtt": sum(lat) / n,
        "p95_latency_rtt": lat[min(n - 1, int(0.95 * n))],
        "wire_overhead_pct": 100.0 * (wire - n * _K) / (n * _K),
        "retx_block_pct": 100.0 * retx_blocks / n,
        "mean_r": r_sum / n,
    }


SCENARIOS = {
    # name: (params, rtt_ms) -- rtt only gates the adaptive arm / labels cost
    "low_loss_low_rtt": ({"kind": "iid", "p": 0.001}, 20.0),
    "low_loss_high_rtt": ({"kind": "iid", "p": 0.001}, 120.0),
    "high_loss_high_rtt": ({"kind": "iid", "p": 0.03}, 120.0),
    "very_high_loss_high_rtt": ({"kind": "iid", "p": 0.08}, 120.0),
    "high_loss_low_rtt": ({"kind": "iid", "p": 0.03}, 20.0),
    "burst_loss_high_rtt": ({"kind": "burst", "p_loss_good": 0.001,
                             "p_loss_bad": 0.5, "p_good_to_bad": 0.01,
                             "p_bad_to_good": 0.2}, 120.0),
    "spike_then_clean": ({"kind": "spike_then_clean", "p_hi": 0.05,
                          "p_lo": 0.001}, 120.0),
    "oscillating_loss": ({"kind": "oscillating", "p_hi": 0.03,
                          "p_lo": 0.001}, 120.0),
}


def run_paired_model(seed: int = 20261218, trials: int = 10) -> dict:
    out = {"seed": seed, "trials": trials, "k": _K,
           "blocks_per_trial": _BLOCKS, "epoch_blocks": _EPOCH_BLOCKS,
           "model": "seeded paired emulation, NOT WAN; no GF CPU, no "
                    "block-completion wait, no congestion response",
           "scenarios": {}}
    for name, (params, rtt_ms) in SCENARIOS.items():
        arms: dict[str, list[dict]] = {a: [] for a in
                                       ("legacy", "always1", "always2",
                                        "adaptive")}
        for t in range(trials):
            rng = random.Random(seed + zlib.crc32(name.encode()) % 100000 + t)
            draws = _loss_draws(rng, params)
            for arm in arms:
                arms[arm].append(_run_arm(draws, arm, rtt_ms))
        out["scenarios"][name] = {
            "rtt_ms": rtt_ms,
            **{arm: {m: sum(r[m] for r in rows) / len(rows) for m in rows[0]}
               for arm, rows in arms.items()},
        }
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
