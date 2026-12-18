#!/usr/bin/env python3
"""Opt-in Accurate-ECN-style feedback gate (clean-room, not TCP).

Gap: the merged AQM experiment (``aqm_codel.py``) already models ECN
marking with a DCTCP-style alpha response, and the night queue added
CUBIC/BBR/LEDBAT controllers -- but every one of them consumes the
marking signal as if the sender knew the *fraction* of marked packets.
Classic ECN feedback (RFC 3168 ECE flag) does not carry that fraction:
it is one bit per ACK, so the only safe classic response is binary --
halve cwnd once per window if any mark was seen, however few packets
were marked.  At large cwnd that collapses throughput under even a
tiny marking rate (P(any mark in window) -> 1), and ACK decimation /
aggregation (night15) makes the bit even less informative.  Accurate
ECN (RFC 9768) fixes the feedback channel: the receiver reports
cumulative counters of ECT and CE packets received, so the sender can
compute the marked fraction per window and respond proportionally
(DCTCP-style ``cwnd *= 1 - alpha/2``).

This module is a standalone decision function in that spirit, not a
wire format and not wired into sender/RACK/TLP/pir_rpc:

* Default ``off`` = legacy exact (labelled hypothesis of the classic
  response): counters are ignored entirely; if the ECE flag was seen
  in the window, cwnd is halved once; otherwise cwnd is unchanged by
  this gate.  (AIMD increase stays the caller's business in both modes.)
* Enabled: per window, deltas of the cumulative ECT/CE packet counters
  (serial arithmetic modulo ``counter_modulus``, default 2**24 like
  AccECN's 24-bit counters) give ``F = ce_delta / acked_packets``
  capped to [0, 1]; ``alpha = (1-g)*alpha + g*F`` (g = 1/16, DCTCP);
  verdict factor ``1 - alpha/2``.
* Fail-closed cross-checks (any failure latches ``fallback_classic``
  and applies the classic halving for that window, never less):
  - ECE flag set but ``ce_delta == 0`` (inconsistent receiver);
  - ``ce_delta > acked_packets`` (impossible count);
  - counter delta beyond half the modulus (regression / replay);
  - bleaching: ``ect_delta + ce_delta`` far below ``acked_packets``
    while the sender sent ECT -- a middlebox stripped the codepoint,
    so absence of marks is uninformative; verdict flags
    ``ecn_bleached`` and ECN credit stops (classic/loss response only).
* Enabling requires ``authenticated_ack=True``: unauthenticated
  counters are an oracle both ways -- inflate CE to throttle the flow,
  deflate CE to cheat congestion response.  Intended source is the
  merged ACK-HMAC path.  Note authentication proves the *receiver*
  sent the counters; it does not prove the receiver counted honestly
  (see paired model: a receiver that suppresses both ECE and counters
  is undetectable here -- that needs a path nonce, out of scope).

The paired model below is a seeded window-level emulation (binomial
marking per window, queue-proxy marking curve) -- not WAN, not netem,
no hosts.  No WAN/95%/ZK/anonymity claim; the 95% goal is speed vs
surface, and this gate if anything *adds* counter bytes per ACK.
"""
import argparse
import json
import math
import random
from dataclasses import dataclass

DEFAULT_MODULUS = 1 << 24


@dataclass(frozen=True)
class AccurateEcnConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    alpha_gain: float = 1.0 / 16.0       # DCTCP g
    counter_modulus: int = DEFAULT_MODULUS
    bleach_tolerance: float = 0.05       # allowed missing-ECT fraction
    min_window_packets: int = 4          # below this, F is too coarse

    def validate(self):
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling accurate ECN requires authenticated_ack=True "
                "(unauthenticated counters are a throttle/cheat oracle)")
        if not (0.0 < self.alpha_gain <= 0.5):
            raise ValueError("alpha_gain out of range (0, 0.5]")
        if self.counter_modulus < 256 or (
                self.counter_modulus & (self.counter_modulus - 1)):
            raise ValueError("counter_modulus must be a power of two >= 256")
        if not (0.0 <= self.bleach_tolerance < 0.5):
            raise ValueError("bleach_tolerance out of range [0, 0.5)")
        if self.min_window_packets < 1:
            raise ValueError("min_window_packets must be >= 1")


@dataclass(frozen=True)
class WindowFeedback:
    """One window of feedback as the sender sees it."""
    acked_packets: int          # packets newly acked this window
    ece_seen: bool              # classic ECE flag seen this window
    ect_counter: int = 0        # cumulative ECT packets at receiver
    ce_counter: int = 0         # cumulative CE packets at receiver
    sent_ect: bool = True       # sender marked this window's packets ECT


@dataclass(frozen=True)
class EcnVerdict:
    factor: float               # multiply cwnd by this (<= 1)
    alpha: float
    marked_fraction: float | None
    fallback_classic: bool
    ecn_bleached: bool
    reason: str


class AccurateEcnGate:
    def __init__(self, config: AccurateEcnConfig | None = None):
        self.config = config or AccurateEcnConfig()
        self.config.validate()
        self.alpha = 0.0
        self._prev_ect = None
        self._prev_ce = None
        self._fallback_latched = False
        self._bleached = False
        self.windows = 0
        self.fallback_windows = 0

    # -- helpers ------------------------------------------------------
    def _delta(self, now, prev):
        d = (now - prev) % self.config.counter_modulus
        if d > self.config.counter_modulus // 2:
            return None          # regression / replay / ambiguous wrap
        return d

    @staticmethod
    def _check_counter(name, value, modulus):
        if not isinstance(value, int) or isinstance(value, bool) \
                or not (0 <= value < modulus):
            raise ValueError(f"{name} counter out of range")

    def _classic(self, fb, reason, bleached=False):
        self.fallback_windows += 1
        return EcnVerdict(
            factor=0.5 if fb.ece_seen else 1.0,
            alpha=self.alpha, marked_fraction=None,
            fallback_classic=True, ecn_bleached=bleached, reason=reason)

    # -- main entry ---------------------------------------------------
    def on_window(self, fb: WindowFeedback) -> EcnVerdict:
        if not isinstance(fb.acked_packets, int) \
                or isinstance(fb.acked_packets, bool) \
                or fb.acked_packets < 0:
            raise ValueError("acked_packets must be a non-negative int")
        self.windows += 1

        if not self.config.enabled:
            # Legacy exact: counters ignored, binary ECE response.
            return EcnVerdict(
                factor=0.5 if fb.ece_seen else 1.0, alpha=0.0,
                marked_fraction=None, fallback_classic=False,
                ecn_bleached=False, reason="legacy_ece")

        mod = self.config.counter_modulus
        self._check_counter("ect", fb.ect_counter, mod)
        self._check_counter("ce", fb.ce_counter, mod)

        if self._prev_ect is None:
            # First report only establishes the baseline; no fraction
            # can be computed, so respond classically this window.
            self._prev_ect, self._prev_ce = fb.ect_counter, fb.ce_counter
            return self._classic(fb, "counter_baseline")

        d_ect = self._delta(fb.ect_counter, self._prev_ect)
        d_ce = self._delta(fb.ce_counter, self._prev_ce)
        self._prev_ect, self._prev_ce = fb.ect_counter, fb.ce_counter

        if d_ect is None or d_ce is None:
            self._fallback_latched = True
            return self._classic(fb, "counter_regression")
        if self._fallback_latched:
            return self._classic(fb, "fallback_latched",
                                 bleached=self._bleached)
        if fb.acked_packets == 0:
            if d_ce or d_ect:
                self._fallback_latched = True
                return self._classic(fb, "counters_without_acks")
            return EcnVerdict(1.0, self.alpha, None, False,
                              self._bleached, "empty_window")
        if d_ce > fb.acked_packets:
            self._fallback_latched = True
            return self._classic(fb, "ce_exceeds_acked")
        if fb.ece_seen and d_ce == 0:
            self._fallback_latched = True
            return self._classic(fb, "ece_without_ce_count")
        if fb.sent_ect:
            accounted = d_ect + d_ce
            missing = 1.0 - accounted / fb.acked_packets
            if missing > self.config.bleach_tolerance:
                # Codepoint stripped on path: absence of CE proves
                # nothing. Stop ECN credit, flag it, classic only.
                self._bleached = True
                self._fallback_latched = True
                return self._classic(fb, "ecn_bleached", bleached=True)

        if fb.acked_packets < self.config.min_window_packets:
            # Fraction too coarse to trust; classic response, alpha kept.
            return self._classic(fb, "window_too_small")

        frac = min(1.0, d_ce / fb.acked_packets)
        g = self.config.alpha_gain
        self.alpha = (1.0 - g) * self.alpha + g * frac
        return EcnVerdict(
            factor=1.0 - self.alpha / 2.0, alpha=self.alpha,
            marked_fraction=frac, fallback_classic=False,
            ecn_bleached=False, reason="accurate_fraction")


# ----------------------------------------------------------------------
# Paired seeded model (window-level emulation, NOT WAN)
# ----------------------------------------------------------------------

def _run_arm(mode, seed, windows=400, bdp=100.0, cwnd0=100.0,
             cwnd_cap=400.0, mark_curve="queue", fixed_p=0.0,
             cheat="none", bleach=False, step_at=None, step_p=0.5):
    """One arm. mode: 'legacy' | 'accurate'. Same seed per arm."""
    rng = random.Random(seed)
    gate = AccurateEcnGate(AccurateEcnConfig(
        enabled=(mode == "accurate"), authenticated_ack=True))
    cwnd = cwnd0
    ect_cum = ce_cum = 0
    cwnd_hist, queue_hist = [], []
    bleached_seen = fallback_seen = False
    for w in range(windows):
        sent = max(1, int(round(cwnd)))
        if mark_curve == "queue":
            queue = max(0.0, cwnd - bdp)
            p = min(0.8, max(0.0, (queue - 10.0) / 50.0))
        else:
            p = fixed_p
        if step_at is not None and w >= step_at:
            p = step_p
        marks = sum(1 for _ in range(sent) if rng.random() < p)
        ece = marks > 0
        if bleach:
            # Middlebox strips ECT and CE: receiver sees Not-ECT.
            ect_cum += 0
            ce_cum += 0
            ece = False
        elif cheat == "counters_only":
            ect_cum += sent          # CE folded into ECT, ECE honest
        elif cheat == "all":
            ect_cum += sent
            ece = False             # ECE suppressed too: undetectable
        else:
            ect_cum += sent - marks
            ce_cum += marks
        fb = WindowFeedback(
            acked_packets=sent, ece_seen=ece,
            ect_counter=ect_cum % DEFAULT_MODULUS,
            ce_counter=ce_cum % DEFAULT_MODULUS, sent_ect=True)
        verdict = gate.on_window(fb)
        bleached_seen = bleached_seen or verdict.ecn_bleached
        fallback_seen = fallback_seen or (
            verdict.fallback_classic
            and verdict.reason not in ("counter_baseline",
                                       "window_too_small"))
        cwnd = min(cwnd_cap, max(2.0, cwnd * verdict.factor + 1.0))
        cwnd_hist.append(cwnd)
        queue_hist.append(max(0.0, cwnd - bdp))
    tail = cwnd_hist[windows // 2:]
    qtail = queue_hist[windows // 2:]
    return {
        "mean_cwnd_tail": round(sum(tail) / len(tail), 2),
        "mean_queue_tail": round(sum(qtail) / len(qtail), 2),
        "final_cwnd": round(cwnd, 2),
        "alpha_final": round(gate.alpha, 4),
        "fallback_seen": fallback_seen,
        "bleached_seen": bleached_seen,
    }


def paired_model(seed=20261218, trials=40):
    """Seeded paired scenarios; identical seeds across arms."""
    def scenario(name, **kw):
        arms = {}
        for mode in ("legacy", "accurate"):
            runs = [_run_arm(mode, seed + t, **kw) for t in range(trials)]
            arms[mode] = {
                k: (round(sum(r[k] for r in runs) / trials, 3)
                    if isinstance(runs[0][k], (int, float))
                    and not isinstance(runs[0][k], bool)
                    else any(r[k] for r in runs))
                for k in runs[0]}
        return {"scenario": name, **arms}

    return {
        "label": "seeded window-level emulation, not WAN/netem",
        "seed": seed, "trials_per_arm": trials,
        "scenarios": [
            scenario("aqm_queue_marking_bdp100"),
            scenario("fixed_low_marking_p0.01", mark_curve="fixed",
                     fixed_p=0.01),
            scenario("fixed_marking_p0.10", mark_curve="fixed",
                     fixed_p=0.10),
            scenario("abrupt_step_p0_to_0.5_at_w200", mark_curve="fixed",
                     fixed_p=0.0, step_at=200, step_p=0.5),
            scenario("cheat_counters_only_ece_honest",
                     cheat="counters_only"),
            scenario("cheat_all_ece_and_counters", cheat="all"),
            scenario("middlebox_bleaching", bleach=True),
            scenario("small_cwnd10_queue", cwnd0=10.0, bdp=10.0),
        ],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=40)
    args = ap.parse_args()
    print(json.dumps(paired_model(args.seed, args.trials), indent=2))


if __name__ == "__main__":
    main()
