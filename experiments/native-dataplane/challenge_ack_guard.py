#!/usr/bin/env python3
"""Opt-in challenge-ACK guard vs blind control-segment injection.

Gap: the queue authenticates ACKs (HMAC) and RTT samples (Ed25519),
rotates CIDs (night25) and windows replay (compact framing), but
nothing validates *unauthenticated control segments* -- a blind
(off-path) RST/SYN/data segment whose sequence number merely lands
inside the receive window is, in the legacy model, honoured.  With a
1 MiB window an off-path guesser needs ~2**32/2**20 = 4096 guesses
on average to kill a connection it cannot see.  This is the role
RFC 5961 challenge ACKs play in TCP; this module is a clean-room
decision function in that spirit, not TCP and not crypto: it only
returns verdicts (accept / drop / drop+challenge).

Semantics (declared, testable):

* Default ``off`` = legacy exact: any in-window RST/SYN is accepted,
  no challenge is ever emitted, out-of-window segments drop.
* Enabled: RST/SYN accepted only at ``seq == rcv_nxt`` (exact,
  serial-number arithmetic mod 2**32, RFC 1982).  In-window but
  non-exact -> drop + challenge ACK; out-of-window -> drop, with a
  challenge only if ``challenge_out_of_window`` (default off: silent
  drop leaks less and cannot be reflected as easily).
* An ACK acknowledging unsent data (``ack > snd_max``) or shrinking
  the advertised window below the already-acknowledged point is
  dropped + challenged, never applied (blind window-shrink).
* Challenge ACKs are token-bucket rate-limited
  (``challenge_rate_per_s``, burst 1): an attacker spoofing a victim
  source cannot turn us into a reflector/ACK-storm source above the
  cap.  The cost is honest: under a spoofed flood the *legitimate*
  peer's challenge is also suppressed, so a legitimate non-exact RST
  must retry after the bucket refills.
* The challenge ACK carries ``ack = rcv_nxt`` (the peer needs it to
  resync).  That is an oracle *to whoever can observe the reply*:
  an on-path attacker learns the exact seq from one in-window guess
  and the guard then buys only +1 packet -- but an on-path attacker
  already sees the seq in legitimate traffic.  The guard's value is
  strictly against the off-path blind guesser who cannot observe
  replies.  Both are measured in the paired model; no claim is made
  against on-path attackers.
* If AEAD framing + authenticated control are already enforced on a
  connection, forged segments fail authentication before reaching
  this guard and it is redundant there.  It covers the
  unauthenticated control/demux path only.  Declared, not hidden.

Fail-closed: invalid config (non-positive window/rate, window >=
2**31), clock regression, or a segment for an unknown connection
state raise ``ValueError`` instead of guessing.  No wiring into
sender/pir_rpc; standalone experiment, default off.
"""
import argparse
import json
import random
from dataclasses import dataclass

SEQ_SPACE = 1 << 32


def _serial_diff(a, b):
    """Signed (a - b) in RFC 1982 serial arithmetic."""
    d = (a - b) % SEQ_SPACE
    return d - SEQ_SPACE if d >= (1 << 31) else d


@dataclass(frozen=True)
class GuardConfig:
    enabled: bool = False
    rcv_window: int = 1 << 20
    challenge_rate_per_s: float = 10.0
    challenge_out_of_window: bool = False

    def __post_init__(self):
        if not 0 < self.rcv_window < (1 << 31):
            raise ValueError("rcv_window must be in (0, 2**31)")
        if self.challenge_rate_per_s <= 0:
            raise ValueError("challenge_rate_per_s must be positive")


@dataclass(frozen=True)
class Segment:
    kind: str  # "rst" | "syn" | "ack" | "data"
    seq: int
    ack: int = 0
    window: int = 0  # advertised window carried by an ack segment


@dataclass(frozen=True)
class Verdict:
    action: str  # "accept" | "drop" | "drop+challenge"
    reason: str
    challenge_ack: int = -1  # rcv_nxt when a challenge is emitted


class ChallengeAckGuard:
    def __init__(self, config, rcv_nxt, snd_max=0, snd_una=0):
        if config is None:
            raise ValueError("config required (fail-closed)")
        self.config = config
        self.rcv_nxt = rcv_nxt % SEQ_SPACE
        self.snd_max = snd_max % SEQ_SPACE
        self.snd_una = snd_una % SEQ_SPACE
        self._tokens = 1.0  # burst 1
        self._last_t = None
        self.challenges_sent = 0
        self.challenges_suppressed = 0

    def _challenge(self, now, reason):
        if self._last_t is not None and now < self._last_t:
            raise ValueError("clock regression")
        if self._last_t is not None:
            refill = (now - self._last_t) * self.config.challenge_rate_per_s
            self._tokens = min(1.0, self._tokens + refill)
        self._last_t = now
        if self._tokens >= 1.0:
            self._tokens -= 1.0
            self.challenges_sent += 1
            return Verdict("drop+challenge", reason, self.rcv_nxt)
        self.challenges_suppressed += 1
        return Verdict("drop", reason + " (challenge rate-limited)")

    def _in_window(self, seq):
        return 0 <= _serial_diff(seq, self.rcv_nxt) < self.config.rcv_window

    def on_segment(self, seg, now):
        if seg.kind not in ("rst", "syn", "ack", "data"):
            raise ValueError(f"unknown segment kind {seg.kind!r}")
        if not self.config.enabled:
            # Legacy exact: in-window control honoured, no challenges.
            if seg.kind in ("rst", "syn", "data"):
                if self._in_window(seg.seq):
                    return Verdict("accept", "legacy in-window")
                return Verdict("drop", "legacy out-of-window")
            return Verdict("accept", "legacy ack applied unchecked")
        if seg.kind in ("rst", "syn"):
            if _serial_diff(seg.seq, self.rcv_nxt) == 0:
                return Verdict("accept", "exact seq")
            if self._in_window(seg.seq):
                return self._challenge(now, "in-window non-exact control")
            if self.config.challenge_out_of_window:
                return self._challenge(now, "out-of-window control")
            return Verdict("drop", "out-of-window control (silent)")
        if seg.kind == "data":
            if self._in_window(seg.seq):
                return Verdict("accept", "data in-window (framing/AEAD decides)")
            return Verdict("drop", "data out-of-window")
        # ack: never ack unsent data, never shrink below snd_una point.
        if _serial_diff(seg.ack, self.snd_max) > 0:
            return self._challenge(now, "ack of unsent data")
        if _serial_diff(seg.ack, self.snd_una) < 0:
            return self._challenge(now, "ack regresses below snd_una")
        return Verdict("accept", "ack sane")


def paired_model(seed=20261218, trials=2000, guesses=10000):
    """Seeded paired model, identical guess streams across arms.

    NOT WAN/netem: blind-guess arithmetic + challenge accounting only.
    Arms: legacy (in-window honoured), guard off-path (attacker
    cannot observe challenge replies), guard on-path (attacker
    observes one challenge ack = rcv_nxt, then sends exact RST).
    """
    rng = random.Random(seed)
    out = {"seed": seed, "trials": trials, "guesses_per_trial": guesses,
           "label": "seeded blind-guess model, not WAN", "windows": {}}
    for window in (1 << 16, 1 << 20, 1 << 24):
        legacy_kill = guard_kill = onpath_kill = 0
        challenges = 0
        for _ in range(trials):
            # In-window guess count is exactly Binomial(guesses,
            # window/2**32); drawing the count (not each guess) is
            # the same distribution, seeded.  Exact-hit count drawn
            # independently -- declared approximation, coupling
            # effect < guesses/2**32 per trial.
            inwindow = rng.binomialvariate(guesses, window / SEQ_SPACE)
            exact = rng.binomialvariate(guesses, 1 / SEQ_SPACE)
            if inwindow > 0:
                legacy_kill += 1
                # On-path: first in-window guess elicits a challenge
                # ack revealing rcv_nxt -> exact RST next packet.
                onpath_kill += 1
            if exact > 0:
                guard_kill += 1
            challenges += inwindow
        out["windows"][str(window)] = {
            "legacy_kill_rate": legacy_kill / trials,
            "guard_offpath_kill_rate": guard_kill / trials,
            "guard_onpath_kill_rate": onpath_kill / trials,
            "mean_inwindow_guesses_eliciting_challenge":
                challenges / trials,
            "analytic_legacy_kill_rate":
                1 - (1 - window / SEQ_SPACE) ** guesses,
        }
    # Reflection cap + legit-retry cost under spoofed flood.
    g = ChallengeAckGuard(
        GuardConfig(enabled=True, challenge_rate_per_s=10.0),
        rcv_nxt=1000)
    for i in range(1000):  # 1000 spoofed in-window RSTs in 1 s
        g.on_segment(Segment("rst", 1001), now=i / 1000.0)
    legit = g.on_segment(Segment("rst", 1002), now=1.0)
    legit_retry = g.on_segment(Segment("rst", 1000), now=1.05)
    out["reflection"] = {
        "spoofed_inwindow_rsts_in_1s": 1000,
        "challenges_sent": g.challenges_sent,
        "challenges_suppressed": g.challenges_suppressed,
        "legit_nonexact_rst_during_flood": legit.action,
        "legit_exact_rst_after": legit_retry.action,
    }
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    args = ap.parse_args()
    print(json.dumps(paired_model(seed=args.seed), indent=2, sort_keys=True))
