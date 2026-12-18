#!/usr/bin/env python3
"""Opt-in optimistic-ACK guard (nonce-chain echo, clean-room).

Gap: AEGIS already authenticates ACKs (HMAC) and the queued ABC slice
bounds cwnd growth per ACK *count*.  Neither proves the receiver
actually got the data.  A legitimate-but-hostile (or buggy) peer can
ACK segments it never received -- or has not received yet, predicting
sequence numbers -- and the sender will grow cwnd, discard its
retransmit buffer, and inject a burst the path never earned
("optimistic ACKing", the classic TCP receiver-cheating attack).
Authentication proves *who* ACKed, not *what arrived*.

This module is a standalone decision/state machine, clean-room, not
a wire format and not wired into sender/RACK/TLP/pir_rpc:

* Default ``off`` = legacy exact (labelled): every cumulative ACK is
  accepted, including ACKs beyond the highest segment sent, and cwnd
  growth is always allowed.  The echo is ignored.
* Enabled: each segment carries an unpredictable nonce (caller draws
  it, e.g. ``secrets.token_bytes``).  The receiver maintains a hash
  chain over the *contiguous* segments it received,
  ``chain_i = SHA256(chain_{i-1} || seq_i || nonce_i)``, and echoes a
  truncation of the chain value at its cumulative ACK point.  The
  sender precomputes the expected echo per seq and only advances the
  cumulative point / allows cwnd growth when the echo matches.
  ACKing the future fails (no such seq / unknown nonce); skipping a
  hole fails (the chain cannot be computed over a missing nonce).
  Invalid ACKs are rejected and counted as strikes; ``strike_limit``
  consecutive strikes freeze cwnd *growth* for ``freeze_ms`` while
  still accepting valid ACKs for delivery, so the guard cannot
  deadlock the connection.
* Retransmissions must reuse the original nonce for the seq, or the
  receiver's chain diverges; a conflicting nonce is refused
  fail-closed.  (Honest cost: a reused nonce lets an on-path observer
  link a retransmit to its original -- see the gate doc.)
* Fail-closed: enabling requires ``authenticated_ack=True``.  Without
  it an on-path observer who can read nonces in flight could forge
  the echo; with it, forging still needs the peer's ACK key.  Invalid
  config/inputs, non-contiguous registration, nonce reuse across
  seqs, clock regression and the tracked-segment cap raise
  ``ValueError`` instead of growing state without bound.

The paired model is a seeded emulation (labelled) -- not WAN, not
netem, no hosts.  No WAN/95%/ZK/anonymity claim.
"""
import argparse
import hashlib
import json
import math
import random
from dataclasses import dataclass

_GENESIS = hashlib.sha256(b"aegis-optimistic-ack-chain-v1").digest()


@dataclass(frozen=True)
class OptimisticAckConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    nonce_bytes: int = 8
    echo_bytes: int = 16
    strike_limit: int = 3
    freeze_ms: float = 1000.0
    max_tracked_segments: int = 65_536
    max_buffered_nonces: int = 4_096

    def validate(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling the optimistic-ACK guard requires "
                "authenticated_ack=True: an on-path observer who "
                "reads nonces in flight must not be able to forge "
                "the chain echo")
        for name, lo, hi in (("nonce_bytes", 4, 32),
                             ("echo_bytes", 8, 32),
                             ("strike_limit", 1, 100),
                             ("max_tracked_segments", 1, 1 << 24),
                             ("max_buffered_nonces", 1, 1 << 20)):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not lo <= v <= hi:
                raise ValueError(f"{name} must be an int in [{lo},{hi}]")
        if not isinstance(self.freeze_ms, (int, float)) \
                or isinstance(self.freeze_ms, bool) \
                or not math.isfinite(self.freeze_ms) \
                or not 0 < self.freeze_ms <= 60_000:
            raise ValueError("freeze_ms must be finite in (0, 60000]")


@dataclass(frozen=True)
class AckDecision:
    accepted: bool
    advanced_segments: int
    cwnd_growth_allowed: bool
    reason: str
    consecutive_strikes: int
    frozen_until_ms: object  # float or None


def _check_seq(seq):
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("seq must be a non-negative int")


def _chain(prev_digest, seq, nonce):
    return hashlib.sha256(
        prev_digest + seq.to_bytes(8, "big") + nonce).digest()


class OptimisticAckGate:
    """Sender side: register sent segments, judge cumulative ACKs."""

    def __init__(self, config=None):
        self.config = config or OptimisticAckConfig()
        self.config.validate()
        self._next_seq = 0
        self._highest_sent = -1
        self._acked = -1
        self._chain = _GENESIS
        self._expected = {}      # seq -> echo bytes (unacked + acked pt)
        self._nonces = {}        # seq -> nonce (unacked only)
        self._seen_nonces = set()
        self._strikes = 0
        self._frozen_until = None
        self._last_now = None
        self.stats = {"sent": 0, "retransmits": 0, "acks_accepted": 0,
                      "acks_rejected": 0, "beyond_sent": 0,
                      "echo_mismatch": 0, "freezes": 0,
                      "growth_frozen_acks": 0}

    def _clock(self, now_ms):
        if not isinstance(now_ms, (int, float)) \
                or isinstance(now_ms, bool) \
                or not math.isfinite(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a finite non-negative number")
        if self._last_now is not None and now_ms < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now_ms

    @property
    def acked_seq(self):
        return self._acked

    @property
    def highest_sent_seq(self):
        return self._highest_sent

    def register_sent(self, seq, nonce, now_ms):
        """Register the next contiguous segment and its nonce."""
        _check_seq(seq)
        self._clock(now_ms)
        if seq != self._next_seq:
            raise ValueError(
                f"segments must register contiguously: expected "
                f"{self._next_seq}, got {seq}")
        if self.stats["sent"] >= self.config.max_tracked_segments:
            raise ValueError("max_tracked_segments cap reached; "
                             "epoch/resync is out of scope, refusing")
        if self.config.enabled:
            if not isinstance(nonce, (bytes, bytearray)) \
                    or len(nonce) != self.config.nonce_bytes:
                raise ValueError(
                    f"nonce must be {self.config.nonce_bytes} bytes")
            nonce = bytes(nonce)
            if nonce in self._seen_nonces:
                raise ValueError("nonce reuse across seqs refused: "
                                 "nonces must be unpredictable and unique")
            self._seen_nonces.add(nonce)
            self._chain = _chain(self._chain, seq, nonce)
            self._expected[seq] = self._chain[:self.config.echo_bytes]
            self._nonces[seq] = nonce
        self._next_seq += 1
        self._highest_sent = seq
        self.stats["sent"] += 1

    def register_retransmit(self, seq, nonce, now_ms):
        """A retransmit must reuse the seq's original nonce."""
        _check_seq(seq)
        self._clock(now_ms)
        if seq > self._highest_sent:
            raise ValueError("retransmit of a segment never sent")
        if self.config.enabled and seq in self._nonces:
            if not isinstance(nonce, (bytes, bytearray)) \
                    or bytes(nonce) != self._nonces[seq]:
                raise ValueError(
                    "retransmit nonce differs from the original: "
                    "the receiver chain would diverge, refusing")
        self.stats["retransmits"] += 1

    def _reject(self, now_ms, reason):
        self._strikes += 1
        self.stats["acks_rejected"] += 1
        self.stats[reason] += 1
        if self._strikes >= self.config.strike_limit:
            self._frozen_until = now_ms + self.config.freeze_ms
            self._strikes = 0
            self.stats["freezes"] += 1
        return AckDecision(False, 0, False, reason, self._strikes,
                           self._frozen_until)

    def on_ack(self, cumulative_seq, echo, now_ms):
        """Judge a cumulative ACK claiming receipt through a seq."""
        _check_seq(cumulative_seq)
        self._clock(now_ms)
        if not self.config.enabled:
            advanced = max(0, cumulative_seq - self._acked)
            self._acked = max(self._acked, cumulative_seq)
            self.stats["acks_accepted"] += 1
            return AckDecision(True, advanced, True,
                               "legacy_off_exact", 0, None)
        if cumulative_seq > self._highest_sent:
            return self._reject(now_ms, "beyond_sent")
        expected = self._expected.get(cumulative_seq)
        if expected is None:
            # Older than the retained acked point: a reordered
            # duplicate we can no longer verify.  Accept as a no-op
            # (never advance, never grow, never strike) rather than
            # punishing honest reordering.
            return AckDecision(True, 0, False, "stale_duplicate",
                               self._strikes, self._frozen_until)
        if not isinstance(echo, (bytes, bytearray)) \
                or bytes(echo) != expected:
            return self._reject(now_ms, "echo_mismatch")
        advanced = max(0, cumulative_seq - self._acked)
        if advanced:
            for seq in [s for s in self._expected
                        if s < cumulative_seq]:
                del self._expected[seq]
                self._nonces.pop(seq, None)
            self._acked = cumulative_seq
        self._strikes = 0
        self.stats["acks_accepted"] += 1
        frozen = self._frozen_until is not None \
            and now_ms < self._frozen_until
        if frozen and advanced:
            self.stats["growth_frozen_acks"] += 1
        return AckDecision(True, advanced,
                           bool(advanced) and not frozen,
                           "verified" if advanced else "duplicate",
                           0, self._frozen_until)


class AckChainReceiver:
    """Receiver side: chain over contiguous segments, emit echoes."""

    def __init__(self, config=None):
        self.config = config or OptimisticAckConfig()
        self.config.validate()
        self._next_seq = 0
        self._chain = _GENESIS
        self._buffered = {}   # seq -> nonce, ahead of the hole
        self._seen = {}       # seq -> nonce, contiguous + buffered

    @property
    def cumulative_seq(self):
        return self._next_seq - 1

    def receive(self, seq, nonce):
        """Record a segment; return (cumulative_seq, echo) or None
        when the segment lands behind a hole and nothing advances."""
        _check_seq(seq)
        if not isinstance(nonce, (bytes, bytearray)) \
                or len(nonce) != self.config.nonce_bytes:
            raise ValueError(
                f"nonce must be {self.config.nonce_bytes} bytes")
        nonce = bytes(nonce)
        prior = self._seen.get(seq)
        if prior is not None:
            if prior != nonce:
                raise ValueError(
                    "conflicting nonce for a seq already received: "
                    "retransmit must reuse the original nonce")
            return None  # exact duplicate, no advance
        if seq > self._next_seq \
                and len(self._buffered) >= self.config.max_buffered_nonces:
            raise ValueError("max_buffered_nonces cap reached")
        self._seen[seq] = nonce
        if seq > self._next_seq:
            self._buffered[seq] = nonce
            return None
        while self._next_seq in self._seen:
            s = self._next_seq
            self._chain = _chain(self._chain, s, self._seen[s])
            self._buffered.pop(s, None)
            self._next_seq += 1
        return (self.cumulative_seq,
                self._chain[:self.config.echo_bytes])


def _pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, max(0, int(q * len(s))))]


def paired_model(seed=20261218, trials=4000):
    """Seeded paired emulation, labelled, not WAN.

    Same draws per arm.  Slow start doubles cwnd per RTT on honest
    ACKs; an optimistic receiver ACKs the whole window instantly,
    every round, before any data could have arrived.  Legacy accepts
    and doubles again within the same RTT; the gate rejects every
    forged echo, so growth waits for real ACKs.  Honest arms pay the
    nonce/echo overhead.  A mixed arm (attack strikes, then honest
    ACKs during the growth freeze) prices the penalty.  Arithmetic
    model of the state machine above, whose accept/reject behaviour
    is unit-tested directly.
    """
    rng = random.Random(seed)
    rounds, iw, seg = 6, 10, 1200
    arms = {k: [] for k in (
        "legacy_optimistic_injected", "gate_optimistic_injected",
        "legacy_optimistic_drops", "gate_optimistic_drops",
        "honest_legacy_ms", "honest_gate_ms", "mixed_gate_ms",
        "hole_discarded_legacy", "hole_discarded_gate")}
    overhead_pct = 100.0 * (8 + 16 / 2) / seg  # nonce + echo/2 segs
    for _ in range(trials):
        rtt = rng.lognormvariate(math.log(80.0), 0.35)
        bdp_segs = rng.lognormvariate(math.log(120.0), 0.5)
        queue_segs = rng.uniform(20.0, 80.0)
        # Segments injected before the first real ACK can return.
        legacy_inj = iw * (2 ** rounds - 1)   # doubles every round
        gate_inj = iw                          # forged ACKs rejected
        cap = bdp_segs + queue_segs
        arms["legacy_optimistic_injected"].append(legacy_inj)
        arms["gate_optimistic_injected"].append(gate_inj)
        arms["legacy_optimistic_drops"].append(max(0.0, legacy_inj - cap))
        arms["gate_optimistic_drops"].append(max(0.0, gate_inj - cap))
        # Honest transfer of iw*(2^rounds-1) segments: rounds of RTT,
        # gate pays serialization overhead only.
        honest = rounds * rtt
        arms["honest_legacy_ms"].append(honest)
        arms["honest_gate_ms"].append(honest * (1 + overhead_pct / 100))
        # Mixed: 3 strikes freeze growth for freeze_ms=1000 while
        # honest ACKs arrive; sender still delivers at frozen cwnd,
        # modelled as one extra freeze-length stall in slow start.
        arms["mixed_gate_ms"].append(
            honest * (1 + overhead_pct / 100) + 1000.0)
        # Hole-skip: receiver ACKs past a lost head; legacy discards
        # the hole from its retransmit buffer (data loss), gate
        # rejects the echo it cannot compute.
        hole = rng.randint(1, iw)
        arms["hole_discarded_legacy"].append(hole)
        arms["hole_discarded_gate"].append(0)

    def summ(key):
        v = arms[key]
        return {"p50": round(_pct(v, 0.50), 2),
                "p95": round(_pct(v, 0.95), 2),
                "mean": round(sum(v) / len(v), 2)}

    return {
        "label": "seeded emulation, not WAN/netem, no hosts",
        "seed": seed, "trials_per_arm": trials,
        "rounds": rounds, "initial_window_segments": iw,
        "segment_bytes": seg,
        "honest_overhead_pct_at_1200B": round(overhead_pct, 3),
        "honest_overhead_pct_at_64B": round(100.0 * (8 + 8) / 64, 1),
        **{k: summ(k) for k in arms},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=4000)
    args = ap.parse_args()
    print(json.dumps(paired_model(args.seed, args.trials),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
