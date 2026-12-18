#!/usr/bin/env python3
"""Opt-in partial-reliability deadline abandonment (SCTP-PR spirit).

Gap: AEGIS delivery is fully reliable and in-order per stream, so one
lost head frame blocks every later frame behind it (head-of-line)
until retransmission succeeds -- even when the application would
rather skip a stale frame (telemetry, presence, media, control
state that is superseded by the next update) than deliver it late.
SCTP partial reliability (RFC 3758) is the standard answer: a frame
carries a lifetime; if it is still unacknowledged at expiry the
sender abandons it and tells the receiver to skip it, unblocking
in-order delivery of what follows.  Reliable frames (no lifetime)
are never abandoned.

This module is a standalone decision/state machine, clean-room, not
a wire format and not wired into sender/framing/pir_rpc:

* Default ``off`` = legacy exact (labelled): nothing ever expires,
  abandon notices are ignored, the receiver waits for the head
  frame however long retransmission takes.
* Enabled: ``expire(now)`` abandons lifetime frames at
  ``enqueued_ms + lifetime_ms`` (queued or in flight alike) and
  returns explicit per-stream abandon notices; the receiver skips
  exactly those sequence numbers and releases buffered successors
  in order.  Notices are idempotent; a late ACK for an abandoned
  frame is a counted no-op, never a resurrection.
* Fail-closed: enabling requires ``authenticated_ack=True`` -- a
  forged abandon notice is a data-deletion primitive (skip frames
  the sender never gave up on), so unauthenticated notices must
  never move the receiver.  Authentication proves who sent the
  notice, not that the lifetime policy is wise; the model below
  shows the too-short-lifetime cost.  Invalid config/inputs,
  duplicate sequence numbers, unknown ACKs and clock regression
  raise ``ValueError``; tracked-frame and notice-batch caps refuse
  work instead of growing without bound.

The paired model is a seeded emulation (labelled) -- not WAN, not
netem, no hosts.  No WAN/95%/ZK/anonymity claim.
"""
import argparse
import json
import math
import random
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AbandonConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    min_lifetime_ms: float = 10.0
    max_lifetime_ms: float = 60_000.0
    max_tracked_frames: int = 65_536
    max_notice_batch: int = 1_024

    def validate(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling deadline abandonment requires "
                "authenticated_ack=True: a forged abandon notice "
                "would let an attacker delete in-order data")
        for name in ("min_lifetime_ms", "max_lifetime_ms"):
            v = getattr(self, name)
            if (not isinstance(v, (int, float)) or isinstance(v, bool)
                    or not math.isfinite(v) or v <= 0):
                raise ValueError(f"{name} must be a positive finite number")
        if self.max_lifetime_ms < self.min_lifetime_ms:
            raise ValueError("max_lifetime_ms < min_lifetime_ms")
        for name in ("max_tracked_frames", "max_notice_batch"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                raise ValueError(f"{name} must be a positive int")


def _check_stream_seq(stream, seq):
    if not isinstance(stream, (str, int)) or isinstance(stream, bool):
        raise ValueError("stream must be str or int")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("seq must be a non-negative int")


@dataclass
class _Frame:
    stream: object
    seq: int
    size_bytes: int
    enqueued_ms: float
    lifetime_ms: object  # None = reliable, never abandoned
    sent: bool = False


class AbandonSender:
    """Tracks unacked frames; expire() emits abandon notices."""

    def __init__(self, config=None):
        self.config = config or AbandonConfig()
        self.config.validate()
        self._frames = {}       # (stream, seq) -> _Frame, unacked
        self._seen = set()      # every (stream, seq) ever added
        self._abandoned = set()
        self._acked = set()
        self._last_now = None
        self.stats = {"added": 0, "acked": 0, "abandoned": 0,
                      "abandoned_bytes": 0, "late_acks": 0}

    def _clock(self, now_ms):
        if (not isinstance(now_ms, (int, float))
                or isinstance(now_ms, bool)
                or not math.isfinite(now_ms) or now_ms < 0):
            raise ValueError("now_ms must be a finite non-negative number")
        if self._last_now is not None and now_ms < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now_ms

    def add(self, stream, seq, size_bytes, now_ms, lifetime_ms=None):
        _check_stream_seq(stream, seq)
        self._clock(now_ms)
        if (not isinstance(size_bytes, int)
                or isinstance(size_bytes, bool) or size_bytes <= 0):
            raise ValueError("size_bytes must be a positive int")
        if lifetime_ms is not None:
            if (not isinstance(lifetime_ms, (int, float))
                    or isinstance(lifetime_ms, bool)
                    or not math.isfinite(lifetime_ms)
                    or not (self.config.min_lifetime_ms <= lifetime_ms
                            <= self.config.max_lifetime_ms)):
                raise ValueError(
                    "lifetime_ms outside "
                    f"[{self.config.min_lifetime_ms}, "
                    f"{self.config.max_lifetime_ms}]")
        key = (stream, seq)
        if key in self._seen:
            raise ValueError(f"duplicate frame {key!r}")
        if len(self._frames) >= self.config.max_tracked_frames:
            raise ValueError("max_tracked_frames reached (fail-closed)")
        self._seen.add(key)
        self._frames[key] = _Frame(stream, seq, size_bytes,
                                   float(now_ms), lifetime_ms)
        self.stats["added"] += 1

    def mark_sent(self, stream, seq):
        _check_stream_seq(stream, seq)
        frame = self._frames.get((stream, seq))
        if frame is None:
            raise ValueError(f"mark_sent for unknown/acked frame "
                             f"{(stream, seq)!r}")
        frame.sent = True

    def ack(self, stream, seq):
        """True if it retired a live frame; late ACK after abandon
        is a counted no-op (False), never a resurrection."""
        _check_stream_seq(stream, seq)
        key = (stream, seq)
        if key in self._frames:
            del self._frames[key]
            self._acked.add(key)
            self.stats["acked"] += 1
            return True
        if key in self._abandoned:
            self.stats["late_acks"] += 1
            return False
        if key in self._acked:
            return False  # duplicate ACK, idempotent
        raise ValueError(f"ack for never-added frame {key!r}")

    def expire(self, now_ms):
        """Abandon expired lifetime frames.

        Returns a list of notices: {"stream": s, "seqs": [...]}.
        Default off = legacy exact: always [], nothing expires.
        Reliable frames (lifetime None) never expire in any mode.
        """
        self._clock(now_ms)
        if not self.config.enabled:
            return []
        expired = [f for f in self._frames.values()
                   if f.lifetime_ms is not None
                   and now_ms >= f.enqueued_ms + f.lifetime_ms]
        expired.sort(key=lambda f: (str(f.stream), f.seq))
        notices = {}
        for f in expired:
            key = (f.stream, f.seq)
            del self._frames[key]
            self._abandoned.add(key)
            self.stats["abandoned"] += 1
            self.stats["abandoned_bytes"] += f.size_bytes
            notices.setdefault(f.stream, []).append(f.seq)
        out = []
        for stream in sorted(notices, key=str):
            seqs = notices[stream]
            for i in range(0, len(seqs), self.config.max_notice_batch):
                out.append({"stream": stream,
                            "seqs": seqs[i:i + self.config.max_notice_batch]})
        return out

    def pending(self):
        return len(self._frames)


class AbandonReceiver:
    """In-order delivery with explicit skip of abandoned seqs."""

    def __init__(self, config=None):
        self.config = config or AbandonConfig()
        self.config.validate()
        self._expected = {}   # stream -> next seq to deliver
        self._buffered = {}   # stream -> {seq: token}
        self._skipped = {}    # stream -> set of abandoned seqs
        self.stats = {"delivered": 0, "skipped": 0,
                       "duplicate_receives": 0, "notices_ignored_off": 0}

    def _drain(self, stream):
        delivered = []
        expected = self._expected.setdefault(stream, 0)
        buffered = self._buffered.setdefault(stream, {})
        skipped = self._skipped.setdefault(stream, set())
        while True:
            if expected in buffered:
                delivered.append((stream, expected,
                                  buffered.pop(expected)))
                self.stats["delivered"] += 1
                expected += 1
            elif expected in skipped:
                skipped.discard(expected)
                self.stats["skipped"] += 1
                expected += 1
            else:
                break
        self._expected[stream] = expected
        return delivered

    def receive(self, stream, seq, token):
        _check_stream_seq(stream, seq)
        expected = self._expected.setdefault(stream, 0)
        buffered = self._buffered.setdefault(stream, {})
        if seq < expected or seq in buffered:
            self.stats["duplicate_receives"] += 1
            return []
        if len(buffered) >= self.config.max_tracked_frames:
            raise ValueError("receive buffer cap reached (fail-closed)")
        buffered[seq] = token
        return self._drain(stream)

    def apply_notice(self, stream, seqs):
        """Skip abandoned seqs; returns newly delivered successors.

        Default off = legacy exact: notice ignored, receiver keeps
        waiting for the head frame.  Notices for already-delivered
        seqs are idempotent no-ops; a notice naming a seq that was
        already received-and-buffered wins over the buffer only if
        it has not been delivered yet (sender gave up before its
        ACK arrived -- the data is dropped, counted as skipped).
        """
        _check_stream_seq(stream, 0)
        seqs = list(seqs)
        if len(seqs) > self.config.max_notice_batch:
            raise ValueError("notice batch exceeds max_notice_batch")
        for seq in seqs:
            _check_stream_seq(stream, seq)
        if not self.config.enabled:
            self.stats["notices_ignored_off"] += 1
            return []
        skipped = self._skipped.setdefault(stream, set())
        buffered = self._buffered.setdefault(stream, {})
        expected = self._expected.setdefault(stream, 0)
        for seq in seqs:
            if seq < expected:
                continue  # already delivered/skipped: idempotent
            buffered.pop(seq, None)
            skipped.add(seq)
        return self._drain(stream)


def _pct(values, q):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]


def paired_model(seed=20261218, trials=4000):
    """Seeded paired emulation, labelled, not WAN.

    One stream: a head frame and a follower behind it.  With
    probability p_loss the head is lost and legacy in-order delivery
    of the follower waits for RTO + retransmission; otherwise both
    arrive after queueing + half-RTT.  Abandon arms give the head a
    lifetime L: at expiry the receiver skips it and releases the
    follower (if already buffered).  A lifetime shorter than the
    healthy arrival time abandons deliverable data (spurious).
    Notice-loss arm: the abandon notice itself is lost with
    probability p_notice_loss and the skip waits one extra RTO.
    Same draws for every arm.
    """
    rng = random.Random(seed)
    draws = []
    for _ in range(trials):
        rtt = min(400.0, max(20.0, rng.lognormvariate(math.log(80.0), 0.5)))
        queue = rng.lognormvariate(math.log(30.0), 0.8)
        lost = rng.random() < 0.08
        notice_lost = rng.random() < 0.05
        draws.append((rtt, queue, lost, notice_lost))

    def arm(lifetime_ms, notice_loss=False):
        follower_ms, spurious, abandoned = [], 0, 0
        for rtt, queue, lost, notice_lost in draws:
            head_arrival = queue + rtt / 2.0
            follower_arrival = head_arrival + 5.0
            rto = max(200.0, 2.5 * rtt)
            legacy = (rto + rtt / 2.0) if lost else follower_arrival
            if lifetime_ms is None:
                follower_ms.append(legacy)
                continue
            head_deliverable_at = math.inf if lost else head_arrival
            if head_deliverable_at <= lifetime_ms:
                follower_ms.append(follower_arrival)  # no abandon
                continue
            abandoned += 1
            if not lost:
                spurious += 1  # would have arrived, just late
            skip_at = lifetime_ms
            if notice_loss and notice_lost:
                skip_at += rto  # wait for next notice / retransmit
            follower_ms.append(min(legacy, max(follower_arrival, skip_at)))
        return {
            "follower_p50_ms": round(_pct(follower_ms, 0.50), 2),
            "follower_p95_ms": round(_pct(follower_ms, 0.95), 2),
            "follower_mean_ms": round(sum(follower_ms)/len(follower_ms), 2),
            "head_abandoned_rate": round(abandoned / trials, 4),
            "spurious_abandon_rate": round(spurious / trials, 4),
        }

    return {
        "label": "seeded emulation, not WAN/netem, no hosts",
        "seed": seed, "trials_per_arm": trials,
        "assumptions": {
            "rtt_ms": "lognormal median 80 sigma 0.5 clamp [20,400]",
            "queue_ms": "lognormal median 30 sigma 0.8",
            "p_head_lost": 0.08, "rto_ms": "max(200, 2.5*rtt)",
            "p_notice_lost_in_notice_loss_arm": 0.05,
        },
        "legacy_off": arm(None),
        "lifetime_400ms": arm(400.0),
        "lifetime_200ms": arm(200.0),
        "lifetime_100ms": arm(100.0),
        "lifetime_50ms": arm(50.0),
        "lifetime_200ms_notice_loss": arm(200.0, notice_loss=True),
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
