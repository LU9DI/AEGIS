#!/usr/bin/env python3
"""Opt-in weighted deficit-round-robin (DRR) stream scheduler.

Gap: AEGIS multiplexes streams with a plain round-robin scheduler
(one frame per stream per round, per the queued-slice manifests).
Frame-count fairness is not byte fairness: a stream sending 16 KiB
frames gets ~32x the bytes of one sending 512 B frames at the same
turn rate, and there is no way to give an interactive/control stream
a larger share than bulk without starving bulk outright (strict
priority) -- the classic head-of-line / starvation tradeoff on a
shared link.  Deficit round robin (Shreedhar & Varghese, 1995) is
the standard O(1) answer: each visit a stream's deficit counter
grows by ``weight * quantum`` bytes, it may send while its head
frame fits the deficit, leftover deficit carries to the next round
(so variable frame sizes average out), and an idle stream's deficit
resets to zero (no credit hoarding while away, so a returning burst
cannot monopolise the link with saved-up credit).

This module is a standalone decision/state machine, clean-room, not
a wire format and not wired into sender/framing/pir_rpc:

* Default ``off`` = legacy exact (labelled): plain round robin, one
  frame per non-empty stream per round, weights and frame sizes
  ignored for turn order.
* Enabled: DRR as above.  Deficit is capped at ``max_deficit_bytes``
  so a stream blocked behind an oversize head frame cannot bank
  unbounded credit; frames larger than the cap are refused at
  enqueue (fail-closed, caller must fragment -- a frame that can
  never fit its deficit would deadlock the stream silently).
* Fail-closed: enabling requires ``authenticated_ack=True``.  Stream
  weights/priorities in AEGIS can be peer-influenced (a peer asking
  for priority on every stream is the scheduler equivalent of ACK
  cheating); unauthenticated priority claims must not be able to
  reweight the link.  Authentication proves who claimed a weight,
  not that the claim is honest -- weight *policy* (caps per peer)
  remains the caller's job, and the model below shows the abuse.
  Invalid config/inputs raise ``ValueError``; nothing is clamped
  silently except the documented deficit cap.

The paired model is a seeded single-link emulation (labelled) --
not WAN, not netem, no hosts.  No WAN/95%/ZK/anonymity claim.
"""
import argparse
import json
import math
import random
from collections import deque
from dataclasses import dataclass, field


@dataclass(frozen=True)
class DrrConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    quantum_bytes: int = 8192        # base quantum per weight unit/round
    max_deficit_bytes: int = 262144  # credit cap; also max frame size
    max_weight: int = 16
    max_streams: int = 1024

    def validate(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling DRR requires authenticated_ack=True: "
                "unauthenticated peer priority claims must not "
                "reweight the link")
        for name in ("quantum_bytes", "max_deficit_bytes",
                     "max_weight", "max_streams"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if self.max_deficit_bytes < self.quantum_bytes:
            raise ValueError("max_deficit_bytes < quantum_bytes: a "
                             "weight-1 stream could never bank one "
                             "full quantum")


@dataclass
class _Stream:
    weight: int
    queue: deque = field(default_factory=deque)
    deficit: int = 0
    sent_bytes: int = 0
    sent_frames: int = 0


class WeightedDeficitScheduler:
    """Pick the next frame to put on the link, stream by stream."""

    def __init__(self, config=None):
        self.config = config or DrrConfig()
        self.config.validate()
        self._streams = {}      # id -> _Stream, insertion ordered
        self._order = []        # stream ids in registration order
        self._cursor = 0        # next stream to visit
        self._visiting = None   # stream currently spending deficit
        self.visits = 0         # scheduler visits (overhead proxy)

    # -- setup ------------------------------------------------------
    def register(self, stream_id, weight=1):
        if stream_id in self._streams:
            raise ValueError(f"duplicate stream {stream_id!r}")
        if len(self._streams) >= self.config.max_streams:
            raise ValueError("max_streams exceeded")
        if (not isinstance(weight, int) or isinstance(weight, bool)
                or not 1 <= weight <= self.config.max_weight):
            raise ValueError(
                f"weight must be int in [1,{self.config.max_weight}]")
        self._streams[stream_id] = _Stream(weight=weight)
        self._order.append(stream_id)

    def enqueue(self, stream_id, frame_bytes):
        st = self._streams.get(stream_id)
        if st is None:
            raise ValueError(f"unknown stream {stream_id!r}")
        if (not isinstance(frame_bytes, int)
                or isinstance(frame_bytes, bool) or frame_bytes <= 0):
            raise ValueError("frame_bytes must be a positive int")
        if (self.config.enabled
                and frame_bytes > self.config.max_deficit_bytes):
            raise ValueError(
                "frame larger than max_deficit_bytes can never fit "
                "its deficit; fragment it or raise the cap")
        st.queue.append(frame_bytes)

    def queued_frames(self, stream_id):
        return len(self._streams[stream_id].queue)

    def deficit(self, stream_id):
        return self._streams[stream_id].deficit

    def stats(self):
        return {sid: {"sent_bytes": st.sent_bytes,
                      "sent_frames": st.sent_frames,
                      "weight": st.weight}
                for sid, st in self._streams.items()}

    # -- scheduling -------------------------------------------------
    def next_frame(self):
        """Return (stream_id, frame_bytes) or None if all empty."""
        if not self._order:
            return None
        if not self.config.enabled:
            return self._next_legacy()
        return self._next_drr()

    def _emit(self, sid):
        st = self._streams[sid]
        n = st.queue.popleft()
        st.sent_bytes += n
        st.sent_frames += 1
        if self.config.enabled:
            st.deficit -= n
            if not st.queue:
                st.deficit = 0      # idle: no credit hoarding
        return (sid, n)

    def _next_legacy(self):
        # One frame per non-empty stream per round, weights/sizes
        # ignored -- the labelled legacy behaviour.
        for i in range(len(self._order)):
            idx = (self._cursor + i) % len(self._order)
            sid = self._order[idx]
            if self._streams[sid].queue:
                self.visits += 1
                self._cursor = (idx + 1) % len(self._order)
                return self._emit(sid)
        return None

    def _next_drr(self):
        # Continue spending the current visit's deficit first.
        while True:
            if self._visiting is not None:
                sid = self._visiting
                st = self._streams[sid]
                if st.queue and st.queue[0] <= st.deficit:
                    return self._emit(sid)
                # Visit over: empty (deficit already reset in _emit,
                # or was empty on arrival) or head does not fit
                # (leftover deficit carries, capped).
                if not st.queue:
                    st.deficit = 0
                self._visiting = None
                continue
            # Find next non-empty stream; a full empty scan = idle.
            found = None
            for i in range(len(self._order)):
                idx = (self._cursor + i) % len(self._order)
                if self._streams[self._order[idx]].queue:
                    found = idx
                    break
            if found is None:
                return None
            sid = self._order[found]
            st = self._streams[sid]
            self.visits += 1
            st.deficit = min(
                st.deficit + st.weight * self.config.quantum_bytes,
                self.config.max_deficit_bytes)
            self._cursor = (found + 1) % len(self._order)
            self._visiting = sid
            # Loop: if head still does not fit (oversize vs one
            # quantum), visit ends, deficit banks for next round.


# ------------------------------------------------------------------
# Paired seeded model (single-link emulation, labelled, not WAN)
# ------------------------------------------------------------------

def _serve(sched, rate_bps, until_stream=None, until_frames=None,
           max_frames=200000):
    """Drain scheduler onto a serial link; return completion times."""
    t = 0.0
    done_at = {}
    served = 0
    while served < max_frames:
        nxt = sched.next_frame()
        if nxt is None:
            break
        sid, n = nxt
        t += n * 8.0 / rate_bps
        served += 1
        done_at[sid] = t
        if until_stream is not None and sid == until_stream:
            if sched.queued_frames(sid) == 0:
                break
        if until_frames is not None and served >= until_frames:
            break
    return t, done_at, served


def _burst_trial(rng, *, interactive_weight, bulk_weight,
                 quantum_bytes, enabled):
    """4 backlogged bulk streams + 1 interactive burst, one link."""
    rate = rng.uniform(20e6, 100e6)
    bulk_frame = rng.choice([1200, 1460, 1460, 3000])
    n_inter = rng.randint(8, 24)
    inter_frame = rng.choice([256, 512, 512, 1024])
    sched = WeightedDeficitScheduler(DrrConfig(
        enabled=enabled, authenticated_ack=True,
        quantum_bytes=quantum_bytes))
    for i in range(4):
        sched.register(f"bulk{i}", weight=bulk_weight)
        for _ in range(400):
            sched.enqueue(f"bulk{i}", bulk_frame)
    sched.register("inter", weight=interactive_weight)
    for _ in range(n_inter):
        sched.enqueue("inter", inter_frame)
    _, done, _ = _serve(sched, rate, until_stream="inter")
    return done["inter"] * 1000.0, sched.visits


def _fairness_trial(rng, *, enabled):
    """4 backlogged equal-weight streams, very different frame sizes."""
    sizes = [512, 1460, 6000, 16000]
    sched = WeightedDeficitScheduler(DrrConfig(
        enabled=enabled, authenticated_ack=True, quantum_bytes=8192))
    for i, s in enumerate(sizes):
        sched.register(f"s{i}", weight=1)
        for _ in range(3000):
            sched.enqueue(f"s{i}", s)
    _serve(sched, 50e6, until_frames=4000)
    shares = [sched.stats()[f"s{i}"]["sent_bytes"] for i in range(4)]
    total = sum(shares)
    shares = [s / total for s in shares]
    # Jain index over shares (1.0 = perfectly equal bytes).
    jain = (sum(shares) ** 2) / (4 * sum(s * s for s in shares))
    return jain, max(shares) / min(shares)


def _pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def run_paired_model(seed=20261218, trials=400):
    arms = {}
    # Interactive burst completion (ms), paired draws per arm config.
    configs = {
        "legacy_rr": dict(enabled=False, interactive_weight=4,
                          bulk_weight=1, quantum_bytes=8192),
        "drr_w4_q8k": dict(enabled=True, interactive_weight=4,
                           bulk_weight=1, quantum_bytes=8192),
        "drr_equal_w": dict(enabled=True, interactive_weight=1,
                             bulk_weight=1, quantum_bytes=8192),
        # Negative: peer claims max weight on every bulk stream.
        "drr_weight_abuse": dict(enabled=True, interactive_weight=1,
                                 bulk_weight=16, quantum_bytes=8192),
        # Negative: oversize quantum = long bulk turns.
        "drr_q64k": dict(enabled=True, interactive_weight=4,
                         bulk_weight=1, quantum_bytes=65536),
        # Negative: tiny quantum = visit overhead (visits counted).
        "drr_q512": dict(enabled=True, interactive_weight=4,
                         bulk_weight=1, quantum_bytes=512),
    }
    for name, cfg in configs.items():
        rng = random.Random(seed)   # same draws every arm (paired)
        times, visits = [], []
        for _ in range(trials):
            ms, v = _burst_trial(rng, **cfg)
            times.append(ms)
            visits.append(v)
        arms[name] = {
            "inter_done_ms_p50": round(_pct(times, 0.50), 3),
            "inter_done_ms_p95": round(_pct(times, 0.95), 3),
            "visits_mean": round(sum(visits) / len(visits), 1),
        }
    fair = {}
    for name, en in (("legacy_rr", False), ("drr", True)):
        rng = random.Random(seed + 1)
        jains, ratios = [], []
        for _ in range(50):
            j, r = _fairness_trial(rng, enabled=en)
            jains.append(j)
            ratios.append(r)
        fair[name] = {
            "jain_bytes_mean": round(sum(jains) / len(jains), 4),
            "max_min_share_ratio_mean": round(
                sum(ratios) / len(ratios), 2),
        }
    return {
        "label": "seeded single-link emulation, not WAN/netem",
        "seed": seed, "trials": trials,
        "burst": arms, "fairness_equal_weight": fair,
        "negatives": [
            "weight abuse (bulk w16 vs inter w1) is worse than legacy: "
            "authentication proves the claimant, not honest weights; "
            "per-peer weight caps are caller policy",
            "quantum 64KiB makes bulk turns long and interactive "
            "completion worse than q8k despite the same weights",
            "quantum 512B buys latency with many more scheduler "
            "visits (CPU/wakeup cost not modelled in ms)",
            "equal-weight DRR still helps the burst vs legacy only "
            "via byte accounting; weights are the real lever",
            "idle deficit reset means a returning bursty stream gets "
            "no catch-up credit (anti-hoarding vs burst latency)",
            "no preemption: one oversize head frame still blocks the "
            "link for its full serialisation time (HoL inside DRR)",
        ],
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261218)
    ap.add_argument("--trials", type=int, default=400)
    a = ap.parse_args()
    print(json.dumps(run_paired_model(a.seed, a.trials), indent=2))
