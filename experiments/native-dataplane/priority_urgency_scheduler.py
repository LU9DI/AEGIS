"""Opt-in urgency/incremental priority scheduler (clean-room, seeded
model, not WAN).

Gap: the main scheduler is round-robin one frame per stream per round,
and the queued DRR slice (night34) adds byte fairness by weight.  Neither
is a *priority policy*: the fair-scheduler security review in main says
explicitly that priority policy is not implemented.  Fairness is the wrong
answer for mixed traffic -- under RR/DRR a 32 KiB interactive response
queued behind two bulk streams gets roughly a third of the link and
completes late, while the bulk streams barely notice being delayed.
This module is that decision only: which queued frame goes next, given
per-stream urgency (0 highest .. 7 lowest) and an incremental flag
(share bandwidth within the urgency level vs. deliver sequentially so one
object completes sooner), in the spirit of extensible HTTP priorities
but clean-room and not a wire format.  It does not send, pace,
retransmit, or touch sender/RACK/TLP/framing/pir_rpc (no wiring).

Semantics
---------
Default ``enabled=False`` is the exact legacy: round-robin, one frame
per stream per round in registration order; urgency/incremental claims
are validated then ignored, no authentication is required.

Enabled requires ``authenticated_control=True`` at construction, and
every urgency claim (register/reprioritize) must be authenticated:
priority is exactly the knob a peer inflates (claim urgency 0 for bulk)
to steal the link, so an unauthenticated claim is refused and counted,
never silently honoured or silently downgraded.

Enabled dispatch, per frame (non-preemptive at frame granularity):
  * strict priority across urgency levels (lowest number first);
  * within a level, non-incremental streams go first, oldest pending
    first, and stick until their queue drains (sequential object
    delivery); incremental streams share by byte quantum round-robin
    only when no non-incremental stream is pending at that level;
  * anti-starvation floor: bytes dispatched while some pending stream
    was being deprioritised are counted; once they reach
    ``floor_bytes`` the longest-waiting deprioritised stream is served
    next and the counter resets.  Strict priority without this floor
    starves bulk indefinitely under saturating interactive load --
    measured below, not assumed away.
  * queue caps (streams, total queued bytes, frame size) fail closed:
    enqueue/register raises and is counted; a frame is never dropped
    silently to relieve pressure and never dispatched out of policy.

Known failure modes are measured in the paired model, not hidden:
priority inflation (everything urgency 0) degenerates to sequential
delivery and can be *worse* than legacy RR for late interactive streams;
a misclassified/malicious bulk stream at urgency 0 delays interactive
traffic more than legacy does; a large non-incremental object blocks
small same-urgency objects (head-of-line inside the level).  The floor
bounds starvation in bytes dispatched, not in wall time: at low link
rates ``floor_bytes`` is a long wait, and it taxes interactive latency
by up to one floor frame per ``floor_bytes``.

No WAN/95%/ZK/anonymity claim: seeded emulation of one bottleneck link.
"""
from __future__ import annotations

import json
import math
import random
from collections import deque
from dataclasses import dataclass, field


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass(frozen=True)
class PriorityConfig:
    enabled: bool = False
    authenticated_control: bool = False
    quantum_bytes: int = 8192          # incremental share quantum
    floor_bytes: int = 65536           # anti-starvation floor period
    max_frame_bytes: int = 65535
    max_queue_bytes: int = 64 * 1024 * 1024
    max_streams: int = 256

    def __post_init__(self):
        for name in ("enabled", "authenticated_control"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be bool")
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling priority scheduling requires "
                "authenticated_control=True (urgency claims are exactly "
                "what a peer inflates to steal the link)")
        for name in ("quantum_bytes", "floor_bytes", "max_frame_bytes",
                     "max_queue_bytes", "max_streams"):
            v = getattr(self, name)
            if not _is_int(v) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if self.max_frame_bytes > self.max_queue_bytes:
            raise ValueError("max_frame_bytes exceeds max_queue_bytes")


@dataclass
class _Stream:
    stream_id: int
    urgency: int
    incremental: bool
    queue: deque = field(default_factory=deque)
    queued_bytes: int = 0
    first_pending_seq: int | None = None   # enqueue order of head frame
    served_bytes: int = 0
    served_frames: int = 0


@dataclass
class _Stats:
    registered: int = 0
    enqueued_frames: int = 0
    dispatched_frames: int = 0
    dispatched_bytes: int = 0
    floor_dispatches: int = 0
    overflow_rejected: int = 0
    unauthenticated_claim_refused: int = 0
    reprioritized: int = 0


class PriorityUrgencyScheduler:
    def __init__(self, config: PriorityConfig | None = None):
        self._cfg = config or PriorityConfig()
        self._streams: dict[int, _Stream] = {}
        self._order: list[int] = []        # registration order (legacy RR)
        self._rr_cursor = 0                # legacy RR cursor into _order
        self._seq = 0                      # global enqueue sequence
        self._queued_bytes = 0
        self._bytes_since_lower = 0        # floor counter
        self._inc_cursor: int | None = None
        self._inc_turn_bytes = 0
        self.stats = _Stats()

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    @property
    def queued_bytes(self) -> int:
        return self._queued_bytes

    @staticmethod
    def _validate_claim(urgency, incremental):
        if not _is_int(urgency) or not (0 <= urgency <= 7):
            raise ValueError("urgency must be an int in [0, 7]")
        if not isinstance(incremental, bool):
            raise ValueError("incremental must be bool")

    def register(self, stream_id: int, urgency: int = 3,
                 incremental: bool = False, *,
                 authenticated: bool = False) -> None:
        if not _is_int(stream_id) or stream_id < 0:
            raise ValueError("stream_id must be a non-negative int")
        self._validate_claim(urgency, incremental)
        if not isinstance(authenticated, bool):
            raise ValueError("authenticated must be bool")
        if stream_id in self._streams:
            raise ValueError("stream already registered")
        if self._cfg.enabled and not authenticated:
            self.stats.unauthenticated_claim_refused += 1
            raise ValueError(
                "unauthenticated urgency claim refused (fail-closed)")
        if len(self._streams) >= self._cfg.max_streams:
            self.stats.overflow_rejected += 1
            raise ValueError("max_streams exceeded (fail-closed)")
        self._streams[stream_id] = _Stream(stream_id, urgency, incremental)
        self._order.append(stream_id)
        self.stats.registered += 1

    def reprioritize(self, stream_id: int, urgency: int,
                     incremental: bool, *,
                     authenticated: bool = False) -> bool:
        """Change a claim for future dispatches.  Legacy mode validates
        and ignores (returns False); enabled mode refuses unauthenticated
        changes (raise + count) -- in both directions, since demoting a
        victim is as much an attack as promoting oneself."""
        self._validate_claim(urgency, incremental)
        if not isinstance(authenticated, bool):
            raise ValueError("authenticated must be bool")
        st = self._streams.get(stream_id)
        if st is None:
            raise ValueError("unknown stream")
        if not self._cfg.enabled:
            return False
        if not authenticated:
            self.stats.unauthenticated_claim_refused += 1
            raise ValueError(
                "unauthenticated reprioritize refused (fail-closed)")
        st.urgency, st.incremental = urgency, incremental
        self.stats.reprioritized += 1
        return True

    def enqueue(self, stream_id: int, size_bytes: int) -> None:
        st = self._streams.get(stream_id)
        if st is None:
            raise ValueError("unknown stream")
        if not _is_int(size_bytes) or size_bytes <= 0:
            raise ValueError("size_bytes must be a positive int")
        if size_bytes > self._cfg.max_frame_bytes:
            self.stats.overflow_rejected += 1
            raise ValueError("frame exceeds max_frame_bytes (fragment)")
        if self._queued_bytes + size_bytes > self._cfg.max_queue_bytes:
            self.stats.overflow_rejected += 1
            raise ValueError("queue byte cap exceeded (fail-closed)")
        if not st.queue:
            st.first_pending_seq = self._seq
        st.queue.append(size_bytes)
        st.queued_bytes += size_bytes
        self._queued_bytes += size_bytes
        self._seq += 1
        self.stats.enqueued_frames += 1

    def _pop(self, st: _Stream) -> tuple[int, int]:
        size = st.queue.popleft()
        st.queued_bytes -= size
        self._queued_bytes -= size
        st.served_bytes += size
        st.served_frames += 1
        if not st.queue:
            st.first_pending_seq = None
        self.stats.dispatched_frames += 1
        self.stats.dispatched_bytes += size
        return st.stream_id, size

    def _next_legacy(self) -> tuple[int, int] | None:
        n = len(self._order)
        for i in range(n):
            idx = (self._rr_cursor + i) % n
            st = self._streams[self._order[idx]]
            if st.queue:
                self._rr_cursor = (idx + 1) % n
                return self._pop(st)
        return None

    def _next_enabled(self) -> tuple[int, int] | None:
        pending = [s for s in self._streams.values() if s.queue]
        if not pending:
            return None
        top = min(s.urgency for s in pending)
        lower = [s for s in pending if s.urgency > top]
        if lower and self._bytes_since_lower >= self._cfg.floor_bytes:
            st = min(lower, key=lambda s: s.first_pending_seq)
            self._bytes_since_lower = 0
            self.stats.floor_dispatches += 1
            out = self._pop(st)
            if st.queue:      # rotate the floor among deprioritised streams
                st.first_pending_seq = self._seq
            return out
        group = [s for s in pending if s.urgency == top]
        non_inc = [s for s in group if not s.incremental]
        if non_inc:
            st = min(non_inc, key=lambda s: s.first_pending_seq)
            self._inc_cursor, self._inc_turn_bytes = None, 0
        else:
            group.sort(key=lambda s: s.first_pending_seq)
            ids = [s.stream_id for s in group]
            if (self._inc_cursor not in ids
                    or self._inc_turn_bytes >= self._cfg.quantum_bytes):
                if self._inc_cursor in ids:
                    nxt = ids[(ids.index(self._inc_cursor) + 1) % len(ids)]
                else:
                    nxt = ids[0]
                self._inc_cursor, self._inc_turn_bytes = nxt, 0
            st = self._streams[self._inc_cursor]
            self._inc_turn_bytes += st.queue[0]
        if lower:
            self._bytes_since_lower += st.queue[0]
        return self._pop(st)

    def next_frame(self) -> tuple[int, int] | None:
        if not self._cfg.enabled:
            return self._next_legacy()
        return self._next_enabled()

    def served_bytes(self, stream_id: int) -> int:
        st = self._streams.get(stream_id)
        if st is None:
            raise ValueError("unknown stream")
        return st.served_bytes


# ---------------------------------------------------------------- model
# Paired seeded emulation of ONE bottleneck link, frame-nonpreemptive.
# Identical pre-generated workloads are replayed through every arm.
# This is not WAN evidence and makes no speed-vs-surface claim.

FRAME = 16384
RATE = 2 * 1024 * 1024          # bytes/s, invented bottleneck


@dataclass(frozen=True)
class _Job:
    arrival_s: float
    size_bytes: int
    cls: str                    # "interactive" | "bulk" | "small"
    urgency: int
    incremental: bool


def _pct(sorted_vals, q):
    if not sorted_vals:
        return None
    i = min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))
    return sorted_vals[i]


def _simulate(jobs, cfg: PriorityConfig, override=None):
    """override(job)->(urgency,incremental) for inflation arms."""
    sched = PriorityUrgencyScheduler(cfg)
    remaining = []
    for sid, job in enumerate(jobs):
        urg, inc = override(job) if override else (job.urgency,
                                                   job.incremental)
        sched.register(sid, urg, inc, authenticated=True)
        remaining.append(job.size_bytes)
    pending = sorted(range(len(jobs)), key=lambda i: jobs[i].arrival_s)
    completion = {}
    t, pi = 0.0, 0
    while len(completion) < len(jobs):
        while pi < len(pending) and jobs[pending[pi]].arrival_s <= t:
            sid = pending[pi]
            left = remaining[sid]
            while left > 0:
                n = min(FRAME, left)
                sched.enqueue(sid, n)
                left -= n
            pi += 1
        nxt = sched.next_frame()
        if nxt is None:                     # link idle until next arrival
            t = jobs[pending[pi]].arrival_s
            continue
        sid, size = nxt
        t += size / RATE
        remaining[sid] -= size
        if remaining[sid] == 0:
            completion[sid] = t
    lat = {}
    for cls in ("interactive", "bulk", "small"):
        vals = sorted(completion[i] - jobs[i].arrival_s
                      for i, j in enumerate(jobs) if j.cls == cls)
        if vals:
            lat[cls] = {"n": len(vals), "p50_s": round(_pct(vals, .5), 4),
                        "p95_s": round(_pct(vals, .95), 4),
                        "max_s": round(vals[-1], 4)}
    return {"classes": lat, "makespan_s": round(t, 4),
            "floor_dispatches": sched.stats.floor_dispatches}


def _mixed_jobs(rng):
    jobs = [_Job(0.0, 2 * 1024 * 1024, "bulk", 5, True) for _ in range(6)]
    t = 0.0
    for _ in range(30):
        t += rng.expovariate(1 / 0.2)
        jobs.append(_Job(t, 32768, "interactive", 1, False))
    return jobs


def _saturation_jobs(rng):
    jobs = [_Job(0.0, 512 * 1024, "bulk", 6, True)]
    for i in range(160):                    # offered > link rate
        jobs.append(_Job(i * 0.02, 65536, "interactive", 1, False))
    return jobs


def _misclassified_jobs(rng):
    jobs = [_Job(0.0, 2 * 1024 * 1024, "bulk", 0, False)]
    t = 0.0
    for _ in range(20):
        t += rng.expovariate(1 / 0.1)
        jobs.append(_Job(t, 32768, "interactive", 2, False))
    return jobs


def _same_level_jobs(rng):
    return [_Job(0.0, 1024 * 1024, "bulk", 2, False),
            _Job(0.05, 16384, "small", 2, False),
            _Job(0.05, 512 * 1024, "bulk", 2, True)]


def _aggregate(trials):
    """Median of per-trial p95/max across trials, per class."""
    out = {}
    for cls in ("interactive", "bulk", "small"):
        p95 = sorted(tr["classes"][cls]["p95_s"] for tr in trials
                     if cls in tr["classes"])
        mx = sorted(tr["classes"][cls]["max_s"] for tr in trials
                    if cls in tr["classes"])
        if p95:
            out[cls] = {"p95_s_median": _pct(p95, .5),
                        "max_s_median": _pct(mx, .5)}
    out["makespan_s_median"] = _pct(
        sorted(tr["makespan_s"] for tr in trials), .5)
    out["floor_dispatches_median"] = _pct(
        sorted(tr["floor_dispatches"] for tr in trials), .5)
    return out


def run_paired_model(seed: int = 20261218, trials: int = 40) -> dict:
    legacy = PriorityConfig(enabled=False)
    floor = PriorityConfig(enabled=True, authenticated_control=True)
    no_floor = PriorityConfig(enabled=True, authenticated_control=True,
                              floor_bytes=10 ** 12)
    scenarios = {
        "mixed_bulk_interactive": (
            _mixed_jobs,
            {"legacy_rr": (legacy, None),
             "urgency_floor": (floor, None),
             "urgency_no_floor": (no_floor, None),
             "inflation_all_urgency0_noninc": (
                 floor, lambda j: (0, False))}),
        "saturating_interactive_starvation": (
            _saturation_jobs,
            {"legacy_rr": (legacy, None),
             "urgency_floor": (floor, None),
             "urgency_no_floor": (no_floor, None)}),
        "misclassified_bulk_urgency0": (
            _misclassified_jobs,
            {"legacy_rr": (legacy, None),
             "urgency_floor": (floor, None)}),
        "same_urgency_head_of_line": (
            _same_level_jobs,
            {"legacy_rr": (legacy, None),
             "urgency_floor": (floor, None),
             "large_marked_incremental": (
                 floor, lambda j: (j.urgency,
                                   True if j.size_bytes > 65536
                                   else j.incremental))}),
    }
    result = {"seed": seed, "trials": trials,
              "model": "seeded single-bottleneck emulation, not WAN",
              "frame_bytes": FRAME, "rate_bytes_s": RATE, "scenarios": {}}
    for name, (gen, arms) in scenarios.items():
        rng = random.Random(seed)
        workloads = [gen(rng) for _ in range(trials)]
        result["scenarios"][name] = {
            arm: _aggregate([_simulate(w, cfg, ov) for w in workloads])
            for arm, (cfg, ov) in arms.items()}
    return result


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
