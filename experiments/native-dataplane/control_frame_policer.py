"""Opt-in ingress control-frame policer with coalescing (clean-room,
seeded model, not WAN).

Gap: nothing in main or the queued slices bounds the *processing cost*
of control frames a peer sends on an established connection.  ACK
decimation (night15) is cooperative sender-side generation; the
optimistic-ACK guard (night36) validates ACK semantics but every flood
frame is still processed downstream to be judged; the stream-reset
guard (night39) counts one frame type; the PIR token bucket in
``pir_rpc`` admits PIR *requests*, not data-plane control; DRR/urgency
(night34/44) schedule egress, pacing shapes egress.  A peer flooding
duplicate/signal ACKs, window updates or pings burns shared relay CPU
and queues legitimate control behind junk.  This module is that
decision only: per connection, per control class, admit / coalesce /
drop.  It does not send, pace, retransmit, or touch
sender/RACK/TLP/framing/pir_rpc (no wiring).  Reset frames are
deliberately not a class here (night39 owns reset churn); offering one
fails closed as an unknown kind.

Semantics
---------
Default ``enabled=False`` is the exact legacy: every well-formed frame
is admitted immediately, in arrival order, no authentication required,
nothing coalesced, dropped or rate-limited (inputs still validated).

Enabled requires ``authenticated_control=True`` at construction and
every offered frame must be authenticated; otherwise raise + count.
That scopes the claim honestly: this bounds downstream processing
*after* authentication.  It does not bound parse/HMAC-verify cost of
unauthenticated junk -- that is the cookie/flow-admission layer.

Classes (separate token buckets, so a ping flood cannot starve ACKs):
  * ``ack_cumulative`` -- monotonic cumulative value, coalescible.
    Stale (<= last admitted or pending) dropped; over-rate merges into
    a single pending slot keeping the maximum, released by ``poll``
    when a token refills.  Coalescing a cumulative ACK loses no
    information, only ACK-clock granularity.
  * ``window_update`` -- monotonic cumulative credit, same treatment.
    (Credit is never revoked: night28 autotuning never shrinks granted
    credit, so a lower value is stale by construction.)
  * ``ack_signal`` -- dup/SACK-hole/ECN signal ACKs.  NOT coalescible
    and NOT stale-droppable: they carry loss information, so they get
    a strict small bucket and excess is dropped + counted.
  * ``ping`` -- strict tiny bucket, excess dropped + counted.

Pending state is bounded by construction: at most one pending frame
per coalescible class.  Clock regression, unknown kind, negative or
non-integer value, and invalid config fail closed (raise + count).

Known failure modes are measured in the paired model, not hidden: a
policer rate sized below the legitimate ACK rate caps the ACK clock
(and therefore throughput) at ``rate * bytes-per-ACK``; coalescing a
legitimate ACK burst compresses the ACK clock into one jump (burst
sending downstream); an attacker on the *same* connection can drain
the signal bucket so legitimate loss signals wait for refill; and the
policer itself still touches every offered frame, so parse/auth cost
is not saved.  No WAN/95%/ZK/anonymity claim: seeded emulation of one
shared CPU queue.
"""
from __future__ import annotations

import heapq
import json
import math
import random
from dataclasses import dataclass, field

COALESCIBLE = ("ack_cumulative", "window_update")
STRICT = ("ack_signal", "ping")
KINDS = COALESCIBLE + STRICT


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class PolicerConfig:
    enabled: bool = False
    authenticated_control: bool = False
    # (rate_per_s, burst) per class.
    ack_rate: float = 2000.0
    ack_burst: int = 64
    window_rate: float = 500.0
    window_burst: int = 32
    signal_rate: float = 200.0
    signal_burst: int = 16
    ping_rate: float = 10.0
    ping_burst: int = 4

    def __post_init__(self):
        for name in ("enabled", "authenticated_control"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be bool")
        for name in ("ack_rate", "window_rate", "signal_rate", "ping_rate"):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        for name in ("ack_burst", "window_burst", "signal_burst", "ping_burst"):
            if not _is_int(getattr(self, name)) or getattr(self, name) < 1:
                raise ValueError(f"{name} must be an int >= 1")
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling the control policer requires "
                "authenticated_control=True (fail closed)")

    def bucket(self, kind: str) -> tuple[float, int]:
        return {
            "ack_cumulative": (float(self.ack_rate), self.ack_burst),
            "window_update": (float(self.window_rate), self.window_burst),
            "ack_signal": (float(self.signal_rate), self.signal_burst),
            "ping": (float(self.ping_rate), self.ping_burst),
        }[kind]


@dataclass(frozen=True)
class Decision:
    action: str          # admit | coalesced | drop_stale | drop_rate
    kind: str
    value: int           # admitted/pending value (merged max if coalesced)


@dataclass
class _Bucket:
    rate: float
    burst: int
    tokens: float = field(init=False)
    last_t: float | None = None

    def __post_init__(self):
        self.tokens = float(self.burst)

    def refill(self, now: float) -> None:
        if self.last_t is None:
            self.last_t = now
            return
        if now > self.last_t:
            self.tokens = min(float(self.burst),
                              self.tokens + self.rate * (now - self.last_t))
            self.last_t = now

    def take(self, now: float) -> bool:
        self.refill(now)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def seconds_until_token(self, now: float) -> float:
        self.refill(now)
        if self.tokens >= 1.0:
            return 0.0
        return (1.0 - self.tokens) / self.rate


class ControlFramePolicer:
    """Per-connection ingress decision for control frames."""

    def __init__(self, config: PolicerConfig | None = None):
        self.config = config or PolicerConfig()
        self._buckets = {k: _Bucket(*self.config.bucket(k)) for k in KINDS}
        self._pending: dict[str, int] = {}        # coalescible only, <=1 each
        self._last_admitted: dict[str, int] = {}  # coalescible only
        self._last_now: float | None = None
        self.stats = {k: 0 for k in (
            "offered", "admitted", "coalesced", "drop_stale", "drop_rate",
            "released", "refused_unauthenticated", "refused_invalid")}

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    @property
    def pending_count(self) -> int:
        return len(self._pending)

    def _check_clock(self, now) -> None:
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or not math.isfinite(now) or now < 0:
            self.stats["refused_invalid"] += 1
            raise ValueError("now must be a finite number >= 0")
        if self._last_now is not None and now < self._last_now:
            self.stats["refused_invalid"] += 1
            raise ValueError("clock regression (fail closed)")
        self._last_now = float(now)

    def offer(self, now: float, kind: str, value: int = 0,
              authenticated: bool = False) -> Decision:
        self._check_clock(now)
        if kind not in KINDS:
            self.stats["refused_invalid"] += 1
            raise ValueError(f"unknown control kind {kind!r} (fail closed; "
                             "reset churn is owned by the night39 guard)")
        if not _is_int(value) or value < 0:
            self.stats["refused_invalid"] += 1
            raise ValueError("value must be an int >= 0")
        self.stats["offered"] += 1
        if not self.config.enabled:
            self.stats["admitted"] += 1
            return Decision("admit", kind, value)
        if not authenticated:
            self.stats["refused_unauthenticated"] += 1
            raise ValueError("unauthenticated control frame refused "
                             "(fail closed, budget untouched)")

        if kind in STRICT:
            if self._buckets[kind].take(now):
                self.stats["admitted"] += 1
                return Decision("admit", kind, value)
            self.stats["drop_rate"] += 1
            return Decision("drop_rate", kind, value)

        # Coalescible monotonic classes.
        floor = max(self._last_admitted.get(kind, -1),
                    self._pending.get(kind, -1))
        if value <= floor:
            self.stats["drop_stale"] += 1
            return Decision("drop_stale", kind, value)
        merged = max(value, self._pending.get(kind, -1))
        if self._buckets[kind].take(now):
            self._pending.pop(kind, None)
            self._last_admitted[kind] = merged
            self.stats["admitted"] += 1
            return Decision("admit", kind, merged)
        self._pending[kind] = merged
        self.stats["coalesced"] += 1
        return Decision("coalesced", kind, merged)

    def poll(self, now: float) -> list[Decision]:
        """Release pending coalesced frames whose token has refilled."""
        self._check_clock(now)
        out = []
        if not self.config.enabled:
            return out
        for kind in COALESCIBLE:
            if kind in self._pending and self._buckets[kind].take(now):
                value = self._pending.pop(kind)
                self._last_admitted[kind] = value
                self.stats["admitted"] += 1
                self.stats["released"] += 1
                out.append(Decision("admit", kind, value))
        return out

    def seconds_until_release(self, now: float) -> float | None:
        """Delay until the next pending frame can be released, if any."""
        if not self._pending:
            return None
        return min(self._buckets[k].seconds_until_token(now)
                   for k in self._pending)


# --------------------------------------------------------------------------
# Seeded paired model: one shared downstream CPU queue (invented service
# cost), legitimate ACKs from a victim connection, optional flood from a
# second connection.  Legacy arm = policer off on both connections.
# Legit ACK *information* latency: for each legitimate cumulative ACK,
# time until an admitted ACK with value >= it finishes downstream
# processing -- the metric coalescing must not hurt and flooding must.
# --------------------------------------------------------------------------

CPU_SERVICE_S = 50e-6          # invented downstream cost per control frame
BYTES_PER_ACK = 32 * 1024      # 16 KiB frames, ACK every 2 (decimation)


def _pct(sorted_vals, q):
    if not sorted_vals:
        return None
    i = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[i]


def _simulate(events, policer_cfgs):
    """events: list of (t, conn, kind, value, is_legit_ack)."""
    policers = [ControlFramePolicer(c) for c in policer_cfgs]
    heap = []
    seq = 0
    for t, conn, kind, value, legit in events:
        heapq.heappush(heap, (t, seq, "offer", conn, kind, value, legit))
        seq += 1
    cpu_free = 0.0
    downstream = 0
    legit_pending = []   # (value, arrival_t) not yet covered, in order
    legit_latencies = []
    admitted_legit_acks = 0
    max_ack_jump = 0
    last_legit_value = 0
    signal_admit_times = []
    while heap:
        t, _, what, conn, kind, value, legit = heapq.heappop(heap)
        pol = policers[conn]
        if what == "poll":
            decisions = pol.poll(t)
        else:
            if legit:
                legit_pending.append((value, t))
            decisions = [pol.offer(t, kind, value, authenticated=True)]
            if decisions[0].action == "coalesced":
                delay = pol.seconds_until_release(t)
                if delay is not None:
                    heapq.heappush(heap, (t + delay + 1e-9, seq, "poll",
                                          conn, kind, 0, False))
                    seq += 1
        for d in decisions:
            if d.action != "admit":
                continue
            downstream += 1
            start = max(t, cpu_free)
            cpu_free = start + CPU_SERVICE_S
            if conn == 0 and d.kind == "ack_signal" and legit:
                signal_admit_times.append(cpu_free)
            if conn == 0 and d.kind == "ack_cumulative":
                admitted_legit_acks += 1
                max_ack_jump = max(max_ack_jump, d.value - last_legit_value)
                last_legit_value = max(last_legit_value, d.value)
                while legit_pending and legit_pending[0][0] <= d.value:
                    _, arr = legit_pending.pop(0)
                    legit_latencies.append(cpu_free - arr)
    legit_latencies.sort()
    return {
        "downstream_frames": downstream,
        "legit_ack_p50_ms": (_pct(legit_latencies, 0.50) or 0) * 1e3
        if legit_latencies else None,
        "legit_ack_p95_ms": _pct(legit_latencies, 0.95) * 1e3
        if legit_latencies else None,
        "legit_acks_covered": len(legit_latencies),
        "admitted_legit_acks": admitted_legit_acks,
        "max_ack_jump_kib": max_ack_jump / 1024,
        "signal_admits": len(signal_admit_times),
        "third_signal_ms": (signal_admit_times[2] * 1e3
                            if len(signal_admit_times) >= 3 else None),
    }


def _poisson(rng, rate, duration):
    t, out = 0.0, []
    while True:
        t += rng.expovariate(rate)
        if t >= duration:
            return out
        out.append(t)


def _legit_acks(rng, rate, duration):
    return [(t, 0, "ack_cumulative", (i + 1) * BYTES_PER_ACK, True)
            for i, t in enumerate(_poisson(rng, rate, duration))]


def _median(rows, key):
    vals = sorted(r[key] for r in rows if r[key] is not None)
    return vals[len(vals) // 2] if vals else None


def run_paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    on = PolicerConfig(enabled=True, authenticated_control=True)
    off = PolicerConfig()
    out = {}

    # 1) Flood: legit 1600 ACK/s (~50 MiB/s) + attacker connection
    #    flooding signal ACKs 30k/s and pings 10k/s for 1 s.
    arms = {"legacy": [], "policer": []}
    for trial in range(trials):
        rng = random.Random(seed + trial)
        events = _legit_acks(rng, 1600, 1.0)
        events += [(t, 1, "ack_signal", 0, False)
                   for t in _poisson(rng, 30000, 1.0)]
        events += [(t, 1, "ping", 0, False)
                   for t in _poisson(rng, 10000, 1.0)]
        events.sort()
        arms["legacy"].append(_simulate(events, [off, off]))
        arms["policer"].append(_simulate(events, [on, on]))
    out["flood"] = {a: {k: _median(rows, k) for k in rows[0]}
                    for a, rows in arms.items()}

    # 2) No flood, legit ACK rate above the policer rate (6400/s ~
    #    200 MiB/s): the ACK-clock cap negative, plus a sized-up arm.
    arms = {"legacy": [], "policer_2k": [], "policer_8k": []}
    sized = PolicerConfig(enabled=True, authenticated_control=True,
                          ack_rate=8000.0)
    for trial in range(trials):
        rng = random.Random(seed + 1000 + trial)
        events = sorted(_legit_acks(rng, 6400, 1.0))
        arms["legacy"].append(_simulate(events, [off, off]))
        arms["policer_2k"].append(_simulate(events, [on, on]))
        arms["policer_8k"].append(_simulate(events, [sized, sized]))
    out["high_rate"] = {a: {k: _median(rows, k) for k in rows[0]}
                        for a, rows in arms.items()}
    for a in out["high_rate"].values():
        a["ack_clock_cap_mib_s"] = a["admitted_legit_acks"] * BYTES_PER_ACK \
            / 1024**2  # admitted ACKs in 1 s * bytes each

    # 3) Legitimate burst: 500 cumulative ACKs at once after idle.
    events = [(0.0, 0, "ack_cumulative", (i + 1) * BYTES_PER_ACK, True)
              for i in range(500)]
    out["burst"] = {"legacy": _simulate(events, [off, off]),
                    "policer": _simulate(events, [on, on])}

    # 4) Same-connection signal drain: attacker (same conn) spends the
    #    signal bucket at t=0, legitimate loss signals arrive at 5 ms;
    #    fast retransmit needs 3 admitted dup signals.
    events = [(0.0, 0, "ack_signal", 0, False)] * 100
    events += [(0.005 + i * 0.0001, 0, "ack_signal", 0, True)
               for i in range(10)]
    out["signal_drain"] = {"legacy": _simulate(events, [off, off]),
                           "policer": _simulate(events, [on, on])}

    # 5) Stale cumulative flood on the attacker connection: downstream
    #    saved, but every offer still touches the policer.
    rng = random.Random(seed + 2000)
    events = sorted(_legit_acks(rng, 1600, 0.5)
                    + [(t, 1, "ack_cumulative", BYTES_PER_ACK, False)
                       for t in _poisson(rng, 20000, 0.5)])
    out["stale_flood"] = {"legacy": _simulate(events, [off, off]),
                          "policer": _simulate(events, [on, on]),
                          "offers": len(events)}
    out["seed"] = seed
    out["trials"] = trials
    return out


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
