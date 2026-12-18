"""Opt-in bounded jitter gate vs flow watermarking (clean-room, seeded
model, not WAN).

Gap: the queue already covers size leakage (PIR padding buckets, night8),
emission timing/count for PIR discovery (dummy slots, night9), connection-ID
linkability (rotation, night25) and entry-guard pinning (main).  Nothing
treats the *bulk data plane's* timing channel: an adversary who can modulate
inter-packet gaps upstream of the single relay hop (or who simply observes
both sides) can correlate ingress and egress gap sequences -- the classic
flow-watermarking / traffic-confirmation attack.  A fixed added delay does
nothing (it only shifts the sequence); only per-packet random delay
attenuates the correlation, at a latency/buffering price.  This module is
that decision only: when may each queued packet be released.  It does not
send, pace, retransmit, pad, or touch sender/RACK/TLP/framing/pir_rpc
(no wiring).  Packet *sizes* are untouched and remain a perfect channel;
that is measured as a negative, not hidden.

Semantics
---------
Default ``enabled=False`` is the exact legacy: every packet is released
immediately at enqueue, inputs are validated then ignored, no queue state
is kept, the uniform draw is not consumed/checked.

Enabled requires ``authenticated_control=True`` at construction: the delay
cap is a privacy policy, so it must arrive over the authenticated control
channel -- an unauthenticated peer must not be able to shrink/disable the
jitter (re-exposing the timing channel) nor inflate it (latency DoS).
``reconfigure`` likewise refuses unauthenticated changes and counts them.

Enabled behaviour, per flow (one instance per flow; mixing flows in one
FIFO would couple their timing and is out of scope):
  * delay_i = cap_ms * uniform_i, uniform_i in [0, 1) supplied by the
    caller from a CSPRNG (the module cannot verify entropy quality; it
    does fail closed on a degenerate stream of >= ``degenerate_run``
    identical consecutive draws, which would make delays predictable);
  * release is strictly FIFO/order-preserving:
    release_i = max(arrival_i + delay_i, release_{i-1}), so jitter never
    reorders the stream (reorder would tax the reorder buffer/RACK);
  * buffer caps (packets and bytes) fail closed: enqueue raises and is
    counted, a packet is *never* released early to relieve pressure --
    early release under load is exactly when the channel would reopen;
  * packet ids must be strictly increasing, clock must not regress,
    sizes/config must be valid -- all ValueError (fail-closed).

This is a decision model: watermark amplitude an attacker can afford,
network noise, flow length, rate, and any WAN behaviour are measured as
negatives in the paired model below where possible and otherwise
explicitly not claimed.  No anonymity percentage is claimed anywhere:
correlation attenuation in a seeded emulation is not anonymity.
"""
from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_num(v) -> bool:
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v))


@dataclass(frozen=True)
class JitterConfig:
    enabled: bool = False
    authenticated_control: bool = False
    cap_ms: float = 50.0             # delay ~ Uniform[0, cap_ms)
    max_buffer_packets: int = 4096
    max_buffer_bytes: int = 8 * 1024 * 1024
    max_packet_bytes: int = 65535
    degenerate_run: int = 8          # identical draws in a row => refuse

    def __post_init__(self):
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if not isinstance(self.authenticated_control, bool):
            raise ValueError("authenticated_control must be bool")
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling jitter requires authenticated_control=True "
                "(cap is privacy policy; unauthenticated control could "
                "disable the defence or inflate delay as DoS)")
        if not _is_num(self.cap_ms) or not (0.0 < self.cap_ms <= 500.0):
            raise ValueError("cap_ms must be in (0, 500]")
        for name in ("max_buffer_packets", "max_buffer_bytes",
                     "max_packet_bytes", "degenerate_run"):
            v = getattr(self, name)
            if not _is_int(v) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if self.max_packet_bytes > self.max_buffer_bytes:
            raise ValueError("max_packet_bytes exceeds max_buffer_bytes")
        if self.degenerate_run < 2:
            raise ValueError("degenerate_run must be >= 2")


@dataclass(frozen=True)
class Release:
    packet_id: int
    release_at_ms: float
    added_delay_ms: float
    immediate: bool                  # True only in legacy (off) mode


@dataclass
class _Stats:
    enqueued: int = 0
    released: int = 0
    bypassed_legacy: int = 0
    overflow_rejected: int = 0
    degenerate_rejected: int = 0
    unauthenticated_reconfigure_refused: int = 0
    total_added_delay_ms: float = 0.0
    max_added_delay_ms: float = 0.0
    max_buffer_packets_seen: int = 0


@dataclass
class _Queued:
    packet_id: int
    size_bytes: int
    release_at_ms: float


class WatermarkJitterGate:
    """FIFO bounded-delay release gate for one flow.  See module docstring."""

    def __init__(self, config: JitterConfig | None = None):
        self._cfg = config or JitterConfig()
        self._cap_ms = float(self._cfg.cap_ms)
        self._queue: list[_Queued] = []
        self._buffer_bytes = 0
        self._last_packet_id: int | None = None
        self._last_now_ms: float | None = None
        self._last_release_ms: float | None = None
        self._last_uniform: float | None = None
        self._uniform_run = 0
        self.stats = _Stats()

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    @property
    def cap_ms(self) -> float:
        return self._cap_ms

    @property
    def buffered_packets(self) -> int:
        return len(self._queue)

    @property
    def buffered_bytes(self) -> int:
        return self._buffer_bytes

    def _check_clock(self, now_ms: float) -> None:
        if not _is_num(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a finite number >= 0")
        if self._last_now_ms is not None and now_ms < self._last_now_ms:
            raise ValueError("clock regression")
        self._last_now_ms = float(now_ms)

    def enqueue(self, packet_id: int, size_bytes: int, now_ms: float,
                uniform: float | None = None) -> Release:
        if not _is_int(packet_id) or packet_id < 0:
            raise ValueError("packet_id must be an int >= 0")
        if not _is_int(size_bytes) or size_bytes <= 0:
            raise ValueError("size_bytes must be a positive int")
        if not _is_num(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a finite number >= 0")
        if not self._cfg.enabled:
            # Exact legacy: validated, then ignored; immediate release,
            # no state, uniform neither required nor checked.
            self.stats.bypassed_legacy += 1
            return Release(packet_id, float(now_ms), 0.0, True)
        if size_bytes > self._cfg.max_packet_bytes:
            raise ValueError("packet exceeds max_packet_bytes")
        if (self._last_packet_id is not None
                and packet_id <= self._last_packet_id):
            raise ValueError("packet_id must be strictly increasing")
        if uniform is None or not _is_num(uniform) \
                or not (0.0 <= uniform < 1.0):
            raise ValueError("uniform draw must be in [0, 1)")
        self._check_clock(now_ms)
        if uniform == self._last_uniform:
            self._uniform_run += 1
        else:
            self._last_uniform = float(uniform)
            self._uniform_run = 1
        if self._uniform_run >= self._cfg.degenerate_run:
            self.stats.degenerate_rejected += 1
            raise ValueError(
                "degenerate randomness: identical uniform draws would "
                "make delays predictable; refusing (fail-closed)")
        if len(self._queue) >= self._cfg.max_buffer_packets or \
                self._buffer_bytes + size_bytes > self._cfg.max_buffer_bytes:
            self.stats.overflow_rejected += 1
            raise ValueError(
                "jitter buffer full; refusing enqueue rather than "
                "releasing early (fail-closed)")
        delay = self._cap_ms * float(uniform)
        release_at = float(now_ms) + delay
        if self._last_release_ms is not None:
            release_at = max(release_at, self._last_release_ms)
        added = release_at - float(now_ms)
        self._queue.append(_Queued(packet_id, size_bytes, release_at))
        self._buffer_bytes += size_bytes
        self._last_packet_id = packet_id
        self._last_release_ms = release_at
        self.stats.enqueued += 1
        self.stats.total_added_delay_ms += added
        self.stats.max_added_delay_ms = max(
            self.stats.max_added_delay_ms, added)
        self.stats.max_buffer_packets_seen = max(
            self.stats.max_buffer_packets_seen, len(self._queue))
        return Release(packet_id, release_at, added, False)

    def poll(self, now_ms: float) -> list[int]:
        """Packet ids releasable at ``now_ms``, in enqueue order."""
        if not _is_num(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a finite number >= 0")
        if not self._cfg.enabled:
            return []
        self._check_clock(now_ms)
        out: list[int] = []
        while self._queue and self._queue[0].release_at_ms <= now_ms:
            q = self._queue.pop(0)
            self._buffer_bytes -= q.size_bytes
            out.append(q.packet_id)
        self.stats.released += len(out)
        return out

    def next_release_ms(self) -> float | None:
        if not self._cfg.enabled or not self._queue:
            return None
        return self._queue[0].release_at_ms

    def reconfigure(self, cap_ms: float, *, authenticated: bool) -> None:
        """Change the cap for future packets.  Authenticated control only;
        already-queued packets keep their release times (no retroactive
        early release)."""
        if not self._cfg.enabled:
            raise ValueError("gate is off; construct an enabled gate")
        if authenticated is not True:
            self.stats.unauthenticated_reconfigure_refused += 1
            raise ValueError(
                "unauthenticated reconfigure refused (fail-closed)")
        if not _is_num(cap_ms) or not (0.0 < cap_ms <= 500.0):
            raise ValueError("cap_ms must be in (0, 500]")
        self._cap_ms = float(cap_ms)


# --------------------------------------------------------------------------
# Paired seeded model (emulation, labelled; NOT WAN, NOT anonymity proof)
#
# Attacker watermark: inter-arrival gap_i = base + amp * w_i + net noise,
# w_i in {-1, +1} known to the egress observer (matched filter).  The same
# pre-generated gaps/noise/uniform draws feed every arm of a trial:
#   legacy      no added delay (exact legacy behaviour)
#   fixed25     constant 25 ms delay (control: pure shift, no defence)
#   jitter{cap} Uniform[0, cap) per packet, FIFO order-preserving release
# Observer statistic: Pearson correlation between egress gaps and w, and
# matched-filter z = r * sqrt(n_gaps); "detected" = z > 3.
# Costs: added latency mean/p95, egress burstiness (share of gaps < 10% of
# base gap), peak buffer occupancy in packets.
# A size-watermark arm records that sizes correlate perfectly regardless.
# --------------------------------------------------------------------------

def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 3:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    if sxx <= 0 or syy <= 0:
        return 0.0
    return sxy / math.sqrt(sxx * syy)


def _pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(q * len(sorted_vals))))
    return sorted_vals[idx]


@dataclass(frozen=True)
class Scenario:
    name: str
    base_gap_ms: float
    watermark_amp_ms: float
    net_noise_sd_ms: float
    packets: int
    trials: int


SCENARIOS = [
    # Interactive-rate flow, moderate watermark.
    Scenario("interactive", 100.0, 20.0, 2.0, 200, 40),
    # Same flow, short: matched filter has little to average.
    Scenario("interactive_short", 100.0, 20.0, 2.0, 40, 40),
    # Same flow, long: averaging defeats bounded jitter (honest negative).
    Scenario("interactive_long", 100.0, 20.0, 2.0, 2000, 12),
    # Weak watermark: small cap already attenuates strongly.
    Scenario("weak_watermark", 100.0, 5.0, 2.0, 200, 40),
    # Strong watermark: attacker spends amplitude, jitter mostly loses.
    Scenario("strong_watermark", 100.0, 40.0, 2.0, 200, 40),
    # Bulk rate: cap >> gap, FIFO queueing/burst cost dominates.
    Scenario("bulk_high_rate", 1.0, 0.2, 0.05, 2000, 12),
]

ARMS = ("legacy", "fixed25", "jitter10", "jitter25", "jitter50",
        "jitter100")


def _run_trial(rng: random.Random, sc: Scenario) -> dict:
    n = sc.packets
    w = [rng.choice((-1.0, 1.0)) for _ in range(n - 1)]
    gaps = [max(0.01, sc.base_gap_ms + sc.watermark_amp_ms * w[i]
                + rng.gauss(0.0, sc.net_noise_sd_ms)) for i in range(n - 1)]
    arrivals = [0.0]
    for g in gaps:
        arrivals.append(arrivals[-1] + g)
    uniforms = [rng.random() for _ in range(n)]
    sizes_w = [rng.choice((-1.0, 1.0)) for _ in range(n)]
    sizes = [1200.0 + 400.0 * s for s in sizes_w]
    out = {}
    for arm in ARMS:
        if arm == "legacy":
            delays = [0.0] * n
        elif arm == "fixed25":
            delays = [25.0] * n
        else:
            cap = float(arm.removeprefix("jitter"))
            delays = [cap * u for u in uniforms]
        releases = []
        last = -math.inf
        for a, d in zip(arrivals, delays):
            r = max(a + d, last)
            releases.append(r)
            last = r
        egaps = [releases[i + 1] - releases[i] for i in range(n - 1)]
        added = sorted(r - a for r, a in zip(releases, arrivals))
        r_corr = _pearson(egaps, w)
        # Peak buffer occupancy: packets arrived but not yet released.
        peak = 0
        j = 0
        for i, a in enumerate(arrivals):
            while j < n and releases[j] <= a:
                j += 1
            peak = max(peak, i - j + 1)
        out[arm] = {
            "corr": r_corr,
            "z": r_corr * math.sqrt(n - 1),
            # Derived: gaps needed for matched-filter z to reach 3 at
            # this correlation, (3/r)^2 -- the observation-length price
            # jitter imposes even when it cannot prevent detection.
            "packets_to_detect_z3": (3.0 / r_corr) ** 2 if r_corr > 0.01
            else float(n * 100),
            "detected": 1.0 if r_corr * math.sqrt(n - 1) > 3.0 else 0.0,
            "added_mean_ms": sum(added) / n,
            "added_p95_ms": _pct(added, 0.95),
            "burst_share": sum(1 for g in egaps
                               if g < 0.1 * sc.base_gap_ms) / (n - 1),
            "peak_buffer_pkts": float(peak),
        }
    out["size_corr"] = _pearson(sizes, sizes_w)
    return out


def run_paired_model(seed: int = 20261218) -> dict:
    rng = random.Random(seed)
    results: dict = {"seed": seed, "label": "seeded emulation, not WAN",
                     "scenarios": {}}
    for sc in SCENARIOS:
        acc: dict[str, dict[str, float]] = {
            arm: {} for arm in ARMS}
        size_corr = 0.0
        for _ in range(sc.trials):
            trial = _run_trial(rng, sc)
            size_corr += trial["size_corr"]
            for arm in ARMS:
                for k, v in trial[arm].items():
                    acc[arm][k] = acc[arm].get(k, 0.0) + v / sc.trials
        results["scenarios"][sc.name] = {
            "base_gap_ms": sc.base_gap_ms,
            "watermark_amp_ms": sc.watermark_amp_ms,
            "net_noise_sd_ms": sc.net_noise_sd_ms,
            "packets": sc.packets, "trials": sc.trials,
            "size_corr_untouched": size_corr / sc.trials,
            "arms": {arm: {k: round(v, 4) for k, v in acc[arm].items()}
                     for arm in ARMS},
        }
    return results


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2))
