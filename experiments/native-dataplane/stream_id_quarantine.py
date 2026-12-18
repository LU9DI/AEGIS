"""Opt-in stream-ID quarantine after close (clean-room, seeded model, not WAN).

Gap: hop stream IDs in the checkout are random 32-bit values checked only
against *active* streams (``telescoping._allocate_hop_stream_ids``); the
relay likewise accepts any nonzero ID that is not currently active.  The
moment a stream closes its ID is eligible for immediate reuse.  Where demux
keys on the stream ID and per-stream sequence numbers restart per
incarnation, a late frame from the old incarnation (retransmission,
reorder-buffer drain, relay queue) that arrives after the ID was recycled
can be delivered into the new stream: cross-stream data mixing inside one
circuit.  This is the stream-level analogue of TCP TIME_WAIT / incarnation
protection; connection drain (night38) governs connection teardown, stream
reset churn (night39) governs reset rate, neither quarantines IDs.

Spirit: TCP TIME_WAIT incarnation protection (RFC 9293) applied to stream
IDs, clean-room; not TCP, no wire format.  No wiring in
sender/RACK/TLP/framing/telescoping/pir_rpc.  Default off = labelled legacy
exact (active-only check stays with the caller, immediate reuse allowed,
no state kept).  Enabling requires authenticated_control=True: an
unauthenticated close must never quarantine a victim's ID or fill the
bounded registry (spoofed-close DoS), and an unauthenticated open is
refused outright.  The registry is bounded; saturation fails closed
(new opens refused) rather than silently evicting quarantine entries --
that refusal is the measured cost under churn attack.

Honest scope: if the real demux also keys on a monotonic per-circuit
sequence and AEAD (as parts of telescoping do), a recycled ID alone may
already be harmless and this guard buys little.  At the real 32-bit ID
space and moderate churn the absolute reuse rate is low (analytic row in
the model); the guard bounds the high-churn / smaller-ID-space worst case
at the price of per-connection state and saturation refusals.
"""

from __future__ import annotations

import heapq
import math
import random
import statistics
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class QuarantineConfig:
    enabled: bool = False
    authenticated_control: bool = False
    # How long a closed ID stays ineligible for reuse.  Should exceed the
    # maximum plausible late-frame lifetime (retransmit + reorder + queue).
    quarantine_s: float = 30.0
    # Hard bound on registry size.  At lambda closes/s the steady occupancy
    # is lambda * quarantine_s; size the cap above that or opens refuse.
    max_quarantined: int = 8192
    # ID space width.  32 matches the checkout's hop stream IDs; smaller
    # values exist only so the seeded model can measure reuse at all
    # (labelled scaled, with analytic extrapolation back to 32 bits).
    id_bits: int = 32
    # Candidate resamples allowed per allocation before failing closed
    # (broken/adversarial candidate source must not spin forever).
    max_resamples: int = 64

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling stream-ID quarantine requires "
                "authenticated_control=True (spoofed closes could "
                "quarantine victim IDs / fill the registry)")
        if (not isinstance(self.quarantine_s, (int, float))
                or isinstance(self.quarantine_s, bool)
                or not math.isfinite(self.quarantine_s)
                or self.quarantine_s <= 0):
            raise ValueError("quarantine_s must be a positive finite number")
        for name in ("max_quarantined", "max_resamples"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise ValueError(f"{name} must be a positive int")
        if (not isinstance(self.id_bits, int)
                or isinstance(self.id_bits, bool)
                or not 8 <= self.id_bits <= 64):
            raise ValueError("id_bits must be an int in [8, 64]")

    @property
    def max_id(self) -> int:
        return (1 << self.id_bits) - 1


@dataclass
class Decision:
    action: str            # admit | refuse_quarantined | refuse_saturated
                           # | refuse_unauthenticated | allocated | legacy
    stream_id: int | None = None
    resamples: int = 0
    occupancy: int = 0
    reason: str = ""


class StreamIdQuarantine:
    """Per-connection registry of recently closed stream IDs.

    The caller still owns the active-stream set and its collision check;
    this guard only adds the post-close quarantine.  Off = legacy exact:
    every open admitted, closes unrecorded, allocation returns the first
    candidate unchecked, no state.
    """

    def __init__(self, config: QuarantineConfig | None = None) -> None:
        self.config = config or QuarantineConfig()
        self._expiry: dict[int, float] = {}   # stream_id -> quarantine end
        self._expiry_heap: list[tuple[float, int]] = []  # lazy purge queue
        self._last_now: float | None = None
        self._saturated = False
        self.stats = {
            "admitted": 0, "refused_quarantined": 0,
            "refused_saturated": 0, "refused_unauthenticated": 0,
            "closes_recorded": 0, "closes_ignored_unauthenticated": 0,
            "closes_overflowed": 0, "resamples": 0, "allocations": 0,
        }

    # -- validation helpers -------------------------------------------------
    def _check_clock(self, now: float) -> None:
        if (not isinstance(now, (int, float)) or isinstance(now, bool)
                or not math.isfinite(now)):
            raise ValueError("now must be a finite number")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression: fail closed")
        self._last_now = float(now)

    def _check_id(self, stream_id: int) -> None:
        if (not isinstance(stream_id, int) or isinstance(stream_id, bool)
                or not 1 <= stream_id <= self.config.max_id):
            raise ValueError(
                f"stream_id must be an int in [1, {self.config.max_id}]")

    def _purge(self, now: float) -> None:
        heap = self._expiry_heap
        while heap and heap[0][0] <= now:
            end, sid = heapq.heappop(heap)
            if self._expiry.get(sid) == end:   # stale heap entry if extended
                del self._expiry[sid]
        if len(self._expiry) < self.config.max_quarantined:
            self._saturated = False

    def occupancy(self, now: float) -> int:
        if not self.config.enabled:
            return 0
        self._check_clock(now)
        self._purge(now)
        return len(self._expiry)

    # -- events ---------------------------------------------------------------
    def note_close(self, stream_id: int, now: float,
                   authenticated: bool = True) -> bool:
        """Record a stream close.  Returns True iff the ID is quarantined."""
        if not self.config.enabled:
            return False                    # legacy: nothing recorded
        self._check_clock(now)
        self._check_id(stream_id)
        if not authenticated:
            # A spoofed close must not quarantine a victim ID or fill
            # the bounded registry.
            self.stats["closes_ignored_unauthenticated"] += 1
            return False
        self._purge(now)
        end = now + self.config.quarantine_s
        if stream_id in self._expiry:
            # Re-close of a quarantined ID (should not happen if opens
            # were gated): extend, never shorten.
            self._expiry[stream_id] = max(self._expiry[stream_id], end)
            heapq.heappush(self._expiry_heap,
                           (self._expiry[stream_id], stream_id))
            self.stats["closes_recorded"] += 1
            return True
        if len(self._expiry) >= self.config.max_quarantined:
            # Fail closed: latch saturation so new opens refuse until
            # entries expire, instead of evicting quarantine silently.
            self._saturated = True
            self.stats["closes_overflowed"] += 1
            return False
        self._expiry[stream_id] = end
        heapq.heappush(self._expiry_heap, (end, stream_id))
        self.stats["closes_recorded"] += 1
        return True

    def admit_open(self, stream_id: int, now: float,
                   authenticated: bool = True) -> Decision:
        if not self.config.enabled:
            return Decision("legacy", stream_id=stream_id,
                            reason="guard off: legacy active-only check")
        self._check_clock(now)
        self._check_id(stream_id)
        if not authenticated:
            self.stats["refused_unauthenticated"] += 1
            return Decision("refuse_unauthenticated", stream_id=stream_id,
                            occupancy=len(self._expiry),
                            reason="open control not authenticated")
        self._purge(now)
        if self._expiry.get(stream_id, 0.0) > now:
            self.stats["refused_quarantined"] += 1
            return Decision("refuse_quarantined", stream_id=stream_id,
                            occupancy=len(self._expiry),
                            reason="ID closed within quarantine window")
        if self._saturated:
            self.stats["refused_saturated"] += 1
            return Decision("refuse_saturated", stream_id=stream_id,
                            occupancy=len(self._expiry),
                            reason="quarantine registry saturated: fail closed")
        self.stats["admitted"] += 1
        return Decision("admit", stream_id=stream_id,
                        occupancy=len(self._expiry))

    def allocate(self, candidates, now: float) -> Decision:
        """Pick the first candidate ID that is not quarantined.

        ``candidates`` is an iterable of locally drawn IDs (the caller's
        RNG).  Zero (reserved in the checkout) and quarantined IDs are
        resampled; out-of-range candidates are a caller bug and raise.
        Exhausting max_resamples fails closed with refuse_saturated.
        """
        it = iter(candidates)
        if not self.config.enabled:
            try:
                first = next(it)
            except StopIteration:
                raise ValueError("no candidate stream IDs supplied") from None
            return Decision("legacy", stream_id=first,
                            reason="guard off: first candidate, unchecked")
        self._check_clock(now)
        self._purge(now)
        if self._saturated:
            self.stats["refused_saturated"] += 1
            return Decision("refuse_saturated", occupancy=len(self._expiry),
                            reason="quarantine registry saturated: fail closed")
        resamples = 0
        for cand in it:
            if isinstance(cand, bool) or not isinstance(cand, int):
                raise ValueError("candidate stream IDs must be ints")
            if cand == 0 or self._expiry.get(cand, 0.0) > now:
                resamples += 1
                self.stats["resamples"] += 1
                if resamples > self.config.max_resamples:
                    self.stats["refused_saturated"] += 1
                    return Decision(
                        "refuse_saturated", resamples=resamples,
                        occupancy=len(self._expiry),
                        reason="candidate resample budget exhausted")
                continue
            self._check_id(cand)   # out-of-range candidate: caller bug
            self.stats["allocations"] += 1
            self.stats["admitted"] += 1
            return Decision("allocated", stream_id=cand,
                            resamples=resamples,
                            occupancy=len(self._expiry))
        raise ValueError("candidate stream IDs exhausted")


def analytic_reuse_per_hour(close_rate_per_s: float, quarantine_s: float,
                            id_bits: int) -> float:
    """Expected opens/hour drawing an ID closed within the quarantine
    window, uniform random IDs, active-set check only (legacy):
    opens/hour * (recently-closed set / ID space)."""
    if close_rate_per_s < 0 or quarantine_s <= 0 or not 8 <= id_bits <= 64:
        raise ValueError("invalid analytic inputs")
    recent = close_rate_per_s * quarantine_s
    return close_rate_per_s * 3600.0 * recent / float(1 << id_bits)


# ---------------------------------------------------------------------------
# Seeded paired model (emulation, NOT WAN).  ID space is scaled to 20 bits
# so reuse is measurable; the analytic row extrapolates to the real 32-bit
# space.  Arrival/close/late-frame draws are pre-generated per trial and
# identical in both arms; candidate IDs come from one pre-drawn sequence
# per trial (the guard arm may consume extra candidates when resampling).
# ---------------------------------------------------------------------------

def _trial_events(rng: random.Random, rate: float, horizon: float,
                  late_prob: float, late_median_s: float,
                  late_sigma: float, n_candidates: int, id_bits: int):
    opens = []
    t = 0.0
    while True:
        t += rng.expovariate(rate)
        if t >= horizon:
            break
        opens.append(t)
    closes = []          # (close_t, stream_index, late_arrival_t or None)
    for i, t0 in enumerate(opens):
        close_t = t0 + rng.expovariate(1.0)     # mean lifetime 1 s
        late = None
        if rng.random() < late_prob:
            delay = rng.lognormvariate(math.log(late_median_s), late_sigma)
            late = close_t + delay
        closes.append((close_t, i, late))
    candidates = [rng.getrandbits(id_bits) or 1
                  for _ in range(n_candidates)]
    return opens, closes, candidates


def _run_arm(events, guard_on: bool, config: QuarantineConfig,
             quarantine_s: float):
    opens, closes, candidates = events
    # Merge opens and closes; a stream's ID is known only after its open
    # is processed, so closes carry the stream index and look the ID up.
    timeline = sorted([(t, 1, i) for i, t in enumerate(opens)]
                      + [(c[0], 0, c[1]) for c in closes])
    late_of = {c[1]: c[2] for c in closes}
    guard = StreamIdQuarantine(config) if guard_on else None
    cand_idx = 0
    stream_id_of: dict[int, int] = {}
    recent_closed: dict[int, float] = {}   # id -> close_t (exposure check)
    late_pending: dict[int, float] = {}    # id -> late frame arrival_t
    m = {"opens": 0, "admitted": 0, "refused": 0, "reuse_exposure": 0,
         "crosstalk": 0, "resamples": 0, "peak_occupancy": 0}
    occ_samples = []
    for now, kind, idx in timeline:
        if kind == 0:                      # close
            sid = stream_id_of.pop(idx, None)
            if sid is None:
                continue                   # open was refused: no stream
            recent_closed[sid] = now
            if late_of[idx] is not None:
                late_pending[sid] = late_of[idx]
            if guard is not None:
                guard.note_close(sid, now, authenticated=True)
            continue
        m["opens"] += 1
        if guard is not None:
            def cand_stream(start=cand_idx):
                j = start
                while j < len(candidates):
                    yield candidates[j]
                    j += 1
            before = guard.stats["resamples"]
            d = guard.allocate(cand_stream(), now)
            used = (d.resamples + 1) if d.action == "allocated" else 0
            cand_idx += used
            m["resamples"] += guard.stats["resamples"] - before
            occ_samples.append(d.occupancy)
            m["peak_occupancy"] = max(m["peak_occupancy"], d.occupancy)
            if d.action != "allocated":
                m["refused"] += 1
                continue
            sid = d.stream_id
        else:
            sid = candidates[cand_idx]
            cand_idx += 1
        m["admitted"] += 1
        stream_id_of[idx] = sid
        closed_at = recent_closed.get(sid)
        if closed_at is not None and now - closed_at < quarantine_s:
            m["reuse_exposure"] += 1
        late_at = late_pending.get(sid)
        if late_at is not None and now < late_at:
            # Late frame from the previous incarnation arrives into a
            # live stream with the same ID and a restarted sequence space.
            m["crosstalk"] += 1
            del late_pending[sid]
    m["mean_occupancy"] = (statistics.fmean(occ_samples)
                           if occ_samples else 0.0)
    return m


def run_paired_model(seed: int = 20261218, trials: int = 15) -> dict:
    quarantine_s = 30.0
    scenarios = {
        # name: (rate/s, horizon s, late_sigma, max_quarantined)
        "high_churn_scaled": (100.0, 600.0, 1.0, 8192),
        "low_churn_scaled": (1.0, 3600.0, 1.0, 8192),
        "heavy_tail_late": (100.0, 600.0, 1.8, 8192),
        "cap_saturation": (100.0, 600.0, 1.0, 1024),
    }
    out = {"seed": seed, "trials": trials, "id_bits_scaled": 20,
           "quarantine_s": quarantine_s, "late_prob": 0.2,
           "late_median_s": 2.0, "scenarios": {}}
    for name, (rate, horizon, sigma, cap) in scenarios.items():
        arms = {"legacy": [], "guard": []}
        for trial in range(trials):
            rng = random.Random(seed + zlib.crc32(name.encode()) % 100000 + trial)
            n_cand = int(rate * horizon * 1.5) + 1000
            events = _trial_events(rng, rate, horizon, 0.2, 2.0, sigma,
                                   n_cand, 20)
            cfg = QuarantineConfig(enabled=True, authenticated_control=True,
                                   quarantine_s=quarantine_s,
                                   max_quarantined=cap, id_bits=20)
            arms["legacy"].append(_run_arm(events, False, cfg, quarantine_s))
            arms["guard"].append(_run_arm(events, True, cfg, quarantine_s))
        out["scenarios"][name] = {
            arm: {k: statistics.fmean(r[k] for r in rows)
                  for k in rows[0]}
            for arm, rows in arms.items()}
    out["analytic_32bit_reuse_per_hour"] = {
        f"lambda_{lam:g}": analytic_reuse_per_hour(lam, quarantine_s, 32)
        for lam in (1.0, 100.0, 1000.0)}
    out["analytic_20bit_reuse_per_hour_lambda_100"] = \
        analytic_reuse_per_hour(100.0, quarantine_s, 20)
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
