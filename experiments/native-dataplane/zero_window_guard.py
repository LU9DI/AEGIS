"""Zero-window persist probing + sender silly-window avoidance (opt-in).

Spirit of RFC 9293 sec. 3.8.6.2.1 (sender SWS avoidance) and the classic
persist timer; not a TCP port and not wired into any sender.

Problem: if the receiver advertises rwnd=0 and the later window-reopen
update is lost, a sender that only reacts to updates stalls forever --
nothing it sends elicits a fresh ACK/window advertisement.  The persist
timer fixes that by probing with 1 byte on an exponentially backed-off
schedule; each probe forces the receiver to re-advertise its window.
The dual problem is silly-window syndrome: a receiver freeing a few
bytes at a time makes the sender emit a stream of tiny segments.

This guard is a pure decision function over (now, rwnd, unsent,
inflight).  It sends nothing itself.

Default ``enabled=False`` is the labelled legacy behaviour exactly:
send ``min(rwnd, unsent)`` immediately, never probe, never hold a
small segment.  (Whether the real sender does exactly this is a
labelled model assumption, not verified wire behaviour.)

Fail-closed: enabling requires ``authenticated_ack=True``.  The window
advertisement drives both stalling and sending: a forged rwnd=0 is a
stall DoS against this guard, and a forged reopen makes it overrun the
real receiver buffer.  Intended source is the merged ACK HMAC.
Invalid config/inputs and clock regression raise ``ValueError``;
nothing is silently clamped.
"""

from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass(frozen=True)
class ZeroWindowConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    mss_bytes: int = 1460
    # First probe delay after entering zero window.  Callers with an RTT
    # estimate should pass ~2*SRTT; the default is a conservative floor.
    initial_probe_ms: float = 1000.0
    max_probe_ms: float = 60_000.0
    # Hard cap on probes per zero-window episode.  After the cap the
    # guard reports ``stalled`` and stops probing: recovery then needs
    # an operator/application decision (reset), it does not probe
    # forever.  This is a deliberate divergence from TCP persist.
    max_probes: int = 12

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "zero-window guard requires authenticated_ack=True: an "
                "unauthenticated window advertisement is a stall/overrun "
                "oracle"
            )
        if not isinstance(self.mss_bytes, int) or self.mss_bytes <= 0:
            raise ValueError("mss_bytes must be a positive int")
        if not (0 < self.initial_probe_ms <= self.max_probe_ms):
            raise ValueError("need 0 < initial_probe_ms <= max_probe_ms")
        if not isinstance(self.max_probes, int) or not (1 <= self.max_probes <= 64):
            raise ValueError("max_probes must be an int in [1, 64]")


@dataclass(frozen=True)
class Decision:
    kind: str  # "send" | "wait" | "probe" | "stalled" | "idle"
    send_bytes: int = 0
    next_probe_at_ms: float | None = None
    reason: str = ""


class ZeroWindowGuard:
    def __init__(self, config: ZeroWindowConfig | None = None) -> None:
        self.config = config or ZeroWindowConfig()
        self._last_now: float | None = None
        self._in_zero_window = False
        self._probe_interval_ms = self.config.initial_probe_ms
        self._next_probe_at_ms: float | None = None
        self._probes_sent = 0
        self._max_rwnd_seen = 0

    @property
    def probes_sent(self) -> int:
        return self._probes_sent

    def reset(self) -> None:
        """Operator/application reset after a ``stalled`` verdict."""
        self._in_zero_window = False
        self._probe_interval_ms = self.config.initial_probe_ms
        self._next_probe_at_ms = None
        self._probes_sent = 0

    def observe(
        self,
        now_ms: float,
        rwnd_bytes: int,
        unsent_bytes: int,
        inflight_bytes: int,
    ) -> Decision:
        for name, v in (
            ("rwnd_bytes", rwnd_bytes),
            ("unsent_bytes", unsent_bytes),
            ("inflight_bytes", inflight_bytes),
        ):
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if self._last_now is not None and now_ms < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now_ms

        if not self.config.enabled:
            # Legacy exact: send what fits, never probe, never hold.
            n = min(rwnd_bytes, unsent_bytes)
            if n > 0:
                return Decision("send", n, reason="legacy")
            return Decision("wait" if unsent_bytes else "idle", reason="legacy")

        self._max_rwnd_seen = max(self._max_rwnd_seen, rwnd_bytes)

        if unsent_bytes == 0:
            self.reset()
            return Decision("idle", reason="nothing unsent")

        if rwnd_bytes > 0:
            self.reset()
            usable = min(rwnd_bytes, unsent_bytes)
            if usable >= unsent_bytes:
                return Decision("send", usable, reason="all unsent fits")
            if usable >= self.config.mss_bytes:
                # Floor to whole MSS pieces: emitting the remainder as a
                # tiny segment would recreate silly-window syndrome.
                whole = (usable // self.config.mss_bytes) * self.config.mss_bytes
                return Decision("send", whole, reason="full-size segment(s)")
            if usable * 2 >= self._max_rwnd_seen:
                return Decision("send", usable, reason=">= half max window")
            if inflight_bytes == 0:
                # Nothing unacked: holding would add latency with no
                # ACK clock to release us.  Send the small segment.
                return Decision("send", usable, reason="no inflight data")
            return Decision(
                "wait", reason="silly-window hold: tiny window, data inflight"
            )

        # rwnd == 0 with data unsent: persist probing.
        if not self._in_zero_window:
            self._in_zero_window = True
            self._probe_interval_ms = self.config.initial_probe_ms
            self._probes_sent = 0
            self._next_probe_at_ms = now_ms + self._probe_interval_ms
            return Decision(
                "wait",
                next_probe_at_ms=self._next_probe_at_ms,
                reason="entered zero window",
            )
        if self._probes_sent >= self.config.max_probes:
            return Decision(
                "stalled",
                reason=f"probe cap {self.config.max_probes} reached; "
                "operator reset required",
            )
        assert self._next_probe_at_ms is not None
        if now_ms < self._next_probe_at_ms:
            return Decision(
                "wait",
                next_probe_at_ms=self._next_probe_at_ms,
                reason="persist timer pending",
            )
        self._probes_sent += 1
        self._probe_interval_ms = min(
            self._probe_interval_ms * 2, self.config.max_probe_ms
        )
        self._next_probe_at_ms = now_ms + self._probe_interval_ms
        return Decision(
            "probe",
            send_bytes=1,
            next_probe_at_ms=self._next_probe_at_ms,
            reason="persist probe elicits window re-advertisement",
        )


# ---------------------------------------------------------------------------
# Paired seeded model (emulation, NOT WAN).  Same event stream drives both
# arms; only the guard differs.  Legacy arm = enabled=False.
# ---------------------------------------------------------------------------

def _trial_lost_reopen(rng: random.Random, enabled: bool) -> dict:
    """rwnd 64KiB -> 0 at t=0, reopens at t_reopen; the reopen update is
    lost with prob p.  A probe elicits a fresh advertisement 1 RTT later.
    Legacy with a lost update stalls until the horizon (app timeout)."""
    horizon_ms = 120_000.0
    rtt_ms = 50.0
    t_reopen = rng.uniform(2_000, 20_000)
    update_lost = rng.random() < 0.5
    guard = ZeroWindowGuard(
        ZeroWindowConfig(enabled=enabled, authenticated_ack=True,
                         initial_probe_ms=500.0, max_probe_ms=30_000.0)
    )
    unsent = 64 * 1024
    now = 0.0
    probes = 0
    known_rwnd = 0
    # Sender learns of reopen only via the (maybe lost) update or a probe.
    if not update_lost:
        known_at = t_reopen + rtt_ms / 2
    else:
        known_at = None
    while now < horizon_ms:
        if known_at is not None and now >= known_at:
            known_rwnd = 64 * 1024
        d = guard.observe(now, known_rwnd, unsent, 0)
        if d.kind == "send":
            return {"recovered_ms": now, "probes": probes,
                    "stall_ms": max(0.0, now - t_reopen), "stalled": False}
        if d.kind == "probe":
            probes += 1
            if now + rtt_ms >= t_reopen:
                known_at = now + rtt_ms  # receiver re-advertises open window
        if d.kind == "stalled":
            break
        nxt = d.next_probe_at_ms
        # Wake at next probe, or at reopen-update arrival, whichever first.
        wakes = [w for w in (nxt, known_at) if w is not None and w > now]
        if not wakes:
            break
        now = min(wakes)
    return {"recovered_ms": None, "probes": probes,
            "stall_ms": horizon_ms - t_reopen, "stalled": True}


def _trial_sws_trickle(rng: random.Random, enabled: bool) -> dict:
    """Receiver frees `chunk` bytes every 10 ms up to a 64KiB window;
    sender has bulk unsent and always has data inflight (ACK clock
    running).  Count segments and tiny segments to move 256KiB."""
    chunk = rng.choice([100, 200, 400])
    mss = 1460
    total = 256 * 1024
    guard = ZeroWindowGuard(
        ZeroWindowConfig(enabled=enabled, authenticated_ack=True, mss_bytes=mss)
    )
    # Prime max window seen (receiver once advertised 64KiB).
    guard.observe(0.0, 64 * 1024, total, mss)
    sent = 0
    first_send_ms = None
    segments = 0
    tiny = 0
    rwnd = 0
    now = 0.0
    while sent < total and now < 10_000_000:
        now += 10.0
        rwnd = min(rwnd + chunk, 64 * 1024)
        d = guard.observe(now, rwnd, total - sent, mss)
        if d.kind == "send" and d.send_bytes > 0:
            if first_send_ms is None:
                first_send_ms = now
            n = min(d.send_bytes, total - sent)
            # Segment count if the sender emits this as MSS-sized pieces
            # plus a remainder piece.
            full, rem = divmod(n, mss)
            segments += full + (1 if rem else 0)
            if rem and rem < mss and sent + n < total:
                tiny += 1
            if n < mss and sent + n < total:
                tiny += 0  # already counted via rem when full==0
            sent += n
            rwnd -= n
    return {"segments": segments, "tiny_segments": tiny,
            "completion_ms": now, "chunk": chunk,
            "first_send_ms": first_send_ms}


def _trial_long_zero_window(rng: random.Random, enabled: bool) -> dict:
    """Legitimate long zero window (slow receiver, 5 min), reopen update
    delivered.  Guard probes are pure overhead here."""
    t_reopen = 300_000.0
    guard = ZeroWindowGuard(
        ZeroWindowConfig(enabled=enabled, authenticated_ack=True,
                         initial_probe_ms=500.0, max_probe_ms=30_000.0)
    )
    now = 0.0
    probes = 0
    while now < t_reopen:
        d = guard.observe(now, 0, 64 * 1024, 0)
        if d.kind == "probe":
            probes += 1
        if d.kind == "stalled":
            return {"probes": probes, "stalled_before_reopen": True}
        if d.next_probe_at_ms is None:
            break
        now = d.next_probe_at_ms
    return {"probes": probes, "stalled_before_reopen": False}


def run_paired_model(seed: int = 20261218, trials: int = 200) -> dict:
    out: dict = {"seed": seed, "trials": trials, "label": "paired emulation, not WAN"}
    for name, fn in (
        ("lost_reopen", _trial_lost_reopen),
        ("sws_trickle", _trial_sws_trickle),
        ("long_zero_window", _trial_long_zero_window),
    ):
        arms = {}
        for enabled in (False, True):
            rng = random.Random(seed)  # identical stream per arm
            rows = [fn(rng, enabled) for _ in range(trials)]
            arms["guard" if enabled else "legacy"] = rows
        agg = {}
        for arm, rows in arms.items():
            agg[arm] = {}
            for k in rows[0]:
                vals = [r[k] for r in rows
                        if isinstance(r[k], (int, float))
                        and not isinstance(r[k], bool)]
                if vals:
                    agg[arm][k] = round(sum(vals) / len(vals), 3)
                    agg[arm][k + "_present_frac"] = round(len(vals) / len(rows), 3)
            agg[arm].update({
                k + "_frac": round(sum(1 for r in rows if r[k]) / len(rows), 3)
                for k in rows[0] if isinstance(rows[0][k], bool)
            })
        out[name] = agg
    return out


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2))
