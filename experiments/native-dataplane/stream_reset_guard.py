"""Opt-in stream-reset / churn guard (clean-room, seeded model, not WAN).

Gap: an active-stream concurrency cap (the only stream limit found in the
checkout) does not bound *churn*.  A peer that opens a stream and resets it
immediately -- the HTTP/2 "Rapid Reset" pattern (CVE-2023-44487) and its
QUIC RESET_STREAM analogue -- never holds many streams at once, yet forces
full per-stream setup/teardown work (state, crypto, scheduling) for zero
useful bytes.  Nothing in the queue or main counts resets, short-lived
streams, or open/reset churn per connection.

Spirit: post-2023 HTTP/2 server mitigations (reset counting, GOAWAY after
sustained abuse) and QUIC flow-control accounting (RFC 9000), clean-room;
not HTTP/2, not QUIC, no wire format.  No wiring in sender/RACK/TLP/
framing/pir_rpc.  Default off = labelled legacy exact pass-through (every
stream admitted, resets uncounted).  Enabling requires
authenticated_control=True: an unauthenticated reset must never be able to
spend a victim connection's budget and get it throttled/closed (spoofed-
reset DoS), so unauthenticated events are ignored and counted, never
charged.  The guard is per-connection and O(1) state; it deliberately does
not identify clients (no identity is stored), which is also its main
limitation: reconnect/Sybil churn resets the budget (measured below).
"""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ResetGuardConfig:
    enabled: bool = False
    authenticated_control: bool = False
    # Token bucket charged only for "wasted" resets: stream reset before it
    # delivered useful work (age < min_useful_age_s AND bytes <
    # min_useful_bytes).  A reset after real transfer is legitimate
    # cancellation and is free.
    burst_wasted_resets: float = 20.0
    refill_per_s: float = 2.0
    min_useful_age_s: float = 1.0
    min_useful_bytes: int = 4096
    # Small credit for a stream that completes with useful bytes, capped by
    # the bucket size: a busy legitimate connection earns headroom, but
    # farming cheap completions cannot bank unbounded reset budget.
    completion_credit: float = 0.1
    # Escalation: bucket empty -> new streams throttled for cooldown_s;
    # max_throttle_episodes exhaustions inside episode_window_s -> the
    # caller is told to close the connection (GOAWAY analogue), latched.
    cooldown_s: float = 5.0
    max_throttle_episodes: int = 3
    episode_window_s: float = 60.0

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling reset guard requires authenticated_control=True "
                "(spoofed resets could spend a victim's budget)")
        for name in ("burst_wasted_resets", "refill_per_s",
                     "min_useful_age_s", "cooldown_s", "episode_window_s"):
            v = getattr(self, name)
            if not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if (not isinstance(self.completion_credit, (int, float))
                or not math.isfinite(self.completion_credit)
                or not 0 <= self.completion_credit <= 1):
            raise ValueError("completion_credit must be in [0, 1]")
        if not isinstance(self.min_useful_bytes, int) or self.min_useful_bytes < 0:
            raise ValueError("min_useful_bytes must be a non-negative int")
        if (not isinstance(self.max_throttle_episodes, int)
                or self.max_throttle_episodes < 1):
            raise ValueError("max_throttle_episodes must be a positive int")


@dataclass
class Decision:
    action: str
    reason: str = ""
    tokens: float | None = None
    retry_after_s: float | None = None


@dataclass
class StreamResetGuard:
    config: ResetGuardConfig = field(default_factory=ResetGuardConfig)
    state: str = "open"  # open | throttled | closed
    tokens: float | None = None
    wasted_resets: int = 0
    free_resets: int = 0
    completions: int = 0
    ignored_unauthenticated: int = 0
    throttle_episodes: int = 0
    _throttled_until: float | None = None
    _episode_times: list = field(default_factory=list)
    _last_now: float | None = None

    def __post_init__(self) -> None:
        if self.config.enabled:
            self.tokens = float(self.config.burst_wasted_resets)

    # -- internals ---------------------------------------------------------
    def _check_clock(self, now: float) -> None:
        if not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("now must be a finite number")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        if self._last_now is not None and self.tokens is not None:
            self.tokens = min(
                self.config.burst_wasted_resets,
                self.tokens + self.config.refill_per_s * (now - self._last_now))
        self._last_now = float(now)
        if (self.state == "throttled" and self._throttled_until is not None
                and now >= self._throttled_until):
            self.state = "open"
            self._throttled_until = None

    @staticmethod
    def _check_stream(age_s: float, bytes_transferred: int) -> None:
        if (not isinstance(age_s, (int, float)) or not math.isfinite(age_s)
                or age_s < 0):
            raise ValueError("age_s must be a non-negative finite number")
        if not isinstance(bytes_transferred, int) or bytes_transferred < 0:
            raise ValueError("bytes_transferred must be a non-negative int")

    def _legacy(self) -> Decision:
        return Decision("legacy_passthrough", "guard disabled")

    # -- API ---------------------------------------------------------------
    def admit_new_stream(self, now: float) -> Decision:
        """Verdict for opening a new stream on this connection."""
        if not self.config.enabled:
            return self._legacy()
        self._check_clock(now)
        if self.state == "closed":
            return Decision("close_connection", "reset abuse latched",
                            tokens=self.tokens)
        if self.state == "throttled":
            return Decision("throttle_new_stream", "wasted-reset budget spent",
                            tokens=self.tokens,
                            retry_after_s=self._throttled_until - now)
        return Decision("admit", "", tokens=self.tokens)

    def on_stream_reset(self, now: float, *, age_s: float,
                        bytes_transferred: int,
                        authenticated: bool) -> Decision:
        if not self.config.enabled:
            return self._legacy()
        self._check_clock(now)
        self._check_stream(age_s, bytes_transferred)
        if not authenticated:
            self.ignored_unauthenticated += 1
            return Decision("ignore_unauthenticated_reset",
                            "never charged to the budget", tokens=self.tokens)
        if self.state == "closed":
            return Decision("close_connection", "reset abuse latched",
                            tokens=self.tokens)
        useful = (age_s >= self.config.min_useful_age_s
                  or bytes_transferred >= self.config.min_useful_bytes)
        if useful:
            self.free_resets += 1
            return Decision("reset_free_useful_stream", "", tokens=self.tokens)
        self.wasted_resets += 1
        self.tokens -= 1.0
        if self.tokens >= 0:
            return Decision("reset_charged", "", tokens=self.tokens)
        # Budget exhausted: clamp, start/refresh a throttle episode.
        self.tokens = 0.0
        self._episode_times = [t for t in self._episode_times
                               if now - t < self.config.episode_window_s]
        if self.state != "throttled":
            self._episode_times.append(float(now))
            self.throttle_episodes += 1
        if len(self._episode_times) >= self.config.max_throttle_episodes:
            self.state = "closed"
            return Decision("close_connection",
                            "sustained wasted-reset abuse", tokens=0.0)
        self.state = "throttled"
        self._throttled_until = now + self.config.cooldown_s
        return Decision("throttle_new_stream", "wasted-reset budget spent",
                        tokens=0.0, retry_after_s=self.config.cooldown_s)

    def on_stream_complete(self, now: float, *, age_s: float,
                           bytes_transferred: int,
                           authenticated: bool) -> Decision:
        if not self.config.enabled:
            return self._legacy()
        self._check_clock(now)
        self._check_stream(age_s, bytes_transferred)
        if not authenticated:
            self.ignored_unauthenticated += 1
            return Decision("ignore_unauthenticated_complete", "",
                            tokens=self.tokens)
        self.completions += 1
        if bytes_transferred >= self.config.min_useful_bytes:
            self.tokens = min(self.config.burst_wasted_resets,
                              self.tokens + self.config.completion_credit)
        return Decision("complete_recorded", "", tokens=self.tokens)


# --------------------------------------------------------------------------
# Seeded paired model (emulation only, labelled not-WAN).
#
# One FIFO server queue.  Legitimate streams cost WORK_LEGIT_S of server
# work and complete; attack streams cost WORK_RESET_S and reset wasted
# (age ~0, 0 bytes).  Arrival draws are pre-generated per scenario and fed
# identically to both arms (real pairing).  Legacy admits everything (the
# concurrency cap never binds: attack streams are instantaneous).  Guard
# arm drives the real StreamResetGuard per connection; throttled/closed
# attack streams do no server work.  Assumed work costs are stated, not
# measured; the point is the direction and the honest negatives.
# --------------------------------------------------------------------------

WORK_LEGIT_S = 0.005
WORK_RESET_S = 0.002
HORIZON_S = 10.0


def _arrivals(rng: random.Random, rate_per_s: float) -> list[float]:
    out, t = [], 0.0
    while True:
        t += rng.expovariate(rate_per_s)
        if t >= HORIZON_S:
            return out
        out.append(t)


def _simulate(events, guard_factory):
    """events: list of (arrival, kind, conn_id) sorted; kind legit|reset.

    guard_factory(conn_id, arrival) -> guard or None (legacy).  Returns
    metrics dict.  A legit stream on a throttled/closed connection is
    rejected (counted, latency = cooldown-scale penalty is NOT assumed;
    rejection is reported separately so the cost stays visible).
    """
    server_free = 0.0
    legit_lat, wasted_work, legit_rejected = [], 0.0, 0
    attack_admitted = attack_blocked = 0
    guards: dict = {}
    for arrival, kind, conn in events:
        guard = None
        if guard_factory is not None:
            if conn not in guards:
                guards[conn] = guard_factory(conn, arrival)
            guard = guards[conn]
            verdict = guard.admit_new_stream(arrival)
            if verdict.action != "admit":
                if kind == "reset":
                    attack_blocked += 1
                else:
                    legit_rejected += 1
                continue
        start = max(arrival, server_free)
        if kind == "legit":
            finish = start + WORK_LEGIT_S
            legit_lat.append(finish - arrival)
            if guard is not None:
                guard.on_stream_complete(
                    arrival, age_s=finish - arrival,
                    bytes_transferred=8192, authenticated=True)
        else:
            finish = start + WORK_RESET_S
            wasted_work += WORK_RESET_S
            attack_admitted += 1
            if guard is not None:
                guard.on_stream_reset(arrival, age_s=0.0,
                                      bytes_transferred=0, authenticated=True)
        server_free = finish
    legit_lat.sort()
    p95 = legit_lat[min(len(legit_lat) - 1, int(0.95 * len(legit_lat)))] \
        if legit_lat else float("nan")
    return {
        "legit_mean_s": statistics.fmean(legit_lat) if legit_lat else float("nan"),
        "legit_p95_s": p95,
        "legit_completed": len(legit_lat),
        "legit_rejected": legit_rejected,
        "wasted_work_s": wasted_work,
        "attack_admitted": attack_admitted,
        "attack_blocked": attack_blocked,
    }


def _guard_factory(reconnect: bool = False):
    cfg = ResetGuardConfig(enabled=True, authenticated_control=True)
    seen: dict = {}

    def factory(conn, arrival):
        return StreamResetGuard(cfg)

    return factory


def run_paired_model(seed: int = 20261218, trials: int = 200) -> dict:
    scenarios = {}
    # (legit rate, attack rate, legit-cancel fraction on the legit conn,
    #  attacker reconnects with a fresh connection every 25 resets)
    specs = {
        "clean_legit": (20.0, 0.0, 0.0, False),
        "rapid_reset_attack": (20.0, 400.0, 0.0, False),
        "legit_burst_cancel": (20.0, 0.0, 0.5, False),
        "reconnect_churn": (20.0, 400.0, 0.0, True),
        "slow_drip_below_refill": (20.0, 1.5, 0.0, False),
    }
    for idx, (name, (legit_rate, attack_rate, cancel_frac, reconnect)) in enumerate(specs.items()):
        agg = {"legacy": [], "guard": []}
        for trial in range(trials):
            rng = random.Random(seed + idx * 100000 + trial)
            events = [(t, "legit", "legit") for t in _arrivals(rng, legit_rate)]
            if cancel_frac:
                # Half the legit streams are cancelled wasted by the client
                # itself (navigation/abandonment) on the SAME connection.
                events = [(t, "reset" if rng.random() < cancel_frac else k, c)
                          for (t, k, c) in events]
            if attack_rate:
                atk = _arrivals(rng, attack_rate)
                for i, t in enumerate(atk):
                    conn = f"atk{i // 25}" if reconnect else "atk"
                    events.append((t, "reset", conn))
            events.sort()
            agg["legacy"].append(_simulate(events, None))
            agg["guard"].append(_simulate(events, _guard_factory(reconnect)))
        scenarios[name] = {}
        for arm in ("legacy", "guard"):
            rows = agg[arm]
            scenarios[name][arm] = {
                k: statistics.fmean(r[k] for r in rows) for k in rows[0]}
    return {"seed": seed, "trials": trials, "horizon_s": HORIZON_S,
            "work_legit_s": WORK_LEGIT_S, "work_reset_s": WORK_RESET_S,
            "scenarios": scenarios}


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2))
