"""Opt-in graceful-close / draining gate (clean-room, seeded model, not WAN).

Gap: nothing in the queue or (per manifest dedupe) in main governs teardown.
A sender that frees state the moment the app closes cannot retransmit a lost
final flight: the tail is silently truncated and recovery is left to the app
(detect + reconnect + resend).  This gate keeps the retransmit buffer alive
for a bounded drain window after close begins, until an *authenticated*
cumulative ACK covers the final sequence, a bounded retransmit budget is
spent, or a hard deadline expires -- in which case incompleteness is
declared explicitly, never papered over.

Spirit: QUIC draining period (RFC 9000 section 10.2) and TCP TIME_WAIT /
lingering close (RFC 9293), clean-room; not QUIC, not TCP, no wire format.
No wiring in sender/RACK/TLP/framing/pir_rpc.  Default off = labelled legacy
exact pass-through (immediate teardown, control accepted as the caller does
today).  Enabling requires authenticated_ack=True: an unauthenticated
FIN/ACK must never be able to fake completion or truncate the tail.
"""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass, field

SEG_BYTES = 1200


@dataclass(frozen=True)
class DrainConfig:
    enabled: bool = False
    authenticated_ack: bool = False
    drain_rto_multiple: float = 6.0
    min_drain_s: float = 1.0
    max_drain_s: float = 30.0
    max_retransmit_rounds: int = 5
    max_retained_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_ack:
            raise ValueError(
                "enabling drain gate requires authenticated_ack=True "
                "(unauthenticated FIN/ACK could fake completion/truncate tail)"
            )
        for name in ("drain_rto_multiple", "min_drain_s", "max_drain_s"):
            v = getattr(self, name)
            if not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if self.min_drain_s > self.max_drain_s:
            raise ValueError("min_drain_s must be <= max_drain_s")
        if not isinstance(self.max_retransmit_rounds, int) or self.max_retransmit_rounds < 0:
            raise ValueError("max_retransmit_rounds must be a non-negative int")
        if not isinstance(self.max_retained_bytes, int) or self.max_retained_bytes <= 0:
            raise ValueError("max_retained_bytes must be a positive int")


@dataclass
class Decision:
    action: str
    state: str
    complete: bool | None = None  # only meaningful once closed
    reason: str = ""
    deadline_s: float | None = None


@dataclass
class DrainGate:
    config: DrainConfig = field(default_factory=DrainConfig)
    state: str = "open"  # open | draining | closed
    acked_upto: int = 0
    final_seq: int | None = None
    retained_bytes: int = 0
    deadline_s: float | None = None
    _rto_s: float | None = None
    _next_retransmit_s: float | None = None
    _close_started_s: float | None = None
    _closed_at_s: float | None = None
    _complete: bool | None = None
    _last_now: float | None = None
    retransmit_rounds: int = 0
    counters: dict = field(default_factory=lambda: {
        "rejected_new_data": 0, "unauthenticated_ignored": 0,
        "ack_beyond_final": 0, "ack_regression_ignored": 0,
        "duplicate_close": 0, "budget_exhausted_waits": 0,
        "inbound_half_close_bytes": 0, "peer_fin_seen": 0,
    })

    # -- helpers ---------------------------------------------------------
    def _check_clock(self, now: float) -> None:
        if not isinstance(now, (int, float)) or not math.isfinite(now):
            raise ValueError("now must be a finite number")
        if self.config.enabled and self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        self._last_now = now

    @staticmethod
    def _check_count(value: int, name: str, *, allow_zero: bool = False) -> None:
        lo = 0 if allow_zero else 1
        if not isinstance(value, int) or isinstance(value, bool) or value < lo:
            raise ValueError(f"{name} must be an int >= {lo}")

    def _legacy(self, action: str = "legacy_passthrough") -> Decision:
        return Decision(action=action, state=self.state, reason="gate off: legacy exact")

    def _close(self, now: float, complete: bool, reason: str) -> Decision:
        self.state = "closed"
        self._complete = complete
        self._closed_at_s = now
        self.retained_bytes = 0
        return Decision(action="closed_complete" if complete else "closed_incomplete",
                        state=self.state, complete=complete, reason=reason,
                        deadline_s=self.deadline_s)

    @property
    def complete(self) -> bool | None:
        return self._complete

    def state_seconds(self, now: float) -> float:
        """Retained-buffer byte-seconds held since close began (cost metric)."""
        if self._close_started_s is None:
            return 0.0
        end = self._closed_at_s if self._closed_at_s is not None else now
        return max(0.0, end - self._close_started_s)

    # -- API -------------------------------------------------------------
    def admit_new_data(self, now: float, nbytes: int) -> Decision:
        self._check_clock(now)
        self._check_count(nbytes, "nbytes")
        if not self.config.enabled:
            return self._legacy()
        if self.state == "open":
            return Decision(action="allow_new_data", state=self.state)
        self.counters["rejected_new_data"] += 1
        return Decision(action="reject_new_data", state=self.state,
                        reason="close already begun; caller must backpressure/reopen")

    def admit_inbound(self, now: float, nbytes: int, *, authenticated: bool) -> Decision:
        """Half-close: authenticated peer data still admitted while draining.

        Inbound traffic never extends the drain deadline (anti-linger)."""
        self._check_clock(now)
        self._check_count(nbytes, "nbytes")
        if not self.config.enabled:
            return self._legacy()
        if not authenticated:
            self.counters["unauthenticated_ignored"] += 1
            return Decision(action="reject_unauthenticated", state=self.state)
        if self.state == "closed":
            return Decision(action="reject_closed", state=self.state)
        if self.state == "draining":
            self.counters["inbound_half_close_bytes"] += nbytes
        return Decision(action="allow_inbound", state=self.state)

    def begin_close(self, now: float, *, final_seq: int, unacked_bytes: int,
                    rto_s: float) -> Decision:
        self._check_clock(now)
        self._check_count(final_seq, "final_seq", allow_zero=True)
        self._check_count(unacked_bytes, "unacked_bytes", allow_zero=True)
        if not isinstance(rto_s, (int, float)) or not math.isfinite(rto_s) or rto_s <= 0:
            raise ValueError("rto_s must be a positive finite number")
        if not self.config.enabled:
            return self._legacy("legacy_close_immediate")
        if self.state == "draining":
            # Idempotent: a repeated close never extends the deadline.
            self.counters["duplicate_close"] += 1
            return Decision(action="already_draining", state=self.state,
                            deadline_s=self.deadline_s)
        if self.state == "closed":
            return Decision(action="already_closed", state=self.state,
                            complete=self._complete)
        if final_seq < self.acked_upto:
            raise ValueError("final_seq below already-acked sequence")
        if unacked_bytes > self.config.max_retained_bytes:
            # Fail closed before teardown: caller splits/waits, no silent
            # truncation of a tail too large to retain.
            raise ValueError("unacked tail exceeds max_retained_bytes; refusing drain")
        self.final_seq = final_seq
        self._close_started_s = now
        if unacked_bytes == 0 or final_seq <= self.acked_upto:
            return self._close(now, True, "nothing unacked at close")
        window = min(self.config.max_drain_s,
                     max(self.config.min_drain_s,
                         self.config.drain_rto_multiple * rto_s))
        self.state = "draining"
        self.retained_bytes = unacked_bytes
        self.deadline_s = now + window
        self._rto_s = rto_s
        self._next_retransmit_s = now + rto_s
        return Decision(action="draining", state=self.state, deadline_s=self.deadline_s)

    def on_ack(self, now: float, acked_upto: int, *, authenticated: bool) -> Decision:
        self._check_clock(now)
        self._check_count(acked_upto, "acked_upto", allow_zero=True)
        if not self.config.enabled:
            return self._legacy()
        if not authenticated:
            self.counters["unauthenticated_ignored"] += 1
            return Decision(action="ignore_unauthenticated_ack", state=self.state)
        if self.state == "closed":
            return Decision(action="ignore_closed", state=self.state, complete=self._complete)
        if self.final_seq is not None and acked_upto > self.final_seq:
            # Optimistic-ACK territory (night36): never completes a drain.
            self.counters["ack_beyond_final"] += 1
            return Decision(action="ignore_ack_beyond_final", state=self.state)
        if acked_upto < self.acked_upto:
            self.counters["ack_regression_ignored"] += 1
            return Decision(action="ignore_ack_regression", state=self.state)
        self.acked_upto = acked_upto
        if self.state == "draining" and acked_upto >= self.final_seq:
            return self._close(now, True, "authenticated ACK covers final_seq")
        return Decision(action="ack_recorded", state=self.state)

    def on_control(self, now: float, kind: str, *, authenticated: bool) -> Decision:
        """Peer FIN / FIN-ACK style control.  Unauthenticated: ignored, so it
        can neither truncate the tail nor fake completion.  Authenticated
        peer FIN is noted (half-close) but never completes our drain and
        never extends the deadline."""
        self._check_clock(now)
        if kind not in ("peer_fin", "fin_ack"):
            raise ValueError(f"unknown control kind {kind!r}")
        if not self.config.enabled:
            return self._legacy()
        if not authenticated:
            self.counters["unauthenticated_ignored"] += 1
            return Decision(action="ignore_unauthenticated_control", state=self.state)
        if kind == "peer_fin":
            self.counters["peer_fin_seen"] += 1
        return Decision(action="control_noted", state=self.state,
                        deadline_s=self.deadline_s)

    def poll(self, now: float) -> Decision:
        self._check_clock(now)
        if not self.config.enabled:
            return self._legacy()
        if self.state != "draining":
            return Decision(action="no_op", state=self.state, complete=self._complete)
        if now >= self.deadline_s:
            return self._close(now, False,
                               "drain deadline expired with tail unacked; "
                               "incompleteness declared, not hidden")
        if now >= self._next_retransmit_s:
            if self.retransmit_rounds < self.config.max_retransmit_rounds:
                self.retransmit_rounds += 1
                self._next_retransmit_s = now + self._rto_s
                return Decision(action="retransmit_unacked", state=self.state,
                                deadline_s=self.deadline_s)
            self.counters["budget_exhausted_waits"] += 1
            return Decision(action="wait_deadline_budget_exhausted", state=self.state,
                            deadline_s=self.deadline_s)
        return Decision(action="wait", state=self.state, deadline_s=self.deadline_s)


# ---------------------------------------------------------------------------
# Paired seeded emulation (labelled, NOT WAN).  Same pre-drawn loss/ACK-loss
# matrix and RTT per trial index for both arms (true pairing of draws).
# Legacy arm is a labelled assumption: immediate teardown, unauthenticated
# control accepted, lost final flight => truncation detected by the app after
# detect_s, then reconnect (1 RTT) + resend of the lost segments (1 RTT).
# Drain arm drives the real DrainGate; retransmits only SACK-missing
# segments (range SACK exists in main; stated assumption), duplicates only
# when the final ACK itself is lost.
# ---------------------------------------------------------------------------

def _pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]


def _trial(rng: random.Random, *, loss: float, ack_loss: float, attacker: bool,
           final_segments: int, detect_s: float):
    rtt = rng.lognormvariate(math.log(0.080), 0.5)  # median 80 ms
    rto = max(0.200, 3.0 * rtt)
    rounds = 12
    seg_lost = [[rng.random() < loss for _ in range(final_segments)]
                for _ in range(rounds)]
    ack_lost = [rng.random() < ack_loss for _ in range(rounds)]

    # Legacy arm.
    lost0 = sum(seg_lost[0])
    if attacker or lost0:
        legacy = {"truncated": 1, "complete_s": detect_s + 2 * rtt,
                  "retrans_bytes": lost0 * SEG_BYTES, "state_s": 0.0,
                  "incomplete": 0}
    else:
        legacy = {"truncated": 0, "complete_s": rtt, "retrans_bytes": 0,
                  "state_s": 0.0, "incomplete": 0}

    # Drain arm (real gate).
    gate = DrainGate(DrainConfig(enabled=True, authenticated_ack=True))
    gate.begin_close(0.0, final_seq=final_segments,
                     unacked_bytes=final_segments * SEG_BYTES, rto_s=rto)
    if attacker:
        gate.on_control(rtt / 2, "fin_ack", authenticated=False)
    remaining = set(range(final_segments))
    delivered: set = set()
    t, retrans_bytes, dup_bytes = 0.0, 0, 0
    complete_s, incomplete = None, 0
    for rnd in range(rounds):
        # Retransmit SACK-missing only; if all delivered but final ACK was
        # lost, sender cannot know and retransmits the whole tail (dups).
        send = set(remaining) if remaining else set(range(final_segments))
        if rnd > 0:
            retrans_bytes += len(send) * SEG_BYTES
            dup_bytes += len(send & delivered) * SEG_BYTES
        for seg in list(send):
            if not seg_lost[rnd][seg]:
                delivered.add(seg)
                remaining.discard(seg)
        if not remaining and not ack_lost[rnd]:
            t_ack = t + rtt
            if t_ack <= gate.deadline_s:
                gate.on_ack(t_ack, final_segments, authenticated=True)
                complete_s = t_ack
            break
        t_poll = t + rto
        if t_poll >= gate.deadline_s:
            gate.poll(gate.deadline_s)
            incomplete, complete_s = 1, gate.deadline_s
            break
        decision = gate.poll(t_poll)
        if decision.action != "retransmit_unacked":
            gate.poll(gate.deadline_s)
            incomplete, complete_s = 1, gate.deadline_s
            break
        t = t_poll
    if complete_s is None:  # rounds exhausted without resolution
        gate.poll(gate.deadline_s)
        incomplete, complete_s = 1, gate.deadline_s
    drain = {"truncated": 0, "complete_s": complete_s,
             "retrans_bytes": retrans_bytes, "dup_bytes": dup_bytes,
             "state_s": gate.state_seconds(complete_s), "incomplete": incomplete,
             "unauth_ignored": gate.counters["unauthenticated_ignored"]}
    return legacy, drain


def run_paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    scenarios = [
        ("clean", dict(loss=0.0, ack_loss=0.0, attacker=False)),
        ("loss_1pct", dict(loss=0.01, ack_loss=0.0, attacker=False)),
        ("loss_5pct", dict(loss=0.05, ack_loss=0.0, attacker=False)),
        ("loss_15pct", dict(loss=0.15, ack_loss=0.0, attacker=False)),
        ("final_ack_loss_30pct", dict(loss=0.0, ack_loss=0.30, attacker=False)),
        ("unauth_fin_ack_attacker", dict(loss=0.01, ack_loss=0.0, attacker=True)),
        ("blackhole_50pct", dict(loss=0.50, ack_loss=0.0, attacker=False)),
    ]
    out = {"seed": seed, "trials": trials, "final_segments": 8,
           "seg_bytes": SEG_BYTES, "detect_s_assumed": 2.0,
           "label": "seeded emulation, not WAN", "scenarios": {}}
    for name, kw in scenarios:
        rng = random.Random(seed)  # same draws per scenario/arm pairing
        legs, drains = [], []
        for _ in range(trials):
            leg, dr = _trial(rng, final_segments=8, detect_s=2.0, **kw)
            legs.append(leg)
            drains.append(dr)
        def agg(rows, key):
            vals = [r[key] for r in rows]
            return {"mean": round(statistics.fmean(vals), 4),
                    "p50": round(_pct(vals, 0.50), 4),
                    "p95": round(_pct(vals, 0.95), 4)}
        out["scenarios"][name] = {
            "legacy": {"truncated_rate": round(statistics.fmean(r["truncated"] for r in legs), 4),
                       "complete_s": agg(legs, "complete_s"),
                       "retrans_bytes_mean": round(statistics.fmean(r["retrans_bytes"] for r in legs), 1),
                       "state_s_mean": 0.0},
            "drain": {"truncated_rate": 0.0,
                      "incomplete_rate": round(statistics.fmean(r["incomplete"] for r in drains), 4),
                      "complete_s": agg(drains, "complete_s"),
                      "retrans_bytes_mean": round(statistics.fmean(r["retrans_bytes"] for r in drains), 1),
                      "dup_bytes_mean": round(statistics.fmean(r["dup_bytes"] for r in drains), 1),
                      "state_s_mean": round(statistics.fmean(r["state_s"] for r in drains), 4),
                      "unauth_ignored_mean": round(statistics.fmean(r["unauth_ignored"] for r in drains), 2)},
        }
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2))
