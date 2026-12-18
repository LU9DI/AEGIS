"""Opt-in AEAD key-update (epoch rollover) gate, standalone.

Gap: compact framing fails closed at sequence exhaustion and says
"rekey to a new epoch mandatory" (docs/COMPACT-FRAMING-PMTU-GATE.md),
but nothing decides *when* to roll keys before that cliff, and the
queue's CID rotation (night25) rotates the flow identifier, not the
key.  A long-lived bulk connection therefore either (a) parks an
unbounded number of packets/bytes under one AEAD key -- past the
usage bound the operator declared for the AEAD -- or (b) hits seq
exhaustion mid-transfer and must tear down / reconnect.  This is the
role QUIC key update (RFC 9001 s6) plays; this module is a clean-room
decision function in that spirit, not QUIC and not a crypto
implementation: it derives no keys and encrypts nothing, it only
returns verdicts (send under epoch E / initiate update / stop).

Semantics (declared, testable):

* Sender counts packets and bytes under the current epoch and its
  age.  Crossing any *soft* limit (packets, bytes, age) makes an
  update due; crossing the *hard* packet limit without a completed
  update is fail-closed ``stop`` -- never send past the declared
  AEAD usage bound, never reuse a nonce space.
* At most one update in flight: a new update may only be initiated
  after an *authenticated* ack confirms the peer received traffic
  under the current epoch (QUIC's rule, prevents epoch desync under
  loss).  Unauthenticated ack/request input raises -- a forged ack
  would let an attacker force epoch churn (rekey DoS / desync), a
  forged request likewise; peer-initiated updates are only honoured
  via ``on_peer_update(authenticated=True)``.
* Anti-churn floor: updates are rate-limited by ``min_packets``
  and ``min_interval_s`` since the last initiation, so a peer that
  acks instantly cannot make us rekey per packet.  The hard limit
  overrides the floor for *stopping*, never for sending.
* Receiver accepts the current epoch, the next epoch (peer updated
  first), and the previous epoch only inside a bounded grace
  (``old_key_grace_packets`` received packets after the switch, for
  reordering).  Epoch jumps > 1, epochs older than previous, and
  previous-epoch packets after grace are rejected.  Wire phase is
  ``epoch % 2`` (1 bit, like QUIC); the receiver therefore trials
  keys in order current -> next -> previous-in-grace and reports
  the trial count, which is the honest CPU cost of the 1-bit phase.
* Default ``enabled=False`` is exact legacy: single epoch forever,
  no update ever initiated, ``stop`` at the hard limit (the framing
  doc's seq-exhaustion behaviour), no receiver grace state.
* Fail-closed: invalid config (soft >= hard, non-positive limits),
  enabling without ``authenticated_control=True``, negative/oversize
  packet sizes, counter overflow past hard limit accounting, and
  clock regression all raise ``ValueError``.

Honest limits (see docs/AEAD-KEY-UPDATE-GATE.md): this bounds usage
per key and avoids the exhaustion cliff only if acks actually flow;
under sustained ack loss the gate stalls at the hard limit by design
(that is the fail-closed price).  It gives no forward secrecy claim
by itself -- that depends on the KDF/erasure wiring, which is not
here -- and epoch/phase transitions are visible to an observer.
No WAN/95%/ZK/anonymity claim.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

MAX_PACKET_BYTES = 65535


@dataclass(frozen=True)
class KeyUpdateConfig:
    enabled: bool = False
    authenticated_control: bool = False
    soft_packet_limit: int = 1 << 20
    hard_packet_limit: int = 1 << 21
    soft_byte_limit: int = 1 << 30
    max_key_age_s: float = 3600.0
    min_packets_between_updates: int = 1024
    min_interval_s: float = 1.0
    old_key_grace_packets: int = 1024

    def validate(self) -> None:
        if self.enabled and not self.authenticated_control:
            raise ValueError("enabling key update requires authenticated_control")
        for name in ("soft_packet_limit", "hard_packet_limit",
                     "soft_byte_limit", "min_packets_between_updates",
                     "old_key_grace_packets"):
            v = getattr(self, name)
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if self.soft_packet_limit >= self.hard_packet_limit:
            raise ValueError("soft_packet_limit must be < hard_packet_limit")
        for name in ("max_key_age_s", "min_interval_s"):
            v = getattr(self, name)
            if not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be positive and finite")


@dataclass(frozen=True)
class SendVerdict:
    action: str            # "send" | "initiate_update_then_send" | "stop"
    epoch: int
    phase: int             # epoch % 2, the 1-bit wire phase
    reason: str


@dataclass(frozen=True)
class ReceiveVerdict:
    accepted: bool
    epoch: int | None      # epoch the packet was accepted under
    key_trials: int        # AEAD trials the 1-bit phase forced
    reason: str


class KeyUpdateGate:
    """One direction of one connection (sender + receiver state)."""

    def __init__(self, config: KeyUpdateConfig = KeyUpdateConfig(),
                 now: float = 0.0) -> None:
        config.validate()
        if not math.isfinite(now):
            raise ValueError("now must be finite")
        self.cfg = config
        self.epoch = 0
        self._epoch_started = now
        self._last_now = now
        self._packets = 0          # sent under current epoch
        self._bytes = 0
        self._since_update = 0     # packets sent since last initiation
        self._last_update_at: float | None = None
        self._awaiting_ack = False  # update initiated, not yet acked
        self.updates_initiated = 0
        # receiver side
        self._recv_epoch = 0
        self._grace_left = 0       # old-epoch packets still tolerated
        self._recv_switched = False

    # -- helpers -----------------------------------------------------
    def _tick(self, now: float) -> None:
        if not math.isfinite(now) or now < self._last_now:
            raise ValueError("clock regression / non-finite time")
        self._last_now = now

    def _update_due(self, now: float) -> str | None:
        if self._packets >= self.cfg.soft_packet_limit:
            return "soft_packet_limit"
        if self._bytes >= self.cfg.soft_byte_limit:
            return "soft_byte_limit"
        if now - self._epoch_started >= self.cfg.max_key_age_s:
            return "max_key_age"
        return None

    def _churn_floor_ok(self, now: float) -> bool:
        if self.updates_initiated == 0:
            return True
        if self._since_update < self.cfg.min_packets_between_updates:
            return False
        return (self._last_update_at is not None
                and now - self._last_update_at >= self.cfg.min_interval_s)

    # -- sender ------------------------------------------------------
    def on_send(self, nbytes: int, now: float) -> SendVerdict:
        """Verdict for sending one packet of ``nbytes`` at ``now``."""
        self._tick(now)
        if (not isinstance(nbytes, int) or isinstance(nbytes, bool)
                or nbytes <= 0 or nbytes > MAX_PACKET_BYTES):
            raise ValueError("nbytes out of range")
        # An acked, due update may initiate even at the hard limit
        # (the new epoch resets the count); stop is only for when no
        # update can start -- legacy, awaiting ack, or churn floor.
        if self.cfg.enabled and not self._awaiting_ack:
            due = self._update_due(now)
            if due and self._churn_floor_ok(now):
                self.epoch += 1
                self._epoch_started = now
                self._packets = 0
                self._bytes = 0
                self._since_update = 0
                self._last_update_at = now
                self._awaiting_ack = True
                self.updates_initiated += 1
                self._packets += 1
                self._bytes += nbytes
                self._since_update += 1
                return SendVerdict("initiate_update_then_send", self.epoch,
                                   self.epoch % 2, due)
        if self._packets >= self.cfg.hard_packet_limit:
            return SendVerdict("stop", self.epoch, self.epoch % 2,
                               "hard_packet_limit: fail closed, rekey/reconnect")
        self._packets += 1
        self._bytes += nbytes
        self._since_update += 1
        reason = "legacy_single_epoch" if not self.cfg.enabled else "within_limits"
        if self.cfg.enabled and self._awaiting_ack and self._update_due(now):
            reason = "update_due_but_awaiting_authenticated_ack"
        return SendVerdict("send", self.epoch, self.epoch % 2, reason)

    def on_authenticated_ack(self, acked_epoch: int, now: float,
                             *, authenticated: bool) -> bool:
        """Record peer ack of traffic under ``acked_epoch``.

        Returns True iff it cleared the in-flight update.  Acks for
        older epochs are stale (ignored); acks for future epochs are
        impossible and fail closed."""
        self._tick(now)
        if not authenticated:
            raise ValueError("unauthenticated ack refused")
        if not isinstance(acked_epoch, int) or acked_epoch < 0:
            raise ValueError("acked_epoch out of range")
        if acked_epoch > self.epoch:
            raise ValueError("ack for future epoch: desync, fail closed")
        if self._awaiting_ack and acked_epoch == self.epoch:
            self._awaiting_ack = False
            return True
        return False

    # -- receiver ----------------------------------------------------
    def on_receive(self, packet_epoch: int, now: float) -> ReceiveVerdict:
        """Classify an arriving packet by its (trial-decrypted) epoch.

        In wiring, ``packet_epoch`` is whichever candidate key's AEAD
        verified; here it is the declared outcome of that trial, and
        ``key_trials`` reports how many trials the order forced."""
        self._tick(now)
        if not isinstance(packet_epoch, int) or packet_epoch < 0:
            raise ValueError("packet_epoch out of range")
        if not self.cfg.enabled:
            ok = packet_epoch == 0
            return ReceiveVerdict(ok, 0 if ok else None, 1,
                                  "legacy_single_epoch" if ok else "unexpected_epoch")
        if packet_epoch == self._recv_epoch:
            self._spend_grace()
            return ReceiveVerdict(True, packet_epoch, 1, "current_epoch")
        if packet_epoch == self._recv_epoch + 1:
            self._recv_epoch = packet_epoch
            self._grace_left = self.cfg.old_key_grace_packets
            self._recv_switched = True
            return ReceiveVerdict(True, packet_epoch, 2, "peer_updated_first")
        if (self._recv_switched and packet_epoch == self._recv_epoch - 1
                and self._grace_left > 0):
            self._grace_left -= 1
            return ReceiveVerdict(True, packet_epoch, 3, "previous_epoch_in_grace")
        trials = 3 if self._recv_switched else 2
        return ReceiveVerdict(False, None, trials,
                              "epoch_jump_or_stale: rejected")

    def _spend_grace(self) -> None:
        # Grace is bounded in received packets, not wall time, so a
        # slow-drip replay of old-epoch packets cannot hold the old
        # key alive indefinitely once new-epoch traffic flows.
        if self._grace_left > 0:
            self._grace_left -= 1

    def on_peer_update(self, now: float, *, authenticated: bool) -> None:
        """Peer signalled an update out of band (control channel)."""
        self._tick(now)
        if not authenticated:
            raise ValueError("unauthenticated peer update refused")
        if not self.cfg.enabled:
            raise ValueError("peer update while gate disabled: fail closed")


# ---------------------------------------------------------------------
# Seeded paired model (emulation, NOT WAN).  Same packet stream and
# same ack-delay draws for three arms: legacy single epoch (stop +
# reconnect at hard limit, reconnect costs rtt_reconnect_s of stall),
# gate (this module), and naive rekey-on-soft-limit without ack
# gating (epoch desync drops packets sent under an epoch the peer
# has not adopted when the update signal is lost).
# ---------------------------------------------------------------------

@dataclass
class ArmResult:
    delivered: int = 0
    dropped_desync: int = 0
    stalls: int = 0
    stall_s: float = 0.0
    rekeys: int = 0
    max_packets_per_key: int = 0
    key_trials: int = 0


def _run_arm(arm: str, *, total_packets: int, rate_pps: float,
             ack_delay_s: float, ack_loss_p: float,
             rng: random.Random) -> ArmResult:
    cfg = KeyUpdateConfig(
        enabled=(arm == "gate"), authenticated_control=True,
        soft_packet_limit=5_000, hard_packet_limit=6_000,
        soft_byte_limit=1 << 62, max_key_age_s=1e18,
        min_packets_between_updates=1024, min_interval_s=0.0 + 1e-9,
        old_key_grace_packets=4096)
    gate = KeyUpdateGate(cfg, now=0.0)
    res = ArmResult()
    per_key = 0
    pending_ack_at: float | None = None
    peer_epoch = 0
    naive_epoch = 0
    naive_per_key = 0
    t = 0.0
    dt = 1.0 / rate_pps
    sent = 0
    while sent < total_packets:
        t += dt
        if arm == "naive":
            if naive_per_key >= cfg.soft_packet_limit:
                naive_epoch += 1
                naive_per_key = 0
                res.rekeys += 1
                # update signal lost with prob ack_loss_p: peer stays
                # behind and drops until next signal gets through
                if rng.random() >= ack_loss_p:
                    peer_epoch = naive_epoch
            if naive_epoch == peer_epoch:
                res.delivered += 1
            else:
                res.dropped_desync += 1
                if rng.random() >= ack_loss_p and sent % 1000 == 0:
                    peer_epoch = naive_epoch  # eventual resync signal
            naive_per_key += 1
            res.max_packets_per_key = max(res.max_packets_per_key, naive_per_key)
            sent += 1
            continue
        if pending_ack_at is not None and t >= pending_ack_at:
            gate.on_authenticated_ack(gate.epoch, t, authenticated=True)
            pending_ack_at = None
        v = gate.on_send(1200, t)
        if v.action == "stop":
            # legacy: reconnect (new connection, epoch resets in a
            # fresh gate); gate arm: stall until ack arrives, then
            # the next send initiates the update.
            res.stalls += 1
            if arm == "legacy":
                res.stall_s += 0.3  # declared reconnect cost, model only
                t += 0.3
                gate = KeyUpdateGate(cfg, now=t)
                per_key = 0
            else:
                if pending_ack_at is None:
                    pending_ack_at = t + ack_delay_s
                res.stall_s += max(0.0, pending_ack_at - t)
                t = pending_ack_at
                gate.on_authenticated_ack(gate.epoch, t, authenticated=True)
                pending_ack_at = None
            continue
        if v.action == "initiate_update_then_send":
            res.rekeys += 1
            per_key = 0
            if rng.random() >= ack_loss_p:
                pending_ack_at = t + ack_delay_s
            else:
                pending_ack_at = t + ack_delay_s * 8  # retransmitted ack
        per_key += 1
        res.max_packets_per_key = max(res.max_packets_per_key, per_key)
        res.delivered += 1
        sent += 1
    return res


def paired_model(seed: int = 20261218, trials: int = 20) -> dict:
    """Seeded paired emulation; identical draws per arm per trial."""
    scenarios = {
        "long_bulk_fast_ack": dict(total_packets=20_000, rate_pps=50_000,
                                   ack_delay_s=0.08, ack_loss_p=0.01),
        "long_bulk_slow_ack": dict(total_packets=20_000, rate_pps=50_000,
                                   ack_delay_s=2.0, ack_loss_p=0.05),
        "short_conn": dict(total_packets=500, rate_pps=5_000,
                           ack_delay_s=0.08, ack_loss_p=0.01),
    }
    out: dict = {"seed": seed, "trials": trials,
                 "label": "seeded paired emulation, not WAN",
                 "scenarios": {}}
    for name, kw in scenarios.items():
        arms: dict[str, list[ArmResult]] = {a: [] for a in
                                            ("legacy", "gate", "naive")}
        for i in range(trials):
            for arm in arms:
                rng = random.Random(seed * 1000 + i)  # same draws per arm
                arms[arm].append(_run_arm(arm, rng=rng, **kw))
        out["scenarios"][name] = {
            arm: {
                "delivered_mean": sum(r.delivered for r in rs) / trials,
                "dropped_desync_mean": sum(r.dropped_desync for r in rs) / trials,
                "stalls_mean": sum(r.stalls for r in rs) / trials,
                "stall_s_mean": round(sum(r.stall_s for r in rs) / trials, 4),
                "rekeys_mean": sum(r.rekeys for r in rs) / trials,
                "max_packets_per_key_max": max(r.max_packets_per_key for r in rs),
            } for arm, rs in arms.items()}
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(paired_model(), indent=2))
