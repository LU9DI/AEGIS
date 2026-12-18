"""Opt-in anti-amplification guard for unvalidated peers.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no cryptography: the caller owns the
sockets, the handshake and address validation itself, and asks this module
only how many bytes it may send to a peer whose address is not yet
validated.

Problem: before a peer proves it can receive at the address it claims
(e.g. by acknowledging a handshake flight or presenting a validation token
the caller verified), every byte the server sends to that address may be
reflected at a spoofed third party. If a small spoofed initial triggers a
large handshake flight (certificate chain, discovery manifest), the server
is a bandwidth amplifier: reflected bytes / attacker bytes >> 1.
Neighbours bound other things: the client puzzle makes the *sender* pay
compute, the blind quota and the control-frame policer bound rates/volume
for known peers, blind-RST guard stops forged resets. None bounds the
byte ratio toward an *unvalidated* address. Grep of the night1-73
manifests finds ``amplification`` only as a future QUIC test item
(night20), ``address validation`` / ``retry token`` / ``reflection`` in
zero slices; no slice implements it.

Policy, when enabled (fail-closed), in the spirit of the QUIC 3x rule
(RFC 9000 section 8.1, not a port):
- Per peer, bytes authorised before validation never exceed
  ``floor(factor * bytes_received_from_peer)`` (default factor 3).
  ``authorize_send`` commits the authorised bytes as sent, so a caller
  that sends less is over-counted (conservative direction, declared).
  Retransmissions count again; the caller must count full datagram bytes
  in both directions, consistently.
- Construction requires ``authenticated_control=True`` and every call
  requires ``authenticated=True``: the received-byte counts and above all
  ``mark_validated`` are security inputs, so forged feedback must not
  manufacture budget or validation. Unauthenticated calls are refused,
  counted, and change nothing.
- ``mark_validated`` (authenticated only: the caller verified an ACK of
  its flight, a token, or handshake completion) lifts the budget. The
  validated marker is a grace for in-flight calls only: it is not
  refreshed by sends and expires ``idle_timeout_s`` after validation;
  after validation the caller owns the connection and should stop
  consulting the guard (or ``forget`` the peer).
- Tracked-peer table is capped (``max_tracked_peers``); a new peer while
  the table is full is refused (allowed 0, counted) rather than evicting
  someone else's budget state. Entries expire ``idle_timeout_s`` after
  the last bytes *received* from the peer (send attempts do not refresh,
  so a retransmit timer cannot keep spoofed state alive forever).
- Malformed config/peer/byte counts/time raise ValueError when enabled.

Default ``enabled=False`` is exact legacy: sends are unlimited
(``allowed_bytes=None``), every input is ignored (including malformed
config/calls), no state or counters are kept. That legacy is a labelled
hypothesis of the model, not verified wire behaviour.

Known costs, modelled below: the guard bounds the *ratio*, not absolute
reflected bytes (an attacker who pads initials to 1200 B still gets 3x);
a legitimate client whose flight exceeds the budget waits for its ACK to
validate the address (extra round trip, worse if that ACK is lost); a
non-spoofing attacker who validates is unaffected (this is not a flood
limiter); and the capped state table can be filled with spoofed peers so
new legitimate peers are refused until entries expire. This decides byte
budgets only: it does not send, validate addresses, or authenticate
anything.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    kind: str = "legacy"  # legacy|allowed|partial|blocked|validated|refused
    allowed_bytes: object = None  # None = legacy unlimited
    budget_remaining: object = None
    reason: str = ""


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _finite(x) -> bool:
    return (not isinstance(x, bool) and isinstance(x, (int, float))
            and math.isfinite(x))


def _valid_peer(peer) -> bool:
    return (isinstance(peer, (str, bytes)) and len(peer) > 0) or _is_int(peer)


class _Entry:
    __slots__ = ("received", "sent", "validated_at", "last_received_at")

    def __init__(self, now):
        self.received = 0
        self.sent = 0
        self.validated_at = None
        self.last_received_at = now


class AntiAmplificationGuard:
    def __init__(self, enabled=False, authenticated_control=False,
                 factor=3.0, idle_timeout_s=30.0, max_tracked_peers=4096,
                 scan_interval_s=1.0):
        self.enabled = bool(enabled)
        self.factor = factor
        self.idle_timeout_s = idle_timeout_s
        self.max_tracked_peers = max_tracked_peers
        self.scan_interval_s = scan_interval_s
        self.decisions = 0
        self.refused = 0
        self.table_full = 0
        self.blocked_bytes = 0
        self.validations = 0
        self._peers = {}
        self._last_now = None
        self._last_full_scan = None
        if not self.enabled:
            return  # legacy: config ignored entirely, even malformed
        if authenticated_control is not True:
            raise ValueError("enabling requires authenticated_control=True")
        if not _finite(factor) or not (1.0 <= factor <= 10.0):
            raise ValueError("factor must be finite and within [1, 10]")
        if not _finite(idle_timeout_s) or idle_timeout_s <= 0:
            raise ValueError("idle_timeout_s must be finite and > 0")
        if not _is_int(max_tracked_peers) or max_tracked_peers < 1:
            raise ValueError("max_tracked_peers must be a positive int")
        if not _finite(scan_interval_s) or scan_interval_s < 0:
            raise ValueError("scan_interval_s must be finite and >= 0")

    # -- internals -----------------------------------------------------
    def _gate(self, peer, now_s, authenticated):
        """Return a refusal Decision, or None to proceed (enabled only)."""
        if authenticated is not True:
            self.refused += 1
            return Decision(kind="refused", allowed_bytes=0,
                            reason="unauthenticated")
        if not _valid_peer(peer):
            raise ValueError("peer must be a non-empty str/bytes or int id")
        if not _finite(now_s) or now_s < 0:
            raise ValueError("now_s must be finite and >= 0")
        if self._last_now is not None and now_s < self._last_now:
            raise ValueError("now_s must be monotonic")
        self._last_now = now_s
        entry = self._peers.get(peer)  # lazy expiry: accessed peer only
        if entry is not None and self._expired(entry, now_s):
            del self._peers[peer]
        return None

    def _expired(self, entry, now_s):
        since = (entry.validated_at if entry.validated_at is not None
                 else entry.last_received_at)
        return now_s - since > self.idle_timeout_s

    def _expire_all(self, now_s):
        # Full scan only when a new peer meets a full table, so the
        # common path is O(1); expired strangers may linger until then.
        dead = [p for p, e in self._peers.items()
                if self._expired(e, now_s)]
        for p in dead:
            del self._peers[p]

    def _entry(self, peer, now_s, create):
        entry = self._peers.get(peer)
        if entry is None and create:
            if len(self._peers) >= self.max_tracked_peers and (
                    self._last_full_scan is None
                    or now_s - self._last_full_scan >= self.scan_interval_s):
                # Throttled: a flood of new peers must not turn the
                # expiry scan itself into the DoS. Cost: a slot freed
                # by expiry may stay refused up to scan_interval_s.
                self._last_full_scan = now_s
                self._expire_all(now_s)
            if len(self._peers) >= self.max_tracked_peers:
                return None  # table full: caller refuses, evicts nobody
            entry = _Entry(now_s)
            self._peers[peer] = entry
        return entry

    def _budget(self, entry):
        return max(0, int(self.factor * entry.received) - entry.sent)

    # -- public API ----------------------------------------------------
    def observe_received(self, peer, nbytes, now_s, authenticated=False):
        if not self.enabled:
            return Decision(kind="legacy")
        refusal = self._gate(peer, now_s, authenticated)
        if refusal is not None:
            return refusal
        if not _is_int(nbytes) or nbytes < 0:
            raise ValueError("nbytes must be a non-negative int")
        entry = self._entry(peer, now_s, create=True)
        if entry is None:
            self.table_full += 1
            return Decision(kind="refused", allowed_bytes=0,
                            reason="table_full")
        self.decisions += 1
        entry.received += nbytes
        entry.last_received_at = now_s
        return Decision(kind="allowed", allowed_bytes=0,
                        budget_remaining=self._budget(entry),
                        reason="received_counted")

    def authorize_send(self, peer, requested_bytes, now_s,
                       authenticated=False):
        if not self.enabled:
            return Decision(kind="legacy")
        refusal = self._gate(peer, now_s, authenticated)
        if refusal is not None:
            return refusal
        if not _is_int(requested_bytes) or requested_bytes < 0:
            raise ValueError("requested_bytes must be a non-negative int")
        entry = self._entry(peer, now_s, create=True)
        if entry is None:
            self.table_full += 1
            self.blocked_bytes += requested_bytes
            return Decision(kind="refused", allowed_bytes=0,
                            reason="table_full")
        self.decisions += 1
        if entry.validated_at is not None:
            return Decision(kind="validated",
                            allowed_bytes=requested_bytes,
                            reason="address_validated")
        budget = self._budget(entry)
        allowed = min(requested_bytes, budget)
        entry.sent += allowed  # commit-on-authorize: conservative
        self.blocked_bytes += requested_bytes - allowed
        if allowed == requested_bytes:
            kind, reason = "allowed", "within_budget"
        elif allowed > 0:
            kind, reason = "partial", "budget_capped"
        else:
            kind, reason = "blocked", "budget_exhausted"
        return Decision(kind=kind, allowed_bytes=allowed,
                        budget_remaining=budget - allowed, reason=reason)

    def mark_validated(self, peer, now_s, authenticated=False):
        if not self.enabled:
            return Decision(kind="legacy")
        refusal = self._gate(peer, now_s, authenticated)
        if refusal is not None:
            return refusal
        entry = self._entry(peer, now_s, create=True)
        if entry is None:
            self.table_full += 1
            return Decision(kind="refused", allowed_bytes=0,
                            reason="table_full")
        self.decisions += 1
        if entry.validated_at is None:
            entry.validated_at = now_s
            self.validations += 1
        return Decision(kind="validated", allowed_bytes=None,
                        reason="address_validated")

    def forget(self, peer, now_s, authenticated=False):
        if not self.enabled:
            return Decision(kind="legacy")
        refusal = self._gate(peer, now_s, authenticated)
        if refusal is not None:
            return refusal
        self.decisions += 1
        self._peers.pop(peer, None)
        return Decision(kind="allowed", allowed_bytes=0, reason="forgotten")

    def tracked_peers(self):
        return len(self._peers) if self.enabled else 0


# ----------------------------------------------------------------------
# Seeded paired model. Declared emulation, not WAN evidence. Identical
# pre-generated draws in both arms; the guard arm drives the real class
# above, the legacy arm is unlimited sends (labelled hypothesis).
# ----------------------------------------------------------------------

def _spoofed(initials, flights, factor):
    """One spoofed initial per victim; server wants to send its flight."""
    guard = AntiAmplificationGuard(enabled=True, authenticated_control=True,
                                   factor=factor)
    legacy_reflected = guard_reflected = 0
    for i, (initial, flight) in enumerate(zip(initials, flights)):
        legacy_reflected += flight
        peer = f"victim-{i}"
        guard.observe_received(peer, initial, 0.0, authenticated=True)
        d = guard.authorize_send(peer, flight, 0.0, authenticated=True)
        guard_reflected += d.allowed_bytes
        guard.forget(peer, 0.0, authenticated=True)
    attacker = sum(initials)
    return {
        "attempts": len(initials), "attacker_bytes": attacker,
        "legacy_reflected": legacy_reflected,
        "guard_reflected": guard_reflected,
        "legacy_amplification": round(legacy_reflected / attacker, 3),
        "guard_amplification": round(guard_reflected / attacker, 3),
        "reflected_ratio": round(guard_reflected / legacy_reflected, 4),
    }


def _legit(flights, initial, ack_bytes, ack_loss_p, rtt_s, pto_s, rng,
           factor=3.0, validate_on_ack=True):
    """Legit client: padded initial, server flight, ACK validates.

    Completion = full flight delivered to the client. Legacy sends the
    whole flight at t=0 (done at 1 RTT). Guard sends up to budget; the
    client's ACK (arriving 1 RTT after the chunk it acknowledges, lost
    with prob. ack_loss_p, retransmitted initial after pto_s) validates
    the address, after which the rest flows. Loss draws are identical
    per attempt index in both arms (legacy ignores them: its flight is
    already delivered)."""
    legacy_times, guard_times, extra_rounds = [], [], []
    for flight in flights:
        legacy_times.append(rtt_s)
        guard = AntiAmplificationGuard(enabled=True,
                                       authenticated_control=True,
                                       factor=factor)
        guard.observe_received("client", initial, 0.0, authenticated=True)
        sent = guard.authorize_send("client", flight, 0.0,
                                    authenticated=True).allowed_bytes
        t, rounds = rtt_s, 0  # first chunk lands after 1 RTT
        while sent < flight:
            rounds += 1
            if rng.random() < ack_loss_p:
                # ACK lost: client retransmits its initial after PTO;
                # that also tops up the budget, but validation needs an
                # ACK the server actually receives.
                t += pto_s
                guard.observe_received("client", initial, t,
                                       authenticated=True)
                more = guard.authorize_send("client", flight - sent, t,
                                            authenticated=True).allowed_bytes
                sent += more
                t += rtt_s
                continue
            t += rtt_s  # ACK reaches server, remainder lands 1 RTT later
            if validate_on_ack:
                guard.mark_validated("client", t - rtt_s, authenticated=True)
            else:  # ACK bytes only top up budget, no validation
                guard.observe_received("client", ack_bytes, t - rtt_s,
                                       authenticated=True)
            more = guard.authorize_send("client", flight - sent, t - rtt_s,
                                        authenticated=True).allowed_bytes
            sent += more
            if more == 0 and not validate_on_ack:
                break  # stalled: budget never grows enough in-model
        guard_times.append(t)
        extra_rounds.append(rounds)
    n = len(flights)
    mean = lambda xs: round(sum(xs) / len(xs), 4)
    p95 = lambda xs: round(sorted(xs)[int(0.95 * (len(xs) - 1))], 4)
    return {
        "clients": n, "initial_bytes": initial,
        "legacy_mean_s": mean(legacy_times), "guard_mean_s": mean(guard_times),
        "guard_p95_s": p95(guard_times),
        "mean_ratio": round(mean(guard_times) / mean(legacy_times), 4),
        "mean_extra_rounds": round(sum(extra_rounds) / n, 4),
        "clients_delayed": sum(1 for r in extra_rounds if r > 0),
    }


def _table_flood(spoofed_peers, legit_peers, cap):
    guard = AntiAmplificationGuard(enabled=True, authenticated_control=True,
                                   max_tracked_peers=cap,
                                   idle_timeout_s=30.0)
    for i in range(spoofed_peers):
        guard.observe_received(f"spoof-{i}", 200, 0.0, authenticated=True)
    admitted = 0
    for i in range(legit_peers):
        d = guard.observe_received(f"legit-{i}", 1200, 1.0,
                                   authenticated=True)
        admitted += 1 if d.kind == "allowed" else 0
    # After the idle timeout the spoofed state expires and legit fits.
    d = guard.observe_received("legit-after-expiry", 1200, 31.0,
                               authenticated=True)
    return {
        "spoofed_peers": spoofed_peers, "cap": cap,
        "legit_admitted_during_flood": admitted,
        "legit_attempts": legit_peers,
        "table_full_refusals": guard.table_full,
        "admitted_after_expiry": d.kind == "allowed",
    }


def run_paired_model(seed=20261218):
    """Seeded paired model, labelled emulation -- not WAN evidence."""
    rng = random.Random(f"{seed}:flights")
    flights = [int(rng.lognormvariate(math.log(4200), 0.45))
               for _ in range(2000)]
    rng = random.Random(f"{seed}:initials")
    small_initials = [rng.randint(64, 256) for _ in range(2000)]
    padded_initials = [1200] * 2000
    small_flights = [2400] * 500
    scenarios = {
        # Attacker spoofs victims, sends tiny unpadded initials.
        "spoofed_small_initial": _spoofed(small_initials, flights, 3.0),
        # Attacker pays padding: ratio still bounded, absolute grows.
        "spoofed_padded_initial": _spoofed(padded_initials, flights, 3.0),
        # Factor misconfigured to the allowed maximum.
        "spoofed_factor_10": _spoofed(small_initials, flights, 10.0),
        # Legit padded client, ACK validates, no loss.
        "legit_padded_ack_validates": _legit(
            flights, 1200, 200, 0.0, 0.05, 0.30,
            random.Random(f"{seed}:legit")),
        # Legit client, 20% ACK loss: PTO waits before validation.
        "legit_ack_loss_20pct": _legit(
            flights, 1200, 200, 0.20, 0.05, 0.30,
            random.Random(f"{seed}:legit-loss")),
        # Small flight fits the 3x budget: exact no-op.
        "legit_small_flight": _legit(
            small_flights, 1200, 200, 0.0, 0.05, 0.30,
            random.Random(f"{seed}:small")),
        # State-table flood: spoofed peers fill the cap, legit refused.
        "table_flood": _table_flood(20000, 1000, 4096),
    }
    # Non-spoofing attacker validates its own address: exact no-op,
    # measured through the real guard (full flight authorised).
    guard = AntiAmplificationGuard(enabled=True, authenticated_control=True)
    guard.observe_received("attacker", 1200, 0.0, authenticated=True)
    guard.mark_validated("attacker", 0.05, authenticated=True)
    allowed = sum(guard.authorize_send("attacker", f, 0.05,
                                       authenticated=True).allowed_bytes
                  for f in flights[:100])
    scenarios["validated_attacker_noop"] = {
        "flights": 100, "legacy_bytes": sum(flights[:100]),
        "guard_bytes": allowed,
        "ratio": round(allowed / sum(flights[:100]), 4),
    }
    return scenarios


if __name__ == "__main__":
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
