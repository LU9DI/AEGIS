"""Opt-in path-migration validation + anti-amplification budget.

Status: experiment only. Nothing in the sender, RACK/TLP, PRR, SACK or
``pir_rpc`` imports this module. ``enabled=False`` (the default) is the
labelled legacy baseline: a connection is bound to its validated
address, packets from any other address are dropped, no challenge is
ever sent, and a NAT rebinding / address change therefore stalls the
transfer until idle timeout + full re-handshake. That baseline is a
model assumption, not a verified description of current wire behaviour.

Gap: at base ``87ac3b7`` migration / anti-amplification appear only as
future QUIC test items (``docs/AEGIS_V0.23.0_ARCHITECTURE_DECISIONS.md``
item 3, ``docs/NATIVE-DATAPLANE-95.md`` QUIC row); ``path.valid`` has 0
hits in src/docs/experiments and no queued night slice covers it. For
the redesigned 1-hop bulk path this matters twice: a client whose NAT
rebinds (or who switches access network) loses the session, and a relay
that answers packets from an unvalidated source address is a reflection
amplifier toward a spoofed victim.

Mechanism (RFC 9000 sections 8/9 spirit, adapted, not QUIC):

* A packet from a non-validated address never moves the connection and
  never interrupts traffic on the validated address (anti-hijack: a
  spoofed source cannot cut or steal the flow). It may trigger one
  PATH_CHALLENGE-style token to the candidate address.
* The token is ``HMAC-SHA256(session_key, conn_id|candidate|counter)``
  truncated to 16 bytes. Validation requires the exact token echoed
  from the candidate address before expiry; tokens are single-use.
  Enabling without a >=16-byte session key is refused (fail-closed):
  an unauthenticated echo would be forgeable by anyone who can observe
  or guess, turning migration into a hijack oracle.
* Anti-amplification: before validation, cumulative bytes sent to the
  candidate (challenge included) must stay <=
  ``amplification_factor`` (default and maximum 3) times cumulative
  bytes received from that candidate. ``record_sent`` refuses beyond
  the budget; there is no code path that sends bulk to an unvalidated
  address.
* Challenge issuance is rate-limited (minimum interval + cap per
  window) so spoofed sources cannot turn the endpoint into a challenge
  flooder, and at most one candidate is pending at a time.
* On validation the congestion response follows RFC 9000 section 9.4:
  port-only change (NAT rebinding, same address) may retain cwnd/RTT;
  an address change resets cwnd to ``initial_window`` and flags the RTT
  estimator for reset -- the new path's capacity is unknown, so
  retaining a large cwnd would be an overshoot hazard, not a feature.

Non-claims: labelled emulation only. No WAN, 95%, ZK or anonymity
claim; migration also does not hide the client's new address from the
relay (it is the opposite: the relay learns it). Honest negatives are
in the paired model: the validation RTT throttles bulk to the
amplification budget (a few segments when the client only sent ACKs);
address migration still pays slow-start regrowth from the initial
window; a spoofed source still elicits up to 3x its bytes in challenge
traffic toward the victim (bounded, not zero); rate limiting delays a
legitimate migration that follows spoof noise; and with no migration
event the mechanism gains exactly nothing.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class MigrationConfig:
    enabled: bool = False
    session_key: bytes | None = None
    amplification_factor: int = 3        # RFC 9000 cap; >3 refused
    challenge_bytes: int = 64            # wire size charged to budget
    challenge_ttl_s: float = 3.0
    min_challenge_interval_s: float = 0.5
    max_challenges_per_window: int = 4
    challenge_window_s: float = 60.0
    initial_window: int = 10             # segments, after address change

    def validate(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be bool")
        if self.enabled and (not isinstance(self.session_key, (bytes, bytearray))
                             or len(self.session_key) < 16):
            raise ValueError("enabling migration requires session_key >= 16 bytes")
        if isinstance(self.amplification_factor, bool) or not isinstance(
                self.amplification_factor, int) \
                or not 1 <= self.amplification_factor <= 3:
            raise ValueError("amplification_factor must be int in [1, 3]")
        for name, lo, hi in (("challenge_bytes", 16, 1200),
                             ("max_challenges_per_window", 1, 64),
                             ("initial_window", 2, 64)):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"{name} must be int in [{lo}, {hi}]")
        for name, lo, hi in (("challenge_ttl_s", 0.1, 30.0),
                             ("min_challenge_interval_s", 0.0, 10.0),
                             ("challenge_window_s", 1.0, 3600.0)):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, (int, float)) \
                    or not math.isfinite(float(v)) or not lo <= float(v) <= hi:
                raise ValueError(f"{name} must be in [{lo}, {hi}]")


@dataclass(frozen=True)
class PacketOutcome:
    action: str               # "deliver" | "drop" | "challenge"
    challenge_token: bytes | None = None
    send_budget_bytes: int | None = None  # None = unlimited (validated)


@dataclass(frozen=True)
class ValidationOutcome:
    validated: bool
    change_kind: str | None = None   # "port_only" | "address"
    cwnd_segments: float | None = None
    reset_rtt_estimator: bool = False


def _host(address: str) -> str:
    """Host part of 'host:port' (last colon); bare host returned as-is."""
    return address.rsplit(":", 1)[0] if ":" in address else address


class PathMigrationGuard:
    """One connection's validated-address state machine."""

    def __init__(self, conn_id: str, validated_address: str,
                 config: MigrationConfig | None = None) -> None:
        if not isinstance(conn_id, str) or not conn_id:
            raise ValueError("conn_id must be non-empty str")
        if not isinstance(validated_address, str) or not validated_address:
            raise ValueError("validated_address must be non-empty str")
        self.config = config or MigrationConfig()
        self.config.validate()
        self._conn_id = conn_id
        self._validated = validated_address
        self._candidate: str | None = None
        self._token: bytes | None = None
        self._token_expires: float | None = None
        self._counter = 0
        self._recv_from_candidate = 0
        self._sent_to_candidate = 0
        self._challenge_times: list[float] = []
        self._last_now: float | None = None

    @property
    def validated_address(self) -> str:
        return self._validated

    def _clock(self, now: float) -> None:
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or not math.isfinite(float(now)):
            raise ValueError("now must be a finite number")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression")
        self._last_now = float(now)

    def _budget(self) -> int:
        return max(0, self.config.amplification_factor
                   * self._recv_from_candidate - self._sent_to_candidate)

    def _clear_candidate(self) -> None:
        self._candidate = self._token = self._token_expires = None
        self._recv_from_candidate = self._sent_to_candidate = 0

    def on_packet(self, *, address: str, nbytes: int, now: float) -> PacketOutcome:
        """Classify an inbound packet; maybe issue a challenge."""
        self._clock(now)
        if not isinstance(address, str) or not address:
            raise ValueError("address must be non-empty str")
        if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes <= 0:
            raise ValueError("nbytes must be positive int")
        if address == self._validated:
            return PacketOutcome("deliver", send_budget_bytes=None)
        if not self.config.enabled:
            return PacketOutcome("drop", send_budget_bytes=0)
        if self._candidate != address:
            # New candidate replaces any stale pending one; the validated
            # address keeps working throughout (anti-hijack).
            self._clear_candidate()
            self._candidate = address
        self._recv_from_candidate += nbytes
        if self._token is not None and now <= (self._token_expires or 0.0):
            return PacketOutcome("drop", send_budget_bytes=self._budget())
        # Challenge issuance: rate limit + budget must cover the challenge.
        recent = [t for t in self._challenge_times
                  if now - t < self.config.challenge_window_s]
        self._challenge_times = recent
        if len(recent) >= self.config.max_challenges_per_window:
            return PacketOutcome("drop", send_budget_bytes=self._budget())
        if recent and now - recent[-1] < self.config.min_challenge_interval_s:
            return PacketOutcome("drop", send_budget_bytes=self._budget())
        if self._budget() < self.config.challenge_bytes:
            return PacketOutcome("drop", send_budget_bytes=self._budget())
        self._counter += 1
        msg = f"{self._conn_id}|{address}|{self._counter}".encode()
        self._token = hmac.new(bytes(self.config.session_key), msg,
                               hashlib.sha256).digest()[:16]
        self._token_expires = float(now) + self.config.challenge_ttl_s
        self._challenge_times.append(float(now))
        self._sent_to_candidate += self.config.challenge_bytes
        return PacketOutcome("challenge", challenge_token=self._token,
                             send_budget_bytes=self._budget())

    def record_sent(self, *, address: str, nbytes: int, now: float) -> bool:
        """Charge an outbound send; False = refused by anti-amplification."""
        self._clock(now)
        if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes <= 0:
            raise ValueError("nbytes must be positive int")
        if address == self._validated:
            return True
        if not self.config.enabled or address != self._candidate:
            return False
        if nbytes > self._budget():
            return False
        self._sent_to_candidate += nbytes
        return True

    def on_path_response(self, *, address: str, token: bytes, now: float,
                         cwnd_segments: float) -> ValidationOutcome:
        """Validate an echoed token; on success move the connection."""
        self._clock(now)
        if isinstance(cwnd_segments, bool) or not isinstance(
                cwnd_segments, (int, float)) \
                or not math.isfinite(float(cwnd_segments)) or cwnd_segments <= 0:
            raise ValueError("cwnd_segments must be positive finite")
        if not self.config.enabled or self._candidate is None \
                or address != self._candidate or self._token is None:
            return ValidationOutcome(False)
        if now > (self._token_expires or 0.0):
            self._clear_candidate()
            return ValidationOutcome(False)
        if not isinstance(token, (bytes, bytearray)) \
                or not hmac.compare_digest(bytes(token), self._token):
            return ValidationOutcome(False)  # wrong echo: candidate stays, no move
        kind = "port_only" if _host(address) == _host(self._validated) else "address"
        self._validated = address
        self._clear_candidate()  # token single-use: replay finds no candidate
        if kind == "port_only":
            return ValidationOutcome(True, kind, float(cwnd_segments), False)
        return ValidationOutcome(True, kind,
                                 float(self.config.initial_window), True)


def _rounds_to_finish(remaining: int, cwnd: float, ssthresh: float,
                      stall_rounds: float, first_round_cap: float) -> float:
    """Fluid per-RTT completion: SS doubles to ssthresh, then CA +1/RTT."""
    rounds, sent, cap = stall_rounds, 0.0, first_round_cap
    while sent < remaining:
        send = min(cwnd, cap, remaining - sent)
        sent += send
        rounds += 1.0
        cap = math.inf
        cwnd = min(cwnd * 2.0, ssthresh) if cwnd < ssthresh else cwnd + 1.0
    return rounds


def paired_model(seed: int = 20261218, trials: int = 4000) -> dict:
    """Seeded paired emulation (NOT WAN). Same draws in both arms.

    Premises, labelled: remaining bulk U{200..2000} segments, cwnd0
    U{16..64} at ssthresh=cwnd0, event mix 55% port-only NAT rebinding /
    30% address change / 15% spoofed-source noise (no real migration).
    Legacy: stall U(5,20) RTT (idle timeout) + 2 RTT re-handshake +
    cwnd=1 slow start. Guard: 1 validation RTT capped at the
    anti-amplification budget (client sent 1 segment => 3 segments),
    challenge lost with p=0.05 (+1 RTT retry); port-only retains cwnd,
    address resets to initial_window=10 (RFC 9000 9.4). Spoof arm:
    attacker sends 10x64B spoofed packets; victim bytes counted.
    """
    rng = random.Random(seed)
    arms: dict[str, list[tuple[float, float]]] = {
        "port_only": [], "address": [], "spoof_victim_bytes": []}
    for _ in range(trials):
        remaining = rng.randint(200, 2000)
        cwnd0 = float(rng.randint(16, 64))
        u = rng.random()
        if u < 0.85:
            kind = "port_only" if u < 0.55 else "address"
            legacy = _rounds_to_finish(remaining, 1.0, cwnd0,
                                       rng.uniform(5.0, 20.0) + 2.0, math.inf)
            retry = 1.0 if rng.random() < 0.05 else 0.0
            start = cwnd0 if kind == "port_only" else 10.0
            guard = _rounds_to_finish(remaining, start, cwnd0,
                                      retry, 3.0)
            # _rounds_to_finish counts the capped validation round itself.
            arms[kind].append((legacy, guard))
        else:
            # 10 spoofed 64B packets, 0.1s apart: rate limit admits <=4
            # challenges/window, each 64B, budget 3x received never binds
            # at this size; naive unvalidated responder premise sends a
            # 1200B bulk segment per spoofed packet.
            guard_bytes = min(10, 4) * 64
            arms["spoof_victim_bytes"].append((10 * 1200, guard_bytes))
    out: dict = {"seed": seed, "trials": trials, "emulation_not_wan": True}
    for name, pairs in arms.items():
        leg = [a for a, _ in pairs]
        grd = [b for _, b in pairs]
        out[name] = {
            "n": len(pairs),
            "legacy_mean": round(statistics.fmean(leg), 3),
            "guard_mean": round(statistics.fmean(grd), 3),
            "legacy_p50": round(statistics.median(leg), 3),
            "guard_p50": round(statistics.median(grd), 3),
            "mean_delta_pct": round(100.0 * (statistics.fmean(grd)
                                             - statistics.fmean(leg))
                                    / statistics.fmean(leg), 2),
        }
    return out


if __name__ == "__main__":
    print(json.dumps(paired_model(), indent=2, sort_keys=True))
