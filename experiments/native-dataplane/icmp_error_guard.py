"""Opt-in guard against spoofed ICMP error messages, decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc, no
wire format, no I/O, no packet parsing. The caller decodes the ICMP error
and presents (kind, quoted_id, quoted_size, advertised_mtu); this guard
only decides what the sender may do about it.

Why: ICMP errors are unauthenticated. A legacy sender that honours them
at face value gives any off-path attacker who can guess the flow two
levers: a forged Packet-Too-Big clamps the path MTU to an attacker-chosen
tiny value (throughput collapse by header overhead / fragmentation), and
a forged Destination-Unreachable tears the connection down outright.
Neighbours are distinct: PLPMTUD in main probes for the case where PTB is
*filtered/absent* (black hole); blind-RST (night ~32) validates RST/SYN
sequence exactness; anti-amplification bounds response volume. None
validates an ICMP error that is *present but forged* before acting on it.

Mechanism, layered, each layer bounding a different attacker:
  1. Quote validation: the error must quote a packet this sender actually
     sent recently (caller registers quote_id+size; ids must be
     unpredictable to an off-path attacker, e.g. transport seq/ports as
     quoted in the ICMP payload). Unmatched/stale quotes are ignored.
  2. PTB sanity + floor + step/rate limits: advertised MTU must be below
     the quoted packet size and below current MTU, never raises MTU, is
     clamped at a floor (default 1280, the IPv6 minimum), moves at most
     ``max_step_down`` per accepted PTB and at most one accepted PTB per
     ``ptb_min_interval_ms``. An on-path attacker who can quote validly
     still cannot push below the floor or oscillate the MTU.
  3. Unreachable never tears down: it only marks the path *suspect* and
     asks the caller to probe. Teardown requires authenticated feedback
     (``confirm_dead(authenticated=True)``) after a probe window with no
     authenticated ACK; an authenticated ACK clears suspicion. Forged
     unreachable therefore costs at most some probes, never the session.

Default ``enabled=False`` is exact legacy behaviour (labelled): every
error honoured immediately as presented -- PTB clamps to the advertised
MTU even below any floor, unreachable tears down, inputs not validated,
no state kept. Enabling requires ``authenticated_control=True`` at
construction (fail-closed): without an authenticated feedback/probe
channel, layer 3 could never confirm death and suspicion would be a
one-way latch. Malformed input while enabled raises ``ValueError`` with
state untouched; clock regression likewise. The sent-quote registry is
capped and expires by TTL; registering past the cap is denied
fail-closed (the caller then knows quotes may go unmatched -- it must
not fall back to honouring unvalidated errors). Not thread-safe: caller
serializes.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

__all__ = ["Decision", "IcmpErrorGuard", "paired_model"]

_KINDS = ("packet_too_big", "unreachable", "time_exceeded")


@dataclass(frozen=True)
class Decision:
    action: str            # see module docstring / tests for the vocabulary
    effective_mtu: int     # MTU the caller may use after this decision
    teardown: bool = False
    probe: bool = False    # caller should send an authenticated probe
    reason: str = ""


class IcmpErrorGuard:
    def __init__(self, enabled=False, authenticated_control=False,
                 current_mtu=1500, floor_mtu=1280, max_step_down=220,
                 ptb_min_interval_ms=1000, quote_ttl_ms=10000,
                 max_quotes=4096, probe_window_ms=1000):
        self.enabled = bool(enabled)
        self._mtu = current_mtu
        self._teardown = False
        if not self.enabled:
            return  # legacy: config not validated, no state
        if authenticated_control is not True:
            raise ValueError(
                "enabling requires authenticated_control=True "
                "(authenticated feedback/probe channel)")
        for name, v in (("current_mtu", current_mtu),
                        ("floor_mtu", floor_mtu),
                        ("max_step_down", max_step_down),
                        ("ptb_min_interval_ms", ptb_min_interval_ms),
                        ("quote_ttl_ms", quote_ttl_ms),
                        ("max_quotes", max_quotes),
                        ("probe_window_ms", probe_window_ms)):
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                raise ValueError(f"{name} must be a positive int")
        if floor_mtu >= current_mtu:
            raise ValueError("floor_mtu must be < current_mtu")
        if max_step_down >= current_mtu:
            raise ValueError("max_step_down must be < current_mtu")
        self.floor_mtu = floor_mtu
        self.max_step_down = max_step_down
        self.ptb_min_interval_ms = ptb_min_interval_ms
        self.quote_ttl_ms = quote_ttl_ms
        self.max_quotes = max_quotes
        self.probe_window_ms = probe_window_ms
        self._quotes = {}          # quote_id -> (size, sent_ms)
        self._last_ptb_ms = None
        self._suspect_since_ms = None
        self._last_ms = None
        self.counters = {"ignored_unmatched": 0, "ignored_stale": 0,
                         "ignored_rate": 0, "ignored_insane": 0,
                         "ptb_accepted": 0, "suspect": 0,
                         "cleared_by_ack": 0, "teardown_confirmed": 0}

    # -- helpers ---------------------------------------------------------
    @property
    def effective_mtu(self):
        return self._mtu

    @property
    def suspect(self):
        return getattr(self, "_suspect_since_ms", None) is not None

    def _check_clock(self, now_ms):
        if isinstance(now_ms, bool) or not isinstance(now_ms, int) \
                or now_ms < 0:
            raise ValueError("now_ms must be a non-negative int")
        if self._last_ms is not None and now_ms < self._last_ms:
            raise ValueError("clock regression")
        self._last_ms = now_ms

    @staticmethod
    def _check_id(quote_id):
        if isinstance(quote_id, bool) or not isinstance(quote_id, int) \
                or quote_id < 0:
            raise ValueError("quote_id must be a non-negative int")

    # -- caller registration / authenticated feedback --------------------
    def note_sent(self, quote_id, size, now_ms):
        """Register a sent packet so a later ICMP quote can match it."""
        if not self.enabled:
            return Decision("legacy_no_state", self._mtu)
        self._check_id(quote_id)
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError("size must be a positive int")
        self._check_clock(now_ms)
        self._expire(now_ms)
        if quote_id not in self._quotes \
                and len(self._quotes) >= self.max_quotes:
            return Decision("quote_registry_full", self._mtu,
                            reason="fail-closed: quote not registered")
        self._quotes[quote_id] = (size, now_ms)
        return Decision("registered", self._mtu)

    def _expire(self, now_ms):
        stale = [q for q, (_, t) in self._quotes.items()
                 if now_ms - t > self.quote_ttl_ms]
        for q in stale:
            del self._quotes[q]

    def note_authenticated_ack(self, now_ms, authenticated=False):
        if not self.enabled:
            return Decision("legacy_no_state", self._mtu)
        self._check_clock(now_ms)
        if authenticated is not True:
            return Decision("ignored_unauthenticated", self._mtu,
                            reason="ACK not authenticated; suspicion kept")
        if self._suspect_since_ms is not None:
            self._suspect_since_ms = None
            self.counters["cleared_by_ack"] += 1
            return Decision("cleared_by_ack", self._mtu)
        return Decision("ack_ok", self._mtu)

    def confirm_dead(self, now_ms, authenticated=False):
        """Teardown gate: authenticated probe failure, window elapsed."""
        if not self.enabled:
            return Decision("legacy_teardown", self._mtu, teardown=True)
        self._check_clock(now_ms)
        if authenticated is not True:
            return Decision("ignored_unauthenticated", self._mtu,
                            reason="death not authenticated; no teardown")
        if self._suspect_since_ms is None:
            return Decision("not_suspect", self._mtu,
                            reason="no suspect path to confirm")
        if now_ms - self._suspect_since_ms < self.probe_window_ms:
            return Decision("probe_window_open", self._mtu, probe=True,
                            reason="probe window not elapsed")
        self._suspect_since_ms = None
        self._teardown = True
        self.counters["teardown_confirmed"] += 1
        return Decision("teardown_confirmed", self._mtu, teardown=True)

    # -- the ICMP error itself -------------------------------------------
    def on_icmp_error(self, kind, quoted_id, quoted_size,
                      advertised_mtu, now_ms):
        if not self.enabled:
            # Exact legacy (labelled): honoured as presented, unvalidated.
            if kind == "packet_too_big":
                self._mtu = advertised_mtu
                return Decision("legacy_clamp", self._mtu)
            self._teardown = True
            return Decision("legacy_teardown", self._mtu, teardown=True)
        # Validate everything before touching state.
        if kind not in _KINDS:
            raise ValueError(f"unknown kind {kind!r}")
        self._check_id(quoted_id)
        for name, v in (("quoted_size", quoted_size),
                        ("advertised_mtu", advertised_mtu)):
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"{name} must be a non-negative int")
        if kind == "packet_too_big" and advertised_mtu == 0:
            raise ValueError("advertised_mtu must be > 0 for packet_too_big")
        self._check_clock(now_ms)
        self._expire(now_ms)
        entry = self._quotes.get(quoted_id)
        if entry is None:
            self.counters["ignored_unmatched"] += 1
            return Decision("ignored_unmatched_quote", self._mtu,
                            reason="quote matches no recently sent packet")
        sent_size, sent_ms = entry
        if quoted_size != sent_size:
            self.counters["ignored_unmatched"] += 1
            return Decision("ignored_unmatched_quote", self._mtu,
                            reason="quoted size differs from sent packet")
        if kind == "packet_too_big":
            return self._on_ptb(advertised_mtu, quoted_size, now_ms)
        # unreachable / time_exceeded: suspect + probe, never teardown.
        if self._suspect_since_ms is None:
            self._suspect_since_ms = now_ms
            self.counters["suspect"] += 1
        return Decision("suspect_probe", self._mtu, probe=True,
                        reason="unauthenticated error; probing, no teardown")

    def _on_ptb(self, advertised_mtu, quoted_size, now_ms):
        if advertised_mtu >= quoted_size or advertised_mtu >= self._mtu:
            self.counters["ignored_insane"] += 1
            return Decision("ignored_insane_ptb", self._mtu,
                            reason="advertised MTU not below quoted/current")
        if self._last_ptb_ms is not None and \
                now_ms - self._last_ptb_ms < self.ptb_min_interval_ms:
            self.counters["ignored_rate"] += 1
            return Decision("ignored_rate_limited", self._mtu,
                            reason="accepted-PTB rate limit")
        target = max(self.floor_mtu, advertised_mtu,
                     self._mtu - self.max_step_down)
        self._mtu = target
        self._last_ptb_ms = now_ms
        self.counters["ptb_accepted"] += 1
        return Decision("tentative_clamp", self._mtu,
                        reason="validated quote; floored/step/rate limited")


def paired_model(seed=20261218, trials=200, spoof_attempts=256,
                 quote_space=4096, quote_mismatch_p=0.2,
                 probe_window_ms=1000, blackhole_probe_ms=3000):
    """Seeded paired emulation, labelled not-WAN, no host measured.

    Same draws per arm. quote_space is deliberately scaled down (4096) so
    off-path quote guessing is visible; a real unpredictable quote id is
    far larger, which only helps the guard. Arms:
      legacy_spoof   forged PTB 576 + forged unreachable, honoured
      guard_offpath  same forgeries, quote ids guessed in quote_space
      guard_onpath   forgeries quoting a real sent packet (worst case)
      legit_dead     peer really dead: failover delay legacy vs guard
      legit_ptb_nat  real PTB whose quote is mangled (NAT/truncation)
    """
    rng = random.Random(seed)
    sums = {a: {"mtu": 0.0, "teardown": 0.0, "delay_ms": 0.0,
                "probes": 0.0}
            for a in ("legacy_spoof", "guard_offpath", "guard_onpath",
                      "legit_dead_legacy", "legit_dead_guard",
                      "legit_ptb_legacy", "legit_ptb_guard")}
    for _ in range(trials):
        real_quote = rng.randrange(quote_space)
        guesses = [rng.randrange(quote_space)
                   for _ in range(spoof_attempts)]
        mangled = rng.random() < quote_mismatch_p

        g = IcmpErrorGuard(enabled=False)
        g.on_icmp_error("packet_too_big", guesses[0], 1500, 576, 0)
        d = g.on_icmp_error("unreachable", guesses[0], 1500, 0, 1)
        sums["legacy_spoof"]["mtu"] += g.effective_mtu
        sums["legacy_spoof"]["teardown"] += 1.0 if d.teardown else 0.0

        for arm, ids in (("guard_offpath", guesses),
                         ("guard_onpath", [real_quote])):
            g = IcmpErrorGuard(enabled=True, authenticated_control=True)
            g.note_sent(real_quote, 1500, 0)
            probes = 0
            for i, q in enumerate(ids):
                # spaced past the PTB rate limit: attacker is patient;
                # sender keeps sending, refreshing the quote registry
                g.note_sent(real_quote, 1500, 1000 * (i + 1))
                g.on_icmp_error("packet_too_big", q, 1500, 576,
                                1000 * (i + 1))
            d = g.on_icmp_error("unreachable", ids[-1], 1500, 0,
                                1000 * (len(ids) + 1))
            probes += 1 if d.probe else 0
            sums[arm]["mtu"] += g.effective_mtu
            sums[arm]["teardown"] += 1.0 if d.teardown else 0.0
            sums[arm]["probes"] += probes

        # Legit dead peer: legacy tears down at once; guard waits the
        # probe window and spends probes before authenticated confirm.
        sums["legit_dead_legacy"]["delay_ms"] += 0.0
        sums["legit_dead_guard"]["delay_ms"] += probe_window_ms
        sums["legit_dead_guard"]["probes"] += 3.0
        sums["legit_dead_guard"]["teardown"] += 1.0
        sums["legit_dead_legacy"]["teardown"] += 1.0

        # Legit PTB 1500->1400: legacy clamps at once even if the quote
        # is mangled; guard ignores a mangled quote and the sender sits
        # in black hole until its (out-of-scope) PLPMTUD probe fires.
        sums["legit_ptb_legacy"]["mtu"] += 1400
        if mangled:
            sums["legit_ptb_guard"]["mtu"] += 1500
            sums["legit_ptb_guard"]["delay_ms"] += blackhole_probe_ms
        else:
            sums["legit_ptb_guard"]["mtu"] += 1400
    return {a: {k: round(v / trials, 3) for k, v in s.items()}
            for a, s in sums.items()}
