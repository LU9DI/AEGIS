"""Opt-in decompression-bomb (expansion) guard for control/discovery payloads.

Clean-room standalone policy module. No wiring into sender/RACK/TLP/framing/
pir_rpc, no wire format, no I/O, no decompressor, no cryptography: the caller
feeds the guard the byte counts its streaming decompressor has produced and
this module only decides whether expansion may continue.

Problem (zip-bomb / decompression-bomb class): a tiny compressed control
payload (manifest, discovery response, PIR answer metadata) can expand to
orders of magnitude more bytes. A receiver that decompresses first and checks
size afterwards has already paid the memory and CPU the attacker wanted; a
declared expanded size in a header is attacker-controlled and proves nothing.
The robust decision is incremental and structural: expansion is admitted
chunk by chunk under three simultaneous bounds -- an absolute expanded cap,
an expansion-ratio cap relative to compressed bytes actually received (plus
a fixed slack so small legit messages are not ratio-starved), and a nesting
depth cap -- while a per-peer and a global in-flight expanded-byte budget
bound how much expanded data many concurrent messages can pin at once.
Exceeding any bound aborts that message early, before the full expansion is
materialised, and releases its budget.

This is the availability dual of the compression-oracle guard (night63):
that slice decides what may be compressed together (confidentiality); this
one decides how much expansion a receiver will ever materialise
(availability). Neither implies the other.

Default ``enabled=False`` is exact legacy: every message expands unbounded
exactly as the caller does today, every input is ignored, and no state is
kept.

Enabled policy (fail-closed; an abort drops only the offending message):
- Construction requires ``authenticated_control=True``; caps are a security
  knob, so enabling them is an authenticated control decision.
- ``begin`` requires ``authenticated_peer=True``; an unauthenticated peer
  gets no expansion budget at all (``deny_unauthenticated``), because the
  per-peer budget is only meaningful against an identity that cannot be
  minted for free.
- Declared expanded size is never trusted as a bound; it is only checked:
  actual expansion beyond the declaration aborts (``abort_declared_lie``),
  since a lying header is either a bug or an attack. A declaration above
  the absolute cap is denied up front without decompressing anything.
- ``feed`` accounts expanded chunk bytes against
  ``min(absolute_cap, ratio_cap * compressed_received + slack)`` and the
  peer/global in-flight budgets; the first bound crossed aborts and frees
  the message's reservation. Budget is charged on bytes actually produced,
  never on declarations.
- Nesting (compressed-inside-compressed) beyond ``max_nesting_depth``
  aborts: ratio caps alone do not bound recursive expansion work.
- Malformed input (negative/non-integer sizes, empty ids, duplicate active
  message id, feeding an unknown/finished message) raises ValueError when
  enabled; it is never silently normalised into an admission.

Known costs, modelled below: legitimately high-ratio payloads (sparse,
repetitive manifests) can false-abort; many small sequential bombs each
still burn CPU up to the cap (this bounds memory, not total work -- rate
limiting is a different slice); and a peer that can mint many authenticated
identities multiplies its per-peer budget, so the global budget is the real
backstop.
"""

from __future__ import annotations

import random
import statistics
from dataclasses import dataclass, field

__all__ = ["DecompressionBombGuard", "ExpansionDecision", "run_paired_model"]

_ADMIT = "admit"
_CONTINUE = "continue"
_COMPLETE = "complete"


@dataclass(frozen=True)
class ExpansionDecision:
    action: str            # admit/continue/complete/deny_*/abort_*
    message_id: str
    expanded_so_far: int = 0
    allowance: int = 0     # current expanded-byte allowance for the message
    reason: str = ""

    @property
    def allowed(self) -> bool:
        return self.action in (_ADMIT, _CONTINUE, _COMPLETE)


@dataclass
class _Active:
    peer_id: str
    compressed_received: int
    declared_expanded: int | None
    nesting_depth: int
    expanded: int = 0


def _check_int(name: str, value, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an int >= {minimum}, got {value!r}")
    return value


@dataclass
class DecompressionBombGuard:
    enabled: bool = False
    authenticated_control: bool = False
    absolute_cap_bytes: int = 1 << 20          # 1 MiB expanded per message
    ratio_cap: float = 16.0                    # expanded / compressed
    ratio_slack_bytes: int = 64 << 10          # floor allowance for small msgs
    max_nesting_depth: int = 2
    per_peer_inflight_bytes: int = 4 << 20     # expanded bytes pinned per peer
    global_inflight_bytes: int = 32 << 20      # expanded bytes pinned overall

    _active: dict = field(default_factory=dict, repr=False)
    _peer_inflight: dict = field(default_factory=dict, repr=False)
    _global_inflight: int = field(default=0, repr=False)
    counters: dict = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.enabled:
            return  # legacy exact: config ignored entirely
        if not self.authenticated_control:
            raise ValueError("enabling requires authenticated_control=True")
        _check_int("absolute_cap_bytes", self.absolute_cap_bytes, 1)
        _check_int("ratio_slack_bytes", self.ratio_slack_bytes, 0)
        _check_int("max_nesting_depth", self.max_nesting_depth, 0)
        _check_int("per_peer_inflight_bytes", self.per_peer_inflight_bytes, 1)
        _check_int("global_inflight_bytes", self.global_inflight_bytes, 1)
        if isinstance(self.ratio_cap, bool) or not isinstance(
                self.ratio_cap, (int, float)) or not self.ratio_cap >= 1.0:
            raise ValueError(f"ratio_cap must be >= 1.0, got {self.ratio_cap!r}")
        if self.per_peer_inflight_bytes > self.global_inflight_bytes:
            raise ValueError("per-peer budget exceeds global budget")

    # -- internals ---------------------------------------------------------
    def _count(self, key: str) -> None:
        self.counters[key] = self.counters.get(key, 0) + 1

    def _allowance(self, act: _Active) -> int:
        ratio_allow = int(self.ratio_cap * act.compressed_received) \
            + self.ratio_slack_bytes
        return min(self.absolute_cap_bytes, ratio_allow)

    def _release(self, message_id: str) -> _Active:
        act = self._active.pop(message_id)
        self._peer_inflight[act.peer_id] -= act.expanded
        if self._peer_inflight[act.peer_id] == 0:
            del self._peer_inflight[act.peer_id]
        self._global_inflight -= act.expanded
        return act

    def _abort(self, message_id: str, action: str, reason: str) -> ExpansionDecision:
        act = self._release(message_id)
        self._count(action)
        return ExpansionDecision(action, message_id, act.expanded,
                                 self._allowance(act), reason)

    # -- API ---------------------------------------------------------------
    def begin(self, message_id: str, peer_id: str, compressed_bytes: int,
              declared_expanded_bytes: int | None = None,
              nesting_depth: int = 0,
              authenticated_peer: bool = False) -> ExpansionDecision:
        if not self.enabled:
            return ExpansionDecision(_ADMIT, message_id, reason="legacy_off")
        if not isinstance(message_id, str) or not message_id:
            raise ValueError("message_id must be a non-empty str")
        if not isinstance(peer_id, str) or not peer_id:
            raise ValueError("peer_id must be a non-empty str")
        _check_int("compressed_bytes", compressed_bytes, 0)
        _check_int("nesting_depth", nesting_depth, 0)
        if declared_expanded_bytes is not None:
            _check_int("declared_expanded_bytes", declared_expanded_bytes, 0)
        if message_id in self._active:
            raise ValueError(f"duplicate active message_id {message_id!r}")
        if not authenticated_peer:
            self._count("deny_unauthenticated")
            return ExpansionDecision("deny_unauthenticated", message_id,
                                     reason="peer not authenticated")
        if nesting_depth > self.max_nesting_depth:
            self._count("deny_nesting")
            return ExpansionDecision("deny_nesting", message_id,
                                     reason="nesting depth above cap")
        if declared_expanded_bytes is not None \
                and declared_expanded_bytes > self.absolute_cap_bytes:
            self._count("deny_declared_over_cap")
            return ExpansionDecision("deny_declared_over_cap", message_id,
                                     allowance=self.absolute_cap_bytes,
                                     reason="declared expansion above cap")
        act = _Active(peer_id, compressed_bytes, declared_expanded_bytes,
                      nesting_depth)
        self._active[message_id] = act
        self._peer_inflight.setdefault(peer_id, 0)
        self._count("admit")
        return ExpansionDecision(_ADMIT, message_id, 0, self._allowance(act))

    def feed(self, message_id: str, expanded_chunk_bytes: int,
             compressed_chunk_bytes: int = 0) -> ExpansionDecision:
        """Account one decompressor output chunk; abort on first bound hit.

        ``compressed_chunk_bytes`` lets streaming callers grow the ratio
        allowance as more compressed input actually arrives.
        """
        if not self.enabled:
            return ExpansionDecision(_CONTINUE, message_id, reason="legacy_off")
        _check_int("expanded_chunk_bytes", expanded_chunk_bytes, 0)
        _check_int("compressed_chunk_bytes", compressed_chunk_bytes, 0)
        act = self._active.get(message_id)
        if act is None:
            raise ValueError(f"unknown/finished message_id {message_id!r}")
        act.compressed_received += compressed_chunk_bytes
        new_expanded = act.expanded + expanded_chunk_bytes
        # Charge first, then judge: the chunk was produced, so it counts
        # against budgets even when it triggers the abort.
        delta = expanded_chunk_bytes
        act.expanded = new_expanded
        self._peer_inflight[act.peer_id] += delta
        self._global_inflight += delta
        if act.declared_expanded is not None \
                and new_expanded > act.declared_expanded:
            return self._abort(message_id, "abort_declared_lie",
                               "actual expansion exceeds declaration")
        if new_expanded > self.absolute_cap_bytes:
            return self._abort(message_id, "abort_absolute_cap",
                               "expanded bytes above absolute cap")
        if new_expanded > self._allowance(act):
            return self._abort(message_id, "abort_ratio_cap",
                               "expansion ratio above cap")
        if self._peer_inflight[act.peer_id] > self.per_peer_inflight_bytes:
            return self._abort(message_id, "abort_peer_budget",
                               "per-peer in-flight expanded budget exceeded")
        if self._global_inflight > self.global_inflight_bytes:
            return self._abort(message_id, "abort_global_budget",
                               "global in-flight expanded budget exceeded")
        return ExpansionDecision(_CONTINUE, message_id, new_expanded,
                                 self._allowance(act))

    def finish(self, message_id: str) -> ExpansionDecision:
        if not self.enabled:
            return ExpansionDecision(_COMPLETE, message_id, reason="legacy_off")
        if message_id not in self._active:
            raise ValueError(f"unknown/finished message_id {message_id!r}")
        act = self._release(message_id)
        self._count("complete")
        return ExpansionDecision(_COMPLETE, message_id, act.expanded,
                                 self._allowance(act))

    @property
    def global_inflight_bytes_now(self) -> int:
        return self._global_inflight


# ---------------------------------------------------------------------------
# Paired seeded model (emulation, NOT WAN, NOT a real decompressor).
# Same message stream in both arms. Legacy materialises full expansion of
# every admitted message; guard aborts at its bounds, so expanded bytes
# processed per bomb are capped at allowance+one chunk. Concurrency: all
# messages in a wave are in flight simultaneously, so peak pinned expanded
# memory is the wave sum (legacy) vs the budget-bounded sum (guard).
# ---------------------------------------------------------------------------

def _stream(rng: random.Random, n: int, bomb_fraction: float):
    msgs = []
    for _ in range(n):
        if rng.random() < bomb_fraction:
            compressed = rng.randint(2_000, 100_000)
            ratio = rng.uniform(100.0, 1000.0)
            msgs.append((compressed, int(compressed * ratio), True))
        else:
            compressed = int(rng.lognormvariate(9.0, 1.0))  # ~8 KiB median
            # Legit ratio mostly 2-5, sparse-manifest tail up to ~40.
            ratio = rng.uniform(2.0, 5.0) if rng.random() < 0.97 \
                else rng.uniform(5.0, 40.0)
            msgs.append((compressed, int(compressed * ratio), False))
    return msgs


def run_paired_model(seed: int = 20261218, waves: int = 200,
                     wave_size: int = 32, bomb_fraction: float = 0.05,
                     chunk: int = 64 << 10) -> dict:
    rng = random.Random(seed)
    legacy_peak, guard_peak = [], []
    legit_total = legit_done = 0
    bomb_total = bomb_aborted = 0
    legacy_processed = guard_processed = 0
    for w in range(waves):
        msgs = _stream(rng, wave_size, bomb_fraction)
        legacy_peak.append(sum(exp for _, exp, _ in msgs))
        legacy_processed += sum(exp for _, exp, _ in msgs)
        guard = DecompressionBombGuard(enabled=True, authenticated_control=True)
        pinned = 0
        completed = []  # held pinned until wave end: true concurrency
        for i, (comp, exp, is_bomb) in enumerate(msgs):
            mid = f"w{w}m{i}"
            d = guard.begin(mid, f"peer{i % 8}", comp,
                            authenticated_peer=True)
            if not d.allowed:
                if is_bomb:
                    bomb_total += 1
                    bomb_aborted += 1
                else:
                    legit_total += 1
                continue
            produced = 0
            aborted = False
            while produced < exp:
                step = min(chunk, exp - produced)
                produced += step
                guard_processed += step
                d = guard.feed(mid, step)
                if not d.allowed:
                    aborted = True
                    break
            pinned = max(pinned, guard.global_inflight_bytes_now)
            if is_bomb:
                bomb_total += 1
                bomb_aborted += int(aborted)
            else:
                legit_total += 1
                legit_done += int(not aborted)
            if not aborted:
                completed.append(mid)
        pinned = max(pinned, guard.global_inflight_bytes_now)
        for mid in completed:
            guard.finish(mid)
        guard_peak.append(pinned)
    return {
        "seed": seed, "waves": waves, "wave_size": wave_size,
        "bomb_fraction": bomb_fraction,
        "legacy_peak_median_bytes": int(statistics.median(legacy_peak)),
        "guard_peak_median_bytes": int(statistics.median(guard_peak)),
        "legacy_peak_max_bytes": max(legacy_peak),
        "guard_peak_max_bytes": max(guard_peak),
        "legit_total": legit_total, "legit_completed": legit_done,
        "legit_completion_rate": round(legit_done / max(legit_total, 1), 4),
        "bomb_total": bomb_total, "bomb_aborted": bomb_aborted,
        "bomb_abort_rate": round(bomb_aborted / max(bomb_total, 1), 4),
        "legacy_processed_bytes": legacy_processed,
        "guard_processed_bytes": guard_processed,
        "processed_ratio_guard_over_legacy": round(
            guard_processed / max(legacy_processed, 1), 4),
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
