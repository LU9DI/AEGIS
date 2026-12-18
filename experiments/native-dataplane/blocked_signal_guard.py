"""Opt-in coalescing guard for flow-control blocked signals.

Clean-room decision/accounting only: no wire format, no I/O, no crypto, no
wiring into sender/RACK/TLP/framing/pir_rpc. The caller reports, per scope
(connection or one stream), that it is blocked by the peer-granted credit
``limit`` while still holding ``pending_bytes`` to send, and acts on the
emit/suppress decision itself (the DATA_BLOCKED / STREAM_DATA_BLOCKED-style
signal of QUIC-like transports, in spirit only).

Why: the naive sender emits a blocked signal on every send attempt while
blocked. Under a stalled or tiny window that is a control-frame flood
proportional to the application's retry rate, it burns the peer's processing
budget, and it leaks the exact demand/retry pattern. But suppressing the
signal entirely is also wrong: the first signal is how the receiver learns
to grant more credit, and if that signal is lost, only a re-signal recovers
the stall. This guard emits the first signal of each credit epoch
immediately, coalesces repeats with exponential backoff (so a lost signal
is retried, at a bounded rate), and emits immediately again when an
authenticated limit increase proves the peer moved yet the sender is still
blocked at the new limit (genuinely new information).

Default ``off`` is the exact legacy behaviour: emit on every attempt with
pending data, no state, no authentication requirement. Enabling requires
``authenticated_control=True`` at construction and every report requires
``authenticated_feedback=True`` (the limit comes from peer feedback; a
forged limit could manufacture or suppress signals), fail-closed: an
unauthenticated report raises, is counted, and leaves state intact -- it is
never silently treated as legacy. A limit regression (credit must never
shrink) likewise raises and is counted, state intact. Malformed input
raises ``ValueError`` with counters/state intact; nothing is clamped.

State is bounded by ``max_tracked_scopes``; a new scope beyond the cap
raises (fail-closed) instead of evicting an active scope, which would let
scope churn reset the coalescing. ``forget()`` frees a scope explicitly.
Not thread-safe; the caller serializes.
"""

from __future__ import annotations

from dataclasses import dataclass

Scope = tuple  # ("conn",) or ("stream", stream_id)


def _check_int(name: str, value: object, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _check_scope(scope: object) -> Scope:
    if scope == ("conn",):
        return ("conn",)
    if (
        isinstance(scope, tuple)
        and len(scope) == 2
        and scope[0] == "stream"
        and isinstance(scope[1], int)
        and not isinstance(scope[1], bool)
        and scope[1] >= 0
    ):
        return scope
    raise ValueError(f"invalid scope: {scope!r}")


@dataclass(frozen=True)
class Decision:
    emit: bool
    reason: str
    scope: Scope
    limit: int
    signals_in_epoch: int = 0
    next_eligible_ms: int | None = None


@dataclass
class _ScopeState:
    limit: int
    last_seen_ms: int
    last_emit_ms: int | None = None
    signals_in_epoch: int = 0
    active: bool = False


class BlockedSignalGuard:
    """Decide when to emit a flow-control blocked signal per scope."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        min_resignal_ms: int = 200,
        max_resignal_ms: int = 5000,
        max_signals_per_epoch: int = 32,
        max_tracked_scopes: int = 1024,
    ) -> None:
        _check_int("min_resignal_ms", min_resignal_ms, minimum=1)
        _check_int("max_resignal_ms", max_resignal_ms, minimum=1)
        _check_int("max_signals_per_epoch", max_signals_per_epoch, minimum=1)
        _check_int("max_tracked_scopes", max_tracked_scopes, minimum=1)
        if max_resignal_ms < min_resignal_ms:
            raise ValueError("max_resignal_ms must be >= min_resignal_ms")
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling requires authenticated_control=True (fail-closed)"
            )
        self.enabled = enabled
        self.min_resignal_ms = min_resignal_ms
        self.max_resignal_ms = max_resignal_ms
        self.max_signals_per_epoch = max_signals_per_epoch
        self.max_tracked_scopes = max_tracked_scopes
        self._scopes: dict[Scope, _ScopeState] = {}
        self.counters = {
            "emitted_first": 0,
            "emitted_resignal": 0,
            "emitted_new_epoch": 0,
            "suppressed_coalesced": 0,
            "suppressed_epoch_cap": 0,
            "suppressed_no_pending": 0,
            "unauthenticated_rejected": 0,
            "limit_regression_rejected": 0,
            "scope_cap_rejected": 0,
            "clock_regression_rejected": 0,
        }

    def _interval_ms(self, signals_in_epoch: int) -> int:
        # Wait before signal #(n+1): min, 2*min, 4*min, ... capped.
        shift = min(signals_in_epoch - 1, 30)
        return min(self.min_resignal_ms << shift, self.max_resignal_ms)

    def decide(
        self,
        scope: Scope,
        *,
        limit: int,
        pending_bytes: int,
        now_ms: int,
        authenticated_feedback: bool = False,
    ) -> Decision:
        scope = _check_scope(scope)
        limit = _check_int("limit", limit)
        pending_bytes = _check_int("pending_bytes", pending_bytes)
        now_ms = _check_int("now_ms", now_ms)

        if not self.enabled:
            # Exact legacy: signal on every attempt that has pending data.
            return Decision(
                emit=pending_bytes > 0,
                reason="legacy" if pending_bytes > 0 else "legacy_no_pending",
                scope=scope,
                limit=limit,
            )

        if not authenticated_feedback:
            self.counters["unauthenticated_rejected"] += 1
            raise ValueError(
                "authenticated_feedback=True required (fail-closed)"
            )

        state = self._scopes.get(scope)
        if state is None:
            if len(self._scopes) >= self.max_tracked_scopes:
                self.counters["scope_cap_rejected"] += 1
                raise ValueError("max_tracked_scopes reached (fail-closed)")
            state = _ScopeState(limit=limit, last_seen_ms=now_ms)
            self._scopes[scope] = state
        else:
            if now_ms < state.last_seen_ms:
                self.counters["clock_regression_rejected"] += 1
                raise ValueError("now_ms regressed for scope (fail-closed)")
            if limit < state.limit:
                self.counters["limit_regression_rejected"] += 1
                raise ValueError("credit limit regressed (fail-closed)")

        new_epoch = limit > state.limit
        state.last_seen_ms = now_ms
        if new_epoch:
            state.limit = limit
            state.signals_in_epoch = 0
            state.last_emit_ms = None

        if pending_bytes == 0:
            state.active = False
            self.counters["suppressed_no_pending"] += 1
            return Decision(False, "no_pending", scope, limit,
                            state.signals_in_epoch)

        state.active = True
        if state.signals_in_epoch >= self.max_signals_per_epoch:
            self.counters["suppressed_epoch_cap"] += 1
            return Decision(False, "epoch_cap", scope, limit,
                            state.signals_in_epoch)
        if state.last_emit_ms is None:
            state.last_emit_ms = now_ms
            state.signals_in_epoch += 1
            reason = "new_epoch" if new_epoch else "first"
            self.counters[f"emitted_{reason}"] += 1
            return Decision(True, reason, scope, limit,
                            state.signals_in_epoch)
        eligible = state.last_emit_ms + self._interval_ms(
            state.signals_in_epoch)
        if now_ms >= eligible:
            state.last_emit_ms = now_ms
            state.signals_in_epoch += 1
            self.counters["emitted_resignal"] += 1
            return Decision(True, "resignal", scope, limit,
                            state.signals_in_epoch)
        self.counters["suppressed_coalesced"] += 1
        return Decision(False, "coalesced", scope, limit,
                        state.signals_in_epoch, next_eligible_ms=eligible)

    def forget(self, scope: Scope, *, authenticated_feedback: bool = False) -> bool:
        """Free a scope's state. Returns True if it was tracked."""
        scope = _check_scope(scope)
        if not self.enabled:
            return False
        if not authenticated_feedback:
            self.counters["unauthenticated_rejected"] += 1
            raise ValueError(
                "authenticated_feedback=True required (fail-closed)")
        return self._scopes.pop(scope, None) is not None

    @property
    def tracked_scopes(self) -> int:
        return len(self._scopes)
