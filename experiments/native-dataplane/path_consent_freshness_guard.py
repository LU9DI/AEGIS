"""Opt-in path-consent freshness guard (decision only, clean-room).

Default ``off`` is exact legacy behaviour: sending is always allowed,
nothing is validated, no state is kept.  Turning the guard on requires an
authenticated control channel (fail-closed at construction) and, per
consent response, the caller's assertion that the response was
authenticated (e.g. a STUN-like binding response whose message-integrity
the caller already verified, bound to the peer transport address).  The
guard itself does no I/O and no cryptography; it only decides whether the
caller may keep sending to that peer address, and when the next consent
check is due.  No wiring into sender/RACK/TLP/framing/``pir_rpc``.

Idea (consent-freshness class, cf. the concept in RFC 8445 sec. 11,
re-derived here, not copied): an address that once consented to receive
traffic may stop consenting -- the peer left, the NAT mapping was
reassigned to an innocent third party, the peer revoked.  Sending forever
to a stale address is both an abuse/amplification vector against whoever
now owns it and wasted work.  So consent is a lease, not a fact: the
caller periodically sends an authenticated consent check (default every
5 s, jittered by a caller-supplied fraction in [-0.2, +0.2] so many
senders do not synchronise), and may send application data only while the
last authenticated, transaction-matching success response is younger than
the expiry (default 30 s).  No success ever, or an expired lease, means
stop -- fail-closed -- until a fresh authenticated success re-consents.

Rules when on, in order: unauthenticated responses are refused with no
state change (they never refresh the lease, never count as failure --
an off-path spoofer must not be able to kill or extend consent); a
response whose transaction id does not match the outstanding check is
ignored as stale/duplicate (a replayed old success must not refresh the
lease); an authenticated error response for the outstanding check counts
as a consecutive failure but does not itself expire the lease early --
expiry is purely time since last success, so a burst of errors cannot
shortcut the lease, and equally cannot extend it.  Only one check may be
outstanding at a time; sending a new check supersedes the old id.
Malformed numbers (non-finite, negative, expiry <= interval, jitter out
of range, bool/str) and clock regression raise ``ValueError`` with state
intact: bad input is never repaired or clamped.  Not thread-safe; caller
serialises.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True)
class Decision:
    action: str  # may_send | must_stop | check_due | check_not_due |
    #              consented | failure_recorded | ignored | refused
    reason: str
    consent_age_ms: float | None  # None if never consented
    next_check_due_ms: float | None
    consecutive_failures: int


def _is_number(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


class PathConsentFreshnessGuard:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        check_interval_ms: float = 5_000.0,
        consent_expiry_ms: float = 30_000.0,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        self.enabled = enabled
        self.counters: dict[str, int] = {}
        self._last_ok_ms: float | None = None
        self._outstanding_id: object = None
        self._next_check_due_ms: float | None = None
        self._consecutive_failures = 0
        self._last_event_ms: float | None = None
        if not enabled:
            self._interval = 5_000.0
            self._expiry = 30_000.0
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling path-consent freshness guard requires "
                "authenticated_control=True (fail-closed)"
            )
        for name, v in (("check_interval_ms", check_interval_ms),
                        ("consent_expiry_ms", consent_expiry_ms)):
            if not _is_number(v) or not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if consent_expiry_ms <= check_interval_ms:
            raise ValueError(
                "consent_expiry_ms must exceed check_interval_ms "
                "(otherwise one lost response always expires the lease)"
            )
        self._interval = float(check_interval_ms)
        self._expiry = float(consent_expiry_ms)

    # -- internals -----------------------------------------------------
    def _count(self, key: str) -> None:
        self.counters[key] = self.counters.get(key, 0) + 1

    def _check_now(self, now_ms: float) -> float:
        if not _is_number(now_ms) or not math.isfinite(now_ms) or now_ms < 0:
            raise ValueError("now_ms must be a non-negative finite number")
        now = float(now_ms)
        if self._last_event_ms is not None and now < self._last_event_ms:
            raise ValueError("clock regression: now_ms before last event")
        return now

    def _decision(self, action: str, reason: str, now: float) -> Decision:
        age = None if self._last_ok_ms is None else now - self._last_ok_ms
        return Decision(action, reason, age, self._next_check_due_ms,
                        self._consecutive_failures)

    def _legacy(self) -> Decision:
        return Decision("may_send", "disabled_legacy", None, None, 0)

    # -- API -----------------------------------------------------------
    def may_send(self, now_ms: float) -> Decision:
        """May the caller send application data to the peer address now?"""
        if not self.enabled:
            return self._legacy()
        now = self._check_now(now_ms)
        self._last_event_ms = now
        if self._last_ok_ms is None:
            self._count("must_stop_never_consented")
            return self._decision("must_stop", "never_consented", now)
        if now - self._last_ok_ms >= self._expiry:
            self._count("must_stop_expired")
            return self._decision("must_stop", "consent_expired", now)
        self._count("may_send")
        return self._decision("may_send", "consent_fresh", now)

    def check_due(self, now_ms: float) -> Decision:
        """Is a consent check due now? (True immediately if none sent.)"""
        if not self.enabled:
            return Decision("check_not_due", "disabled_legacy", None, None, 0)
        now = self._check_now(now_ms)
        self._last_event_ms = now
        if self._next_check_due_ms is None or now >= self._next_check_due_ms:
            return self._decision("check_due", "interval_elapsed", now)
        return self._decision("check_not_due", "interval_pending", now)

    def record_check_sent(
        self, now_ms: float, transaction_id: object, jitter_fraction: float = 0.0
    ) -> Decision:
        """Register an outgoing consent check; supersedes any outstanding id.

        ``jitter_fraction`` in [-0.2, +0.2] (caller-drawn, e.g. uniform)
        spreads the next due time so fleets of senders do not synchronise.
        """
        if not self.enabled:
            return self._legacy()
        now = self._check_now(now_ms)
        if transaction_id is None:
            raise ValueError("transaction_id must not be None")
        if (not _is_number(jitter_fraction)
                or not math.isfinite(jitter_fraction)
                or not -0.2 <= jitter_fraction <= 0.2):
            raise ValueError("jitter_fraction must be finite and in [-0.2, 0.2]")
        self._last_event_ms = now
        self._outstanding_id = transaction_id
        self._next_check_due_ms = now + self._interval * (1.0 + float(jitter_fraction))
        self._count("checks_sent")
        return self._decision("check_due", "check_recorded", now)

    def record_response(
        self,
        now_ms: float,
        transaction_id: object,
        *,
        authenticated_feedback: bool,
        success: bool,
    ) -> Decision:
        """Register a consent response.

        Only an authenticated success matching the outstanding transaction
        refreshes the lease.  Unauthenticated responses are refused with no
        state change; authenticated non-matching ones are ignored as
        stale/replayed; an authenticated matching error counts a failure
        but neither expires nor extends the lease.
        """
        if not self.enabled:
            return self._legacy()
        now = self._check_now(now_ms)
        if not isinstance(success, bool):
            raise ValueError("success must be bool")
        if authenticated_feedback is not True:
            self._count("refused_unauthenticated")
            return self._decision("refused", "unauthenticated_feedback", now)
        self._last_event_ms = now
        if self._outstanding_id is None or transaction_id != self._outstanding_id:
            self._count("ignored_stale_transaction")
            return self._decision("ignored", "stale_transaction", now)
        self._outstanding_id = None
        if success:
            self._last_ok_ms = now
            self._consecutive_failures = 0
            self._count("consented")
            return self._decision("consented", "authenticated_success", now)
        self._consecutive_failures += 1
        self._count("failures")
        return self._decision("failure_recorded", "authenticated_error", now)
