"""Opt-in revocation-freshness guard for stapled status -- decision only.

Clean-room experiment. No wiring into sender/RACK/TLP/framing/pir_rpc,
no wire format, no I/O, no signature verification: the caller supplies
a status assertion whose signature it has *already* verified against
the expected issuer/responder (that authenticated feedback is the
precondition for enabling), plus the serial it expected and a wall
clock reading. This guard decides only whether the assertion is fresh
and consistent enough to accept the peer identity (e.g. a PIR replica
or 1-hop relay TLS certificate).

Why: a certificate alone proves possession, not current validity. If
a replica key is compromised and revoked, an attacker replaying a
pre-revocation "good" stapled status (OCSP-style, RFC 6960/8446
stapling) keeps being accepted until the staple's ``next_update`` or
the certificate expiry -- whichever the legacy path checks, if any.
Soft-fail (accept when no staple arrives) makes revocation purely
advisory: the attacker simply omits the staple.

Enabled rules (all fail-closed, never legacy fallback):
  * Missing staple -> refuse (``missing_staple``). No soft-fail.
  * Issuer / responder / serial mismatch -> refuse.
  * ``revoked`` -> refuse and latch the serial terminally: a later
    ``good`` for the same serial is refused (``revoked_latched``),
    so an old good staple cannot resurrect a revoked identity.
  * ``unknown`` -> refuse (``unknown_status``), without latching.
  * Freshness: ``this_update`` more than ``clock_skew_s`` in the
    future -> refuse; age ``now - this_update`` over ``max_age_s``
    -> refuse (``stale``) even if ``next_update`` is still ahead --
    this is what bounds replay of a pre-revocation good staple;
    ``next_update`` in the past (beyond skew) -> refuse (``expired``);
    a validity window longer than ``max_window_s`` -> refuse
    (``overlong_window``), so a long-lived pre-signed staple cannot
    be minted around the age cap.
  * Monotonicity per serial: an assertion older than the newest
    ``this_update`` already seen for that serial -> refuse
    (``replay_old``), even if it would pass the age cap.
  * Optional nonce binding: with ``require_nonce=True`` the
    assertion's ``nonce_echo`` must equal the caller-supplied nonce,
    defeating replay across handshakes entirely (at the cost of an
    online responder round trip -- caller policy, not assumed).
  * Tracked-serial storage is capped; a new serial beyond the cap is
    refused (``storage_full``), never evicting a revoked latch.

Legacy behaviour (``enabled=False``, the default) is exact: every
check is accepted, inputs are not validated, and no state is kept.
Enabling requires ``authenticated_control=True`` at construction.

Honest limits: this guard cannot verify signatures, cannot force a
responder to exist or stay up (hard-fail trades availability for
revocation strength -- a responder outage refuses honest peers once
the last staple ages out), and cannot help if the caller's clock is
attacker-controlled beyond ``clock_skew_s``. Parameters are declared
knobs, not validated production values. Not thread-safe; the caller
serializes checks.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

_MAX_ID_LEN = 256
_STATUSES = ("good", "revoked", "unknown")


@dataclass(frozen=True)
class StatusAssertion:
    """Caller-verified stapled status. Signature checked by caller."""

    issuer_id: str
    responder_id: str
    serial: str
    status: str  # "good" | "revoked" | "unknown"
    this_update: float  # epoch seconds
    next_update: float  # epoch seconds
    nonce_echo: bytes | None = None


@dataclass(frozen=True)
class Decision:
    accept: bool
    reason: str
    age_s: float | None = None
    latched: bool = False


def _check_id(value: object, name: str) -> None:
    if not isinstance(value, str) or not value or len(value) > _MAX_ID_LEN:
        raise ValueError(f"{name} must be a non-empty str <= {_MAX_ID_LEN} chars")


def _check_time(value: object, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite")


class RevocationFreshnessGuard:
    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        expected_issuer: str = "",
        expected_responder: str | None = None,
        max_age_s: float = 86_400.0,  # 24 h replay bound on a good staple
        max_window_s: float = 7 * 86_400.0,
        clock_skew_s: float = 300.0,
        require_nonce: bool = False,
        max_tracked_serials: int = 4096,
    ) -> None:
        self.enabled = enabled
        if not enabled:
            return  # legacy exact: no validation, no state
        if not authenticated_control:
            raise ValueError(
                "enabling requires authenticated_control=True "
                "(caller-verified assertion signatures); fail-closed"
            )
        _check_id(expected_issuer, "expected_issuer")
        if expected_responder is not None:
            _check_id(expected_responder, "expected_responder")
        for name, val in (
            ("max_age_s", max_age_s),
            ("max_window_s", max_window_s),
            ("clock_skew_s", clock_skew_s),
        ):
            _check_time(val, name)
            if val < 0 or (name != "clock_skew_s" and val == 0):
                raise ValueError(f"{name} must be positive")
        if max_window_s < max_age_s:
            raise ValueError("max_window_s must be >= max_age_s")
        if (
            isinstance(max_tracked_serials, bool)
            or not isinstance(max_tracked_serials, int)
            or max_tracked_serials < 1
        ):
            raise ValueError("max_tracked_serials must be a positive int")
        self.expected_issuer = expected_issuer
        self.expected_responder = expected_responder
        self.max_age_s = float(max_age_s)
        self.max_window_s = float(max_window_s)
        self.clock_skew_s = float(clock_skew_s)
        self.require_nonce = bool(require_nonce)
        self.max_tracked_serials = max_tracked_serials
        self._newest_seen: dict[str, float] = {}
        self._revoked: set[str] = set()

    def check(
        self,
        expected_serial: str,
        assertion: StatusAssertion | None,
        now: float,
        nonce: bytes | None = None,
    ) -> Decision:
        if not self.enabled:
            return Decision(True, "legacy_off")
        _check_id(expected_serial, "expected_serial")
        _check_time(now, "now")
        if assertion is None:
            return Decision(False, "missing_staple")
        if not isinstance(assertion, StatusAssertion):
            raise ValueError("assertion must be a StatusAssertion or None")
        _check_id(assertion.issuer_id, "issuer_id")
        _check_id(assertion.responder_id, "responder_id")
        _check_id(assertion.serial, "serial")
        _check_time(assertion.this_update, "this_update")
        _check_time(assertion.next_update, "next_update")
        if assertion.status not in _STATUSES:
            raise ValueError(f"status must be one of {_STATUSES}")
        if assertion.nonce_echo is not None and not isinstance(
            assertion.nonce_echo, bytes
        ):
            raise ValueError("nonce_echo must be bytes or None")

        if assertion.issuer_id != self.expected_issuer:
            return Decision(False, "issuer_mismatch")
        if (
            self.expected_responder is not None
            and assertion.responder_id != self.expected_responder
        ):
            return Decision(False, "responder_mismatch")
        if assertion.serial != expected_serial:
            return Decision(False, "serial_mismatch")
        serial = assertion.serial
        age = float(now) - float(assertion.this_update)

        if serial in self._revoked:
            return Decision(False, "revoked_latched", age_s=age, latched=True)

        # Storage bound before recording anything new; never evict.
        is_new = serial not in self._newest_seen
        if is_new and len(self._newest_seen) >= self.max_tracked_serials:
            return Decision(
                False,
                "revoked" if assertion.status == "revoked" else "storage_full",
                age_s=age,
                latched=False,
            )

        if assertion.status == "revoked":
            self._revoked.add(serial)
            self._record(serial, assertion.this_update)
            return Decision(False, "revoked", age_s=age, latched=True)
        if assertion.status == "unknown":
            return Decision(False, "unknown_status", age_s=age)

        # status == "good": freshness + monotonicity + nonce.
        if assertion.this_update > now + self.clock_skew_s:
            return Decision(False, "future_assertion", age_s=age)
        if assertion.next_update <= assertion.this_update:
            return Decision(False, "malformed_window", age_s=age)
        if assertion.next_update - assertion.this_update > self.max_window_s:
            return Decision(False, "overlong_window", age_s=age)
        if assertion.next_update < now - self.clock_skew_s:
            return Decision(False, "expired", age_s=age)
        if age > self.max_age_s:
            return Decision(False, "stale", age_s=age)
        newest = self._newest_seen.get(serial)
        if newest is not None and assertion.this_update < newest:
            return Decision(False, "replay_old", age_s=age)
        if self.require_nonce:
            if nonce is None or assertion.nonce_echo != nonce:
                return Decision(False, "nonce_mismatch", age_s=age)
        self._record(serial, assertion.this_update)
        return Decision(True, "fresh_good", age_s=age)

    def _record(self, serial: str, this_update: float) -> None:
        prev = self._newest_seen.get(serial)
        if prev is None or this_update > prev:
            self._newest_seen[serial] = float(this_update)
