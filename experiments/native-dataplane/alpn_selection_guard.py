"""Opt-in ALPN selection guard (decision only, clean-room).

Default ``off`` is exact legacy behaviour: every selection is accepted,
nothing is validated, no state is kept.  Turning the guard on requires an
authenticated control channel (fail-closed at construction) and, per call,
the caller's assertion that the offered/selected values come from the
authenticated handshake transcript.  The guard itself performs no I/O, no
handshake and no cryptography; it only decides accept/refuse.

Threats addressed when on (ALPACA / cross-protocol class):
  * ALPN stripping -- extension removed so the peer silently falls back to a
    default/legacy application protocol (``missing_alpn`` when required);
  * cross-protocol selection -- server (or MITM) selects a protocol the
    client never offered, steering bytes into a different service sharing
    the endpoint/certificate (``not_offered``);
  * preference downgrade -- a weaker mutual protocol is selected although a
    stronger mutual one exists under the operator's server-preference order
    (``preference_downgrade``, only with ``strict_preference``);
  * unauthenticated selection -- offered/selected not bound to the
    authenticated transcript (``unauthenticated_selection``).

Tokens are never normalised: ALPN ids are case-sensitive opaque byte
strings, so non-canonical tokens (empty, >255 bytes, whitespace/control/
non-ASCII, duplicates in the offer) are malformed input, not something to
repair -- repairing is how parser differentials start.  Not thread-safe;
the caller serialises.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_MAX_TOKEN_BYTES = 255


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: str
    selected: str | None


def _validate_token(token: object, what: str) -> str:
    if not isinstance(token, str):
        raise ValueError(f"{what} must be str")
    raw = token.encode("utf-8", "surrogatepass")
    if not 1 <= len(raw) <= _MAX_TOKEN_BYTES:
        raise ValueError(f"{what} length out of range")
    if any(b < 0x21 or b > 0x7E for b in raw):
        raise ValueError(f"{what} is not printable ASCII without spaces")
    return token


def _validate_list(values: object, what: str, max_len: int) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise ValueError(f"{what} must be a list/tuple of tokens")
    if len(values) > max_len:
        raise ValueError(f"{what} exceeds {max_len} entries")
    out = tuple(_validate_token(v, what) for v in values)
    if len(set(out)) != len(out):
        raise ValueError(f"{what} contains duplicates")
    return out


@dataclass
class AlpnSelectionGuard:
    """Decision guard for one endpoint's ALPN policy.

    ``allowed``: operator allowlist of selectable protocol ids (None = any
    offered token may be selected).  ``server_preference``: operator order,
    strongest first; with ``strict_preference`` the selection must be the
    first preference that is both offered and allowed.
    """

    mode: str = "off"
    authenticated_control: bool = False
    required: bool = True
    allowed: tuple[str, ...] | None = None
    server_preference: tuple[str, ...] | None = None
    strict_preference: bool = True
    max_offered: int = 16
    _counts: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in ("off", "on"):
            raise ValueError("mode must be 'off' or 'on'")
        if not isinstance(self.max_offered, int) or isinstance(self.max_offered, bool) \
                or not 1 <= self.max_offered <= 256:
            raise ValueError("max_offered out of range")
        if self.mode == "off":
            return  # legacy exact: no policy validation, no state
        if self.authenticated_control is not True:
            raise PermissionError("enabling ALPN guard requires authenticated control")
        for flag in (self.required, self.strict_preference):
            if not isinstance(flag, bool):
                raise ValueError("required/strict_preference must be bool")
        if self.allowed is not None:
            self.allowed = _validate_list(self.allowed, "allowed", 256)
            if not self.allowed:
                raise ValueError("allowed must not be empty when given")
        if self.server_preference is not None:
            self.server_preference = _validate_list(
                self.server_preference, "server_preference", 256)
            if not self.server_preference:
                raise ValueError("server_preference must not be empty when given")
            if self.allowed is not None and not set(self.server_preference) <= set(self.allowed):
                raise ValueError("server_preference must be a subset of allowed")

    def _decide(self, accepted: bool, reason: str, selected: str | None) -> Decision:
        self._counts[reason] = self._counts.get(reason, 0) + 1
        return Decision(accepted, reason, selected)

    def counts(self) -> dict[str, int]:
        """Accounting snapshot (empty in legacy ``off`` mode)."""
        return dict(self._counts)

    def decide(self, offered, selected, *, authenticated_transcript: bool = False) -> Decision:
        if self.mode == "off":
            return Decision(True, "legacy_off", selected if isinstance(selected, str) else None)
        # Validate shape first; malformed input raises and leaves counts intact.
        offered_t = _validate_list(offered, "offered", self.max_offered)
        selected_t = None if selected is None else _validate_token(selected, "selected")
        if authenticated_transcript is not True:
            return self._decide(False, "unauthenticated_selection", selected_t)
        if selected_t is None:
            if self.required:
                return self._decide(False, "missing_alpn", None)
            return self._decide(True, "fallback_no_alpn", None)
        if selected_t not in offered_t:
            return self._decide(False, "not_offered", selected_t)
        if self.allowed is not None and selected_t not in self.allowed:
            return self._decide(False, "not_allowed", selected_t)
        if self.strict_preference and self.server_preference is not None:
            expected = next(
                (p for p in self.server_preference
                 if p in offered_t and (self.allowed is None or p in self.allowed)),
                None,
            )
            if expected is None:
                return self._decide(False, "no_mutual_protocol", selected_t)
            if selected_t != expected:
                return self._decide(False, "preference_downgrade", selected_t)
        return self._decide(True, "accepted", selected_t)
