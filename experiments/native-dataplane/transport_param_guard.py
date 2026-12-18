"""Opt-in sanity guard for peer-advertised integer transport parameters.

Clean-room decision/accounting only: no wire format, no I/O, no crypto, no
wiring into sender/RACK/TLP/framing/pir_rpc/handshake. The caller supplies
already-decoded (param_id, value) integer pairs from an authenticated
handshake transcript and acts on the accept/reject decision itself.

Why: peer-advertised limits are trusted inputs to allocation, timers and
shift arithmetic. A buggy or hostile peer can advertise values that are
individually decodable yet operationally poisonous: a max_ack_delay of
seconds (ACK stall), an ack_delay_exponent that overflows shift math, a
max_udp_payload_size below the minimum datagram, an active_connection_id
limit below the protocol floor, stream credit with zero connection credit
(deadlock by construction), or duplicated parameter ids where first-vs-last
wins differs across implementations (parser differential at the value layer).

Default ``off`` is the exact legacy behaviour: accept everything, no
validation, no state, no counters. Enabling requires
``authenticated_control=True`` at construction (fail-closed) and every
evaluation requires ``authenticated_transcript=True``; unauthenticated
parameters are rejected, never silently treated as legacy.

Unknown ids are ignored (extensibility) and reserved GREASE-style ids
(31*N + 27) are ignored, both counted; neither is ever an error. Known ids
are range-checked and cross-checked for consistency. Operator policy floors/
caps are explicit and default to permissive, so a legitimately tiny peer is
only rejected if the operator asked for that floor.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Known integer parameter ids (QUIC-style numbering, clean-room semantics).
MAX_IDLE_TIMEOUT_MS = 0x01
MAX_UDP_PAYLOAD_SIZE = 0x03
INITIAL_MAX_DATA = 0x04
INITIAL_MAX_STREAM_DATA_BIDI_LOCAL = 0x05
INITIAL_MAX_STREAM_DATA_BIDI_REMOTE = 0x06
INITIAL_MAX_STREAM_DATA_UNI = 0x07
INITIAL_MAX_STREAMS_BIDI = 0x08
INITIAL_MAX_STREAMS_UNI = 0x09
ACK_DELAY_EXPONENT = 0x0A
MAX_ACK_DELAY_MS = 0x0B
DISABLE_ACTIVE_MIGRATION = 0x0C  # flag: decoded presence as 0/1 by caller
ACTIVE_CONNECTION_ID_LIMIT = 0x0E
MAX_DATAGRAM_FRAME_SIZE = 0x10

KNOWN_IDS = frozenset(
    {
        MAX_IDLE_TIMEOUT_MS,
        MAX_UDP_PAYLOAD_SIZE,
        INITIAL_MAX_DATA,
        INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        INITIAL_MAX_STREAM_DATA_UNI,
        INITIAL_MAX_STREAMS_BIDI,
        INITIAL_MAX_STREAMS_UNI,
        ACK_DELAY_EXPONENT,
        MAX_ACK_DELAY_MS,
        DISABLE_ACTIVE_MIGRATION,
        ACTIVE_CONNECTION_ID_LIMIT,
        MAX_DATAGRAM_FRAME_SIZE,
    }
)

# Defaults applied for absent known ids (protocol-style defaults).
DEFAULTS = {
    MAX_IDLE_TIMEOUT_MS: 0,  # 0 = disabled
    MAX_UDP_PAYLOAD_SIZE: 65527,
    INITIAL_MAX_DATA: 0,
    INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: 0,
    INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: 0,
    INITIAL_MAX_STREAM_DATA_UNI: 0,
    INITIAL_MAX_STREAMS_BIDI: 0,
    INITIAL_MAX_STREAMS_UNI: 0,
    ACK_DELAY_EXPONENT: 3,
    MAX_ACK_DELAY_MS: 25,
    DISABLE_ACTIVE_MIGRATION: 0,
    ACTIVE_CONNECTION_ID_LIMIT: 2,
    MAX_DATAGRAM_FRAME_SIZE: 0,  # 0 = datagrams unsupported
}

VARINT_MAX = (1 << 62) - 1
STREAM_COUNT_MAX = 1 << 60


def _is_grease(param_id: int) -> bool:
    return param_id >= 27 and (param_id - 27) % 31 == 0


def _check_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    return value


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reasons: tuple[str, ...] = ()
    effective: dict[int, int] = field(default_factory=dict)
    unknown_ignored: int = 0
    grease_ignored: int = 0


class TransportParamGuard:
    """Validate peer transport parameters. Not thread-safe; caller serializes."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        max_params: int = 64,
        max_ack_delay_cap_ms: int = 1000,
        min_initial_max_data: int = 0,
        min_max_udp_payload_size: int = 1200,
        max_idle_timeout_cap_ms: int = 0,  # 0 = no cap (0/disabled also allowed)
    ) -> None:
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling requires authenticated_control=True (fail-closed)"
            )
        for name, value in (
            ("max_params", max_params),
            ("max_ack_delay_cap_ms", max_ack_delay_cap_ms),
            ("min_initial_max_data", min_initial_max_data),
            ("min_max_udp_payload_size", min_max_udp_payload_size),
            ("max_idle_timeout_cap_ms", max_idle_timeout_cap_ms),
        ):
            _check_int(name, value)
            if value < 0:
                raise ValueError(f"{name} must be >= 0")
        if max_params == 0:
            raise ValueError("max_params must be > 0")
        if min_max_udp_payload_size > 65527:
            raise ValueError("min_max_udp_payload_size must be <= 65527")
        self.enabled = enabled
        self.max_params = max_params
        self.max_ack_delay_cap_ms = max_ack_delay_cap_ms
        self.min_initial_max_data = min_initial_max_data
        self.min_max_udp_payload_size = min_max_udp_payload_size
        self.max_idle_timeout_cap_ms = max_idle_timeout_cap_ms
        self.counters: dict[str, int] = {
            "evaluations": 0,
            "accepted": 0,
            "rejected": 0,
            "unknown_ignored": 0,
            "grease_ignored": 0,
        }
        self.rejection_reasons: dict[str, int] = {}

    def evaluate(
        self,
        params: object,
        *,
        authenticated_transcript: bool = False,
    ) -> Decision:
        """Decide on decoded ``(param_id, value)`` pairs.

        Malformed input (non-pair entries, bool/non-int/negative/over-varint
        values, bad ids) raises ``ValueError`` with counters untouched:
        nothing is clamped or repaired.
        """
        if not self.enabled:
            # Legacy exact: accept everything, validate nothing, count nothing.
            return Decision(accepted=True)
        pairs = self._validate_shape(params)
        self.counters["evaluations"] += 1
        if not authenticated_transcript:
            return self._reject(("unauthenticated_params",), 0, 0)
        if len(pairs) > self.max_params:
            return self._reject(("too_many_params",), 0, 0)

        reasons: list[str] = []
        seen: dict[int, int] = {}
        unknown = grease = 0
        for param_id, value in pairs:
            if param_id in seen:
                # First-vs-last-wins differs across stacks; refuse ambiguity
                # even if the duplicated values happen to agree.
                if "duplicate_param" not in reasons:
                    reasons.append("duplicate_param")
                continue
            seen[param_id] = value
            if _is_grease(param_id):
                grease += 1
            elif param_id not in KNOWN_IDS:
                unknown += 1
        self.counters["unknown_ignored"] += unknown
        self.counters["grease_ignored"] += grease

        effective = dict(DEFAULTS)
        for param_id, value in seen.items():
            if param_id in KNOWN_IDS:
                effective[param_id] = value
        reasons.extend(self._range_reasons(effective, seen))
        if reasons:
            return self._reject(tuple(reasons), unknown, grease)
        self.counters["accepted"] += 1
        return Decision(
            accepted=True,
            effective=effective,
            unknown_ignored=unknown,
            grease_ignored=grease,
        )

    # -- internals ---------------------------------------------------------

    def _reject(
        self, reasons: tuple[str, ...], unknown: int, grease: int
    ) -> Decision:
        self.counters["rejected"] += 1
        for reason in reasons:
            self.rejection_reasons[reason] = (
                self.rejection_reasons.get(reason, 0) + 1
            )
        return Decision(
            accepted=False,
            reasons=reasons,
            unknown_ignored=unknown,
            grease_ignored=grease,
        )

    @staticmethod
    def _validate_shape(params: object) -> list[tuple[int, int]]:
        if isinstance(params, (str, bytes)) or not hasattr(params, "__iter__"):
            raise ValueError("params must be an iterable of (param_id, value) pairs")
        pairs: list[tuple[int, int]] = []
        for entry in params:  # type: ignore[union-attr]
            if isinstance(entry, (str, bytes)) or not hasattr(entry, "__len__"):
                raise ValueError("each param must be a (param_id, value) pair")
            if len(entry) != 2:  # type: ignore[arg-type]
                raise ValueError("each param must be a (param_id, value) pair")
            param_id, value = entry  # type: ignore[misc]
            _check_int("param_id", param_id)
            _check_int("value", value)
            if param_id < 0 or param_id > VARINT_MAX:
                raise ValueError("param_id out of varint range")
            if value < 0 or value > VARINT_MAX:
                raise ValueError("value out of varint range")
            pairs.append((param_id, value))
        return pairs

    def _range_reasons(
        self, eff: dict[int, int], seen: dict[int, int]
    ) -> list[str]:
        reasons: list[str] = []
        if eff[MAX_UDP_PAYLOAD_SIZE] < self.min_max_udp_payload_size:
            reasons.append("max_udp_payload_too_small")
        if eff[MAX_UDP_PAYLOAD_SIZE] > 65527:
            reasons.append("max_udp_payload_too_large")
        if eff[ACK_DELAY_EXPONENT] > 20:
            reasons.append("ack_delay_exponent_too_large")
        if eff[MAX_ACK_DELAY_MS] >= 1 << 14:
            reasons.append("max_ack_delay_out_of_range")
        elif eff[MAX_ACK_DELAY_MS] > self.max_ack_delay_cap_ms:
            reasons.append("max_ack_delay_above_cap")
        if eff[ACTIVE_CONNECTION_ID_LIMIT] < 2:
            reasons.append("active_connection_id_limit_too_small")
        if (
            eff[INITIAL_MAX_STREAMS_BIDI] > STREAM_COUNT_MAX
            or eff[INITIAL_MAX_STREAMS_UNI] > STREAM_COUNT_MAX
        ):
            reasons.append("initial_max_streams_too_large")
        if eff[DISABLE_ACTIVE_MIGRATION] not in (0, 1):
            reasons.append("disable_active_migration_not_flag")
        if (
            self.max_idle_timeout_cap_ms
            and eff[MAX_IDLE_TIMEOUT_MS] > self.max_idle_timeout_cap_ms
        ):
            reasons.append("max_idle_timeout_above_cap")
        if eff[INITIAL_MAX_DATA] < self.min_initial_max_data:
            reasons.append("initial_max_data_below_floor")
        # Consistency: stream credit/streams with zero connection credit is a
        # deadlock by construction, not a small-but-usable peer.
        stream_credit = max(
            eff[INITIAL_MAX_STREAM_DATA_BIDI_LOCAL],
            eff[INITIAL_MAX_STREAM_DATA_BIDI_REMOTE],
            eff[INITIAL_MAX_STREAM_DATA_UNI],
        )
        streams = max(
            eff[INITIAL_MAX_STREAMS_BIDI], eff[INITIAL_MAX_STREAMS_UNI]
        )
        if eff[INITIAL_MAX_DATA] == 0 and (stream_credit > 0 or streams > 0):
            reasons.append("stream_credit_without_connection_credit")
        if (
            MAX_DATAGRAM_FRAME_SIZE in seen
            and 0 < eff[MAX_DATAGRAM_FRAME_SIZE] < self.min_max_udp_payload_size
        ):
            reasons.append("max_datagram_frame_too_small")
        return reasons
