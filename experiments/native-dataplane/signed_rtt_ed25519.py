"""Ed25519 measurer-signed link RTTs, opt-in wiring into route selection.

Gap (docs/SIGNED-RTT-METRICS-GATE.md, PR #222): the paired-model slice
used HMAC-SHA256 with measurer keys held by the verifier, so the
verifier itself could forge a report; that doc names Ed25519 (as in
anonlab.directory) as the production requirement. This module is that
step, kept opt-in: nothing here runs unless a caller explicitly builds
a verifier with operator-chosen trusted measurer public keys and calls
select_route_with_signed_rtts. Default select_route behaviour and its
caller-supplied link_rtts_ms are unchanged.

Adversary model: a relay (or anyone) wants route selection to believe
a link is faster than it is (capture, PR #222: forged self-report at
the geometric floor captured 1.000 of selections in the paired model).
Measurers are independent parties who probe a link (source -> target)
and sign (measurer, source, target, rtt_ms, epoch) with Ed25519. The
verifier holds only public keys, so verifier compromise does not yield
forgery. A link RTT is accepted only as the median of >= quorum (>= 2)
distinct trusted measurers in a fresh epoch; anything else -- unknown
measurer, relay self-report (measurer == source or target), tampered
fields, stale/future epoch, replayed older epoch, same-epoch conflict,
extra/missing schema fields -- is rejected fail-closed and the link
falls back to select_route's geometry estimate, never to an unsigned
or self-reported value. Unsigned measurements cannot enter through
this path at all: there is no parameter for them.

Residual trust (operator decisions, not solved here): who the
measurers are, their independence, key distribution/rotation, and
whether active probing can be detected/prioritised by the relay.
Collusion of a quorum of measurers breaks the median (measured in
PR #222: 2/3 colluding captured 1.000; 1/3 captured 0.000). Anti-replay
state is exportable for caller persistence; durable storage is the
caller's job. No WAN/95%/ZK claim; 1-hop bulk is not anonymous vs the
relay; PIR is control-only. Gate: docs/SIGNED-RTT-ED25519-GATE.md.
"""
from __future__ import annotations

import json
import math
import statistics
from typing import Any, Mapping, Sequence

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
except ImportError as exc:  # pragma: no cover - optional research dependency
    raise RuntimeError(
        "Signed RTT metrics require: "
        "python -m pip install 'aegis-anon-lab[onion-lab]'"
    ) from exc

# Reuse the directory's small-order/non-canonical key rejection instead
# of re-implementing curve checks: a small-order trusted key would let
# anyone forge under it (see directory._validate_ed25519_public_key).
from anonlab.directory import _validate_ed25519_public_key
from anonlab.route_selection import (
    MAX_ID_CHARS,
    MAX_LINK_MEASUREMENTS,
    MAX_LINK_RTT_MS,
    Endpoint,
    RelayCandidate,
    RoutePlan,
    RoutePolicy,
    select_route,
)

DOMAIN = b"AEGIS/signed-link-rtt/v1\x00"
MAX_MEASURERS = 64
MAX_EPOCH_AGE = 2
MIN_QUORUM = 2
_REPORT_KEYS = frozenset(
    {"measurer", "source", "target", "rtt_ms", "epoch", "signature"}
)


def _payload(measurer: str, source: str, target: str, rtt_ms: float,
             epoch: int) -> bytes:
    body = json.dumps(
        {"measurer": measurer, "source": source, "target": target,
         "rtt_ms": round(float(rtt_ms), 3), "epoch": epoch},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return DOMAIN + body


def sign_report(private_key: Ed25519PrivateKey, *, measurer: str,
                source: str, target: str, rtt_ms: float,
                epoch: int) -> dict[str, Any]:
    """Measurer-side helper: sign one link RTT report."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("private_key must be an Ed25519PrivateKey")
    signature = private_key.sign(_payload(measurer, source, target, rtt_ms, epoch))
    return {"measurer": measurer, "source": source, "target": target,
            "rtt_ms": round(float(rtt_ms), 3), "epoch": epoch,
            "signature": signature.hex()}


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class SignedRttVerifier:
    """Fail-closed verifier holding only measurer public keys.

    state: {(measurer, source, target): (epoch, rtt_ms)} high-water
    marks; export_state()/the state argument let the caller persist
    replay protection across restarts (JSON-serializable rows).
    """

    def __init__(self, trusted_measurer_keys: Mapping[str, bytes],
                 state: Sequence[Sequence[Any]] | None = None) -> None:
        if not trusted_measurer_keys:
            raise ValueError("at least one trusted measurer key is required")
        if len(trusted_measurer_keys) > MAX_MEASURERS:
            raise ValueError(f"trusted measurers exceed {MAX_MEASURERS}")
        self._keys: dict[str, Ed25519PublicKey] = {}
        for measurer, public_key in trusted_measurer_keys.items():
            if (not isinstance(measurer, str) or not measurer.strip()
                    or len(measurer) > MAX_ID_CHARS):
                raise ValueError("measurer IDs must be non-empty bounded text")
            _validate_ed25519_public_key(
                public_key, f"measurer {measurer!r} public key")
            self._keys[measurer] = Ed25519PublicKey.from_public_bytes(public_key)
        self._state: dict[tuple[str, str, str], tuple[int, float]] = {}
        for row in state or ():
            measurer, source, target, epoch, rtt_ms = row
            self._state[(str(measurer), str(source), str(target))] = (
                int(epoch), float(rtt_ms))
        self.rejected: dict[str, int] = {}

    def export_state(self) -> list[list[Any]]:
        return [[m, s, t, epoch, rtt]
                for (m, s, t), (epoch, rtt) in sorted(self._state.items())]

    def _reject(self, why: str) -> None:
        self.rejected[why] = self.rejected.get(why, 0) + 1
        return None

    def accept(self, report: Any, *, now_epoch: int) -> float | None:
        """Return the verified RTT, or None (fail-closed) with a reason
        counted in self.rejected."""
        if not isinstance(report, dict) or set(report) != _REPORT_KEYS:
            return self._reject("schema")
        measurer = report["measurer"]
        source, target = report["source"], report["target"]
        rtt_ms, epoch, signature = (
            report["rtt_ms"], report["epoch"], report["signature"])
        for value in (measurer, source, target):
            if (not isinstance(value, str) or not value.strip()
                    or len(value) > MAX_ID_CHARS):
                return self._reject("schema")
        if source == target:
            return self._reject("schema")
        if measurer not in self._keys:
            return self._reject("unknown_measurer")
        if measurer in (source, target):
            return self._reject("self_report")
        if (not isinstance(epoch, int) or isinstance(epoch, bool)
                or not isinstance(rtt_ms, (int, float))
                or isinstance(rtt_ms, bool)
                or not math.isfinite(float(rtt_ms))
                or not 0 <= float(rtt_ms) <= MAX_LINK_RTT_MS):
            return self._reject("schema")
        if epoch > now_epoch or now_epoch - epoch > MAX_EPOCH_AGE:
            return self._reject("stale_or_future")
        if (not isinstance(signature, str) or len(signature) != 128):
            return self._reject("bad_signature")
        try:
            signature_bytes = bytes.fromhex(signature)
        except ValueError:
            return self._reject("bad_signature")
        try:
            self._keys[measurer].verify(
                signature_bytes,
                _payload(measurer, source, target, float(rtt_ms), epoch))
        except InvalidSignature:
            return self._reject("bad_signature")
        key = (measurer, source, target)
        seen = self._state.get(key)
        if seen is not None:
            if epoch < seen[0]:
                return self._reject("replay_old_epoch")
            if epoch == seen[0] and round(float(rtt_ms), 3) != seen[1]:
                return self._reject("same_epoch_conflict")
        self._state[key] = (epoch, round(float(rtt_ms), 3))
        return round(float(rtt_ms), 3)

    def link_rtts(self, reports: Sequence[Any], *, now_epoch: int,
                  quorum: int = MIN_QUORUM) -> dict[tuple[str, str], float]:
        """Median RTT per link over >= quorum distinct measurers.

        Links without quorum are absent (caller/select_route falls back
        to the geometry estimate). quorum < 2 is refused: a single
        measurer would be a single point of capture.
        """
        if (not isinstance(quorum, int) or isinstance(quorum, bool)
                or quorum < MIN_QUORUM):
            raise ValueError(f"quorum must be an integer >= {MIN_QUORUM}")
        if len(reports) > MAX_LINK_MEASUREMENTS:
            raise ValueError(
                f"reports exceed the configured limit of {MAX_LINK_MEASUREMENTS}")
        per_link: dict[tuple[str, str], dict[str, tuple[int, float]]] = {}
        for report in reports:
            value = self.accept(report, now_epoch=now_epoch)
            if value is None:
                continue
            link = (report["source"], report["target"])
            by_measurer = per_link.setdefault(link, {})
            previous = by_measurer.get(report["measurer"])
            if previous is None or report["epoch"] >= previous[0]:
                by_measurer[report["measurer"]] = (report["epoch"], value)
        return {
            link: statistics.median(v for _, v in by_measurer.values())
            for link, by_measurer in per_link.items()
            if len(by_measurer) >= quorum
        }


def select_route_with_signed_rtts(
    *,
    candidates: Sequence[RelayCandidate],
    client: Endpoint,
    destination: Endpoint,
    reports: Sequence[Any],
    verifier: SignedRttVerifier,
    now_epoch: int,
    policy: RoutePolicy,
    quorum: int = MIN_QUORUM,
) -> RoutePlan:
    """Opt-in route selection fed only by quorum-verified signed RTTs.

    There is deliberately no unsigned link_rtts_ms parameter: links
    without a measurer quorum use select_route's geometry estimate.
    """
    links = verifier.link_rtts(reports, now_epoch=now_epoch, quorum=quorum)
    return select_route(candidates=candidates, client=client,
                        destination=destination, link_rtts_ms=links,
                        policy=policy)
