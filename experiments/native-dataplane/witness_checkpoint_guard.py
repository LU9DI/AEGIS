"""Opt-in witness-quorum checkpoint guard (decision only, clean-room).

Default ``off`` is exact legacy behaviour: every checkpoint is accepted,
nothing is validated, no state is kept.  Turning the guard on requires an
authenticated control channel (fail-closed at construction) and, per call,
the caller's assertion that every listed witness attestation was
signature-verified over exactly this checkpoint.  The guard itself does no
I/O and no cryptography; it only decides accept/refuse and remembers the
last accepted checkpoint.

Threat addressed when on (split-view / equivocation class): a directory or
log operator shows different clients different histories.  A single-source
anti-rollback check cannot see that, because each client's view is locally
monotonic.  Requiring ``k`` distinct operator-listed witnesses to cosign
the same ``(epoch, tree_size, root_hash)`` means a forked view needs ``k``
compromised or colluding witnesses, and a quorum-backed checkpoint that
conflicts with the accepted one (same size, different root; or any
regression) latches a fork alarm instead of being silently adopted.

Rules when on, in order: unauthenticated attestations refuse; stale or
future-dated checkpoints refuse; fewer than ``k`` distinct listed
witnesses refuse (duplicates and unlisted ids never count); a conflicting
quorum checkpoint latches ``fork_latched`` and everything refuses until an
authenticated operator reset; otherwise the checkpoint is accepted and
becomes the new anchor.  ``root_hash`` is never normalised: anything but
64 lowercase hex chars is malformed input, not something to repair.
Not thread-safe; the caller serialises.
"""

from __future__ import annotations

from dataclasses import dataclass, field

_HEX = set("0123456789abcdef")


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: str
    epoch: int | None
    tree_size: int | None


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_witnesses(values: object) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise ValueError("witnesses must be a list/tuple of ids")
    if not 1 <= len(values) <= 64:
        raise ValueError("witnesses length out of range")
    for v in values:
        if not isinstance(v, str) or not 1 <= len(v) <= 64 \
                or any(ord(c) < 0x21 or ord(c) > 0x7E for c in v):
            raise ValueError("witness id is not printable ASCII without spaces")
    if len(set(values)) != len(values):
        raise ValueError("witnesses contains duplicates")
    return tuple(values)


@dataclass
class WitnessCheckpointGuard:
    """Decision guard for one log/directory checkpoint stream.

    ``witnesses``: operator allowlist of witness ids.  ``quorum``: distinct
    listed witnesses that must cosign.  ``max_age_s``/``max_future_skew_s``:
    freshness window for ``issued_at`` against caller-supplied ``now``.
    """

    mode: str = "off"
    authenticated_control: bool = False
    witnesses: tuple[str, ...] = ()
    quorum: int = 1
    max_age_s: int = 3600
    max_future_skew_s: int = 300
    _anchor: tuple[int, int, str] | None = field(default=None, repr=False)
    _fork_latched: bool = field(default=False, repr=False)
    _counts: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in ("off", "on"):
            raise ValueError("mode must be 'off' or 'on'")
        if self.mode == "off":
            return  # legacy exact: no policy validation, no state
        if self.authenticated_control is not True:
            raise PermissionError("enabling witness guard requires authenticated control")
        self.witnesses = _validate_witnesses(self.witnesses)
        if not _is_int(self.quorum) or not 1 <= self.quorum <= len(self.witnesses):
            raise ValueError("quorum out of range")
        if not _is_int(self.max_age_s) or not 1 <= self.max_age_s <= 7 * 86400:
            raise ValueError("max_age_s out of range")
        if not _is_int(self.max_future_skew_s) or not 0 <= self.max_future_skew_s <= 86400:
            raise ValueError("max_future_skew_s out of range")

    def _decide(self, accepted: bool, reason: str, epoch, tree_size) -> Decision:
        self._counts[reason] = self._counts.get(reason, 0) + 1
        return Decision(accepted, reason, epoch, tree_size)

    def counts(self) -> dict[str, int]:
        """Accounting snapshot (empty in legacy ``off`` mode)."""
        return dict(self._counts)

    def anchor(self) -> tuple[int, int, str] | None:
        return self._anchor

    def reset_fork(self, *, authenticated_control: bool = False) -> None:
        """Clear a latched fork alarm; operator action, fail-closed."""
        if self.mode == "off":
            return
        if authenticated_control is not True:
            raise PermissionError("fork reset requires authenticated control")
        self._fork_latched = False
        self._anchor = None

    def decide(self, epoch, tree_size, root_hash, issued_at, now,
               cosigners, *, authenticated_signatures: bool = False) -> Decision:
        if self.mode == "off":
            return Decision(True, "legacy_off",
                            epoch if _is_int(epoch) else None,
                            tree_size if _is_int(tree_size) else None)
        # Validate shape first; malformed input raises, counts/state intact.
        if not _is_int(epoch) or epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        if not _is_int(tree_size) or tree_size < 0:
            raise ValueError("tree_size must be a non-negative int")
        if not isinstance(root_hash, str) or len(root_hash) != 64 \
                or any(c not in _HEX for c in root_hash):
            raise ValueError("root_hash must be 64 lowercase hex chars")
        if not _is_int(issued_at) or not _is_int(now):
            raise ValueError("issued_at/now must be int seconds")
        if isinstance(cosigners, (str, bytes)) \
                or not isinstance(cosigners, (list, tuple)) or len(cosigners) > 256:
            raise ValueError("cosigners must be a list/tuple of ids")
        if any(not isinstance(c, str) for c in cosigners):
            raise ValueError("cosigner ids must be str")

        if authenticated_signatures is not True:
            return self._decide(False, "unauthenticated_attestations", epoch, tree_size)
        if self._fork_latched:
            return self._decide(False, "fork_latched", epoch, tree_size)
        if issued_at > now + self.max_future_skew_s:
            return self._decide(False, "future_checkpoint", epoch, tree_size)
        if now - issued_at > self.max_age_s:
            return self._decide(False, "stale_checkpoint", epoch, tree_size)
        listed = set(self.witnesses)
        distinct = {c for c in cosigners if c in listed}
        if len(distinct) < self.quorum:
            return self._decide(False, "quorum_not_met", epoch, tree_size)
        if self._anchor is not None:
            a_epoch, a_size, a_root = self._anchor
            if epoch < a_epoch or tree_size < a_size:
                self._fork_latched = True
                return self._decide(False, "fork_detected", epoch, tree_size)
            if tree_size == a_size and root_hash != a_root:
                self._fork_latched = True
                return self._decide(False, "fork_detected", epoch, tree_size)
            if epoch == a_epoch and tree_size == a_size and root_hash == a_root:
                return self._decide(True, "accepted_same", epoch, tree_size)
        self._anchor = (epoch, tree_size, root_hash)
        return self._decide(True, "accepted", epoch, tree_size)
