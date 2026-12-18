"""Opt-in fork/VM-snapshot RNG reseed guard (clean-room, decision only).

A process that forks, or a VM that is snapshotted and restored/cloned,
duplicates the in-memory state of any userspace RNG seeded before the
event. Every clone then emits the *same* stream of keys/nonces: identical
AEAD nonces under related keys, identical session keys, identical PIR
query randomness. Entropy-source health tests cannot see this -- the
source was healthy; the state was copied. Key-update epochs cannot see
it either -- both clones rotate in lockstep from the same state.

This module is only the admission decision in front of a sensitive
generation (key, nonce, token): the caller presents OS signals it read
itself -- its pid and, when the platform exposes one, a generation
identifier that changes across snapshot restore/clone (VMGenID-style
128-bit value, or an OS RNG generation counter). The guard compares
them against the baseline captured when the RNG state was established:

- pid changed            -> forked since baseline: reseed required.
- generation changed     -> restored/cloned since baseline: reseed.
- generation signal lost -> cannot prove no restore happened: reseed.
- generation signal appeared after a signal-less baseline -> reseed
  once, so the trusted baseline is established *with* the signal.

While a reseed is pending every sensitive op is refused (fail-closed
latch) until the caller confirms a completed reseed over authenticated
control; the confirmation installs the new baseline and bumps the epoch.

Fundamental limit, stated plainly: the guard's own memory is part of
the snapshot. Without an external signal that changes across restore
(generation id), a rollback is *undetectable in principle* -- the
restored guard sees exactly the baseline it expects. Pid alone catches
fork, never snapshot restore (the restored process keeps its pid).
``generation_signal_required=True`` turns that blind spot into refusal
(fleet without the signal cannot generate at all); leaving it ``False``
keeps availability and surfaces ``snapshot_protected=False`` on every
decision so the caller cannot mistake pid-only mode for snapshot
protection.

Scope: no I/O, no RNG, no OS calls, no wire format, not wired into
sender, RACK, TLP, framing, or ``pir_rpc``. It does not reseed
anything; it only decides allow / reseed_required / refuse. Detection
is lazy -- it happens on the next ``authorize_sensitive_op`` call -- so
a caller that generates without asking is unprotected, and the caller
must hold its own lock across authorize+generate (check-then-use race
is the caller's to close; this object is not thread-safe).

Default ``enabled=False`` is exact legacy behaviour: every op is
allowed, signals and config are ignored (including malformed ones), no
state is kept, and no counters move. Enabling requires authenticated
control (fail-closed) so an unauthenticated peer cannot switch the
guard on to deny service, nor confirm a reseed that never happened.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

ALLOW = "allow"
RESEED_REQUIRED = "reseed_required"
REFUSE = "refuse"


@dataclass(frozen=True)
class ReseedDecision:
    """One admission decision for a sensitive generation."""

    action: str  # ALLOW | RESEED_REQUIRED | REFUSE
    reason: str
    epoch: int  # confirmed-reseed count at decision time
    snapshot_protected: bool  # a generation signal backs the baseline
    ops_in_epoch: int  # allowed ops since baseline was installed


def _validate_signals(pid: object, generation_id: object) -> None:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive int")
    if generation_id is None:
        return
    if isinstance(generation_id, bool):
        raise ValueError("generation_id must be str, bytes, int, or None")
    if isinstance(generation_id, int):
        if generation_id < 0:
            raise ValueError("generation_id int must be >= 0")
        return
    if isinstance(generation_id, (str, bytes)):
        if len(generation_id) == 0:
            raise ValueError("generation_id must be non-empty")
        return
    raise ValueError("generation_id must be str, bytes, int, or None")


class ForkSnapshotReseedGuard:
    """Gate sensitive generation on fork/snapshot state-duplication signals.

    ``authorize_sensitive_op(pid, generation_id)`` is called immediately
    before generating a key/nonce/token. ``generation_id`` is an opaque
    token compared by equality only; the caller must present it in a
    canonical encoding (``5`` and ``"5"`` are different tokens and force
    a reseed -- fail-closed, by design).
    """

    def __init__(
        self,
        enabled: bool = False,
        authenticated_control: bool = False,
        generation_signal_required: bool = False,
    ) -> None:
        self._enabled = bool(enabled)
        self._baseline_pid = None
        self._baseline_generation = None
        self._has_baseline = False
        self._pending_reason = None
        self._epoch = 0
        self._ops_in_epoch = 0
        self._counters = {
            "allowed": 0,
            "refused": 0,
            "reseed_required_events": 0,
            "fork_detections": 0,
            "snapshot_detections": 0,
            "signal_lost_events": 0,
            "signal_appeared_events": 0,
            "confirmed_reseeds": 0,
            "unauthenticated_confirms_refused": 0,
        }
        if not self._enabled:
            # Legacy exact: ignore config entirely, keep no state.
            self._generation_required = False
            return
        if authenticated_control is not True:
            raise ValueError(
                "enabling the reseed guard requires authenticated_control=True"
            )
        if not isinstance(generation_signal_required, bool):
            raise ValueError("generation_signal_required must be bool")
        self._generation_required = generation_signal_required

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def reseed_pending(self) -> bool:
        return self._pending_reason is not None

    @property
    def counters(self) -> dict:
        return dict(self._counters)

    def _decision(self, action: str, reason: str, presented_generation) -> ReseedDecision:
        protected = self._baseline_generation is not None or (
            presented_generation is not None and self._has_baseline
        )
        return ReseedDecision(
            action=action,
            reason=reason,
            epoch=self._epoch,
            snapshot_protected=bool(protected),
            ops_in_epoch=self._ops_in_epoch,
        )

    def _latch(self, reason: str, counter: str, presented_generation) -> ReseedDecision:
        self._pending_reason = reason
        self._counters[counter] += 1
        self._counters["reseed_required_events"] += 1
        return self._decision(RESEED_REQUIRED, reason, presented_generation)

    def authorize_sensitive_op(self, pid=None, generation_id=None) -> ReseedDecision:
        """Decide whether one sensitive generation may proceed now."""
        if not self._enabled:
            return ReseedDecision(ALLOW, "legacy_off", 0, False, 0)
        _validate_signals(pid, generation_id)  # state intact on ValueError

        if self._pending_reason is not None:
            self._counters["refused"] += 1
            return self._decision(REFUSE, "reseed_pending", generation_id)

        if not self._has_baseline:
            if self._generation_required and generation_id is None:
                self._counters["refused"] += 1
                return self._decision(
                    REFUSE, "generation_signal_required", generation_id
                )
            self._baseline_pid = pid
            self._baseline_generation = generation_id
            self._has_baseline = True
            self._ops_in_epoch = 1
            self._counters["allowed"] += 1
            return self._decision(ALLOW, "baseline", generation_id)

        if pid != self._baseline_pid:
            return self._latch("fork_pid_change", "fork_detections", generation_id)
        if self._baseline_generation is not None and generation_id is None:
            return self._latch(
                "generation_signal_lost", "signal_lost_events", generation_id
            )
        if self._baseline_generation is None and generation_id is not None:
            return self._latch(
                "generation_signal_appeared",
                "signal_appeared_events",
                generation_id,
            )
        if (
            self._baseline_generation is not None
            and generation_id != self._baseline_generation
        ):
            return self._latch(
                "snapshot_generation_change",
                "snapshot_detections",
                generation_id,
            )

        self._ops_in_epoch += 1
        self._counters["allowed"] += 1
        return self._decision(ALLOW, "ok", generation_id)

    def confirm_reseed(
        self, pid=None, generation_id=None, authenticated: bool = False
    ) -> ReseedDecision:
        """Confirm a completed reseed; installs the new baseline.

        Only authenticated control may confirm: a forged confirmation
        would clear the latch while the duplicated state is still live.
        Confirming with no reseed pending is a proactive reseed and is
        allowed on the same terms.
        """
        if not self._enabled:
            return ReseedDecision(ALLOW, "legacy_off", 0, False, 0)
        _validate_signals(pid, generation_id)
        if authenticated is not True:
            self._counters["unauthenticated_confirms_refused"] += 1
            self._counters["refused"] += 1
            return self._decision(
                REFUSE, "unauthenticated_confirm_refused", generation_id
            )
        if self._generation_required and generation_id is None:
            self._counters["refused"] += 1
            return self._decision(
                REFUSE, "generation_signal_required", generation_id
            )
        self._baseline_pid = pid
        self._baseline_generation = generation_id
        self._has_baseline = True
        self._pending_reason = None
        self._epoch += 1
        self._ops_in_epoch = 0
        self._counters["confirmed_reseeds"] += 1
        return self._decision(ALLOW, "reseed_confirmed", generation_id)


# ---------------------------------------------------------------------------
# Paired seeded emulation model (labelled emulation, NOT WAN, NOT a
# measurement of any hypervisor/OS). Clones inherit the guard baseline
# exactly as they inherit RNG state; a clone that is never detected
# emits the shared sequence token, a reseeded clone emits a unique one,
# a refused clone emits nothing. Colliding pairs = clone pairs sharing
# a sequence (identical nonce/key stream). Parameters are invented and
# declared in the design doc.
# ---------------------------------------------------------------------------

_CLONES = 64
_OPS = 50
_TRIALS = 40
_BASE_PID = 1000
_BASE_GEN = "gen-0"


def _guard(required: bool) -> ForkSnapshotReseedGuard:
    return ForkSnapshotReseedGuard(
        enabled=True,
        authenticated_control=True,
        generation_signal_required=required,
    )


def _run_clone(guard, pid, generation_id, reseed_succeeds, unique_token):
    """Drive one clone through _OPS sensitive ops. Returns (allowed, token)."""
    allowed = 0
    token = "shared"
    for _ in range(_OPS):
        decision = guard.authorize_sensitive_op(pid, generation_id)
        if decision.action == ALLOW:
            allowed += 1
        elif decision.action == RESEED_REQUIRED:
            if not reseed_succeeds:
                break  # latch stays; remaining ops refused
            confirm = guard.confirm_reseed(pid, generation_id, authenticated=True)
            if confirm.action != ALLOW:
                break
            token = unique_token
            # The op that triggered detection is retried after reseed.
            retry = guard.authorize_sensitive_op(pid, generation_id)
            if retry.action == ALLOW:
                allowed += 1
        else:  # REFUSE
            break
    return allowed, (token if allowed else None)


def _scenario(rng, *, event, signal_p, reseed_p, required, legacy_shared=True):
    """One scenario over _TRIALS seeded trials; legacy arm is exact."""
    pairs_total = _CLONES * (_CLONES - 1) // 2
    guard_pairs = []
    guard_availability = []
    guard_reseeds = []
    for trial in range(_TRIALS):
        tokens = []
        allowed_total = 0
        reseeds = 0
        for clone in range(_CLONES):
            has_signal = rng.random() < signal_p
            reseed_ok = rng.random() < reseed_p
            guard = _guard(required)
            # Baseline captured pre-event, inherited by the clone.
            guard.authorize_sensitive_op(
                _BASE_PID, _BASE_GEN if has_signal else None
            )
            if event == "fork":
                pid, gen = _BASE_PID + 1 + clone, (_BASE_GEN if has_signal else None)
            elif event == "snapshot":
                pid = _BASE_PID
                gen = "gen-1" if has_signal else None
            else:  # no event; signal may flap away mid-run (handled below)
                pid, gen = _BASE_PID, (_BASE_GEN if has_signal else None)
            if event == "flap":
                allowed, token, n_reseed = _run_flapping_clone(
                    rng, guard, clone, trial
                )
                reseeds += n_reseed
            else:
                before = guard.counters["confirmed_reseeds"]
                allowed, token = _run_clone(
                    guard, pid, gen, reseed_ok, f"unique-{trial}-{clone}"
                )
                reseeds += guard.counters["confirmed_reseeds"] - before
            allowed_total += allowed
            if token is not None:
                tokens.append(token)
        shared = tokens.count("shared")
        guard_pairs.append(shared * (shared - 1) // 2)
        guard_availability.append(allowed_total / (_CLONES * _OPS) * 100.0)
        guard_reseeds.append(reseeds / _CLONES)
    return {
        # Benign (no duplication event): legacy streams were seeded
        # independently, so legacy colliding pairs are 0, not pairs_total.
        "legacy_colliding_pairs": pairs_total if legacy_shared else 0,
        "legacy_availability_pct": 100.0,
        "guard_colliding_pairs_mean": round(sum(guard_pairs) / _TRIALS, 3),
        "guard_availability_pct_mean": round(
            sum(guard_availability) / _TRIALS, 3
        ),
        "guard_reseeds_per_clone_mean": round(sum(guard_reseeds) / _TRIALS, 3),
    }


def _run_flapping_clone(rng, guard, clone, trial):
    """Benign clone whose generation signal drops with p=0.01 per op."""
    allowed = 0
    reseeds = 0
    for _ in range(_OPS):
        gen = None if rng.random() < 0.01 else _BASE_GEN
        decision = guard.authorize_sensitive_op(_BASE_PID, gen)
        if decision.action == ALLOW:
            allowed += 1
        elif decision.action == RESEED_REQUIRED:
            # Operator reseeds at once; the dropped op is lost, the
            # baseline is reinstalled with the signal present again.
            confirm = guard.confirm_reseed(
                _BASE_PID, _BASE_GEN, authenticated=True
            )
            if confirm.action == ALLOW:
                reseeds += 1
        # REFUSE should not occur (confirm clears the latch); if it
        # did, the op is simply lost.
    return allowed, (f"unique-{trial}-{clone}" if allowed else None), reseeds


def run_paired_model(seed: int = 20261218) -> dict:
    """Seeded paired emulation: legacy (no guard) vs guard, same clones."""
    rng = random.Random(seed)
    results = {
        "fork_pid_signal": _scenario(
            rng, event="fork", signal_p=1.0, reseed_p=1.0, required=False
        ),
        "snapshot_generation_signal": _scenario(
            rng, event="snapshot", signal_p=1.0, reseed_p=1.0, required=False
        ),
        "snapshot_no_signal_not_required": _scenario(
            rng, event="snapshot", signal_p=0.0, reseed_p=1.0, required=False
        ),
        "snapshot_no_signal_required": _scenario(
            rng, event="snapshot", signal_p=0.0, reseed_p=1.0, required=True
        ),
        "snapshot_mixed_fleet_signal_p90": _scenario(
            rng, event="snapshot", signal_p=0.9, reseed_p=1.0, required=False
        ),
        "snapshot_reseed_source_fails_p05": _scenario(
            rng, event="snapshot", signal_p=1.0, reseed_p=0.95, required=False
        ),
        "benign_signal_flap_p01_per_op": _scenario(
            rng,
            event="flap",
            signal_p=1.0,
            reseed_p=1.0,
            required=False,
            legacy_shared=False,
        ),
    }
    # Fork-heavy benign cost arithmetic (invented, declared): 500 forks
    # per 100k sensitive ops, 2 ms reseed each.
    forks_per_100k_ops = 500
    reseed_ms = 2.0
    results["fork_heavy_cost"] = {
        "forks_per_100k_ops": forks_per_100k_ops,
        "reseed_ms_assumed": reseed_ms,
        "added_seconds_per_100k_ops": forks_per_100k_ops * reseed_ms / 1000.0,
        "amortised_us_per_op": forks_per_100k_ops * reseed_ms * 1000.0 / 100_000,
    }
    return results


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2, sort_keys=True))
