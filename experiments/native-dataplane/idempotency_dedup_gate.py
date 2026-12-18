"""Opt-in idempotency-key deduplication gate for retried operations.

Gap: the retry slices in the queue bound how *often* a client retries
(retry budget) and the caller merely *asserts* an operation is
idempotent -- nothing on the receiving side makes a retry safe. When
a response is lost after the operation executed, the retry executes
again: a second allocation, a second quota debit, a second manifest
publish. At-least-once delivery plus a non-idempotent handler is a
duplicate-side-effect generator, and no amount of retry budgeting
changes that; it only makes duplicates rarer.

Mechanism (clean-room, decision only; no wiring into sender/RACK/
TLP/framing/``pir_rpc``, no transport, storage, or wire format):
when enabled, ``begin()`` claims ``(principal, operation, key)``
together with a caller-supplied payload fingerprint. The first
claim returns ``EXECUTE``; a duplicate claim while executing returns
``IN_FLIGHT`` (do not execute again -- wait or retry later); a
duplicate after ``complete()`` returns ``REPLAY`` with the stored
result reference, without re-executing. The same key with a
*different* fingerprint is a ``CONFLICT`` and fails closed: silently
replaying the old result for a different payload, or silently
executing under a reused key, are both wrong. Completed entries are
retained for ``ttl_s`` and then expire -- after expiry a retry is a
new execution, which is the honest price of bounded state.
``abort()`` releases an in-flight claim whose execution failed
*before* any side effect; aborting after a side effect reopens the
duplicate window and is the caller's error, undetectable here.

Legacy behaviour (``enabled=False``, the default) is exact legacy:
every ``begin()`` returns ``EXECUTE``, ``complete()``/``abort()``
are no-ops, no state is kept and auth/policy inputs are ignored.
That is precisely the duplicate-execution behaviour this slice
prices; it stays the default until an operator opts in.

Fail-closed: enabling requires ``authenticated_control=True`` at
construction and every call requires an authenticated caller.
Unauthenticated ``begin()`` is a key-squatting primitive (pre-claim
a victim's key and the victim gets IN_FLIGHT/CONFLICT instead of
execution) and unauthenticated ``complete()`` is result poisoning
(the stored result is replayed to the victim), so unauthenticated
calls are refused and counted with state intact. Keys are scoped
by principal and operation, so one principal cannot squat or replay
another's key. Capacity is a hard bound (global and per-principal):
when full, new keys are ``REJECTED_CAPACITY`` rather than silently
evicting a completed entry, because eviction silently reopens the
duplicate window for the evicted key. An in-flight claim older
than ``in_flight_ttl_s`` may be taken over (the original executor
is presumed dead) -- counted, because if the original is merely
slow, takeover is exactly a duplicate execution. Invalid config/
inputs and clock regression raise ``ValueError``.

Honest limits, quantified by the paired model rather than hidden:
this is at-most-once *within the retention window of one process*,
not exactly-once. A retry arriving after TTL expiry re-executes; a
restart wipes the in-memory table and re-executes; key flooding
(Sybil principals each under the per-principal cap) fills the table
and fail-closed rejection denies legitimate new operations; and a
duplicate that arrives in-flight pays backoff latency the legacy
parallel duplicate does not. Durable storage, cross-replica
coordination, and result retention policy are outside this module,
as is any claim about a real deployment. Nothing here changes the
1-hop bulk path, threshold k-of-N fan-out, guard pinning, or PIR
discovery/metadata-only scope.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    EXECUTE = "execute"
    REPLAY = "replay"
    IN_FLIGHT = "in_flight"
    CONFLICT = "conflict"
    REJECTED_CAPACITY = "rejected_capacity"


@dataclass(frozen=True)
class BeginResult:
    decision: Decision
    result_ref: str | None = None


@dataclass
class _Entry:
    fingerprint: str
    state: str  # "in_flight" | "completed"
    claimed_at: float
    completed_at: float | None = None
    result_ref: str | None = None


@dataclass
class IdempotencyDedupGate:
    enabled: bool = False
    authenticated_control: bool = False
    ttl_s: float = 600.0
    in_flight_ttl_s: float = 60.0
    max_entries: int = 10_000
    max_entries_per_principal: int = 1_000

    _entries: dict[tuple[str, str, str], _Entry] = field(
        default_factory=dict, repr=False
    )
    _per_principal: dict[str, int] = field(default_factory=dict, repr=False)
    _last_now: float | None = field(default=None, repr=False)
    _counters: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.enabled:
            return
        if not self.authenticated_control:
            raise ValueError(
                "enabling the dedup gate requires authenticated_control=True"
            )
        if not (1.0 <= self.ttl_s <= 86_400.0):
            raise ValueError("ttl_s must be within [1, 86400]")
        if not (0.1 <= self.in_flight_ttl_s <= self.ttl_s):
            raise ValueError("in_flight_ttl_s must be within [0.1, ttl_s]")
        if not (1 <= self.max_entries <= 1_000_000):
            raise ValueError("max_entries must be within [1, 1000000]")
        if not (1 <= self.max_entries_per_principal <= self.max_entries):
            raise ValueError(
                "max_entries_per_principal must be within [1, max_entries]"
            )

    # -- internals -----------------------------------------------------
    def _count(self, name: str) -> None:
        self._counters[name] = self._counters.get(name, 0) + 1

    def _check_call(self, authenticated: bool, now: float) -> None:
        if not authenticated:
            self._count("unauthenticated_refused")
            raise ValueError("unauthenticated dedup-gate call refused")
        if not math.isfinite(now) or now < 0:
            raise ValueError("now must be a finite non-negative time")
        if self._last_now is not None and now < self._last_now:
            raise ValueError("clock regression refused")
        self._last_now = now

    @staticmethod
    def _validate_scope(
        principal: str, operation: str, key: str, fingerprint: str | None
    ) -> None:
        for label, value, cap in (
            ("principal", principal, 128),
            ("operation", operation, 128),
            ("key", key, 256),
        ):
            if not isinstance(value, str) or not (1 <= len(value) <= cap):
                raise ValueError(f"{label} must be a string of 1..{cap} chars")
        if fingerprint is not None and (
            not isinstance(fingerprint, str) or not (1 <= len(fingerprint) <= 256)
        ):
            raise ValueError("fingerprint must be a string of 1..256 chars")

    def _expire(self, now: float) -> None:
        dead = [
            scope
            for scope, entry in self._entries.items()
            if entry.state == "completed"
            and entry.completed_at is not None
            and now - entry.completed_at >= self.ttl_s
        ]
        for scope in dead:
            del self._entries[scope]
            self._per_principal[scope[0]] -= 1
            if self._per_principal[scope[0]] == 0:
                del self._per_principal[scope[0]]
            self._count("expired")

    # -- API -----------------------------------------------------------
    def begin(
        self,
        principal: str,
        operation: str,
        key: str,
        fingerprint: str,
        *,
        now: float,
        authenticated: bool = False,
    ) -> BeginResult:
        if not self.enabled:
            return BeginResult(Decision.EXECUTE)
        self._check_call(authenticated, now)
        self._validate_scope(principal, operation, key, fingerprint)
        self._expire(now)
        scope = (principal, operation, key)
        entry = self._entries.get(scope)
        if entry is not None:
            if entry.fingerprint != fingerprint:
                self._count("conflict")
                return BeginResult(Decision.CONFLICT)
            if entry.state == "completed":
                self._count("replay")
                return BeginResult(Decision.REPLAY, entry.result_ref)
            if now - entry.claimed_at < self.in_flight_ttl_s:
                self._count("in_flight_duplicate")
                return BeginResult(Decision.IN_FLIGHT)
            # Stale in-flight claim: presumed-dead executor, take over.
            entry.claimed_at = now
            self._count("in_flight_takeover")
            return BeginResult(Decision.EXECUTE)
        if (
            len(self._entries) >= self.max_entries
            or self._per_principal.get(principal, 0)
            >= self.max_entries_per_principal
        ):
            self._count("rejected_capacity")
            return BeginResult(Decision.REJECTED_CAPACITY)
        self._entries[scope] = _Entry(fingerprint, "in_flight", now)
        self._per_principal[principal] = self._per_principal.get(principal, 0) + 1
        self._count("execute")
        return BeginResult(Decision.EXECUTE)

    def complete(
        self,
        principal: str,
        operation: str,
        key: str,
        result_ref: str,
        *,
        now: float,
        authenticated: bool = False,
    ) -> bool:
        if not self.enabled:
            return True
        self._check_call(authenticated, now)
        self._validate_scope(principal, operation, key, None)
        if not isinstance(result_ref, str) or not (1 <= len(result_ref) <= 512):
            raise ValueError("result_ref must be a string of 1..512 chars")
        self._expire(now)
        entry = self._entries.get((principal, operation, key))
        if entry is None:
            self._count("complete_unknown")
            return False
        if entry.state == "completed":
            if entry.result_ref == result_ref:
                self._count("complete_duplicate_noop")
                return True
            self._count("complete_conflict")
            return False
        entry.state = "completed"
        entry.completed_at = now
        entry.result_ref = result_ref
        self._count("completed")
        return True

    def abort(
        self,
        principal: str,
        operation: str,
        key: str,
        *,
        now: float,
        authenticated: bool = False,
    ) -> bool:
        """Release an in-flight claim that failed before any side effect."""
        if not self.enabled:
            return True
        self._check_call(authenticated, now)
        self._validate_scope(principal, operation, key, None)
        self._expire(now)
        scope = (principal, operation, key)
        entry = self._entries.get(scope)
        if entry is None or entry.state != "in_flight":
            self._count("abort_noop")
            return False
        del self._entries[scope]
        self._per_principal[principal] -= 1
        if self._per_principal[principal] == 0:
            del self._per_principal[principal]
        self._count("aborted")
        return True

    def stats(self) -> dict[str, int]:
        out = dict(self._counters)
        out["entries"] = len(self._entries)
        return out


# ----------------------------------------------------------------------
# Paired seeded model (labelled emulation, not WAN, not a deployment).
# Both arms consume identical random draws per operation; the only
# difference is whether a retry re-executes or replays/is refused.
# ----------------------------------------------------------------------

def run_paired_model(seed: int = 20261218, trials: int = 20_000) -> dict:
    rng = random.Random(seed)

    # Scenario 1: response lost after execution, client retries <=3x.
    # p_loss per attempt; legacy executes every attempt that arrives,
    # gate executes once and replays thereafter.
    p_loss, max_attempts = 0.2, 3
    legacy_exec = gate_exec = legacy_ok = gate_ok = 0
    for _ in range(trials):
        losses = [rng.random() < p_loss for _ in range(max_attempts)]
        attempts = next((i + 1 for i, lost in enumerate(losses) if not lost),
                        max_attempts)
        legacy_exec += attempts
        gate_exec += 1
        legacy_ok += 0 if losses[-1] and attempts == max_attempts else 1
        gate_ok += 0 if losses[-1] and attempts == max_attempts else 1
    s1 = {
        "legacy_executions_per_op": legacy_exec / trials,
        "gate_executions_per_op": gate_exec / trials,
        "legacy_duplicate_rate": (legacy_exec - trials) / trials,
        "gate_duplicate_rate": 0.0,
        "success_legacy": legacy_ok / trials,
        "success_gate": gate_ok / trials,
    }

    # Scenario 2 (negative): retry delay vs TTL. One lost response;
    # retry delay lognormal (median 120 s, sigma 1.2); TTL 600 s.
    # Retries landing after expiry re-execute despite the gate.
    ttl = 600.0
    dup = 0
    for _ in range(trials):
        delay = rng.lognormvariate(math.log(120.0), 1.2)
        if delay >= ttl:
            dup += 1
    s2 = {"ttl_s": ttl, "late_retry_duplicate_rate": dup / trials}

    # Scenario 3 (negative): key flooding. Table 1000, per-principal
    # cap 50. Attacker uses Sybil principals (each under cap) to fill
    # 950 slots; then 200 legitimate new ops arrive in the window.
    table, per_principal_cap = 1000, 50
    attacker_principals = 19  # 19*50 = 950, all within the cap
    filled = min(table, attacker_principals * per_principal_cap)
    legit_ops = 200
    legit_admitted = max(0, min(legit_ops, table - filled))
    s3 = {
        "attacker_entries": filled,
        "legit_rejected_rate": 1.0 - legit_admitted / legit_ops,
        "legacy_legit_rejected_rate": 0.0,
    }

    # Scenario 4 (negative): duplicate arrives in-flight. Execution
    # 100 ms; duplicate at uniform offset in [0,100) ms. Legacy runs
    # it in parallel (response at offset+100, duplicate side effect);
    # gate answers IN_FLIGHT, client backs off 250 ms then replays.
    exec_ms, backoff_ms = 100.0, 250.0
    legacy_lat = gate_lat = 0.0
    for _ in range(trials):
        offset = rng.uniform(0.0, exec_ms)
        legacy_lat += exec_ms  # parallel duplicate, same duration
        gate_lat += (exec_ms - offset) + backoff_ms
    s4 = {
        "legacy_mean_latency_ms": legacy_lat / trials,
        "gate_mean_latency_ms": gate_lat / trials,
        "legacy_duplicate_rate": 1.0,
        "gate_duplicate_rate": 0.0,
    }

    # Scenario 5 (negative): process restart wipes the table between
    # execution and retry for a fraction q of ops (in-memory only).
    q_restart = 0.05
    dup5 = sum(1 for _ in range(trials) if rng.random() < q_restart)
    s5 = {"restart_probability": q_restart,
          "gate_duplicate_rate": dup5 / trials}

    return {
        "seed": seed,
        "trials": trials,
        "emulation": "paired seeded model, not WAN, not a deployment",
        "response_loss_retry": s1,
        "ttl_expiry_negative": s2,
        "key_flooding_negative": s3,
        "in_flight_latency_negative": s4,
        "restart_negative": s5,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2))
