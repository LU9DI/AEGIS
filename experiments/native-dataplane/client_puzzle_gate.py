"""Opt-in client-puzzle (hashcash-style) admission gate, decision only.

Gap: nothing in the queue makes a *requester* pay asymmetric
computational cost before expensive work is admitted. The stateless
cookie proves return routability (cheap for a botnet with real
addresses), blind quota tokens and the PIR token bucket limit rate
per credential/bucket (cheap to multiply under Sybil identities),
mTLS admission authenticates a client (a compromised/cheap client
still floods), anti-amplification bounds response size, and adaptive
concurrency / deadline admission shed load *after* it arrives. None
of them changes the economics of a flood of well-formed, routable,
individually-in-quota requests aimed at an expensive operation
(e.g. a PIR query): the server pays the full cost per request, the
attacker pays ~nothing per request.

Mechanism (client puzzles, Dwork & Naor 1992 / Back's hashcash,
clean-room): when enabled, admission requires a solution nonce such
that ``SHA-256(domain || challenge || request_digest || nonce)``
has at least ``difficulty_bits`` leading zero bits. Solving costs
``2**difficulty_bits`` hashes in expectation; verifying costs
exactly one hash. The challenge is caller-supplied CSPRNG bytes
recorded at issue time with an expiry and the authenticated policy
epoch/difficulty it was issued under; the solution is bound to the
request digest, so a solution cannot be replayed for a different
request, and each challenge is single-use. This module only returns
the admission decision: no wiring into sender/RACK/TLP/framing/
``pir_rpc``, no wire format, no challenge transport. It does not
change the 1-hop bulk path, threshold k-of-N query fan-out, guard
pinning, or PIR discovery/metadata-only scope.

Legacy behaviour (``enabled=False``, the default) is exact legacy
admission: every request is admitted, challenge/solution/policy
inputs are ignored, no state is kept.

Fail-closed: enabling requires ``authenticated_control=True`` at
construction, issuing a challenge and changing difficulty/epoch
require an authenticated control call, and difficulty is capped.
Difficulty is a policy knob with two-sided abuse: an unauthenticated
peer who can lower it deletes the defence, and one who can raise it
turns the gate itself into a denial of service against weak legit
devices -- so unauthenticated control is refused, never degraded.
Advancing the epoch invalidates every outstanding challenge (an
attacker who stockpiled pre-solved easy challenges must not ride
them through a difficulty raise), challenges expire after a short
TTL (bounds precomputation stockpiles), failed verification
attempts per challenge are capped (bounds verifier CPU), and the
pending-challenge table is capped (issue is refused at the cap
rather than growing unboundedly). Authentication binds policy to a
source; it does not make the puzzle fair -- hardware disparity,
geometric solve-time variance, and the tax on legit clients when
there is no attack are quantified by the paired model, not hidden.
Invalid config/inputs raise ``ValueError``.
"""

from __future__ import annotations

import hashlib
import math
import random
import statistics
from dataclasses import dataclass, field

_DOMAIN = b"aegis-client-puzzle-v1\x00"


@dataclass(frozen=True)
class PuzzleDecision:
    admitted: bool
    reason: str  # legacy|admitted|unknown_challenge|expired|stale_epoch|
    #              bad_solution|attempts_exhausted
    difficulty_bits: int | None  # None in legacy mode
    epoch: int | None  # None in legacy mode


@dataclass(frozen=True)
class IssuedChallenge:
    challenge: bytes
    epoch: int
    difficulty_bits: int
    expires_at_ms: float


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def solution_digest(challenge: bytes, request_digest: bytes, nonce: int) -> bytes:
    return hashlib.sha256(
        _DOMAIN + challenge + request_digest + nonce.to_bytes(8, "big")
    ).digest()


def solve(
    challenge: bytes,
    request_digest: bytes,
    difficulty_bits: int,
    *,
    max_trials: int = 1 << 26,
) -> tuple[int, int] | None:
    """Reference solver for tests/model. Returns (nonce, trials).

    A production client would run this on its own hardware; the
    module never solves on the server's behalf in the gate path.
    """
    if difficulty_bits < 0 or difficulty_bits > 256:
        raise ValueError("difficulty_bits out of range")
    for nonce in range(max_trials):
        if leading_zero_bits(solution_digest(challenge, request_digest, nonce)) >= difficulty_bits:
            return nonce, nonce + 1
    return None


@dataclass
class _Pending:
    epoch: int
    difficulty_bits: int
    expires_at_ms: float
    attempts: int = 0


class ClientPuzzleGate:
    def __init__(
        self,
        *,
        enabled: bool = False,
        authenticated_control: bool = False,
        difficulty_bits: int = 16,
        min_difficulty_bits: int = 8,
        max_difficulty_bits: int = 24,
        max_difficulty_step: int = 4,
        challenge_ttl_ms: float = 30_000.0,
        max_pending: int = 100_000,
        max_attempts_per_challenge: int = 3,
    ) -> None:
        if enabled and not authenticated_control:
            raise ValueError(
                "enabling client-puzzle gate requires authenticated_control=True"
            )
        if not (0 <= min_difficulty_bits <= max_difficulty_bits <= 32):
            raise ValueError("difficulty bounds must satisfy 0 <= min <= max <= 32")
        if not min_difficulty_bits <= difficulty_bits <= max_difficulty_bits:
            raise ValueError("difficulty_bits outside [min, max] bounds")
        if max_difficulty_step < 1:
            raise ValueError("max_difficulty_step must be >= 1")
        if not math.isfinite(challenge_ttl_ms) or challenge_ttl_ms <= 0:
            raise ValueError("challenge_ttl_ms must be finite and > 0")
        if max_pending < 1:
            raise ValueError("max_pending must be >= 1")
        if max_attempts_per_challenge < 1:
            raise ValueError("max_attempts_per_challenge must be >= 1")
        self.enabled = enabled
        self.difficulty_bits = int(difficulty_bits)
        self.min_difficulty_bits = int(min_difficulty_bits)
        self.max_difficulty_bits = int(max_difficulty_bits)
        self.max_difficulty_step = int(max_difficulty_step)
        self.challenge_ttl_ms = float(challenge_ttl_ms)
        self.max_pending = int(max_pending)
        self.max_attempts_per_challenge = int(max_attempts_per_challenge)
        self._epoch: int | None = None
        self._epoch_difficulty: int | None = None
        self._pending: dict[bytes, _Pending] = {}
        self._last_now_ms: float | None = None
        self.stats = {
            "issued": 0,
            "admitted": 0,
            "rejected": 0,
            "unauthenticated_control_refused": 0,
            "pending_cap_refused": 0,
            "expired": 0,
            "stale_epoch": 0,
            "bad_solution": 0,
            "replay_or_unknown": 0,
        }

    # -- internal helpers -------------------------------------------------
    def _check_clock(self, now_ms: float) -> None:
        if not isinstance(now_ms, (int, float)) or not math.isfinite(now_ms):
            raise ValueError("now_ms must be a finite number")
        if self._last_now_ms is not None and now_ms < self._last_now_ms:
            raise ValueError("clock regression refused")
        self._last_now_ms = float(now_ms)

    def _purge_expired(self, now_ms: float) -> None:
        dead = [c for c, p in self._pending.items() if now_ms > p.expires_at_ms]
        for c in dead:
            del self._pending[c]

    def _apply_epoch(self, epoch: int, difficulty_bits: int) -> None:
        if not isinstance(epoch, int) or epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        if self._epoch is not None:
            if epoch < self._epoch:
                raise ValueError("epoch regression refused")
            if epoch == self._epoch and difficulty_bits != self._epoch_difficulty:
                raise ValueError("epoch reused with a different difficulty")
        if epoch != self._epoch:
            # Advancing the epoch burns every outstanding challenge:
            # pre-solved easy solutions must not survive a raise.
            self.stats["stale_epoch"] += len(self._pending)
            self._pending.clear()
            self._epoch = epoch
            self._epoch_difficulty = difficulty_bits
            self.difficulty_bits = difficulty_bits

    # -- control plane ----------------------------------------------------
    def reconfigure(
        self,
        *,
        epoch: int,
        difficulty_bits: int,
        authenticated: bool = False,
    ) -> None:
        """Authenticated difficulty change under a new epoch."""
        if not self.enabled:
            return  # legacy: policy ignored, no state
        if not authenticated:
            self.stats["unauthenticated_control_refused"] += 1
            raise ValueError("reconfigure requires authenticated control")
        if not self.min_difficulty_bits <= difficulty_bits <= self.max_difficulty_bits:
            raise ValueError("difficulty_bits outside [min, max] bounds")
        if (
            self._epoch is not None
            and epoch != self._epoch
            and abs(difficulty_bits - self.difficulty_bits) > self.max_difficulty_step
        ):
            raise ValueError("difficulty step exceeds max_difficulty_step")
        self._apply_epoch(epoch, int(difficulty_bits))

    def issue(
        self,
        now_ms: float,
        challenge: bytes,
        *,
        epoch: int,
        authenticated: bool = False,
    ) -> IssuedChallenge | None:
        """Record a caller-generated CSPRNG challenge for later verify.

        Returns ``None`` in legacy mode (no challenge needed) and
        when the pending table is at its cap (fail-closed: refuse to
        issue rather than grow state or evict a legit challenge).
        """
        if not self.enabled:
            return None
        if not authenticated:
            self.stats["unauthenticated_control_refused"] += 1
            raise ValueError("issue requires authenticated control")
        self._check_clock(now_ms)
        if not isinstance(challenge, (bytes, bytearray)) or not 16 <= len(challenge) <= 64:
            raise ValueError("challenge must be 16..64 bytes of CSPRNG output")
        challenge = bytes(challenge)
        self._apply_epoch(epoch, self.difficulty_bits if self._epoch is None or epoch == self._epoch else self._epoch_difficulty or self.difficulty_bits)
        if epoch != self._epoch:
            raise ValueError("challenge epoch is not the current epoch")
        self._purge_expired(now_ms)
        if challenge in self._pending:
            raise ValueError("challenge already pending (CSPRNG reuse refused)")
        if len(self._pending) >= self.max_pending:
            self.stats["pending_cap_refused"] += 1
            return None
        expires = float(now_ms) + self.challenge_ttl_ms
        self._pending[challenge] = _Pending(self._epoch, self.difficulty_bits, expires)
        self.stats["issued"] += 1
        return IssuedChallenge(challenge, self._epoch, self.difficulty_bits, expires)

    # -- data plane -------------------------------------------------------
    def verify(
        self,
        now_ms: float,
        challenge: bytes,
        request_digest: bytes,
        nonce: int,
    ) -> PuzzleDecision:
        if not self.enabled:
            return PuzzleDecision(True, "legacy", None, None)
        self._check_clock(now_ms)
        if not isinstance(challenge, (bytes, bytearray)):
            raise ValueError("challenge must be bytes")
        if not isinstance(request_digest, (bytes, bytearray)) or len(request_digest) != 32:
            raise ValueError("request_digest must be 32 bytes")
        if not isinstance(nonce, int) or not 0 <= nonce < 1 << 64:
            raise ValueError("nonce must be an int in [0, 2**64)")
        pending = self._pending.get(bytes(challenge))
        if pending is None:
            # Unknown, already consumed (replay), or burned by an
            # epoch advance: indistinguishable by design.
            self.stats["rejected"] += 1
            self.stats["replay_or_unknown"] += 1
            return PuzzleDecision(False, "unknown_challenge", self.difficulty_bits, self._epoch)
        if now_ms > pending.expires_at_ms:
            del self._pending[bytes(challenge)]
            self.stats["rejected"] += 1
            self.stats["expired"] += 1
            return PuzzleDecision(False, "expired", pending.difficulty_bits, pending.epoch)
        if pending.epoch != self._epoch:
            del self._pending[bytes(challenge)]
            self.stats["rejected"] += 1
            self.stats["stale_epoch"] += 1
            return PuzzleDecision(False, "stale_epoch", pending.difficulty_bits, pending.epoch)
        pending.attempts += 1
        digest = solution_digest(bytes(challenge), bytes(request_digest), nonce)
        if leading_zero_bits(digest) >= pending.difficulty_bits:
            del self._pending[bytes(challenge)]  # single-use
            self.stats["admitted"] += 1
            return PuzzleDecision(True, "admitted", pending.difficulty_bits, pending.epoch)
        self.stats["rejected"] += 1
        self.stats["bad_solution"] += 1
        if pending.attempts >= self.max_attempts_per_challenge:
            del self._pending[bytes(challenge)]
            return PuzzleDecision(False, "attempts_exhausted", pending.difficulty_bits, pending.epoch)
        return PuzzleDecision(False, "bad_solution", pending.difficulty_bits, pending.epoch)

    @property
    def pending_count(self) -> int:
        return len(self._pending)


# ----------------------------------------------------------------------
# Paired seeded model (emulation, labelled, NOT WAN)
# ----------------------------------------------------------------------

def _scenario(
    uniforms: list[float],
    drop_uniforms: list[float],
    *,
    capacity_per_s: float,
    legit_per_s: float,
    attacker_offered_per_s: float,
    attacker_hash_per_s: float,
    legit_hash_per_s: float,
    difficulty_bits: int,
    deadline_s: float,
) -> dict:
    """One paired scenario over pre-generated identical legit requests.

    Legacy arm: every offered request reaches the expensive operation;
    when offered load exceeds capacity the excess is dropped
    proportionally (same drop uniform per request in both arms).
    Puzzle arm: attacker admissions are capped by its hash budget
    (``attacker_hash_per_s / 2**difficulty`` solutions/s, itself
    capped by what it offers); each legit request pays a geometric
    solve time (same uniform per request) and fails if it misses the
    deadline, then faces the same proportional-drop rule at the
    reduced admitted load.
    """
    expected_trials = float(1 << difficulty_bits)
    p = 1.0 / expected_trials

    legacy_offered = legit_per_s + attacker_offered_per_s
    legacy_keep = min(1.0, capacity_per_s / legacy_offered) if legacy_offered else 1.0
    legacy_success = sum(1 for u in drop_uniforms if u < legacy_keep) / len(drop_uniforms)

    attacker_admitted = min(
        attacker_offered_per_s, attacker_hash_per_s / expected_trials
    )
    solve_s = []
    for u in uniforms:
        trials = math.floor(math.log1p(-u) / math.log1p(-p)) + 1
        solve_s.append(trials / legit_hash_per_s)
    in_deadline = [s <= deadline_s for s in solve_s]
    legit_solved_rate = legit_per_s * (sum(in_deadline) / len(in_deadline))
    puzzle_offered = legit_solved_rate + attacker_admitted
    puzzle_keep = min(1.0, capacity_per_s / puzzle_offered) if puzzle_offered else 1.0
    puzzle_success = (
        sum(1 for ok, u in zip(in_deadline, drop_uniforms) if ok and u < puzzle_keep)
        / len(drop_uniforms)
    )
    ordered = sorted(solve_s)
    return {
        "legacy_legit_success": round(legacy_success, 4),
        "puzzle_legit_success": round(puzzle_success, 4),
        "attacker_admitted_per_s": round(attacker_admitted, 1),
        "legit_solve_mean_s": round(statistics.fmean(solve_s), 4),
        "legit_solve_p95_s": round(ordered[int(0.95 * len(ordered))], 4),
        "legit_solve_p99_s": round(ordered[int(0.99 * len(ordered))], 4),
        "legit_deadline_miss_frac": round(1 - sum(in_deadline) / len(in_deadline), 4),
    }


def run_paired_model(seed: int = 20261218, requests: int = 20_000) -> dict:
    rng = random.Random(seed)
    uniforms = [rng.random() for _ in range(requests)]
    drop_uniforms = [rng.random() for _ in range(requests)]
    base = dict(
        capacity_per_s=1_000.0,
        legit_per_s=200.0,
        attacker_offered_per_s=20_000.0,
        attacker_hash_per_s=20_000_000.0,   # modest botnet aggregate
        legit_hash_per_s=200_000.0,         # one phone-class device
        difficulty_bits=16,
        deadline_s=2.0,
    )
    flood = _scenario(uniforms, drop_uniforms, **base)
    # No attack: puzzle is a pure tax on legit clients.
    calm = _scenario(
        uniforms, drop_uniforms, **{**base, "attacker_offered_per_s": 0.0,
                                     "attacker_hash_per_s": 0.0}
    )
    # Attacker with 100x the hash budget (GPU/botnet scale): the
    # asymmetry is economic, not absolute.
    rich_attacker = _scenario(
        uniforms, drop_uniforms,
        **{**base, "attacker_hash_per_s": base["attacker_hash_per_s"] * 100},
    )
    # Weak legit device (old phone / throttled browser tab), same flood.
    weak_device = _scenario(
        uniforms, drop_uniforms, **{**base, "legit_hash_per_s": 20_000.0}
    )
    sweep = {
        f"d{d}": _scenario(uniforms, drop_uniforms, **{**base, "difficulty_bits": d})
        for d in (12, 16, 20)
    }
    # Precomputation stockpile: without request binding + expiry an
    # attacker pre-solves during an idle hour; with a 30 s TTL the
    # usable stockpile at burst time is bounded by one TTL of solving.
    solutions_per_s = base["attacker_hash_per_s"] / (1 << base["difficulty_bits"])
    stockpile = {
        "unbounded_1h_presolve": int(solutions_per_s * 3600),
        "ttl_30s_bound": int(solutions_per_s * 30),
        "verify_hashes_per_admission": 1,
        "expected_solve_hashes": 1 << base["difficulty_bits"],
    }
    return {
        "seed": seed,
        "requests": requests,
        "label": "seeded emulation, not WAN",
        "params": {k: base[k] for k in sorted(base)},
        "flood": flood,
        "calm_no_attack": calm,
        "rich_attacker_100x_hash": rich_attacker,
        "weak_legit_device": weak_device,
        "difficulty_sweep_flood": sweep,
        "stockpile": stockpile,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_paired_model(), indent=2))
