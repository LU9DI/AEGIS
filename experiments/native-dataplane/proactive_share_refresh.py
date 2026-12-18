"""Opt-in proactive share refresh for long-lived threshold material.

Gap: threshold k-of-N sharing (Shamir over GF(256) in the main PIR
path) is static. A mobile adversary who compromises replicas one at
a time, copies a share, and leaves -- never holding k replicas at
once -- still accumulates k shares over a long enough window and
reconstructs. Distinct replicas, failure-domain caps, circuit
breakers, and phi-accrual all reason about a moment or an outage;
none of them expires a copied share. Per-query one-hot PIR shares
do not need this (they already rotate per query); long-lived shared
material does (e.g. an epoch key or shared mask seed held as k-of-N
shares, if such material is ever deployed).

Mechanism (clean-room experiment, no wiring into sender/RACK/TLP/
framing/``pir_rpc``, no wire format): at an epoch boundary every
participant contributes a random polynomial of degree <= k-1 with
zero constant term, evaluated at every participant's coordinate.
Each participant adds (XOR, in GF(256)) all contributions addressed
to it to its share. The summed delta polynomial also has zero
constant term, so the secret is unchanged, but every share value
changes: shares from different epochs lie on different polynomials
and mixing k of them reconstructs garbage, not the secret. A copied
share is therefore only useful inside its own epoch, and the
adversary must collect k shares within one epoch instead of ever.

Legacy behaviour (``enabled=False``, the default) is exact legacy:
shares are returned unchanged (same epoch, same bytes) and
contributions are ignored. That unbounded accumulation window is
what the paired model prices.

Fail-closed / authenticated control: enabling requires
``authenticated_control=True`` -- contributions must arrive over
authenticated, confidential participant-to-participant channels,
which this module does not provide. A refresh is rejected with no
partial result (caller keeps the old epoch whole; epochs must never
be mixed) if any participant or contribution is missing, any
contribution row is not a degree <= k-1 polynomial with zero
constant term (checked by interpolation, so a contributor cannot
silently change the secret), the aggregate delta is all zero (an
epoch bump with no change would be false assurance), or the input
shares already mix epochs. Invalid inputs (duplicate/zero
coordinates, length mismatch, ``k`` outside ``[2, n]``, oversized
material) raise ``ValueError`` in both modes.

Honest limits, quantified by the paired model: refresh only helps
if honest participants actually delete old shares (retained old
shares restore the legacy window exactly); it needs every
participant online and authenticated each epoch, so liveness
failures merge epoch windows; it does nothing against an adversary
fast enough to take k shares inside one epoch, or a correlated
event that takes them together; and contribution traffic is
N^2 share-sized messages per epoch, so this is for small key
material, not database-sized shares. This GF(256) code is an
experiment model: not constant-time, seeded RNG only for tests and
the model (real coefficients need a CSPRNG), and no WAN, privacy
percentage, ZK, or anonymity claim is made. The 1-hop bulk path,
guard pinning, and PIR discovery/metadata-only scope are untouched.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from enum import Enum

MAX_PARTICIPANTS = 16
MAX_SECRET_BYTES = 4096

# --- GF(256), polynomial 0x11d (same field as main Shamir path) ---


def _mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = (a << 1) ^ (0x1D if a & 0x80 else 0)
        a &= 0xFF
        b >>= 1
    return result


def _inv(a: int) -> int:
    if a == 0:
        raise ValueError("zero has no inverse in GF(256)")
    result = 1
    for _ in range(254):  # a**254 by repeated multiplication
        result = _mul(result, a)
    return result


def _eval_poly(coeffs: list[int], x: int) -> int:
    """coeffs[0] is the constant term."""
    acc = 0
    for c in reversed(coeffs):
        acc = _mul(acc, x) ^ c
    return acc


def _lagrange_at(points: list[tuple[int, bytes]], x_eval: int) -> bytes:
    length = len(points[0][1])
    out = bytearray(length)
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = _mul(num, x_eval ^ xj)  # subtraction == XOR in GF(2^m)
            den = _mul(den, xi ^ xj)
        basis = _mul(num, _inv(den))
        if basis:
            for t in range(length):
                out[t] ^= _mul(basis, yi[t])
    return bytes(out)


class Decision(Enum):
    REFRESHED = "refreshed"
    LEGACY_UNCHANGED = "legacy_unchanged"
    REJECTED_INCOMPLETE = "rejected_incomplete"
    REJECTED_BAD_CONTRIBUTION = "rejected_bad_contribution"
    REJECTED_NOOP = "rejected_noop"
    REJECTED_MIXED_EPOCH = "rejected_mixed_epoch"


@dataclass(frozen=True)
class Share:
    x: int  # coordinate, 1..255; x=0 would be the secret itself
    epoch: int
    value: bytes


@dataclass(frozen=True)
class RefreshResult:
    decision: Decision
    shares: tuple[Share, ...] = ()
    epoch: int | None = None
    zero_contributors: int = 0


def _validate_shares(shares: list[Share], k: int) -> None:
    if not isinstance(k, int) or isinstance(k, bool) \
            or not 2 <= k <= len(shares):
        raise ValueError("threshold k must satisfy 2 <= k <= n")
    if len(shares) > MAX_PARTICIPANTS:
        raise ValueError(f"at most {MAX_PARTICIPANTS} participants")
    seen: set[int] = set()
    length: int | None = None
    for s in shares:
        if not isinstance(s.x, int) or isinstance(s.x, bool) \
                or not 1 <= s.x <= 255:
            raise ValueError("share coordinate x must be in 1..255")
        if s.x in seen:
            raise ValueError(f"duplicate share coordinate {s.x}")
        seen.add(s.x)
        if not isinstance(s.epoch, int) or isinstance(s.epoch, bool) \
                or s.epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        if not isinstance(s.value, (bytes, bytearray)) \
                or not 1 <= len(s.value) <= MAX_SECRET_BYTES:
            raise ValueError(
                f"share value must be 1..{MAX_SECRET_BYTES} bytes")
        if length is None:
            length = len(s.value)
        elif len(s.value) != length:
            raise ValueError("share values must all have the same length")


def split_secret(secret: bytes, xs: list[int], k: int,
                 rng: random.Random, epoch: int = 0) -> list[Share]:
    """Shamir-split ``secret`` byte-wise; experiment helper only.

    ``rng`` is caller-supplied so tests/model are seeded; a real
    deployment would need a CSPRNG, which this module does not wire.
    """
    if not 1 <= len(secret) <= MAX_SECRET_BYTES:
        raise ValueError(f"secret must be 1..{MAX_SECRET_BYTES} bytes")
    shares = [Share(x=x, epoch=epoch, value=bytes(len(secret)))
              for x in xs]
    _validate_shares(shares, k)
    values = {x: bytearray(len(secret)) for x in xs}
    for t, byte in enumerate(secret):
        coeffs = [byte] + [rng.randrange(256) for _ in range(k - 1)]
        for x in xs:
            values[x][t] = _eval_poly(coeffs, x)
    return [Share(x=x, epoch=epoch, value=bytes(values[x])) for x in xs]


def reconstruct(shares: list[Share], k: int) -> bytes:
    """Reconstruct from >= k shares of one epoch; mixed epochs refuse."""
    _validate_shares(shares, k)
    if len({s.epoch for s in shares}) != 1:
        raise ValueError("mixed-epoch shares must never be combined")
    return _lagrange_at([(s.x, s.value) for s in shares[:k]], 0)


def generate_contributions(xs: list[int], k: int, length: int,
                           rng: random.Random) -> dict[int, dict[int, bytes]]:
    """One zero-constant degree <= k-1 polynomial per contributor."""
    if not 2 <= k <= len(xs):
        raise ValueError("threshold k must satisfy 2 <= k <= n")
    out: dict[int, dict[int, bytes]] = {}
    for contributor in xs:
        per_recipient = {x: bytearray(length) for x in xs}
        for t in range(length):
            coeffs = [0] + [rng.randrange(256) for _ in range(k - 1)]
            for x in xs:
                per_recipient[x][t] = _eval_poly(coeffs, x)
        out[contributor] = {x: bytes(v) for x, v in per_recipient.items()}
    return out


@dataclass
class ProactiveShareRefresh:
    enabled: bool = False
    authenticated_control: bool = False

    _counters: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.enabled and not self.authenticated_control:
            raise ValueError(
                "enabling proactive share refresh requires "
                "authenticated_control=True (contributions need "
                "authenticated confidential participant channels)")

    def _count(self, name: str) -> None:
        self._counters[name] = self._counters.get(name, 0) + 1

    def stats(self) -> dict[str, int]:
        return dict(self._counters)

    def refresh(
        self,
        shares: list[Share],
        contributions: dict[int, dict[int, bytes]] | None,
        k: int,
    ) -> RefreshResult:
        _validate_shares(shares, k)
        epoch = shares[0].epoch

        if not self.enabled:
            self._count("legacy_unchanged")
            return RefreshResult(
                decision=Decision.LEGACY_UNCHANGED,
                shares=tuple(shares), epoch=epoch)

        if len({s.epoch for s in shares}) != 1:
            self._count("rejected_mixed_epoch")
            return RefreshResult(decision=Decision.REJECTED_MIXED_EPOCH)

        xs = [s.x for s in shares]
        length = len(shares[0].value)
        if contributions is None \
                or set(contributions) != set(xs) \
                or any(set(row) != set(xs)
                       for row in contributions.values()):
            self._count("rejected_incomplete")
            return RefreshResult(decision=Decision.REJECTED_INCOMPLETE)

        zero_contributors = 0
        for contributor in xs:
            row = contributions[contributor]
            if any(not isinstance(v, (bytes, bytearray))
                   or len(v) != length for v in row.values()):
                self._count("rejected_bad_contribution")
                return RefreshResult(
                    decision=Decision.REJECTED_BAD_CONTRIBUTION)
            points = [(x, bytes(row[x])) for x in xs]
            # Zero constant term: interpolation at x=0 must be zero,
            # otherwise this contributor would change the secret.
            if _lagrange_at(points[:k], 0) != bytes(length):
                self._count("rejected_bad_contribution")
                return RefreshResult(
                    decision=Decision.REJECTED_BAD_CONTRIBUTION)
            # Degree <= k-1: first k points must predict the rest.
            for x, value in points[k:]:
                if _lagrange_at(points[:k], x) != value:
                    self._count("rejected_bad_contribution")
                    return RefreshResult(
                        decision=Decision.REJECTED_BAD_CONTRIBUTION)
            if all(v == bytes(length) for v in row.values()):
                zero_contributors += 1

        new_shares: list[Share] = []
        aggregate_delta_zero = True
        for s in shares:
            value = bytearray(s.value)
            for contributor in xs:
                delta = contributions[contributor][s.x]
                for t in range(length):
                    value[t] ^= delta[t]
            if bytes(value) != s.value:
                aggregate_delta_zero = False
            new_shares.append(
                Share(x=s.x, epoch=epoch + 1, value=bytes(value)))

        if aggregate_delta_zero:
            self._count("rejected_noop")
            return RefreshResult(
                decision=Decision.REJECTED_NOOP,
                zero_contributors=zero_contributors)

        self._count("refreshed")
        return RefreshResult(
            decision=Decision.REFRESHED, shares=tuple(new_shares),
            epoch=epoch + 1, zero_contributors=zero_contributors)


def paired_model(seed: int = 20261218, trials: int = 20_000) -> dict:
    """Seeded paired emulation (labelled, not WAN, not a deployment).

    Mobile adversary, N=5, k=3, 24 epochs. Each epoch each replica
    is compromised independently with p=0.04 and its current share
    copied; the same draws feed every arm. Legacy: copied shares
    accumulate forever, breach at >= k distinct replicas ever.
    Refresh: breach only if >= k compromised within one epoch (old
    copies are from dead polynomials, honest deletion assumed).
    Variants price the negatives on the same draws where possible:
    liveness failure (each replica unavailable q=0.02/epoch, a
    refresh needing all N fails and merges the window), no deletion
    (old shares retained: must equal legacy exactly), a fast
    adversary (p=0.30/epoch), and a correlated event (p=0.01/epoch
    takes k shares at once in both arms).
    """
    rng = random.Random(seed)
    n, k, epochs = 5, 3, 24
    p, q_unavail, p_fast, p_global = 0.04, 0.02, 0.30, 0.01

    counts = dict.fromkeys(
        ("legacy", "refresh", "refresh_liveness", "no_deletion",
         "legacy_fast", "refresh_fast", "legacy_global",
         "refresh_global", "refresh_failed_epochs"), 0)

    for _ in range(trials):
        # Paired draws: compromise sets per epoch, shared by arms.
        compromised = [
            {i for i in range(n) if rng.random() < p}
            for _ in range(epochs)]
        unavailable = [
            any(rng.random() < q_unavail for _ in range(n))
            for _ in range(epochs)]
        fast = [
            {i for i in range(n) if rng.random() < p_fast}
            for _ in range(epochs)]
        global_event = [rng.random() < p_global for _ in range(epochs)]

        ever: set[int] = set()
        window: set[int] = set()  # liveness arm: merges on failure
        ever_fast: set[int] = set()
        breach = dict.fromkeys(counts, False)
        for e in range(epochs):
            ever |= compromised[e]
            if len(ever) >= k:
                breach["legacy"] = True
                breach["no_deletion"] = True  # retained == legacy
            if len(compromised[e]) >= k:
                breach["refresh"] = True
            window |= compromised[e]
            if len(window) >= k:
                breach["refresh_liveness"] = True
            if unavailable[e]:
                counts["refresh_failed_epochs"] += 1
                # refresh failed: window carries into next epoch
            else:
                window = set()
            ever_fast |= fast[e]
            if len(ever_fast) >= k:
                breach["legacy_fast"] = True
            if len(fast[e]) >= k:
                breach["refresh_fast"] = True
            if global_event[e]:
                breach["legacy_global"] = True
                breach["refresh_global"] = True
            if len(ever) >= k:
                breach["legacy_global"] = True
            if len(compromised[e]) >= k:
                breach["refresh_global"] = True
        for name, hit in breach.items():
            if hit and name != "refresh_failed_epochs":
                counts[name] += 1

    out: dict = {"seed": seed, "trials": trials, "n": n, "k": k,
                 "epochs": epochs, "p_compromise_per_epoch": p}
    for name in ("legacy", "refresh", "refresh_liveness",
                 "no_deletion", "legacy_fast", "refresh_fast",
                 "legacy_global", "refresh_global"):
        out[f"{name}_breach_rate"] = counts[name] / trials
    out["refresh_failure_rate_per_epoch"] = (
        counts["refresh_failed_epochs"] / (trials * epochs))
    # Deterministic cost: N^2 share-sized contribution messages.
    out["contribution_messages_per_epoch"] = n * n
    out["contribution_bytes_per_epoch_32B_share"] = n * n * 32
    out["contribution_bytes_per_epoch_1MiB_share"] = n * n * 1024 * 1024
    return out


if __name__ == "__main__":
    import json

    print(json.dumps(paired_model(), indent=2, sort_keys=True))
