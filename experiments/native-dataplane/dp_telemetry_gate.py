"""Opt-in differential-privacy gate for aggregate telemetry releases.

Gap: every privacy slice in the queue protects the data plane or the
metadata of a single request (padding buckets, timing cover, blind
quota, CID rotation, jitter). None protects the *aggregate statistics*
an operator would publish or share for capacity planning -- queries
per replica per epoch, error counts per version, cohort sizes. Exact
aggregates leak individual contributions by differencing: release the
exact count for epoch E and for epoch E minus one known participant,
and that participant's presence/activity is read off exactly. Small
cohorts are worse: an exact count of 1 in a rare bucket names its
sole contributor to anyone who knows the bucket definition.

Mechanism (Laplace mechanism, Dwork et al., clean-room; decision and
release value only): when enabled, a release takes per-principal
contributions, clips each to ``contribution_cap`` (so one principal
can move the clipped sum by at most ``contribution_cap`` -- the
sensitivity), adds Laplace noise with scale ``sensitivity/epsilon``,
clamps the result at zero (post-processing), and debits ``epsilon``
from a finite total budget under basic sequential composition. When
the budget cannot cover a release the gate refuses (fail-closed)
rather than silently shrinking epsilon or releasing exact values:
repeated releases of the same statistic average the noise away, so
an unbounded release count voids the protection even if each single
release is noisy. The budget never resets inside an instance --
resetting it for the same population would void composition; a new
budget for a genuinely new population/epoch is a policy decision
outside this module. No wiring into sender/RACK/TLP/framing/
``pir_rpc``; no telemetry pipeline, transport, or storage is defined
here, and nothing changes the 1-hop bulk path, threshold k-of-N
fan-out, guard pinning, or PIR discovery/metadata-only scope.

Legacy behaviour (``enabled=False``, the default) is exact legacy
release: the unclipped sum is returned, epsilon/auth inputs are
ignored, no budget or state is kept. That is precisely the leak this
slice prices; it stays the default until an operator opts in.

Fail-closed: enabling requires ``authenticated_control=True`` at
construction and every release requires an authenticated control
call. Epsilon is a two-sided abuse knob -- an unauthenticated peer
who can raise epsilon (or reset the budget) deletes the protection,
and one who can drain the budget with junk releases denies all
future legitimate statistics -- so unauthenticated control is
refused and counted, never degraded, and refused releases spend no
budget. Epsilon accounting is in integer micro-epsilon units,
rounded up, so float drift can never under-debit the budget.
Invalid config/inputs raise ``ValueError``.

Honest limits, quantified by the paired model rather than hidden:
noise that hides one contribution destroys small counts (relative
error explodes and the zero clamp biases them upward), clipping
distorts heavy-tailed metrics (one whale principal is flattened to
the cap), a tight budget allows only a handful of releases ever,
and epsilon itself is a policy choice this module cannot validate.
Adjacency here is add/remove-one-principal with contributions
clipped by construction; whether the caller's principal definition
matches real users is outside the module, as is any formal audit.
"""

from __future__ import annotations

import math
import random
import secrets
import statistics
from dataclasses import dataclass, field
from typing import Callable, Iterable

_MICRO = 1_000_000  # epsilon accounting unit: 1e-6, debits rounded up
_MAX_CONTRIBUTIONS = 1_000_000


def _to_micro(epsilon: float) -> int:
    return math.ceil(epsilon * _MICRO - 1e-9)


@dataclass(frozen=True)
class ReleaseDecision:
    released: bool
    value: float | None  # None when refused/suppressed
    reason: str  # legacy|released|unauthenticated|budget_exhausted|suppressed
    epsilon_spent: float  # this release (0.0 legacy/refused)
    epsilon_remaining: float | None  # None in legacy mode


def _laplace_from_uniform(u: float, scale: float) -> float:
    """Inverse-CDF Laplace sample from u in (0, 1)."""
    if not 0.0 < u < 1.0:
        raise ValueError("uniform source must return values in (0, 1)")
    p = u - 0.5
    if p == 0.0:
        return 0.0
    return scale * math.copysign(-math.log1p(-2.0 * abs(p)), p)


def _csprng_uniform() -> float:
    # 53 random bits mapped into the open interval (0, 1).
    return (secrets.randbits(53) + 0.5) / float(1 << 53)


@dataclass
class DpTelemetryGate:
    enabled: bool = False
    epsilon_total: float = 1.0
    epsilon_per_release: float = 0.1
    contribution_cap: float = 1.0
    suppress_below: float | None = None  # post-processing on noisy value
    authenticated_control: bool = False
    uniform_source: Callable[[], float] = field(default=_csprng_uniform)

    _spent_micro: int = field(default=0, init=False)
    releases: int = field(default=0, init=False)
    refusals_unauthenticated: int = field(default=0, init=False)
    refusals_budget: int = field(default=0, init=False)
    suppressions: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if not self.enabled:
            return  # legacy: policy inputs ignored entirely
        if not self.authenticated_control:
            raise ValueError("enabling requires authenticated_control=True")
        for name in ("epsilon_total", "epsilon_per_release", "contribution_cap"):
            v = getattr(self, name)
            if not math.isfinite(v) or v <= 0:
                raise ValueError(f"{name} must be finite and > 0")
        if self.epsilon_per_release > self.epsilon_total:
            raise ValueError("epsilon_per_release exceeds epsilon_total")
        if self.suppress_below is not None and (
            not math.isfinite(self.suppress_below) or self.suppress_below < 0
        ):
            raise ValueError("suppress_below must be finite and >= 0")

    @property
    def epsilon_remaining(self) -> float | None:
        if not self.enabled:
            return None
        return (_to_micro(self.epsilon_total) - self._spent_micro) / _MICRO

    def release(
        self,
        contributions: Iterable[float],
        *,
        authenticated_control: bool = False,
        epsilon: float | None = None,
    ) -> ReleaseDecision:
        """Release one aggregate, or refuse fail-closed.

        ``contributions`` is one value per principal. Legacy mode
        returns their exact unclipped sum. Enabled mode clips each
        to ``[0, contribution_cap]``, adds Laplace noise, debits
        the budget, and clamps at zero.
        """
        values = list(contributions)
        if len(values) > _MAX_CONTRIBUTIONS:
            raise ValueError("too many contributions for one release")
        for v in values:
            if not math.isfinite(v) or v < 0:
                raise ValueError("contributions must be finite and >= 0")

        if not self.enabled:
            return ReleaseDecision(True, math.fsum(values), "legacy", 0.0, None)

        if not authenticated_control:
            self.refusals_unauthenticated += 1
            return ReleaseDecision(
                False, None, "unauthenticated", 0.0, self.epsilon_remaining
            )

        eps = self.epsilon_per_release if epsilon is None else epsilon
        if not math.isfinite(eps) or eps <= 0:
            raise ValueError("epsilon must be finite and > 0")
        if eps > self.epsilon_per_release:
            # Per-release cap: one release must not burn the whole
            # budget (and its noise must not be silently tiny).
            raise ValueError("epsilon exceeds per-release cap")
        debit = _to_micro(eps)
        if self._spent_micro + debit > _to_micro(self.epsilon_total):
            self.refusals_budget += 1
            return ReleaseDecision(
                False, None, "budget_exhausted", 0.0, self.epsilon_remaining
            )

        clipped = math.fsum(min(v, self.contribution_cap) for v in values)
        scale = self.contribution_cap / eps  # sensitivity / epsilon
        noisy = clipped + _laplace_from_uniform(self.uniform_source(), scale)
        # Debit only after the sample succeeded; a broken uniform
        # source raises above and spends nothing.
        self._spent_micro += debit
        self.releases += 1
        value = max(0.0, noisy)  # post-processing clamp
        if self.suppress_below is not None and value < self.suppress_below:
            self.suppressions += 1
            return ReleaseDecision(
                False, None, "suppressed", debit / _MICRO, self.epsilon_remaining
            )
        return ReleaseDecision(
            True, value, "released", debit / _MICRO, self.epsilon_remaining
        )


# ---------------------------------------------------------------------------
# Paired seeded model (emulation, not WAN, not a privacy proof).
# Same true aggregates in both arms; legacy arm is exact by definition.
# ---------------------------------------------------------------------------

def _quantile(sorted_vals: list[float], q: float) -> float:
    idx = min(len(sorted_vals) - 1, int(q * len(sorted_vals)))
    return sorted_vals[idx]


def paired_model(seed: int = 20261218, trials: int = 20_000) -> dict:
    rng = random.Random(seed)

    def noisy_releases(true_count: float, epsilon: float, n: int) -> list[float]:
        scale = 1.0 / epsilon  # sensitivity 1
        return [
            max(0.0, true_count + _laplace_from_uniform(rng.random() or 0.5, scale))
            for _ in range(n)
        ]

    def error_stats(true_count: float, epsilon: float) -> dict:
        vals = noisy_releases(true_count, epsilon, trials)
        errs = sorted(abs(v - true_count) for v in vals)
        return {
            "true_count": true_count,
            "epsilon": epsilon,
            "legacy_mae": 0.0,
            "dp_mae": round(statistics.fmean(errs), 4),
            "dp_p95_abs_err": round(_quantile(errs, 0.95), 4),
            "dp_mean_value": round(statistics.fmean(vals), 4),
            "dp_mae_rel": round(statistics.fmean(errs) / true_count, 4)
            if true_count
            else None,
        }

    large = error_stats(10_000.0, 0.1)
    small = error_stats(5.0, 0.1)
    sweep = {f"eps_{e}": error_stats(1_000.0, e) for e in (0.01, 0.1, 1.0)}

    # Differencing: adjacent datasets differ by one principal
    # (100 vs 101). Legacy exact releases distinguish them always.
    # DP attacker sees one release, guesses by midpoint threshold.
    correct = 0
    for _ in range(trials):
        truth = 101.0 if rng.random() < 0.5 else 100.0
        seen = max(0.0, truth + _laplace_from_uniform(rng.random() or 0.5, 10.0))
        guess = 101.0 if seen >= 100.5 else 100.0
        correct += guess == truth
    differencing = {
        "legacy_guess_accuracy": 1.0,
        "dp_guess_accuracy_eps_0.1": round(correct / trials, 4),
    }

    # Averaging attack vs budget: mean of k noisy releases of the
    # same count; budget epsilon_total=1.0 at 0.1/release caps k=10.
    def averaging_mae(k: int, reps: int = 2_000) -> float:
        errs = []
        for _ in range(reps):
            vals = noisy_releases(1_000.0, 0.1, k)
            errs.append(abs(statistics.fmean(vals) - 1_000.0))
        return round(statistics.fmean(errs), 4)

    averaging = {
        "mae_1_release": averaging_mae(1),
        "mae_10_releases_budget_cap": averaging_mae(10),
        "mae_100_releases_no_budget": averaging_mae(100),
        "releases_allowed_eps_total_1_per_0.1": 10,
    }

    # Clipping distortion: 100 principals x 1 plus one whale x 10000.
    whale_legacy = 100.0 + 10_000.0
    whale_clipped = 100.0 + 1.0  # cap 1
    whale_vals = noisy_releases(whale_clipped, 0.1, trials)
    clipping = {
        "legacy_total": whale_legacy,
        "clipped_true_total": whale_clipped,
        "dp_mean_value": round(statistics.fmean(whale_vals), 4),
    }

    return {
        "seed": seed,
        "trials": trials,
        "label": "seeded emulation, not WAN, not a privacy proof",
        "large_count": large,
        "small_count": small,
        "epsilon_sweep_count_1000": sweep,
        "differencing_adjacent_100_vs_101": differencing,
        "averaging_vs_budget": averaging,
        "clipping_whale": clipping,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(paired_model(), indent=2, sort_keys=True))
