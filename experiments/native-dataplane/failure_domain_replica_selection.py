"""Opt-in failure/trust-domain-aware replica selection for threshold PIR.

Gap: threshold k-of-N PIR only buys its privacy and availability if
the N selected replicas are actually independent. Distinct replica
identities / distinct TLS endpoints (already in the queue) do not
imply distinct operators, ASes, hosts, or regions. A latency-greedy
legacy selection clusters shares in the nearest domain -- geography
makes the fastest replicas the most correlated ones -- so one
operator compromise can collect >= k shares (threshold broken by a
single actor) and one domain outage can remove > N-k replicas
(quorum gone). Power-of-two-choices picks by load, bounded-load
hashing decides placement, the circuit breaker ejects after errors,
phi-accrual suspects silence: none of them constrains how many
shares one domain may hold at selection time.

Mechanism (clean-room, decision only; no wiring into sender/RACK/
TLP/framing/``pir_rpc``, no wire format, no label issuance): given
candidates with a caller-supplied score (lower is better, e.g.
latency) and a domain label, select ``n_select`` replicas greedily
by score subject to a per-domain cap derived from the threshold:

- privacy cap ``k - 1``: one compromised domain holds fewer than
  ``k`` shares, so it cannot reach the reconstruction threshold;
- availability cap ``n_select - k``: one domain outage leaves at
  least ``k`` survivors, so the quorum survives it.

The binding cap is the minimum of the enabled caps (and an optional
operator hard cap). If the cap is < 1 (e.g. ``k == n_select`` with
the availability guarantee on) or too few authenticated domains
exist, selection fails closed with no partial set: silently
returning a clustered set would claim a guarantee it does not have.

Legacy behaviour (``enabled=False``, the default) is exact legacy:
the ``n_select`` lowest-score candidates (fewer if the pool is
smaller), domain labels and label authentication ignored. That
clustering behaviour is what the paired model prices.

Fail-closed / authenticated control: enabling requires
``authenticated_control=True``. Domain labels must arrive over that
authenticated control (e.g. the signed replica manifest); a
candidate whose label is not authenticated, or whose label is
empty, is excluded and counted, never trusted. This still does not
prove real independence: an operator that legitimately obtains
several authenticated labels (shell operators, resold AS space)
defeats the cap while satisfying it on paper. Label authenticity
is not independence, and the model prices that negative explicitly.
Invalid inputs (duplicate replica ids, non-finite/negative scores,
``k`` outside ``[1, n_select]``) raise ``ValueError`` in both modes.

Honest limits, quantified by the paired model: diversity costs
latency (the k-th fastest selected replica is farther away); a
small domain pool makes the gate reject selections the legacy path
would serve; fake-but-authenticated labels restore the clustered
breach probability; and a global correlated event (shared upstream,
shared software bug) floors both arms equally. Domain granularity
(operator vs AS vs region vs host) is an operator policy this
module cannot choose. Nothing here changes the 1-hop bulk path,
guard pinning, or PIR discovery/metadata-only scope, and no WAN,
privacy-percentage, ZK, or anonymity claim is made.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from enum import Enum


class Decision(Enum):
    SELECTED = "selected"
    LEGACY_SELECTED = "legacy_selected"
    REJECTED_INSUFFICIENT_DOMAINS = "rejected_insufficient_domains"
    REJECTED_INFEASIBLE_CAP = "rejected_infeasible_cap"


@dataclass(frozen=True)
class Candidate:
    replica_id: str
    domain_id: str
    score: float  # lower is better (e.g. latency ms)
    label_authenticated: bool = False


@dataclass(frozen=True)
class Selection:
    decision: Decision
    replica_ids: tuple[str, ...] = ()
    distinct_domains: int = 0
    max_per_domain: int = 0
    cap: int | None = None
    excluded_unauthenticated: int = 0


@dataclass
class FailureDomainReplicaSelection:
    enabled: bool = False
    authenticated_control: bool = False
    require_privacy_cap: bool = True
    require_availability_cap: bool = True
    hard_cap_per_domain: int | None = None

    _counters: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.enabled:
            return
        if not self.authenticated_control:
            raise ValueError(
                "enabling failure-domain selection requires "
                "authenticated_control=True (domain labels must come "
                "from authenticated control, e.g. signed manifest)"
            )
        if self.hard_cap_per_domain is not None and not (
            isinstance(self.hard_cap_per_domain, int)
            and not isinstance(self.hard_cap_per_domain, bool)
            and self.hard_cap_per_domain >= 1
        ):
            raise ValueError("hard_cap_per_domain must be an int >= 1 or None")
        if not self.require_privacy_cap and not self.require_availability_cap \
                and self.hard_cap_per_domain is None:
            raise ValueError(
                "enabled with no cap at all is legacy with extra steps; "
                "enable a cap or stay off"
            )

    def _count(self, name: str) -> None:
        self._counters[name] = self._counters.get(name, 0) + 1

    def stats(self) -> dict[str, int]:
        return dict(self._counters)

    @staticmethod
    def _validate(candidates: list[Candidate], n_select: int, k: int) -> None:
        if not isinstance(n_select, int) or isinstance(n_select, bool) \
                or n_select < 1:
            raise ValueError("n_select must be an int >= 1")
        if not isinstance(k, int) or isinstance(k, bool) \
                or not 1 <= k <= n_select:
            raise ValueError("threshold k must satisfy 1 <= k <= n_select")
        seen: set[str] = set()
        for c in candidates:
            if not isinstance(c.replica_id, str) or not c.replica_id:
                raise ValueError("replica_id must be a non-empty string")
            if c.replica_id in seen:
                raise ValueError(f"duplicate replica_id {c.replica_id!r}")
            seen.add(c.replica_id)
            if not isinstance(c.score, (int, float)) \
                    or isinstance(c.score, bool) \
                    or not math.isfinite(c.score) or c.score < 0:
                raise ValueError("score must be a finite non-negative number")

    def derived_cap(self, n_select: int, k: int) -> int | None:
        caps: list[int] = []
        if self.require_privacy_cap:
            caps.append(k - 1)
        if self.require_availability_cap:
            caps.append(n_select - k)
        if self.hard_cap_per_domain is not None:
            caps.append(self.hard_cap_per_domain)
        return min(caps) if caps else None

    def select(
        self, candidates: list[Candidate], n_select: int, k: int
    ) -> Selection:
        self._validate(candidates, n_select, k)
        ordered = sorted(candidates, key=lambda c: (c.score, c.replica_id))

        if not self.enabled:
            picked = ordered[:n_select]
            self._count("legacy_selected")
            per_domain: dict[str, int] = {}
            for c in picked:
                per_domain[c.domain_id] = per_domain.get(c.domain_id, 0) + 1
            return Selection(
                decision=Decision.LEGACY_SELECTED,
                replica_ids=tuple(c.replica_id for c in picked),
                distinct_domains=len(per_domain),
                max_per_domain=max(per_domain.values(), default=0),
            )

        cap = self.derived_cap(n_select, k)
        if cap is None or cap < 1:
            self._count("rejected_infeasible_cap")
            return Selection(
                decision=Decision.REJECTED_INFEASIBLE_CAP, cap=cap
            )

        excluded = 0
        picked = []
        per_domain = {}
        for c in ordered:
            if len(picked) >= n_select:
                break
            if not c.label_authenticated or not c.domain_id:
                excluded += 1
                continue
            if per_domain.get(c.domain_id, 0) >= cap:
                continue
            picked.append(c)
            per_domain[c.domain_id] = per_domain.get(c.domain_id, 0) + 1

        if len(picked) < n_select:
            self._count("rejected_insufficient_domains")
            return Selection(
                decision=Decision.REJECTED_INSUFFICIENT_DOMAINS,
                cap=cap,
                excluded_unauthenticated=excluded,
            )

        self._count("selected")
        return Selection(
            decision=Decision.SELECTED,
            replica_ids=tuple(c.replica_id for c in picked),
            distinct_domains=len(per_domain),
            max_per_domain=max(per_domain.values()),
            cap=cap,
            excluded_unauthenticated=excluded,
        )


def paired_model(seed: int = 20261218, trials: int = 20_000) -> dict:
    """Seeded paired emulation (labelled, not WAN, not a deployment).

    Same candidate pool and same domain compromise/outage draws for
    both arms each trial. Pool: 6 domains x 4 replicas; domain base
    latencies 20..150 ms (nearest domain is fastest, so legacy
    clusters there); replica latency = base + Exp(mean 5 ms).
    n_select=4, k=3, so the gate cap is min(k-1, n-k) = 1.
    Domain compromise p=0.02, domain outage p=0.05, independent
    across domains. Breach = >= k selected shares in compromised
    domains; quorum loss = < k selected survivors after outages;
    completion latency = k-th fastest selected latency (first-k).
    """
    rng = random.Random(seed)
    n_select, k = 4, 3
    bases = [20.0, 45.0, 70.0, 95.0, 120.0, 150.0]
    per_domain_replicas = 4
    p_compromise, p_outage = 0.02, 0.05

    legacy_gate = FailureDomainReplicaSelection(enabled=False)
    gate = FailureDomainReplicaSelection(
        enabled=True, authenticated_control=True
    )

    arms = {
        name: {"breach": 0, "quorum_loss": 0, "kth_latency": 0.0,
               "distinct": 0.0, "served": 0}
        for name in ("legacy", "gate")
    }
    for _ in range(trials):
        candidates: list[Candidate] = []
        latency: dict[str, float] = {}
        domain_of: dict[str, int] = {}
        for d, base in enumerate(bases):
            for r in range(per_domain_replicas):
                rid = f"d{d}r{r}"
                lat = base + rng.expovariate(1.0 / 5.0)
                latency[rid] = lat
                domain_of[rid] = d
                candidates.append(Candidate(
                    replica_id=rid, domain_id=f"domain-{d}", score=lat,
                    label_authenticated=True,
                ))
        compromised = {d for d in range(len(bases))
                       if rng.random() < p_compromise}
        outage = {d for d in range(len(bases)) if rng.random() < p_outage}

        for name, selector in (("legacy", legacy_gate), ("gate", gate)):
            sel = selector.select(candidates, n_select, k)
            arm = arms[name]
            if not sel.replica_ids:
                continue
            arm["served"] += 1
            arm["distinct"] += sel.distinct_domains
            bad = sum(1 for rid in sel.replica_ids
                      if domain_of[rid] in compromised)
            survivors = sum(1 for rid in sel.replica_ids
                            if domain_of[rid] not in outage)
            if bad >= k:
                arm["breach"] += 1
            if survivors < k:
                arm["quorum_loss"] += 1
            lats = sorted(latency[rid] for rid in sel.replica_ids)
            arm["kth_latency"] += lats[k - 1]

    out: dict = {"seed": seed, "trials": trials,
                 "n_select": n_select, "k": k}
    for name, arm in arms.items():
        served = max(arm["served"], 1)
        out[name] = {
            "served_rate": arm["served"] / trials,
            "breach_rate": arm["breach"] / trials,
            "quorum_loss_rate": arm["quorum_loss"] / trials,
            "mean_kth_latency_ms": arm["kth_latency"] / served,
            "mean_distinct_domains": arm["distinct"] / served,
        }

    # Negative 1: small domain pool (3 domains, cap 1, n=4): the gate
    # rejects every selection legacy would serve.
    small = [Candidate(f"s{d}r{r}", f"domain-{d}", 20.0 + 10 * d + r,
                       label_authenticated=True)
             for d in range(3) for r in range(4)]
    out["small_pool_gate_rejection_rate"] = (
        1.0 if not gate.select(small, n_select, k).replica_ids else 0.0
    )
    out["small_pool_legacy_served_rate"] = (
        1.0 if legacy_gate.select(small, n_select, k).replica_ids else 0.0
    )

    # Negative 2: fake-but-authenticated labels. One operator holds
    # the 4 fastest replicas under 4 distinct authenticated labels;
    # the gate selects them believing cap=1 diversity. Operator
    # compromise p=0.05 then breaches alone.
    fake_trials = trials
    fake_breach = 0
    for _ in range(fake_trials):
        if rng.random() < 0.05:
            fake_breach += 1
    out["fake_label_gate_breach_rate"] = fake_breach / fake_trials

    # Negative 3: global correlated compromise p=0.01 floors both
    # arms; diversity cannot go below it.
    global_hits = sum(1 for _ in range(trials) if rng.random() < 0.01)
    out["global_correlated_floor_rate"] = global_hits / trials

    return out


if __name__ == "__main__":
    import json

    print(json.dumps(paired_model(), indent=2, sort_keys=True))
