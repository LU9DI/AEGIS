"""Same-region route selection + circuit limits + declared profiles.

Lucas/Gemini 2026-12-18: 95% of surface is viable only same-region with
1-3 ms overhead; caveats: jurisdiction diversity vs ping, mixing/
padding vs latency, circuit reuse must be bounded by life/volume.
Profiles declare the tradeoff; none weakens fail-closed invariants
(bad tag/length/replay closes, nothing forwarded; distinct operator
and ASN per hop or no route). No privacy/anonymity/WAN claim: region,
jurisdiction, operator and ASN are self-attested inputs, not proof.
"""
from dataclasses import dataclass, field
import time

PROFILES = {
    # speed: pooling amortizes setup; metadata protection weakest,
    # declared. Mixing/padding off because they cost the latency budget.
    "speed": {"max_requests": 100, "max_bytes": 16 << 20,
              "max_age_s": 60, "padding_bucket": 0, "mixing_ms": 0,
              "rtt_budget_ms": 30},
    "balanced": {"max_requests": 20, "max_bytes": 4 << 20,
                 "max_age_s": 30, "padding_bucket": 1024,
                 "mixing_ms": 2, "rtt_budget_ms": 50},
    # privacy: one request per circuit, fixed padding bucket, mixing
    # delay; will not meet 95% surface, declared.
    "privacy": {"max_requests": 1, "max_bytes": 256 << 10,
                "max_age_s": 10, "padding_bucket": 16384,
                "mixing_ms": 20, "rtt_budget_ms": 150},
}


@dataclass(frozen=True)
class Hop:
    name: str
    region: str
    jurisdiction: str
    operator: str
    asn: int
    rtt_ms: float  # measured/declared one-way-ish contribution


def select_route(hops, home_region, profile="balanced", n_hops=3):
    """Pick n_hops distinct operator+ASN, same-region preferred.

    Score = rtt + 25ms per hop outside home_region - 5ms per extra
    distinct jurisdiction (diversity rewarded, ping still dominates).
    Fail closed: returns None if distinct operator/ASN impossible or
    estimated route RTT exceeds the profile budget. Estimated overhead
    is route RTT sum; 95% surface needs it in the 1-3 ms band on top of
    a same-region surface RTT, which the caller must measure paired.
    """
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    budget = PROFILES[profile]["rtt_budget_ms"]
    best = None

    def rec(idx, chosen):
        nonlocal best
        if len(chosen) == n_hops:
            jurisdictions = {h.jurisdiction for h in chosen}
            score = (sum(h.rtt_ms for h in chosen)
                     + 25 * sum(h.region != home_region for h in chosen)
                     - 5 * (len(jurisdictions) - 1))
            if best is None or score < best[0]:
                best = (score, tuple(chosen))
            return
        for i in range(idx, len(hops)):
            h = hops[i]
            if any(h.operator == c.operator or h.asn == c.asn
                   for c in chosen):
                continue
            rec(i + 1, chosen + [h])

    rec(0, [])
    if best is None:
        return None
    score, route = best
    est_rtt = sum(h.rtt_ms for h in route)
    if est_rtt > budget:
        return None
    return {"route": route, "score": score, "est_route_rtt_ms": est_rtt,
            "same_region_hops": sum(h.region == home_region
                                    for h in route),
            "jurisdictions": sorted({h.jurisdiction for h in route}),
            "profile": profile,
            "overhead_band_1_3ms": est_rtt <= 3.0}


@dataclass
class CircuitLimiter:
    """Bound circuit reuse by requests/bytes/age per profile.

    allow() must be checked before each request; False means rotate to
    a fresh circuit (never extend silently). Padding bucket and mixing
    delay are declared profile costs, applied by the caller.
    """
    profile: str = "balanced"
    requests: int = 0
    bytes_sent: int = 0
    created_at: float = field(default_factory=time.monotonic)

    def __post_init__(self):
        if self.profile not in PROFILES:
            raise ValueError("unknown profile")
        self.limits = PROFILES[self.profile]

    def allow(self, nbytes, now=None):
        now = time.monotonic() if now is None else now
        if self.requests + 1 > self.limits["max_requests"]:
            return False
        if self.bytes_sent + nbytes > self.limits["max_bytes"]:
            return False
        if now - self.created_at > self.limits["max_age_s"]:
            return False
        self.requests += 1
        self.bytes_sent += nbytes
        return True

    def padded_size(self, nbytes):
        bucket = self.limits["padding_bucket"]
        if not bucket:
            return nbytes
        return max(bucket, -(-nbytes // bucket) * bucket)
