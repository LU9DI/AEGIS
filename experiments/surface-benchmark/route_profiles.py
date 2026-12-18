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
    latlon: tuple = None  # (lat, lon) declared, corridor filter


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


# --- Geographic corridor, randomized anti-concentration selection ---
import math, random
from dataclasses import dataclass as _dc


def _haversine_km(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = (math.sin((la2 - la1) / 2) ** 2
         + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2)
    return 6371.0 * 2 * math.asin(math.sqrt(h))


def select_route_randomized(hops, home_region, home_latlon, profile="balanced",
                            corridor_km=1500, latency_ceiling_ms=None,
                            usage=None, rng=None, n_hops=3):
    """Broad random draw among routes below the latency ceiling.

    Corridor: every hop within corridor_km of home (smaller geographic
    corridor = lower ping, declared jurisdiction tradeoff). Distinct
    operator+ASN, est RTT <= ceiling. Uniform-random among best
    quartile by score penalized by past usage, so selection does not
    concentrate on same hops (correlation/observation risk).
    Fail closed: None when no candidate qualifies.
    """
    if profile not in PROFILES:
        raise ValueError("unknown profile")
    ceiling = (PROFILES[profile]["rtt_budget_ms"]
               if latency_ceiling_ms is None else latency_ceiling_ms)
    usage = usage or {}
    rng = rng or random.SystemRandom()
    in_corridor = [h for h in hops
                   if getattr(h, "latlon", None) is None
                   or _haversine_km(home_latlon, h.latlon) <= corridor_km]
    candidates = []
    def rec(idx, chosen):
        if len(chosen) == n_hops:
            est = sum(h.rtt_ms for h in chosen)
            if est > ceiling:
                return
            jurisdictions = {h.jurisdiction for h in chosen}
            score = (est + 25 * sum(h.region != home_region for h in chosen)
                     - 5 * (len(jurisdictions) - 1)
                     + 2.0 * sum(usage.get(h.name, 0) for h in chosen))
            candidates.append((score, est, tuple(chosen)))
            return
        for i in range(idx, len(in_corridor)):
            h = in_corridor[i]
            if any(h.operator == c.operator or h.asn == c.asn for c in chosen):
                continue
            rec(i + 1, chosen + [h])
    rec(0, [])
    if not candidates:
        return None
    candidates.sort(key=lambda c: c[0])
    pool = candidates[:max(1, len(candidates) // 4)]
    score, est, route = rng.choice(pool)
    return {"route": route, "score": score, "est_route_rtt_ms": est,
            "corridor_km": corridor_km, "candidates": len(candidates),
            "pool_size": len(pool), "profile": profile,
            "jurisdictions": sorted({h.jurisdiction for h in route})}


@_dc
class ReservePool:
    """Pre-built reserve circuits, short TTL; expired never reused."""
    profile: str = "balanced"
    reserve_ttl_s: float = 15.0
    _reserve: list = field(default_factory=list)

    def add(self, circuit_id, now=None):
        now = time.monotonic() if now is None else now
        self._reserve.append((circuit_id, now))

    def checkout(self, now=None):
        now = time.monotonic() if now is None else now
        self._reserve = [(c, t) for c, t in self._reserve
                         if now - t <= self.reserve_ttl_s]
        if not self._reserve:
            return None
        circuit_id, _ = self._reserve.pop(0)
        return circuit_id, CircuitLimiter(self.profile, created_at=now)

    def size(self, now=None):
        now = time.monotonic() if now is None else now
        return sum(now - t <= self.reserve_ttl_s for _, t in self._reserve)


def transport_params(rtt_ms, bandwidth_mbps, profile="balanced"):
    """Persistent QUIC/UDP params: TLP ~2*SRTT, RACK window ~SRTT/4,
    buffers sized to BDP. Declared, not measured WAN evidence."""
    if rtt_ms <= 0 or bandwidth_mbps <= 0:
        raise ValueError("rtt/bandwidth must be positive")
    bdp_bytes = int(bandwidth_mbps * 1e6 / 8 * rtt_ms / 1000)
    buf = max(256 << 10, min(16 << 20, 2 * bdp_bytes))
    return {"transport": "quic_udp_persistent", "profile": profile,
            "tlp_probe_timeout_ms": 2 * rtt_ms,
            "rack_reo_window_ms": rtt_ms / 4,
            "bdp_bytes": bdp_bytes, "socket_buffer_bytes": buf,
            "flow_control_window_bytes": buf,
            "zero_copy": "sendmsg/writev + reusable buffers, no "
                         "per-frame allocation (native arm)"}
