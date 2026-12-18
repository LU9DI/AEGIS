"""Adaptive edge shaping + Das trilemma hypotheses H1-H5.

Trilemma (Das et al.): strong anonymity + low latency + low overhead
cannot be promised simultaneously. AEGIS pushes the frontier, it does
not break it: every profile declares which vertex it sacrifices.
  speed    sacrifices anonymity strength (pooling, no shaping)
  balanced sacrifices some latency/overhead (bucket padding, 2ms mix)
  privacy  sacrifices latency+overhead (fixed bucket, 20ms mix, 1 req)
No profile claims all three. Fail-closed invariants unchanged.

H1 adaptive shaping window: pad to bucket, release in window W;
   measurable: WF classifier accuracy / flow-matching vs overhead%.
H2 native dataplane <1.5ms/hop warm (measured loopback, see README).
H3 RACK-TLP tail loss recovery (transport_params declared).
H4 randomized corridors: route entropy under latency ceiling.
H5 anti-WF edge fail-closed: shaping failure blocks, never sends raw.
Protocol: docs in netem-protocol.md; evidence manifest license_spdx
null caps verdict at pass-with-restrictions.
"""
import math

SHAPING = {
    "speed": {"bucket": 0, "window_ms": 0, "cover_ratio": 0.0},
    "balanced": {"bucket": 1024, "window_ms": 5, "cover_ratio": 0.05},
    "privacy": {"bucket": 16384, "window_ms": 25, "cover_ratio": 0.25},
}


def shape_sizes(sizes, profile):
    """Pad each size to profile bucket; return (shaped, overhead_ratio).
    Fail closed on unknown profile or negative size (H5: never raw)."""
    if profile not in SHAPING:
        raise ValueError("unknown profile: shaping fail-closed")
    bucket = SHAPING[profile]["bucket"]
    shaped = []
    for n in sizes:
        if n < 0:
            raise ValueError("negative size: shaping fail-closed")
        shaped.append(max(bucket, -(-n // bucket) * bucket)
                      if bucket else n)
    total = sum(sizes)
    overhead = (sum(shaped) - total) / total if total else 0.0
    return shaped, overhead


def route_entropy_bits(route_counts):
    """Shannon entropy of observed route distribution (H4 metric)."""
    total = sum(route_counts)
    if total <= 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total)
                for c in route_counts if c > 0)


def trilemma_declaration(profile):
    sacrifices = {"speed": "anonymity_strength",
                  "balanced": "latency_and_overhead_partly",
                  "privacy": "latency_and_overhead"}
    if profile not in sacrifices:
        raise ValueError("unknown profile")
    return {"profile": profile, "sacrifices": sacrifices[profile],
            "claims_all_three": False}
