"""Sampled same-vs-distinct distinguisher under 2-of-4 server collusion, n=64.

Four-server path = two independent two-server pairs (A,B) and (C,D), each
via make_query_pair (fresh SystemRandom mask per pair per round). Each
trial is two rounds: same index twice, or two distinct indices. A colluding
pair sees only its two shares in both rounds. Pre-registered distinguisher
(fixed before sampling): guess "same" iff the colluded view is identical
across rounds, or xor of the two shares is the same one-hot vector in both
rounds (index recovery). Advantage = P(guess same | same) -
P(guess same | distinct), Newcombe 95% CI. Pre-fixed threshold: leakage
iff the CI excludes 0. Positive control (mandatory, same sample count):
mask-reuse leaker -- same masks reused across rounds via seeded testing
RNG, collusion (B,D) -- must show leakage, else the probe is INVALID.
No privacy/ZK claim; timing/network metadata out of scope.
"""
from __future__ import annotations

import itertools
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from anonlab.pir_two_server import make_query_pair  # noqa: E402

N, SAMPLES = 64, 2000
SERVERS = "ABCD"
PAIRS = list(itertools.combinations(range(4), 2))


def _shares(index: int, rng=None) -> tuple[bytes, ...]:
    kw = {} if rng is None else dict(rng=rng, allow_insecure_rng_for_testing=True)
    a, b = make_query_pair(N, index, **kw)
    c, d = make_query_pair(N, index, **kw)
    return a, b, c, d


def _guess_same(view1, view2) -> bool:
    if view1 == view2:
        return True
    r1 = int.from_bytes(view1[0], "little") ^ int.from_bytes(view1[1], "little")
    r2 = int.from_bytes(view2[0], "little") ^ int.from_bytes(view2[1], "little")
    return r1 == r2 and r1.bit_count() == 1


def _wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    p, d = k / n, 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def _advantage(k_same: int, k_diff: int, n: int) -> dict:
    p1, p2 = k_same / n, k_diff / n
    l1, u1 = _wilson(k_same, n)
    l2, u2 = _wilson(k_diff, n)
    adv = p1 - p2
    lo = adv - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = adv + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return {"guess_same_same": f"{k_same}/{n}", "guess_same_distinct": f"{k_diff}/{n}",
            "advantage": round(adv, 6), "ci95": [round(lo, 6), round(hi, 6)],
            "leakage": lo > 0 or hi < 0}


def probe(samples: int = SAMPLES) -> dict:
    rng = random.SystemRandom()
    counts = {p: [0, 0] for p in PAIRS}  # [same-class guesses, distinct-class]
    for same_class in (True, False):
        for _ in range(samples):
            i = rng.randrange(N)
            j = i if same_class else rng.choice([x for x in range(N) if x != i])
            s1, s2 = _shares(i), _shares(j)
            for p in PAIRS:
                v1 = (s1[p[0]], s1[p[1]])
                v2 = (s2[p[0]], s2[p[1]])
                counts[p][0 if same_class else 1] += _guess_same(v1, v2)
    collusion = {"".join(SERVERS[k] for k in p): _advantage(*counts[p], samples)
                 for p in PAIRS}
    # Positive control: mask reuse across rounds, collusion (B,D), same count.
    ck = [0, 0]
    for same_class in (True, False):
        for t in range(samples):
            i = rng.randrange(N)
            j = i if same_class else rng.choice([x for x in range(N) if x != i])
            seed = 1_000_000 + t
            s1 = _shares(i, random.Random(seed))
            s2 = _shares(j, random.Random(seed))  # same masks: leaker
            ck[0 if same_class else 1] += _guess_same((s1[1], s1[3]), (s2[1], s2[3]))
    control = _advantage(*ck, samples)
    leaking = [k for k, v in collusion.items() if v["leakage"]]
    return {"n": N, "samples_per_class_per_pair": samples,
            "collusion_2_of_4": collusion,
            "positive_control_mask_reuse_BD": control,
            "control_detected": control["leakage"],
            "leaking_pairs": leaking,
            "verdict": ("INVALID" if not control["leakage"] else
                        "VAZAMENTO" if leaking else "SEM-VAZAMENTO-DETECTADO"),
            "privacy_claim": False,
            "warning": "Sampled distinguisher only; no privacy/ZK claim. "
                       "Timing/network metadata not covered."}


if __name__ == "__main__":
    import json
    print(json.dumps(probe(), indent=2))
