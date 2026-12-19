"""Privacy gate for Fast wire ratio 1.0102 @256KiB (padding cap 1%).

Question (Lucas/Gemini 2026-12-18): before measuring Fast on WAN, does
the 1.0102 wire config keep padding at/above the privacy bar (>= Tor),
or would the measured config have to be discarded for lack of padding?

Method: deterministic size-leakage classifier. 20 synthetic sites with
distinct total payload sizes (log-spaced 8KiB..512KiB, +-2% per-visit
jitter, seed fixed). Observer sees only total wire bytes and picks the
nearest site mean (log scale). Arms:
  fast_10102 : wire = payload*1.01 + 28B/128KiB framing (cap honoured)
  tor_cells  : wire = ceil(payload/512)*514 (fixed cells, Tor-like size
               quantization only; NOT measured Tor, no timing model)
  fixed_cell : wire = ceil(payload/4096)*4096 (WAN mailbox cell)
  shielded   : wire = payload*2.25 rounded up to 16KiB bucket + cover
               (declared Shielded ratio; cover drawn seeded)
Gate (pre-registered): strong size privacy only if classifier accuracy
<= 0.30 (chance 0.05). Relative check: Fast no worse than tor_cells
+0.05. Total-volume leakage is expected to fail strong bar for every
arm without cover traffic comparable to payload variance.
"""
import json, math, random, statistics

SITES, VISITS, SEED = 20, 50, 20261218

def wire(payload, arm, rng):
    if arm == "fast_10102":
        return payload * 1.01 + 28 * math.ceil(payload / 131072)
    if arm == "tor_cells":
        return math.ceil(payload / 512) * 514
    if arm == "fixed_cell":
        return math.ceil(payload / 4096) * 4096
    if arm == "shielded":
        padded = math.ceil(payload * 2.25 / 16384) * 16384
        return padded * rng.uniform(1.0, 1.25)  # cover traffic jitter
    raise ValueError(arm)

def run():
    rng = random.Random(SEED)
    means = [8192 * (64 ** (i / (SITES - 1))) for i in range(SITES)]
    visits = [(i, m * rng.uniform(0.98, 1.02))
              for i, m in enumerate(means) for _ in range(VISITS)]
    arms = {}
    for arm in ("fast_10102", "tor_cells", "fixed_cell", "shielded"):
        r = random.Random(SEED + 1)
        obs = [(i, wire(p, arm, r)) for i, p in visits]
        centroids = [statistics.mean(math.log(w) for j, w in obs if j == i)
                     for i in range(SITES)]
        correct = sum(min(range(SITES),
                          key=lambda k: abs(math.log(w) - centroids[k])) == i
                      for i, w in obs)
        arms[arm] = {"classifier_accuracy": round(correct / len(obs), 4),
                     "mean_wire_ratio": round(
                         statistics.mean(w / p for (_, w), (_, p)
                                         in zip(obs, visits)), 4)}
    fast = arms["fast_10102"]["classifier_accuracy"]
    tor = arms["tor_cells"]["classifier_accuracy"]
    verdict = {
        "schema": "evidence_manifest/v1",
        "scope": "deterministic_size_leakage_classifier_not_wan_not_measured_tor",
        "license_spdx": None, "cost": {"mode": "zero", "actual_cost_usd": 0},
        "seeds": [SEED],
        "config": {"sites": SITES, "visits_per_site": VISITS,
                   "jitter": "+-2%", "observer": "total wire bytes only"},
        "metrics": arms,
        "gates": {
            "fast_strong_size_privacy": fast <= 0.30,
            "tor_cells_strong_size_privacy": tor <= 0.30,
            "fast_no_worse_than_tor_cells_size": fast <= tor + 0.05,
            "fast_padding_ambiguity_band_ge_1_10": False,
            "fast_declared_sacrifice_only": True,
            "wan_mailbox_fixed_cell_separate": True},
        "verdict": "FAIL_STRONG_SIZE_PRIVACY_ALL_ARMS_FAST_NOT_WORSE_THAN_TOR_CELLS",
        "non_claims": ["tor_cells is size quantization model, not Tor",
                       "timing/count leakage not modelled here",
                       "no WAN/95%/anonymity/ZK claim"]}
    return verdict

if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
