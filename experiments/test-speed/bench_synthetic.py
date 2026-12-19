"""Local synthetic measurements ONLY (no network, no AEGIS measurement).
Exercises anonlab.test_speed_funnel mechanisms on synthetic data.
1) Peeking inflation vs e-value vs futility-only stopping.
2) Expected seeds saved by fail-fast under fail-heavy vs pass regimes.
3) Cache hit vs recompute timing on a synthetic deterministic workload.
4) Funnel cost model (labelled estimate, relative units).
"""
import math, random, statistics, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from anonlab.test_speed_funnel import (  # noqa: E402
    ArtifactCache, BernoulliEValue, GateSpec, cache_key, default_plan,
    evaluate_fail_fast, expected_cost,
)

rng = random.Random(20261219)

# 1) H0 true: p_pass=0.5. Naive: peek after each of 20 seeds, declare
#    success if one-sided binomial p<0.05 at ANY look. E-value: p0=0.5,p1=0.8.
def binom_tail(k, n, p=0.5):
    return sum(math.comb(n, i) * p**i * (1 - p)**(n - i) for i in range(k, n + 1))

N, LOOKS = 4000, 20
naive_fp = evalue_fp = 0
for _ in range(N):
    k, ev, naive_hit, e_hit = 0, BernoulliEValue(0.5, 0.8, 0.05), False, False
    for n in range(1, LOOKS + 1):
        ok = rng.random() < 0.5; k += ok
        if binom_tail(k, n) < 0.05: naive_hit = True
        if ev.update(ok): e_hit = True
    naive_fp += naive_hit; evalue_fp += e_hit
print(f"[synthetic] H0 p=0.5, {LOOKS} looks, alpha=0.05: naive peeking FP={naive_fp/N:.3f} "
      f"vs e-value FP={evalue_fp/N:.3f} (nominal 0.05)")

# 2) Fail-fast seeds run, gate n=8 max_failures=0
for label, p in [("fail-heavy (jit64-like tail)", 0.2), ("borderline", 0.5), ("good", 0.95)]:
    runs = [evaluate_fail_fast((rng.random() < p for _ in range(8)), GateSpec(8, 0))["seeds_run"]
            for _ in range(20000)]
    print(f"[synthetic] fail-fast n=8 max_fail=0 p_pass/seed={p} ({label}): "
          f"E[seeds run]={statistics.mean(runs):.2f}/8  saving={100*(1-statistics.mean(runs)/8):.0f}%")

# 3) Cache timing: synthetic deterministic 'simulation' ~ hashing workload
def fake_sim():
    x = b"aegis"
    for _ in range(20000):
        x = __import__("hashlib").sha256(x).digest()
    return {"digest_prefix": x.hex()[:16]}
import tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    c = ArtifactCache(Path(d))
    KEY = cache_key("simulation", {"bench": "synthetic"}, "local", "1", "m", 1)
    t0 = time.perf_counter(); c.get_or_compute(KEY, fake_sim); t_miss = time.perf_counter() - t0
    t0 = time.perf_counter()
    for _ in range(100): c.get_or_compute(KEY, fake_sim)
    t_hit = (time.perf_counter() - t0) / 100
    print(f"[local timing] synthetic sim miss={t_miss*1000:.1f}ms hit={t_hit*1000:.3f}ms "
          f"({t_miss/max(t_hit,1e-9):.0f}x) hits={c.hits} misses={c.misses}")

# 4) Funnel cost model (ESTIMATE, relative units from default_plan)
plan = default_plan()
full = sum(s.unit_cost * s.units for s in plan)
# scenario: 90% die in triage, of survivors 80% die in S2, 50% die in netem
funnel = expected_cost(plan, [0.95, 0.10, 0.20, 0.50])
# scenario: mostly-good candidates
funnel_good = expected_cost(plan, [0.99, 0.80, 0.80, 0.90])
print(f"[model estimate] full pipeline/candidate={full:.1f} units; "
      f"fail-heavy funnel={funnel:.1f} ({100*(1-funnel/full):.0f}% less); "
      f"mostly-good funnel={funnel_good:.1f} ({100*(1-funnel_good/full):.0f}% less)")
print("NOTE: WAN stage dominates full cost; keeping it survivors-only is the main lever. "
      "Calibrate unit_cost/survival from real run logs before quoting savings.")
